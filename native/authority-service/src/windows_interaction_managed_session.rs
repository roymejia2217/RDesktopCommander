//! UAC-approved installed Computer Use session startup and STOP.
//! The GUI may nominate a worker window. Native SCM and LSA custody alone
//! establish the independent operator process that submits a proposal.
use super::*;
use std::{
    ffi::{c_void, OsStr},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    time::{Duration, Instant},
};
use windows_service::service::{ServiceAccess, ServiceStartType, ServiceState};
use windows_sys::Win32::{
    Foundation::{FILETIME, WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::{
        RemoteDesktop::{ProcessIdToSessionId, WTSGetActiveConsoleSessionId},
        Threading::{
            CreateProcessWithLogonW, GetExitCodeProcess, GetProcessTimes, OpenProcess,
            TerminateProcess, WaitForSingleObject, CREATE_NO_WINDOW, PROCESS_INFORMATION,
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, STARTUPINFOW,
        },
    },
    UI::WindowsAndMessaging::{GetWindowThreadProcessId, IsWindow, IsWindowVisible},
};
const PROPOSAL_WAIT_MS: u32 = 180_000;
const MANAGED_BEGIN_MUTEX: &str = r"Global\RDC-InteractionManagedBegin-v1";
fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(Some(0)).collect()
}
fn console_admitted(session: u32, active: u32, process: u32) -> bool {
    session > 0 && session != u32::MAX && session == active && session == process
}
fn check_console(session: u32) -> Result<(), IdentityDenied> {
    let mut own = 0u32;
    if unsafe { ProcessIdToSessionId(std::process::id(), &mut own) } == 0
        || !console_admitted(session, unsafe { WTSGetActiveConsoleSessionId() }, own)
    {
        return Err(IdentityDenied);
    }
    Ok(())
}
fn check_window(
    selection: &crate::windows_interaction_lifecycle::OperatorWindowSelection,
) -> Result<(), IdentityDenied> {
    selection.validate()?;
    check_console(selection.session_id)?;
    let hwnd = selection.window as usize as *mut c_void;
    if hwnd.is_null() || unsafe { IsWindow(hwnd) } == 0 || unsafe { IsWindowVisible(hwnd) } == 0 {
        return Err(IdentityDenied);
    }
    let mut pid = 0u32;
    if unsafe { GetWindowThreadProcessId(hwnd, &mut pid) } == 0 || pid != selection.process_id {
        return Err(IdentityDenied);
    }
    let mut session = 0u32;
    if unsafe { ProcessIdToSessionId(pid, &mut session) } == 0 || session != selection.session_id {
        return Err(IdentityDenied);
    }
    let handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if handle.is_null() {
        return Err(IdentityDenied);
    }
    let process = unsafe { OwnedHandle::from_raw_handle(handle) };
    let (mut created, mut exited, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    if unsafe {
        GetProcessTimes(
            process.as_raw_handle(),
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
    } == 0
    {
        return Err(IdentityDenied);
    }
    let actual = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
    if actual != selection.process_creation_time as u64
        || unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } != WAIT_TIMEOUT
    {
        return Err(IdentityDenied);
    }
    Ok(())
}
struct VerifiedPair {
    launcher: Service,
    host: Service,
    policy: OperatorPolicy,
    instance: String,
    _receipt: File,
    _root: File,
}
impl VerifiedPair {
    fn read() -> Result<Self, IdentityDenied> {
        let root = fixed_root()?;
        let policy =
            OperatorPolicy::load_at_image(&root.join("RDesktopCommander.InteractionLauncher.exe"))?;
        let (receipt, instance) = read_receipt(&root)?;
        let plan = RegistrationPlan::fixed(&root, &instance)?;
        let manager = manager()?;
        let launcher = manager
            .open_service(
                LAUNCHER,
                ServiceAccess::QUERY_CONFIG
                    | ServiceAccess::QUERY_STATUS
                    | ServiceAccess::START
                    | ServiceAccess::STOP,
            )
            .map_err(|_| IdentityDenied)?;
        let host = manager
            .open_service(
                HOST,
                ServiceAccess::QUERY_CONFIG | ServiceAccess::QUERY_STATUS | ServiceAccess::STOP,
            )
            .map_err(|_| IdentityDenied)?;
        let host_sid = windows_token::interaction_host_sid().map_err(|_| IdentityDenied)?;
        let acl = format!(
            "{ADMIN_SERVICE_ACL}(A;;LC;;;{})(A;;LC;;;{})(A;;LC;;;{})",
            sid_string(&host_sid)?,
            sid_string(policy.worker_sid())?,
            sid_string(policy.operator_sid())?
        );
        plan.launcher.verify_configuration(&launcher, &acl)?;
        plan.host.verify_configuration(&host, ADMIN_SERVICE_ACL)?;
        if launcher
            .query_config()
            .map_err(|_| IdentityDenied)?
            .start_type
            != ServiceStartType::OnDemand
            || host.query_config().map_err(|_| IdentityDenied)?.start_type
                != ServiceStartType::OnDemand
        {
            return Err(IdentityDenied);
        }
        let root_pin = enrollment::admin_pin(&root, true)?;
        Ok(Self {
            launcher,
            host,
            policy,
            instance,
            _receipt: receipt,
            _root: root_pin,
        })
    }
    fn require_stopped(&self) -> Result<(), IdentityDenied> {
        if self
            .launcher
            .query_status()
            .map_err(|_| IdentityDenied)?
            .current_state
            != ServiceState::Stopped
            || self
                .host
                .query_status()
                .map_err(|_| IdentityDenied)?
                .current_state
                != ServiceState::Stopped
        {
            return Err(IdentityDenied);
        }
        Ok(())
    }
}
fn wait_service(
    service: &Service,
    desired: ServiceState,
    seconds: u64,
) -> Result<(), IdentityDenied> {
    let end = Instant::now()
        .checked_add(Duration::from_secs(seconds))
        .ok_or(IdentityDenied)?;
    loop {
        let state = service
            .query_status()
            .map_err(|_| IdentityDenied)?
            .current_state;
        if state == desired {
            return Ok(());
        }
        if Instant::now() >= end
            || (desired == ServiceState::Running && state == ServiceState::Stopped)
        {
            return Err(IdentityDenied);
        }
        std::thread::sleep(Duration::from_millis(50))
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StopInstruction {
    RequestStop,
    WaitForStopped,
}

/// STOP is a protected SCM operation on each independently owned member.
/// An unknown/pending-start/paused state must never be treated as retirement.
fn stop_instruction(state: ServiceState) -> Result<StopInstruction, IdentityDenied> {
    match state {
        ServiceState::Running => Ok(StopInstruction::RequestStop),
        ServiceState::Stopped | ServiceState::StopPending => Ok(StopInstruction::WaitForStopped),
        _ => Err(IdentityDenied),
    }
}

fn request_owned_service_stop(service: &Service) -> Result<(), IdentityDenied> {
    let state = service
        .query_status()
        .map_err(|_| IdentityDenied)?
        .current_state;
    if stop_instruction(state)? == StopInstruction::RequestStop {
        service.stop().map_err(|_| IdentityDenied)?;
    }
    Ok(())
}

/// Fence any further Host startup by waiting for Launcher termination
/// before observing and stopping Host. Still attempt Host STOP and verify its
/// terminal state when Launcher STOP fails: never let a failed first request
/// leave an independently owned host unaddressed.
fn stop_both_owned_services(
    launcher_stop: impl FnOnce() -> Result<(), IdentityDenied>,
    launcher_verify: impl FnOnce() -> Result<(), IdentityDenied>,
    host_stop: impl FnOnce() -> Result<(), IdentityDenied>,
    host_verify: impl FnOnce() -> Result<(), IdentityDenied>,
) -> Result<(), IdentityDenied> {
    let launcher = launcher_stop();
    let launcher_stopped = launcher_verify();
    let host = host_stop();
    let host_stopped = host_verify();
    launcher.and(launcher_stopped).and(host).and(host_stopped)
}

fn stop_owned(pair: &VerifiedPair) -> Result<(), IdentityDenied> {
    stop_both_owned_services(
        || request_owned_service_stop(&pair.launcher),
        || wait_service(&pair.launcher, ServiceState::Stopped, 15),
        || request_owned_service_stop(&pair.host),
        || wait_service(&pair.host, ServiceState::Stopped, 15),
    )
}
fn spawn_proposal(
    image: &Path,
    name: &str,
    secret: &OperatorSecret,
    choice: &crate::windows_interaction_lifecycle::OperatorWindowSelection,
) -> Result<OwnedHandle, IdentityDenied> {
    let image_wide = wide(image.as_os_str());
    let account = wide(OsStr::new(name));
    let domain = wide(OsStr::new("."));
    let channel = choice
        .channel
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    // Every value is canonical numeric or fixed lower-hex, never shell source.
    let command = format!(
        "\"{}\" --managed-session-proposal {} {} {} {} {} {}",
        image.display(),
        choice.session_id,
        choice.process_id,
        choice.window,
        choice.process_creation_time,
        choice.duration_seconds,
        channel
    );
    let mut command = wide(OsStr::new(&command));
    let working = wide(image.parent().ok_or(IdentityDenied)?.as_os_str());
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let result = secret.with_nul_terminated(|password| unsafe {
        CreateProcessWithLogonW(
            account.as_ptr(),
            domain.as_ptr(),
            password,
            0,
            image_wide.as_ptr(),
            command.as_mut_ptr(),
            CREATE_NO_WINDOW,
            std::ptr::null(),
            working.as_ptr(),
            &startup,
            &mut info,
        )
    });
    if result == 0 || info.hProcess.is_null() || info.hThread.is_null() {
        return Err(IdentityDenied);
    }
    let thread = unsafe { OwnedHandle::from_raw_handle(info.hThread) };
    let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess) };
    drop(thread);
    Ok(process)
}
fn await_proposal(process: &OwnedHandle) -> Result<(), IdentityDenied> {
    if unsafe { WaitForSingleObject(process.as_raw_handle(), PROPOSAL_WAIT_MS) } != WAIT_OBJECT_0 {
        // Only a process retained from our successful CreateProcessWithLogonW.
        unsafe { TerminateProcess(process.as_raw_handle(), 1) };
        return Err(IdentityDenied);
    }
    let mut exit = u32::MAX;
    if unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut exit) } == 0 || exit != 0 {
        return Err(IdentityDenied);
    }
    Ok(())
}
fn begin_completion_services_live(
    launcher: ServiceState,
    host: ServiceState,
) -> Result<(), IdentityDenied> {
    if launcher != ServiceState::Running || host != ServiceState::Running {
        return Err(IdentityDenied);
    }
    Ok(())
}

pub fn begin_managed_session(
    choice: &crate::windows_interaction_lifecycle::OperatorWindowSelection,
) -> Result<(), IdentityDenied> {
    check_window(choice)?;
    // Held across the entire bounded human-consent wait. STOP still uses the
    // separate short administrative lock, but a second Begin cannot overtake
    // the first Begin after STOP retires its services.
    let _begin = CommissionLock::acquire_named(MANAGED_BEGIN_MUTEX)?;
    let lock = CommissionLock::acquire()?;
    let pair = VerifiedPair::read()?;
    pair.require_stopped()?;
    let image =
        fixed_root()?.join("interaction-operator/RDesktopCommander.InteractionOperator.exe");
    let _pin = crate::windows_issued_client::CrossSessionInteractionWorker::open_payload(
        &image,
        false,
        pair.policy.operator_sid(),
    )?;
    pair.launcher
        .start::<&OsStr>(&[])
        .map_err(|_| IdentityDenied)?;
    if let Err(failure) = wait_service(&pair.launcher, ServiceState::Running, 12) {
        let _ = stop_owned(&pair);
        return Err(failure);
    }
    let result = operator_account::with_owned_operator_logon(
        &lock,
        &pair.instance,
        pair.policy.operator_sid(),
        |name, password| spawn_proposal(&image, name, password, choice),
    );
    // read_receipt() retains an exclusive file handle. Keep it only during
    // trusted proposal creation, then release it before the user-consent
    // wait so independently authorized STOP can open and verify the receipt.
    // The separate Begin guard is still live until this function returns.
    let instance = pair.instance.clone();
    drop(pair);
    drop(lock);
    let outcome = result.and_then(|process| await_proposal(&process));
    // The proposal may report readiness after an independent administrator
    // has already STOPped the same installation. Reacquire the short lock and
    // verify its exact receipt before returning ANY success verdict. A late
    // Begin cannot claim an active desktop session after STOP won the race.
    let _finish = CommissionLock::acquire()?;
    let current = VerifiedPair::read()?;
    if current.instance != instance {
        return Err(IdentityDenied);
    }
    if outcome.is_err() {
        stop_owned(&current)?;
        return outcome;
    }
    let confirmed = (|| {
        let launcher = current
            .launcher
            .query_status()
            .map_err(|_| IdentityDenied)?
            .current_state;
        let host = current
            .host
            .query_status()
            .map_err(|_| IdentityDenied)?
            .current_state;
        begin_completion_services_live(launcher, host)
    })();
    if confirmed.is_err() {
        // A checked but already retired session must not leave the other
        // service behind. STOP still targets only the verified owned pair.
        stop_owned(&current)?;
    }
    confirmed
}
pub fn stop_managed_session() -> Result<(), IdentityDenied> {
    // Emergency STOP reduces authority; it must remain available even when
    // the interactive user has disconnected or the active console moved.
    // The caller still needs the elevated native coordinator identity,
    // administrative commission lock and the exact owned-install receipt.
    // No new grant, session selection or arbitrary service name is accepted.
    let _lock = CommissionLock::acquire()?;
    let pair = VerifiedPair::read()?;
    stop_owned(&pair)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn successful_begin_requires_both_owned_services_still_running() {
        assert!(
            begin_completion_services_live(ServiceState::Running, ServiceState::Running).is_ok()
        );
        for (launcher, host) in [
            (ServiceState::Stopped, ServiceState::Stopped),
            (ServiceState::Running, ServiceState::StopPending),
            (ServiceState::StopPending, ServiceState::Running),
            (ServiceState::StartPending, ServiceState::Running),
            (ServiceState::Running, ServiceState::Stopped),
        ] {
            assert!(
                begin_completion_services_live(launcher, host).is_err(),
                "a late Begin must not report success on a retired owned service"
            );
        }
    }

    #[test]
    fn managed_begin_mutex_excludes_second_begin_without_holding_stop_lock() {
        let name = format!(r"Global\RDC-Test-ManagedBegin-{}", std::process::id());
        let first = CommissionLock::acquire_named(&name).expect("first Begin guard");
        let competing_name = name.clone();
        let competing =
            std::thread::spawn(move || CommissionLock::acquire_named(&competing_name).is_err());
        assert!(competing.join().expect("competing Begin thread"));
        // An independent STOP/administrative lock remains available while
        // the first consent flow retains its Begin guard.
        let independent = CommissionLock::acquire_named(&format!("{name}-stop"))
            .expect("separate short STOP lock");
        drop(independent);
        drop(first);
        assert!(
            CommissionLock::acquire_named(&name).is_ok(),
            "completed Begin releases admission guard"
        );
    }
    #[test]
    fn reject_cross_session_and_console_zero_without_native_mutation() {
        assert!(!console_admitted(0, 0, 0));
        assert!(!console_admitted(u32::MAX, u32::MAX, u32::MAX));
        assert!(!console_admitted(1, 1, 0));
        assert!(!console_admitted(1, 2, 1));
        assert!(console_admitted(2, 2, 2));
    }
    #[test]
    fn host_stop_survives_launcher_failure_and_checks_both_terminal_states() {
        let calls = std::cell::RefCell::new(Vec::new());
        let result = stop_both_owned_services(
            || {
                calls.borrow_mut().push("launcher-stop");
                Err(IdentityDenied)
            },
            || {
                calls.borrow_mut().push("launcher-verify");
                Err(IdentityDenied)
            },
            || {
                calls.borrow_mut().push("host-stop");
                Ok(())
            },
            || {
                calls.borrow_mut().push("host-verify");
                Ok(())
            },
        );
        assert!(result.is_err());
        assert_eq!(
            calls.borrow().as_slice(),
            [
                "launcher-stop",
                "launcher-verify",
                "host-stop",
                "host-verify"
            ]
        );
    }

    #[test]
    fn successful_stop_fences_host_start_by_verifying_launcher_first() {
        let calls = std::cell::RefCell::new(Vec::new());
        let result = stop_both_owned_services(
            || {
                calls.borrow_mut().push("launcher-stop");
                Ok(())
            },
            || {
                calls.borrow_mut().push("launcher-verify");
                Ok(())
            },
            || {
                calls.borrow_mut().push("host-stop");
                Ok(())
            },
            || {
                calls.borrow_mut().push("host-verify");
                Ok(())
            },
        );
        assert!(result.is_ok());
        assert_eq!(
            calls.borrow().as_slice(),
            [
                "launcher-stop",
                "launcher-verify",
                "host-stop",
                "host-verify"
            ]
        );
    }
    #[test]
    fn stop_requires_explicit_action_for_each_running_owned_service() {
        assert_eq!(
            stop_instruction(ServiceState::Running).ok(),
            Some(StopInstruction::RequestStop)
        );
        assert_eq!(
            stop_instruction(ServiceState::Stopped).ok(),
            Some(StopInstruction::WaitForStopped)
        );
        assert_eq!(
            stop_instruction(ServiceState::StopPending).ok(),
            Some(StopInstruction::WaitForStopped)
        );
        for state in [
            ServiceState::StartPending,
            ServiceState::PausePending,
            ServiceState::ContinuePending,
            ServiceState::Paused,
        ] {
            assert!(stop_instruction(state).is_err(), "{state:?}");
        }
    }

    #[test]
    fn invalid_selection_denied_before_local_services_or_secrets() {
        let choice = crate::windows_interaction_lifecycle::OperatorWindowSelection {
            session_id: 0,
            process_id: 0,
            window: 0,
            process_creation_time: 0,
            duration_seconds: 60,
            channel: [1; 16],
        };
        assert!(check_window(&choice).is_err());
    }
}
