//! Native, receipt-owned SCM stop fence. No service is removed or adopted here.
use super::*;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use windows_sys::Win32::{
    Foundation::WAIT_OBJECT_0,
    System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum QuiescenceAction {
    Complete,
    StopAndVerify,
    VerifyExit,
}
pub(crate) fn quiescence_action(state: ServiceState) -> Result<QuiescenceAction, IdentityDenied> {
    match state {
        ServiceState::Stopped => Ok(QuiescenceAction::Complete),
        ServiceState::Running => Ok(QuiescenceAction::StopAndVerify),
        ServiceState::StopPending => Ok(QuiescenceAction::VerifyExit),
        _ => Err(IdentityDenied),
    }
}
// Wait for the exact kernel process whose PID was observed before STOP. A
// timeout is not proof of stoppage, and we never inspect other processes.
fn stop_and_observe(service: &Service) -> Result<(), IdentityDenied> {
    let observed = service.query_status().map_err(|_| IdentityDenied)?;
    let action = quiescence_action(observed.current_state)?;
    if action == QuiescenceAction::Complete {
        return Ok(());
    }
    let pid = observed
        .process_id
        .filter(|&pid| pid != 0)
        .ok_or(IdentityDenied)?;
    let raw = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if raw.is_null() {
        // Access denied and exit races are indistinguishable. Preserve a
        // recoverable disabled service; never claim a verified kernel exit.
        return Err(IdentityDenied);
    }
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    if action == QuiescenceAction::StopAndVerify
        && service.stop().is_err()
        && service
            .query_status()
            .map_err(|_| IdentityDenied)?
            .current_state
            != ServiceState::Stopped
    {
        return Err(IdentityDenied);
    }
    // Even if STOP raced to "Stopped", the pinned kernel process must exit.
    // One bounded kernel wait, no periodic process or SCM polling.
    if unsafe { WaitForSingleObject(process.as_raw_handle(), 15_000) } != WAIT_OBJECT_0 {
        return Err(IdentityDenied);
    }
    if service
        .query_status()
        .map_err(|_| IdentityDenied)?
        .current_state
        != ServiceState::Stopped
    {
        return Err(IdentityDenied);
    }
    Ok(())
}
/// Stop only the exact receipt-owned pair and prove both processes exited.
pub fn quiesce_owned_services() -> Result<(), IdentityDenied> {
    let _lock = CommissionLock::acquire()?;
    let root = fixed_root()?;
    let policy =
        OperatorPolicy::load_at_image(&root.join("RDesktopCommander.InteractionLauncher.exe"))?;
    let (_receipt, instance) = read_receipt(&root)?;
    let manager = manager()?;
    let plan = RegistrationPlan::fixed(&root, &instance)?;
    let host_sid = sid_string(&windows_token::interaction_host_sid().map_err(|_| IdentityDenied)?)?;
    let worker_sid = sid_string(policy.worker_sid())?;
    let operator_sid = sid_string(policy.operator_sid())?;
    let launcher_acl = format!(
        "{ADMIN_SERVICE_ACL}(A;;LC;;;{host_sid})(A;;LC;;;{worker_sid})(A;;LC;;;{operator_sid})",
    );
    quiesce_pair(&manager, &plan, &launcher_acl)
}

/// Shared native SCM transaction used by product code and isolated SCM acceptance.
/// Service identity and ACL checks precede all changes to StartType or status.
pub(super) fn quiesce_pair(
    manager: &ServiceManager,
    plan: &RegistrationPlan,
    launcher_acl: &str,
) -> Result<(), IdentityDenied> {
    let host = open_existing(manager, &plan.host.name)?.ok_or(IdentityDenied)?;
    let launcher = open_existing(manager, &plan.launcher.name)?.ok_or(IdentityDenied)?;
    plan.host.verify_configuration(&host, ADMIN_SERVICE_ACL)?;
    plan.launcher
        .verify_configuration(&launcher, launcher_acl)?;
    for service in [&launcher, &host] {
        quiescence_action(
            service
                .query_status()
                .map_err(|_| IdentityDenied)?
                .current_state,
        )?;
    }
    start_type(&launcher, ServiceStartType::Disabled)?;
    start_type(&host, ServiceStartType::Disabled)?;
    stop_and_observe(&launcher)?;
    stop_and_observe(&host)?;
    plan.launcher
        .verify(&launcher, ServiceStartType::Disabled, launcher_acl)?;
    plan.host
        .verify(&host, ServiceStartType::Disabled, ADMIN_SERVICE_ACL)?;
    Ok(())
}
