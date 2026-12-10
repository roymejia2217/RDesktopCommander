//! Native operator admission for the protected interaction launcher.
use crate::{
    windows_interaction_pipe::{channel_name, grant_bytes, InteractionPipe},
    windows_interaction_session::{SessionLease, SessionRevocation},
    windows_token::InteractiveWorkerToken,
    IdentityDenied,
};
use serde::Deserialize;
use std::{
    fs::{File, OpenOptions},
    io::Read,
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::FILETIME,
    Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ALL_ACCESS,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_READ,
    },
    System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    },
};

const REQUEST_BYTES: usize = 48;
const POLICY_BYTES: u64 = 2048;
const SYSTEM: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
const ADMINS: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];

// Windows local/domain account SIDs only. Groups, built-in service identities,
// ambiguous spellings and cloud-only account formats are not accepted.
pub(super) fn parse_account_sid(text: &str) -> Result<Vec<u8>, IdentityDenied> {
    let tail = text.strip_prefix("S-1-5-21-").ok_or(IdentityDenied)?;
    let mut values = tail.split('-');
    let mut sid = vec![1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0];
    for _ in 0..4 {
        let part = values.next().ok_or(IdentityDenied)?;
        let value: u32 = part.parse().map_err(|_| IdentityDenied)?;
        if value == 0 || value.to_string() != part {
            return Err(IdentityDenied);
        }
        sid.extend_from_slice(&value.to_le_bytes());
    }
    if values.next().is_some() {
        return Err(IdentityDenied);
    }
    Ok(sid)
}

fn require_operator(operator: &[u8], worker: &[u8], peer: &[u8]) -> Result<(), IdentityDenied> {
    if operator == worker || operator != peer {
        return Err(IdentityDenied);
    }
    Ok(())
}

#[derive(PartialEq, Eq)]
pub(crate) struct OperatorRequest {
    session: u32,
    pid: u32,
    window: u64,
    created: i64,
    seconds: u32,
    channel: String,
}
impl OperatorRequest {
    pub(crate) fn issued_arguments(&self) -> String {
        format!(
            "--issued-approval {} {} {} {} {} {}",
            self.session, self.pid, self.window, self.created, self.seconds, self.channel
        )
    }

    fn require_exact_proposal(&self, issued: &Self) -> Result<(), IdentityDenied> {
        if self != issued {
            return Err(IdentityDenied);
        }
        Ok(())
    }

    fn decode(bytes: &[u8]) -> Result<Self, IdentityDenied> {
        let bytes: &[u8; REQUEST_BYTES] = bytes.try_into().map_err(|_| IdentityDenied)?;
        if &bytes[..4] != b"RDO1" {
            return Err(IdentityDenied);
        }
        let session = u32::from_be_bytes(bytes[4..8].try_into().map_err(|_| IdentityDenied)?);
        let pid = u32::from_be_bytes(bytes[8..12].try_into().map_err(|_| IdentityDenied)?);
        let window = u64::from_be_bytes(bytes[12..20].try_into().map_err(|_| IdentityDenied)?);
        let created = i64::from_be_bytes(bytes[20..28].try_into().map_err(|_| IdentityDenied)?);
        let seconds = u32::from_be_bytes(bytes[28..32].try_into().map_err(|_| IdentityDenied)?);
        let channel = bytes[32..]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        if session == 0 || session == u32::MAX {
            return Err(IdentityDenied);
        }
        grant_bytes(pid, window, created, seconds)?;
        channel_name(&channel)?;
        Ok(Self {
            session,
            pid,
            window,
            created,
            seconds,
            channel,
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PolicyWire {
    version: u8,
    operator_sid: String,
    worker_sid: String,
}

pub(super) fn exact_policy_acl(aces: &[Vec<u8>]) -> bool {
    let mut expected = vec![SYSTEM, ADMINS];
    for ace in aces {
        if ace.len() < 16
            || ace[0..2] != [0, 0]
            || usize::from(u16::from_le_bytes([ace[2], ace[3]])) != ace.len()
            || u32::from_le_bytes([ace[4], ace[5], ace[6], ace[7]]) != FILE_ALL_ACCESS
        {
            return false;
        }
        let Some(index) = expected.iter().position(|sid| *sid == &ace[8..]) else {
            return false;
        };
        expected.swap_remove(index);
    }
    expected.is_empty()
}

pub(super) fn open_pinned(path: &Path, directory: bool) -> Result<File, IdentityDenied> {
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(
            FILE_FLAG_OPEN_REPARSE_POINT
                | if directory {
                    FILE_FLAG_BACKUP_SEMANTICS
                } else {
                    0
                },
        )
        .open(path)
        .map_err(|_| IdentityDenied)?;
    let metadata = file.metadata().map_err(|_| IdentityDenied)?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (directory && !metadata.is_dir())
        || (!directory && !metadata.is_file())
    {
        return Err(IdentityDenied);
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
        || (!directory && info.nNumberOfLinks != 1)
    {
        return Err(IdentityDenied);
    }
    Ok(file)
}

// A separate OS-mediated confirmation in the selected worker's WTS session
// prevents a distinct operator-SID process from silently granting desktop
// control by writing a valid frame. This does not replace issued-process
// origin authentication; both controls are required for release.
fn worker_wts_consent_verdict(
    delivered: bool,
    response: i32,
    revoked: bool,
) -> Result<(), IdentityDenied> {
    use windows_sys::Win32::UI::WindowsAndMessaging::IDYES;
    if !delivered || response != IDYES || revoked {
        return Err(IdentityDenied);
    }
    Ok(())
}

fn worker_wts_message(request: &OperatorRequest) -> String {
    format!(
        concat!(
            "A separate operator requests access to your Windows session.\n\n",
            "Session: {}\nProcess ID: {}\nWindow: {}\n",
            "Process creation FILETIME: {}\nMaximum duration: {} seconds\n",
            "Request channel: {}\n\n",
            "Select YES only if you recognize this exact request.\n",
            "Select NO to deny; no response also denies."
        ),
        request.session,
        request.pid,
        request.window,
        request.created,
        request.seconds,
        request.channel
    )
}

fn request_worker_wts_consent(
    request: &OperatorRequest,
    cancellation: &SessionRevocation,
) -> Result<(), IdentityDenied> {
    use windows_sys::Win32::{
        System::RemoteDesktop::{WTSSendMessageW, WTS_CURRENT_SERVER_HANDLE},
        UI::WindowsAndMessaging::{MB_DEFBUTTON2, MB_ICONWARNING, MB_YESNO},
    };
    if request.session == 0 || request.session == u32::MAX || cancellation.is_revoked() {
        return Err(IdentityDenied);
    }
    // Only the fixed protected SCM launcher may call the OS message broker.
    crate::windows_token::require_interaction_launcher_identity().map_err(|_| IdentityDenied)?;
    let mut title: Vec<u16> = "RDesktopCommander - confirm desktop access"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let message = worker_wts_message(request);
    let mut body: Vec<u16> = message.encode_utf16().chain(Some(0)).collect();
    if body.len() > 1024 {
        return Err(IdentityDenied);
    }
    let title_bytes = u32::try_from((title.len() - 1) * 2).map_err(|_| IdentityDenied)?;
    let body_bytes = u32::try_from((body.len() - 1) * 2).map_err(|_| IdentityDenied)?;
    let mut response = 0i32;
    // A bounded synchronous OS dialog, never a service-created privileged
    // desktop window. A negative or timed-out response is terminal.
    let delivered = unsafe {
        WTSSendMessageW(
            WTS_CURRENT_SERVER_HANDLE,
            request.session,
            title.as_mut_ptr(),
            title_bytes,
            body.as_mut_ptr(),
            body_bytes,
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
            request.seconds.min(25),
            &mut response,
            1,
        )
    } != 0;
    worker_wts_consent_verdict(delivered, response, cancellation.is_revoked())
}

// Stable SCM diagnostics disclose only the failed admission stage. They are
// never authorization evidence and do not carry account, token or frame data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub(super) enum OperatorAdmissionFailure {
    RolePolicy = 160,
    ProposalConnect = 161,
    ProposalRead = 162,
    ProposalIdentity = 163,
    ProposalFrame = 164,
    ProposalToken = 165,
    ProposalAck = 166,
    Issue = 167,
    IssuedFrame = 168,
    Selection = 169,
    Consent = 170,
    IssueIdentity = 171,
    IssuePayload = 172,
    IssueJob = 173,
    IssueChildToken = 174,
    IssueThread = 175,
    IssueResume = 176,
    IssueLive = 177,
    IssueLiveToken = 178,
    IssueLiveJob = 179,
    IssueChildArguments = 180,
    IssueChildProtocol = 181,
    IssueChildInitialization = 182,
    IssueChildUnexpectedExit = 183,
    IssueChildConnectService = 184,
    IssueChildObserveService = 185,
    IssueChildConnectPipe = 186,
    IssueChildAttestPipe = 187,
    IssueChildWrite = 188,
    IssueChildReceipt = 189,
}
impl From<IdentityDenied> for OperatorAdmissionFailure {
    fn from(_: IdentityDenied) -> Self {
        Self::Selection
    }
}

fn receive_authenticated_request(
    pipe: &InteractionPipe,
    cancellation: &SessionRevocation,
    deadline: std::time::Instant,
    operator: &[u8],
    worker: &[u8],
) -> Result<OperatorRequest, IdentityDenied> {
    receive_authenticated_request_diagnosed(pipe, cancellation, deadline, operator, worker)
        .map_err(|_| IdentityDenied)
}

fn receive_authenticated_request_diagnosed(
    pipe: &InteractionPipe,
    cancellation: &SessionRevocation,
    deadline: std::time::Instant,
    operator: &[u8],
    worker: &[u8],
) -> Result<OperatorRequest, OperatorAdmissionFailure> {
    use crate::windows_bounded_pipe_io as io;
    use std::ptr;
    use windows_sys::Win32::System::Pipes::PeekNamedPipe;
    use OperatorAdmissionFailure as F;
    io::connect_cancellable(pipe.handle(), deadline, Some(cancellation.event()))
        .map_err(|_| F::ProposalConnect)?;
    let mut frame = [0u8; REQUEST_BYTES];
    let mut identity_failed = false;
    io::read_checked_cancellable(
        pipe.handle(),
        &mut frame,
        deadline,
        Some(cancellation.event()),
        &mut |_| {},
        || {
            let result = crate::windows_pipe_peer::observe_client_sid_after_read(pipe.handle())
                .and_then(|peer| require_operator(operator, worker, &peer));
            identity_failed = result.is_err();
            result
        },
    )
    .map_err(|_| {
        if identity_failed {
            F::ProposalIdentity
        } else {
            F::ProposalRead
        }
    })?;
    let mut queued = 0u32;
    if unsafe {
        PeekNamedPipe(
            pipe.handle().as_raw_handle(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            &mut queued,
            ptr::null_mut(),
        )
    } == 0
        || queued != 0
        || cancellation.is_revoked()
    {
        return Err(F::ProposalFrame);
    }
    // The listener is consumed after this request. Later bytes cannot grant
    // another selection or extend the authorized session.
    OperatorRequest::decode(&frame).map_err(|_| F::ProposalFrame)
}

/// A matching Windows account SID is only a proposal, never an issued grant.
/// The service must retain the actual process HANDLE it created independently
/// and protect that process and primary thread at creation. Caller-supplied
/// PIDs or a pinned image name cannot establish issuance. Pipe-connector PID
/// is checked only AFTER the complete request and token were authenticated.
/// Later receipts must also reattest the issuer, including after blocking I/O.
fn receive_issued_operator_request(
    pipe: &InteractionPipe,
    cancellation: &SessionRevocation,
    deadline: std::time::Instant,
    operator: &[u8],
    worker: &[u8],
    issuer: Option<BorrowedHandle<'_>>,
) -> Result<OperatorRequest, IdentityDenied> {
    // No service-issued process: fail before accepting the proposal. The
    // existing SCM fixture tests SID semantics separately and is nonshipping.
    let issuer = issuer.ok_or(IdentityDenied)?;
    let request = receive_authenticated_request(pipe, cancellation, deadline, operator, worker)?;
    crate::windows_pipe_peer::verify_live_issued_peer_after_read(pipe.handle(), issuer)?;
    if cancellation.is_revoked() {
        return Err(IdentityDenied);
    }
    Ok(request)
}

// Permit the enrolled operator to observe the actual SCM process, not to
// control it. This changes only the dedicated launcher's own kernel object,
// never a desktop, system-wide security policy or another process.
fn launcher_observation_sddl(operator: &[u8]) -> Result<String, IdentityDenied> {
    let sid = crate::windows_interaction_pipe::sid_string(operator)?;
    parse_account_sid(&sid)?;
    Ok(format!(
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00101000;;;{sid})"
    ))
}
fn launcher_token_observation_sddl(operator: &[u8]) -> Result<String, IdentityDenied> {
    let sid = crate::windows_interaction_pipe::sid_string(operator)?;
    parse_account_sid(&sid)?;
    Ok(format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0008;;;{sid})"))
}

fn launcher_observation_descriptors(
    operator: Option<&[u8]>,
    host: Option<&[u8]>,
    worker: Option<&[u8]>,
) -> Result<(String, String), IdentityDenied> {
    const BASE: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
    let (mut process_sddl, mut token_sddl) = match operator {
        Some(operator) => (
            launcher_observation_sddl(operator)?,
            launcher_token_observation_sddl(operator)?,
        ),
        None => (BASE.into(), BASE.into()),
    };
    if let Some(host) = host {
        let sid = crate::windows_interaction_pipe::sid_string(host)?;
        if host != crate::windows_token::interaction_host_sid().map_err(|_| IdentityDenied)?
            || Some(host) == operator
            || Some(host) == worker
        {
            return Err(IdentityDenied);
        }
        token_sddl.push_str(&format!("(A;;0x0008;;;{sid})"));
        process_sddl.push_str(&format!("(A;;0x00101000;;;{sid})"));
    }
    if let Some(worker) = worker {
        if Some(worker) == operator {
            return Err(IdentityDenied);
        }
        let sid = crate::windows_interaction_pipe::sid_string(worker)?;
        parse_account_sid(&sid)?;
        // The worker verifies the SCM PID and liveness; no token access.
        process_sddl.push_str(&format!("(A;;0x00101000;;;{sid})"));
    }
    Ok((process_sddl, token_sddl))
}

#[cfg(feature = "scm-interaction-proof")]
fn configure_operator_process_observation(operator: &[u8]) -> Result<(), IdentityDenied> {
    configure_launcher_process_observation(Some(operator), None, None)
}

pub(super) fn configure_launcher_process_observation(
    operator: Option<&[u8]>,
    host: Option<&[u8]>,
    worker: Option<&[u8]>,
) -> Result<(), IdentityDenied> {
    use std::ptr;
    use windows_sys::Win32::{
        Security::TOKEN_QUERY,
        Storage::FileSystem::WRITE_DAC,
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    crate::windows_token::require_interaction_launcher_identity().map_err(|_| IdentityDenied)?;
    let current = unsafe { GetCurrentProcess() };
    let mut raw = ptr::null_mut();
    if unsafe { OpenProcessToken(current, TOKEN_QUERY | WRITE_DAC, &mut raw) } == 0 || raw.is_null()
    {
        return Err(IdentityDenied);
    }
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    // Only the dedicated service's own verified token: query, never
    // duplicate/impersonate/assign/adjust. No other token is selected.
    let (process_sddl, token_sddl) = launcher_observation_descriptors(operator, host, worker)?;
    set_observation_dacl(token.as_raw_handle(), &token_sddl)?;
    set_observation_dacl(current, &process_sddl)
}

pub(super) fn set_observation_dacl(
    handle: windows_sys::Win32::Foundation::HANDLE,
    sddl: &str,
) -> Result<(), IdentityDenied> {
    use std::ptr;
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SetKernelObjectSecurity, DACL_SECURITY_INFORMATION,
        },
    };
    let descriptor: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
    let mut raw = ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            descriptor.as_ptr(),
            1,
            &mut raw,
            ptr::null_mut(),
        )
    } == 0
        || raw.is_null()
    {
        return Err(IdentityDenied);
    }
    struct Descriptor(*mut std::ffi::c_void);
    impl Drop for Descriptor {
        fn drop(&mut self) {
            unsafe { LocalFree(self.0) };
        }
    }
    let descriptor = Descriptor(raw);
    if unsafe { SetKernelObjectSecurity(handle, DACL_SECURITY_INFORMATION, descriptor.0) } == 0 {
        return Err(IdentityDenied);
    }
    Ok(())
}

// A provisional ACK is not a grant. The same authenticated account must
// receive it and return a receipt while the session is still eligible.
fn confirm_operator_receipt(
    pipe: &InteractionPipe,
    cancellation: &SessionRevocation,
    deadline: std::time::Instant,
    operator: &[u8],
    worker: &[u8],
    live: impl Fn() -> Result<(), IdentityDenied>,
) -> Result<(), IdentityDenied> {
    live()?;
    if cancellation.is_revoked() {
        return Err(IdentityDenied);
    }
    pipe.write(b"A", deadline)?;
    let mut receipt = [0u8; 1];
    crate::windows_bounded_pipe_io::read_checked_cancellable(
        pipe.handle(),
        &mut receipt,
        deadline,
        Some(cancellation.event()),
        &mut |_| {},
        || {
            let peer = crate::windows_pipe_peer::observe_client_sid_after_read(pipe.handle())?;
            require_operator(operator, worker, &peer)
        },
    )?;
    if receipt != *b"B" || cancellation.is_revoked() {
        return Err(IdentityDenied);
    }
    live()
}

// Readiness is a separate authenticated phase, after worker bootstrap and
// the host's actual listener bind. An operator abandoning this phase cannot
// leave a usable session behind.
fn confirm_operator_ready(
    pipe: &InteractionPipe,
    cancellation: &SessionRevocation,
    deadline: std::time::Instant,
    operator: &[u8],
    worker: &[u8],
    live: impl Fn() -> Result<(), IdentityDenied>,
) -> Result<(), IdentityDenied> {
    let check = || {
        if cancellation.is_revoked() {
            return Err(IdentityDenied);
        }
        live()
    };
    check()?;
    pipe.write(b"R", deadline)?;
    let mut receipt = [0u8; 1];
    crate::windows_bounded_pipe_io::read_checked_cancellable(
        pipe.handle(),
        &mut receipt,
        deadline,
        Some(cancellation.event()),
        &mut |_| {},
        || {
            let peer = crate::windows_pipe_peer::observe_client_sid_after_read(pipe.handle())?;
            require_operator(operator, worker, &peer)
        },
    )?;
    if receipt != *b"C" {
        return Err(IdentityDenied);
    }
    check()?;
    // The issued client may exit immediately after observing D. The
    // production caller must require its clean terminal witness and recheck
    // the worker/host before exposing any usable relay.
    pipe.write(b"D", deadline)
}

// Nonshipping account admission proof: exercise the exact protected pipe
// ACL and last-writer verifier, but never select a real target or issue a worker.
#[cfg(feature = "scm-interaction-proof")]
pub(super) fn prove_operator_identity(
    operator: &[u8],
    worker: &[u8],
    channel: &str,
    cancellation: &SessionRevocation,
    ready: impl FnOnce() -> Result<(), IdentityDenied>,
) -> Result<(), IdentityDenied> {
    require_operator(operator, worker, operator)?;
    configure_operator_process_observation(operator)?;
    let mut pipe = InteractionPipe::create_operator(operator)?;
    pipe.bind_revocation(cancellation.clone());
    ready()?;
    let end = crate::windows_bounded_pipe_io::deadline(Duration::from_secs(30))?;
    let request = receive_authenticated_request(&pipe, cancellation, end, operator, worker)?;
    if request.session != 1
        || request.pid != 42
        || request.window != 123
        || request.created != 456
        || request.seconds != 60
        || request.channel != channel
    {
        return Err(IdentityDenied);
    }
    pipe.write(b"P", end)?;
    confirm_operator_receipt(&pipe, cancellation, end, operator, worker, || Ok(()))
}

#[cfg(feature = "scm-interaction-proof")]
pub(super) fn operator_identity_client(
    sid: &str,
    channel: &str,
    expect_denied: bool,
) -> Result<(), u8> {
    let denied = |_| 1u8;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT, SYNCHRONIZE,
    };
    let sid = parse_account_sid(sid).map_err(denied)?;
    if crate::windows_pipe_peer::observe_process_sid().map_err(denied)? != sid {
        return Err(1);
    }
    channel_name(channel).map_err(denied)?;
    if expect_denied {
        let opened = OpenOptions::new()
            .access_mode(FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
            .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(r"\\.\pipe\RDesktopCommander.Operator.v1");
        return match opened {
            Err(e) if e.raw_os_error() == Some(5) => Ok(()),
            _ => Err(1),
        };
    }
    let mut id = [0u8; 16];
    for (i, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&channel[i * 2..i * 2 + 2], 16).map_err(|_| 1u8)?;
    }
    let selection = OperatorWindowSelection {
        session_id: 1,
        process_id: 42,
        window: 123,
        process_creation_time: 456,
        duration_seconds: 60,
        channel: id,
    };
    prove_read_only_observation().map_err(|_| 110u8)?;
    // Exercise the production client, including SCM/process/token and
    // pipe-server attestation, not a fixture-specific positive path.
    let mut stage = 0;
    request_operator_window_checked(&selection, false, |value| stage = value)
        .map_err(|_| 100 + stage)
}

#[cfg(feature = "scm-interaction-proof")]
fn prove_read_only_observation() -> Result<(), IdentityDenied> {
    use std::{ffi::OsStr, ptr};
    use windows_service::{
        service::ServiceAccess,
        service_manager::{ServiceManager, ServiceManagerAccess},
    };
    use windows_sys::Win32::{
        Foundation::{GetLastError, ERROR_ACCESS_DENIED},
        Security::{
            TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_GROUPS, TOKEN_ADJUST_PRIVILEGES,
            TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_IMPERSONATE,
            TOKEN_QUERY,
        },
        Storage::FileSystem::{WRITE_DAC, WRITE_OWNER},
        System::Threading::{
            OpenProcessToken, PROCESS_CREATE_THREAD, PROCESS_DUP_HANDLE, PROCESS_SET_INFORMATION,
            PROCESS_SET_QUOTA, PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE, PROCESS_VM_OPERATION,
            PROCESS_VM_READ, PROCESS_VM_WRITE,
        },
    };
    let manager = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)
        .map_err(|_| IdentityDenied)?;
    let service = manager
        .open_service(
            "RDesktopCommanderInteractionLauncher",
            ServiceAccess::QUERY_STATUS,
        )
        .map_err(|_| IdentityDenied)?;
    let pid = service
        .query_status()
        .map_err(|_| IdentityDenied)?
        .process_id
        .ok_or(IdentityDenied)?;
    let process = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if process.is_null() {
        return Err(IdentityDenied);
    }
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    for access in [
        PROCESS_DUP_HANDLE,
        PROCESS_VM_READ,
        PROCESS_VM_WRITE,
        PROCESS_VM_OPERATION,
        PROCESS_CREATE_THREAD,
        PROCESS_TERMINATE,
        PROCESS_SUSPEND_RESUME,
        PROCESS_SET_INFORMATION,
        PROCESS_SET_QUOTA,
        WRITE_DAC,
        WRITE_OWNER,
    ] {
        let raw = unsafe { OpenProcess(access, 0, pid) };
        if !raw.is_null() {
            drop(unsafe { OwnedHandle::from_raw_handle(raw) });
            return Err(IdentityDenied);
        }
        if unsafe { GetLastError() } != ERROR_ACCESS_DENIED {
            return Err(IdentityDenied);
        }
    }
    let mut query = ptr::null_mut();
    if unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut query) } == 0
        || query.is_null()
    {
        return Err(IdentityDenied);
    }
    let _query = unsafe { OwnedHandle::from_raw_handle(query) };
    for access in [
        TOKEN_DUPLICATE,
        TOKEN_IMPERSONATE,
        TOKEN_ASSIGN_PRIMARY,
        TOKEN_ADJUST_PRIVILEGES,
        TOKEN_ADJUST_GROUPS,
        TOKEN_ADJUST_DEFAULT,
        TOKEN_ADJUST_SESSIONID,
        WRITE_DAC,
        WRITE_OWNER,
    ] {
        let mut raw = ptr::null_mut();
        if unsafe { OpenProcessToken(process.as_raw_handle(), access, &mut raw) } != 0 {
            if !raw.is_null() {
                drop(unsafe { OwnedHandle::from_raw_handle(raw) });
            }
            return Err(IdentityDenied);
        }
        if unsafe { GetLastError() } != ERROR_ACCESS_DENIED {
            return Err(IdentityDenied);
        }
    }
    Ok(())
}

/// Retain the administrator-owned policy and installation handles for the
/// whole operator-approved session. This is OS-principal authorization, not
/// proof of a human gesture. Protected ingress must run under a distinct
/// unprivileged identity; an administrator controlling the machine is trusted.
pub(super) struct OperatorPolicy {
    operator: Vec<u8>,
    worker: Vec<u8>,
    _root: File,
    _image: File,
    _policy: File,
}

impl OperatorPolicy {
    pub(super) fn load_installed() -> Result<Self, IdentityDenied> {
        crate::windows_token::require_interaction_launcher_identity()
            .map_err(|_| IdentityDenied)?;
        let image = std::env::current_exe().map_err(|_| IdentityDenied)?;
        Self::load_at_image(&image)
    }

    pub(super) fn operator_sid(&self) -> &[u8] {
        &self.operator
    }
    pub(super) fn worker_sid(&self) -> &[u8] {
        &self.worker
    }

    pub(super) fn load_at_image(image: &Path) -> Result<Self, IdentityDenied> {
        let root = image.parent().ok_or(IdentityDenied)?;
        let program_files =
            std::path::PathBuf::from(std::env::var_os("ProgramFiles").ok_or(IdentityDenied)?);
        if root.parent() != Some(program_files.as_path())
            || !matches!(
                root.file_name().and_then(|n| n.to_str()),
                Some("RDesktopCommander" | "RDesktopCommander Managed Candidate")
            )
            || image.file_name().and_then(|n| n.to_str())
                != Some("RDesktopCommander.InteractionLauncher.exe")
            || std::fs::symlink_metadata(&program_files)
                .map_err(|_| IdentityDenied)?
                .file_attributes()
                & FILE_ATTRIBUTE_REPARSE_POINT
                != 0
        {
            return Err(IdentityDenied);
        }
        let root_pin = open_pinned(root, true)?;
        let image_pin = open_pinned(image, false)?;
        let policy_pin = open_pinned(&root.join("interaction-policy.json"), false)?;
        if !exact_policy_acl(&crate::windows_acl_snapshot::trusted_file_aces(
            &policy_pin,
        )?) {
            return Err(IdentityDenied);
        }
        let mut bytes = Vec::new();
        (&policy_pin)
            .take(POLICY_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| IdentityDenied)?;
        if bytes.is_empty() || bytes.len() as u64 > POLICY_BYTES {
            return Err(IdentityDenied);
        }
        let policy: PolicyWire = serde_json::from_slice(&bytes).map_err(|_| IdentityDenied)?;
        if policy.version != 1 {
            return Err(IdentityDenied);
        }
        let operator = parse_account_sid(&policy.operator_sid)?;
        let worker = parse_account_sid(&policy.worker_sid)?;
        require_operator(&operator, &worker, &operator)?;
        // The directory intentionally has inheritable SYSTEM/Administrators
        // maintenance rights. The launcher executable has no inheritance:
        // never apply the directory exception to an executable or worker ACE.
        use crate::windows_issued_client::CrossSessionInteractionWorker as Worker;
        if !Worker::exact_root_acl(
            &crate::windows_acl_snapshot::trusted_file_aces(&root_pin)?,
            &worker,
        ) || !Worker::exact_image_acl(
            &crate::windows_acl_snapshot::trusted_file_aces(&image_pin)?,
            &worker,
        ) {
            return Err(IdentityDenied);
        }
        Ok(Self {
            operator,
            worker,
            _root: root_pin,
            _image: image_pin,
            _policy: policy_pin,
        })
    }

    pub(super) fn listen(
        &self,
        cancellation: SessionRevocation,
    ) -> Result<(InteractionPipe, InteractionPipe), IdentityDenied> {
        let host = crate::windows_token::interaction_host_sid().map_err(|_| IdentityDenied)?;
        configure_launcher_process_observation(
            Some(&self.operator),
            Some(&host),
            Some(&self.worker),
        )?;
        let mut proposal = InteractionPipe::create_operator_proposal(&self.operator)?;
        let mut issued = InteractionPipe::create_operator(&self.operator)?;
        proposal.bind_revocation(cancellation.clone());
        issued.bind_revocation(cancellation);
        Ok((proposal, issued))
    }

    pub(super) fn receive(
        &self,
        proposal: InteractionPipe,
        pipe: InteractionPipe,
        cancellation: &SessionRevocation,
    ) -> Result<OperatorSelection, OperatorAdmissionFailure> {
        use crate::{
            windows_bounded_pipe_io as io, windows_issued_client::IssuedOperator,
            windows_token::OperatorProposalToken,
        };
        use OperatorAdmissionFailure as F;
        // Revalidate the actual SAM roles before issuing anything. An
        // account-only request can propose a selection, never grant it.
        crate::windows_interaction_service_registration::check_provisioned_identities(
            &crate::windows_interaction_pipe::sid_string(&self.operator)
                .map_err(|_| F::RolePolicy)?,
            &crate::windows_interaction_pipe::sid_string(&self.worker)
                .map_err(|_| F::RolePolicy)?,
        )
        .map_err(|_| F::RolePolicy)?;
        let proposed = receive_authenticated_request_diagnosed(
            &proposal,
            cancellation,
            io::deadline(Duration::from_secs(30))?,
            &self.operator,
            &self.worker,
        )?;
        let operator_token = OperatorProposalToken::acquire_after_read(
            proposal.handle(),
            &self.operator,
            &self.worker,
        )
        .map_err(|_| F::ProposalToken)?;
        if cancellation.is_revoked() {
            return Err(F::Selection);
        }
        // P is only a proposal progress marker. No capability or secret is
        // sent to this pipe; all granting receipts use the issued-child pipe.
        proposal
            .write(b"P", io::deadline(Duration::from_secs(5))?)
            .map_err(|_| F::ProposalAck)?;
        let issued = IssuedOperator::launch(operator_token, &proposed)?;
        let request = receive_issued_operator_request(
            &pipe,
            cancellation,
            io::deadline(Duration::from_secs(30))?,
            &self.operator,
            &self.worker,
            Some(issued.process_handle()),
        )
        .map_err(|_| F::IssuedFrame)?;
        proposed
            .require_exact_proposal(&request)
            .map_err(|_| F::IssuedFrame)?;
        issued.check_live().map_err(|_| F::IssuedFrame)?;
        proposal.write(b"I", io::deadline(Duration::from_secs(5))?)?;
        let lease = SessionLease::admit(
            request.session,
            Duration::from_secs(u64::from(request.seconds)),
        )?;
        let token = InteractiveWorkerToken::acquire(&lease).map_err(|_| IdentityDenied)?;
        if token.user_sid() != self.worker {
            return Err(F::Selection);
        }
        let raw = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                request.pid,
            )
        };
        if raw.is_null() {
            return Err(F::Selection);
        }
        let selected = unsafe { OwnedHandle::from_raw_handle(raw) };
        let (mut created, mut exited, mut kernel, mut user) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
        if unsafe {
            GetProcessTimes(
                selected.as_raw_handle(),
                &mut created,
                &mut exited,
                &mut kernel,
                &mut user,
            )
        } == 0
        {
            return Err(F::Selection);
        }
        let ticks = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
        if ticks != request.created as u64 {
            return Err(F::Selection);
        }
        token
            .verify_worker(selected.as_handle(), &lease)
            .map_err(|_| IdentityDenied)?;
        if cancellation.is_revoked() {
            return Err(F::Selection);
        }
        // The operator SID alone is not user consent. Require the independent
        // worker-session owner to affirm via the Windows WTS OS message broker
        // before the first provisional receipt or service-side grant.
        // P is only a progress marker: it is NOT service approval or a
        // grant. The client must receive A separately after WTS consent.
        pipe.write(
            b"P",
            crate::windows_bounded_pipe_io::deadline(Duration::from_secs(5))?,
        )?;
        request_worker_wts_consent(&request, cancellation).map_err(|_| F::Consent)?;
        token
            .verify_worker(selected.as_handle(), &lease)
            .map_err(|_| IdentityDenied)?;
        issued.check_live()?;
        if cancellation.is_revoked() {
            return Err(F::Selection);
        }
        // W is only a progress witness on the proposal pipe, not the A/B
        // authorization exchange. The protected child alone receives A.
        proposal.write(b"W", io::deadline(Duration::from_secs(5))?)?;
        // The confirmation consumed time from the initial 30-second admission
        // deadline; give the retained receipt its own bound without renewing
        // the original session lease or replaying the selection.
        let deadline = crate::windows_bounded_pipe_io::deadline(Duration::from_secs(30))?;
        Ok(OperatorSelection {
            lease,
            selected,
            issued,
            proposal,
            window: request.window,
            channel: request.channel,
            pipe,
            deadline,
            operator: self.operator.clone(),
            worker: self.worker.clone(),
        })
    }
}

/// Explicit selection for the local operator client. The channel is a
/// non-secret correlation identifier; it is never an authorization credential.
pub struct OperatorWindowSelection {
    pub session_id: u32,
    pub process_id: u32,
    pub window: u64,
    pub process_creation_time: i64,
    pub duration_seconds: u32,
    pub channel: [u8; 16],
}
impl OperatorWindowSelection {
    /// Validate the exact wire bounds before asking an operator to approve.
    pub fn validate(&self) -> Result<(), IdentityDenied> {
        self.encode().map(|_| ())
    }

    fn encode(&self) -> Result<[u8; REQUEST_BYTES], IdentityDenied> {
        let mut frame = [0; REQUEST_BYTES];
        frame[..4].copy_from_slice(b"RDO1");
        frame[4..8].copy_from_slice(&self.session_id.to_be_bytes());
        frame[8..12].copy_from_slice(&self.process_id.to_be_bytes());
        frame[12..20].copy_from_slice(&self.window.to_be_bytes());
        frame[20..28].copy_from_slice(&self.process_creation_time.to_be_bytes());
        frame[28..32].copy_from_slice(&self.duration_seconds.to_be_bytes());
        frame[32..].copy_from_slice(&self.channel);
        OperatorRequest::decode(&frame)?;
        Ok(frame)
    }
}

/// Submit one selection to the already-running, fixed SCM launcher. The
/// actual server process must match SCM and its kernel service identity
/// before any selection is disclosed. Success means authenticated admission
/// and observed worker/host readiness, not a guarantee of future liveness.
/// No service registration, elevation, reconnect or action retry.
pub fn request_operator_window(selection: &OperatorWindowSelection) -> Result<(), IdentityDenied> {
    request_window_checked(selection, true, true, |_| {})
}

/// Fixed service-issued child entrypoint. Invoking this from an ordinary
/// process cannot grant authority: the server requires its creation handle.
pub fn request_issued_operator_window(
    selection: &OperatorWindowSelection,
) -> Result<(), IdentityDenied> {
    request_issued_operator_window_diagnosed(selection).map_err(|_| IdentityDenied)
}

/// A fixed non-sensitive client stage code. It is not admission evidence.
pub fn request_issued_operator_window_diagnosed(
    selection: &OperatorWindowSelection,
) -> Result<(), u8> {
    let mut stage = 0;
    request_window_checked(selection, false, true, |value| stage = value).map_err(|_| 20 + stage)
}

fn operator_ready_deadline(seconds: u32) -> Result<std::time::Instant, IdentityDenied> {
    if seconds == 0 {
        return Err(IdentityDenied);
    }
    // Local wait for startup, not a grant renewal. The protected issuer
    // independently enforces the original absolute session ceiling.
    std::time::Instant::now()
        .checked_add(Duration::from_secs(u64::from(seconds.min(120))))
        .ok_or(IdentityDenied)
}

// The issuer may spend up to 30 seconds awaiting initial selection, then
// up to 30 seconds obtaining the independent worker-session OS response.
// The operator client's one-shot A/B receipt budget must cover both phases.
// This is NOT a session lease extension or a retry allowance.
fn operator_submission_deadline() -> Result<std::time::Instant, IdentityDenied> {
    crate::windows_bounded_pipe_io::deadline(Duration::from_secs(30))
}

#[cfg(feature = "scm-interaction-proof")]
pub(super) fn request_operator_window_checked(
    selection: &OperatorWindowSelection,
    await_ready: bool,
    stage: impl FnMut(u8),
) -> Result<(), IdentityDenied> {
    request_window_checked(selection, false, await_ready, stage)
}

#[cfg(feature = "scm-interaction-proof")]
pub(super) fn request_operator_proposal_checked(
    selection: &OperatorWindowSelection,
    stage: impl FnMut(u8),
) -> Result<(), IdentityDenied> {
    request_window_checked(selection, true, true, stage)
}

fn request_window_checked(
    selection: &OperatorWindowSelection,
    proposal: bool,
    await_ready: bool,
    mut stage: impl FnMut(u8),
) -> Result<(), IdentityDenied> {
    use crate::windows_bounded_pipe_io as io;
    use std::{ffi::OsStr, ptr};
    use windows_service::{
        service::{ServiceAccess, ServiceState},
        service_manager::{ServiceManager, ServiceManagerAccess},
    };
    use windows_sys::Win32::{
        Foundation::{INVALID_HANDLE_VALUE, WAIT_TIMEOUT},
        Storage::FileSystem::{
            CreateFileW, WriteFile, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
            FILE_WRITE_DATA, OPEN_EXISTING, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
            SYNCHRONIZE,
        },
        System::{
            Pipes::GetNamedPipeServerProcessId,
            Threading::{GetProcessId, WaitForSingleObject},
            IO::OVERLAPPED,
        },
    };
    stage(1);
    let frame = selection.encode()?;
    stage(2);
    let manager = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)
        .map_err(|_| IdentityDenied)?;
    let service = manager
        .open_service(
            "RDesktopCommanderInteractionLauncher",
            ServiceAccess::QUERY_STATUS,
        )
        .map_err(|_| IdentityDenied)?;
    let status = service.query_status().map_err(|_| IdentityDenied)?;
    let pid = status
        .process_id
        .filter(|pid| *pid != 0)
        .ok_or(IdentityDenied)?;
    if status.current_state != ServiceState::Running {
        return Err(IdentityDenied);
    }
    stage(3);
    let process = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if process.is_null() {
        return Err(IdentityDenied);
    }
    let process = unsafe { OwnedHandle::from_raw_handle(process) };
    stage(4);
    crate::windows_token::require_interaction_launcher_process_identity(process.as_handle())
        .map_err(|_| IdentityDenied)?;
    stage(5);
    let pipe_name = if proposal {
        r"\\.\pipe\RDesktopCommander.OperatorProposal.v1"
    } else {
        r"\\.\pipe\RDesktopCommander.Operator.v1"
    };
    let name: Vec<u16> = pipe_name.encode_utf16().chain(Some(0)).collect();
    let raw = unsafe {
        CreateFileW(
            name.as_ptr(),
            FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            0,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            ptr::null_mut(),
        )
    };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(IdentityDenied);
    }
    let pipe = unsafe { OwnedHandle::from_raw_handle(raw) };
    let attest = || {
        let mut server = 0u32;
        let status = service.query_status().map_err(|_| IdentityDenied)?;
        if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut server) } == 0
            || server != pid
            || unsafe { GetProcessId(process.as_raw_handle()) } != pid
            || unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } != WAIT_TIMEOUT
            || status.current_state != ServiceState::Running
            || status.process_id != Some(pid)
        {
            return Err(IdentityDenied);
        }
        crate::windows_token::require_interaction_launcher_process_identity(process.as_handle())
            .map_err(|_| IdentityDenied)
    };
    stage(6);
    attest()?;
    let end = operator_submission_deadline()?;
    let write = |bytes: &[u8], end| -> Result<(), IdentityDenied> {
        attest()?;
        let event = io::event()?;
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = event.as_raw_handle();
        let millis = io::remaining(end)?;
        let started = unsafe {
            WriteFile(
                pipe.as_raw_handle(),
                bytes.as_ptr(),
                bytes.len() as u32,
                ptr::null_mut(),
                &mut ov,
            )
        };
        if io::finish(pipe.as_handle(), &mut ov, started, millis, |_| {})? != bytes.len() {
            return Err(IdentityDenied);
        }
        Ok(())
    };
    stage(7);
    write(&frame, end)?;
    stage(8);
    let mut ack = [0u8; 1];
    io::read_checked(pipe.as_handle(), &mut ack, end, &mut |_| {}, &attest)?;
    if ack != *b"P" {
        // No OS consent prompt has been authenticated. This is not a grant.
        return Err(IdentityDenied);
    }
    if proposal {
        // This channel never participates in A/B or R/C authorization. It
        // observes progress only; a separate service-issued child attests.
        for expected in [b'I', b'W'] {
            io::read_checked(
                pipe.as_handle(),
                &mut ack,
                operator_submission_deadline()?,
                &mut |_| {},
                &attest,
            )?;
            if ack[0] != expected {
                return Err(IdentityDenied);
            }
        }
        io::read_checked(
            pipe.as_handle(),
            &mut ack,
            operator_ready_deadline(selection.duration_seconds)?,
            &mut |_| {},
            &attest,
        )?;
        if ack != *b"D" {
            return Err(IdentityDenied);
        }
        return attest();
    }
    // The worker's independent Windows confirmation has its own bounded
    // pending-ACK phase. Never extend the original WTS worker session lease.
    let consent_end = operator_submission_deadline()?;
    io::read_checked(
        pipe.as_handle(),
        &mut ack,
        consent_end,
        &mut |_| {},
        &attest,
    )?;
    if ack != *b"A" {
        return Err(IdentityDenied);
    }
    // Receipt submission, not worker/action readiness. An interrupted
    // submission is terminal; the caller must never automatically replay.
    stage(9);
    write(b"B", consent_end)?;
    if !await_ready {
        return Ok(());
    }
    // The admission deadline is separate. Bound readiness by the requested
    // lease and the native startup ceiling; do not renew or retry the grant.
    let ready_end = operator_ready_deadline(selection.duration_seconds)?;
    stage(10);
    io::read_checked(pipe.as_handle(), &mut ack, ready_end, &mut |_| {}, &attest)?;
    if ack != *b"R" {
        return Err(IdentityDenied);
    }
    stage(11);
    write(b"C", ready_end)?;
    io::read_checked(pipe.as_handle(), &mut ack, ready_end, &mut |_| {}, &attest)?;
    if ack != *b"D" {
        return Err(IdentityDenied);
    }
    attest()
}

pub(super) struct OperatorSelection {
    lease: SessionLease,
    selected: OwnedHandle,
    issued: crate::windows_issued_client::IssuedOperator,
    proposal: InteractionPipe,
    window: u64,
    channel: String,
    pipe: InteractionPipe,
    deadline: std::time::Instant,
    operator: Vec<u8>,
    worker: Vec<u8>,
}
impl OperatorSelection {
    pub(super) fn revocation(&self) -> SessionRevocation {
        self.lease.revocation()
    }
    // The SCM control handler must bind revocation before the operator
    // receives admission. The retained pipe later confirms actual readiness.
    pub(super) fn acknowledge(self) -> Result<GrantedSelection, IdentityDenied> {
        confirm_operator_receipt(
            &self.pipe,
            &self.lease.revocation(),
            self.deadline,
            &self.operator,
            &self.worker,
            || {
                self.lease.check_worker(self.selected.as_handle())?;
                self.issued.check_live()?;
                crate::windows_pipe_peer::verify_live_issued_peer_after_read(
                    self.pipe.handle(),
                    self.issued.process_handle(),
                )
            },
        )?;
        Ok(GrantedSelection {
            lease: self.lease,
            selected: self.selected,
            window: self.window,
            channel: self.channel,
            ready: OperatorReady {
                pipe: self.pipe,
                issued: self.issued,
                proposal: self.proposal,
                operator: self.operator,
                worker: self.worker,
            },
        })
    }
}

pub(super) struct OperatorReady {
    pipe: InteractionPipe,
    issued: crate::windows_issued_client::IssuedOperator,
    proposal: InteractionPipe,
    operator: Vec<u8>,
    worker: Vec<u8>,
}
impl OperatorReady {
    pub(super) fn confirm(
        self,
        revocation: &SessionRevocation,
        ceiling: std::time::Instant,
        live: impl Fn() -> Result<(), IdentityDenied>,
    ) -> Result<(), IdentityDenied> {
        let end = crate::windows_bounded_pipe_io::deadline(Duration::from_secs(5))?.min(ceiling);
        confirm_operator_ready(
            &self.pipe,
            revocation,
            end,
            &self.operator,
            &self.worker,
            || {
                self.issued.check_live()?;
                crate::windows_pipe_peer::verify_live_issued_peer_after_read(
                    self.pipe.handle(),
                    self.issued.process_handle(),
                )?;
                live()
            },
        )?;
        self.issued.finish(
            ceiling
                .checked_duration_since(std::time::Instant::now())
                .ok_or(IdentityDenied)?,
        )?;
        if revocation.is_revoked() {
            return Err(IdentityDenied);
        }
        live()?;
        self.proposal.write(
            b"D",
            crate::windows_bounded_pipe_io::deadline(Duration::from_secs(5))?.min(ceiling),
        )?;
        if revocation.is_revoked() {
            return Err(IdentityDenied);
        }
        live()
    }
}

pub(super) struct GrantedSelection {
    pub(super) lease: SessionLease,
    pub(super) selected: OwnedHandle,
    pub(super) window: u64,
    pub(super) channel: String,
    pub(super) ready: OperatorReady,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_failure_codes_distinguish_proposal_from_issuance_and_consent() {
        use OperatorAdmissionFailure as F;
        let stages = [
            F::RolePolicy,
            F::ProposalConnect,
            F::ProposalRead,
            F::ProposalIdentity,
            F::ProposalFrame,
            F::ProposalToken,
            F::ProposalAck,
            F::Issue,
            F::IssuedFrame,
            F::Selection,
            F::Consent,
        ];
        let codes: std::collections::HashSet<_> = stages.iter().map(|v| *v as u32).collect();
        assert_eq!(codes.len(), stages.len());
        assert!(codes.iter().all(|code| (160..=170).contains(code)));
        let issuance = [
            F::IssueIdentity,
            F::IssuePayload,
            F::IssueJob,
            F::IssueChildToken,
            F::IssueThread,
            F::IssueResume,
            F::IssueLive,
        ];
        assert_eq!(
            issuance.map(|v| v as u32),
            [171, 172, 173, 174, 175, 176, 177]
        );
    }

    #[test]
    fn issued_operator_command_is_bound_to_exact_canonical_proposal() {
        let selection = OperatorWindowSelection {
            session_id: 1,
            process_id: 42,
            window: 123,
            process_creation_time: 456,
            duration_seconds: 60,
            channel: [0xa5; 16],
        };
        let original = OperatorRequest::decode(&selection.encode().unwrap()).unwrap();
        assert_eq!(
            original.issued_arguments(),
            format!("--issued-approval 1 42 123 456 60 {}", "a5".repeat(16))
        );
        let same = OperatorRequest::decode(&selection.encode().unwrap()).unwrap();
        assert!(original.require_exact_proposal(&same).is_ok());
        for index in [7, 11, 19, 27, 31, 47] {
            let mut modified = selection.encode().unwrap();
            modified[index] ^= 1;
            if let Ok(other) = OperatorRequest::decode(&modified) {
                assert!(original.require_exact_proposal(&other).is_err());
            }
        }
    }

    fn sid(rid: u32) -> Vec<u8> {
        parse_account_sid(&format!("S-1-5-21-11-22-33-{rid}")).unwrap()
    }

    fn sid_for_test_worker() -> Vec<u8> {
        sid(1002)
    }

    #[test]
    fn operator_admission_requires_authenticated_receipt_before_grant() {
        use crate::windows_bounded_pipe_io as io;
        use std::{
            io::{Read, Write},
            thread,
        };
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA, SECURITY_IDENTIFICATION,
            SECURITY_SQOS_PRESENT, SYNCHRONIZE,
        };
        let actual = crate::windows_pipe_peer::observe_process_sid().unwrap();
        let worker = sid(1002);
        for (receipt, accepted) in [(Some(b'B'), true), (Some(b'X'), false), (None, false)] {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let name = format!(r"\\.\pipe\RDC-410-receipt-{}-{stamp}", std::process::id());
            let pipe = InteractionPipe::create_raw(&name, std::ptr::null()).unwrap();
            let client = thread::spawn(move || {
                let mut client = OpenOptions::new()
                    .access_mode(
                        FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                    )
                    .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
                    .open(name)
                    .unwrap();
                let mut provisional = [0u8; 1];
                client.read_exact(&mut provisional).unwrap();
                assert_eq!(provisional, *b"A");
                if let Some(receipt) = receipt {
                    client.write_all(&[receipt]).unwrap();
                }
            });
            let cancellation = SessionRevocation::new(0).unwrap();
            let deadline = io::deadline(Duration::from_secs(5)).unwrap();
            io::connect_cancellable(pipe.handle(), deadline, Some(cancellation.event())).unwrap();
            let verdict =
                confirm_operator_receipt(&pipe, &cancellation, deadline, &actual, &worker, || {
                    Ok(())
                });
            assert_eq!(verdict.is_ok(), accepted);
            drop(pipe);
            client.join().unwrap();
        }
    }

    #[test]
    fn readiness_deadline_accepts_the_composed_lease_and_caps_longer_requests() {
        for (requested, expected) in [(5, 5), (30, 30), (120, 120), (300, 120)] {
            let before = std::time::Instant::now();
            let end = operator_ready_deadline(requested).unwrap();
            let after = std::time::Instant::now();
            let duration = Duration::from_secs(expected);
            assert!(end >= before + duration && end <= after + duration);
        }
        assert!(operator_ready_deadline(0).is_err());
    }

    #[test]
    fn readiness_requires_live_authenticated_final_receipt() {
        use crate::windows_bounded_pipe_io as io;
        use std::{
            io::{Read, Write},
            thread,
        };
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA, SECURITY_IDENTIFICATION,
            SECURITY_SQOS_PRESENT, SYNCHRONIZE,
        };
        let actual = crate::windows_pipe_peer::observe_process_sid().unwrap();
        let worker = sid(1002);
        for (index, receipt) in [Some(b'C'), Some(b'X'), None].into_iter().enumerate() {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let name = format!(
                r"\\.\pipe\RDC-410-ready-{}-{stamp}-{index}",
                std::process::id()
            );
            let pipe = InteractionPipe::create_raw(&name, std::ptr::null()).unwrap();
            let client = thread::spawn(move || {
                let mut client = OpenOptions::new()
                    .access_mode(
                        FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                    )
                    .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
                    .open(name)
                    .unwrap();
                let mut marker = [0u8; 1];
                client.read_exact(&mut marker).unwrap();
                assert_eq!(marker, *b"R");
                if let Some(receipt) = receipt {
                    client.write_all(&[receipt]).unwrap();
                    if receipt == b'C' {
                        client.read_exact(&mut marker).unwrap();
                        assert_eq!(marker, *b"D");
                    }
                }
            });
            let cancellation = SessionRevocation::new(0).unwrap();
            let deadline = io::deadline(Duration::from_secs(5)).unwrap();
            io::connect_cancellable(pipe.handle(), deadline, Some(cancellation.event())).unwrap();
            let verdict =
                confirm_operator_ready(&pipe, &cancellation, deadline, &actual, &worker, || Ok(()));
            assert_eq!(verdict.is_ok(), receipt == Some(b'C'));
            drop(pipe);
            client.join().unwrap();
        }
    }

    #[test]
    fn launcher_observation_dacl_grants_only_query_and_synchronize() {
        let operator = sid(1001);
        assert_eq!(
            launcher_observation_sddl(&operator).unwrap(),
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00101000;;;S-1-5-21-11-22-33-1001)"
        );
        assert!(launcher_observation_sddl(SYSTEM).is_err());
        assert!(launcher_observation_sddl(ADMINS).is_err());
        assert_eq!(
            launcher_token_observation_sddl(&operator).unwrap(),
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0008;;;S-1-5-21-11-22-33-1001)"
        );
        assert!(launcher_token_observation_sddl(SYSTEM).is_err());
        assert!(launcher_token_observation_sddl(ADMINS).is_err());
    }

    #[test]
    fn worker_observes_only_launcher_process_not_its_token() {
        let operator = sid(1001);
        let worker = sid(1002);
        let (process, token) =
            launcher_observation_descriptors(Some(&operator), None, Some(&worker)).unwrap();
        assert_eq!(process, "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00101000;;;S-1-5-21-11-22-33-1001)(A;;0x00101000;;;S-1-5-21-11-22-33-1002)");
        assert_eq!(
            token,
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0008;;;S-1-5-21-11-22-33-1001)"
        );
        let (process, token) = launcher_observation_descriptors(None, None, Some(&worker)).unwrap();
        assert_eq!(
            process,
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00101000;;;S-1-5-21-11-22-33-1002)"
        );
        assert_eq!(token, "D:P(A;;GA;;;SY)(A;;GA;;;BA)");
        assert!(launcher_observation_descriptors(Some(&operator), None, Some(&operator)).is_err());
        assert!(launcher_observation_descriptors(None, None, Some(SYSTEM)).is_err());
        assert!(launcher_observation_descriptors(None, None, Some(ADMINS)).is_err());
    }

    #[test]
    fn operator_must_be_an_independently_provisioned_account() {
        let operator = sid(1001);
        let worker = sid(1002);
        assert!(require_operator(&operator, &worker, &operator).is_ok());
        assert!(require_operator(&operator, &worker, &worker).is_err());
        assert!(require_operator(&operator, &operator, &operator).is_err());
        assert!(require_operator(&operator, &worker, &sid(1003)).is_err());
        for invalid in [
            "S-1-5-18",
            "S-1-5-32-544",
            "S-1-5-21-01-2-3-1001",
            "S-1-5-21-1-2-3",
            "S-1-5-21-1-2-3-1001-2",
        ] {
            assert!(parse_account_sid(invalid).is_err());
        }
    }

    #[test]
    fn protected_policy_acl_rejects_other_writers_and_inheritance() {
        let ace = |sid: &[u8], flags: u8| {
            let mut bytes = vec![0, flags];
            bytes.extend_from_slice(&((sid.len() + 8) as u16).to_le_bytes());
            bytes.extend_from_slice(&FILE_ALL_ACCESS.to_le_bytes());
            bytes.extend_from_slice(sid);
            bytes
        };
        let system = ace(SYSTEM, 0);
        let admins = ace(ADMINS, 0);
        assert!(exact_policy_acl(&[system.clone(), admins.clone()]));
        assert!(!exact_policy_acl(&[
            system.clone(),
            admins.clone(),
            ace(&sid(1001), 0)
        ]));
        assert!(!exact_policy_acl(&[system.clone(), ace(ADMINS, 0x10)]));
        assert!(!exact_policy_acl(&[system.clone(), system]));
        assert!(!exact_policy_acl(&[admins]));
    }

    #[test]
    fn native_operator_transport_authenticates_actual_last_writer_and_denies_extra_frames() {
        use crate::windows_bounded_pipe_io as io;
        use std::{
            io::{Read, Write},
            thread,
        };
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA, SECURITY_IDENTIFICATION,
            SECURITY_SQOS_PRESENT, SYNCHRONIZE,
        };
        let actual = crate::windows_pipe_peer::observe_process_sid().unwrap();
        let other = sid(1002);
        assert_ne!(actual, other);
        for (expected, worker, extra, allowed) in [
            (&actual, &other, false, true),
            (&actual, &actual, false, false),
            (&other, &actual, false, false),
            (&actual, &other, true, false),
        ] {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            // The ordinary test process cannot assign SYSTEM as pipe owner.
            // Exercise actual last-writer authentication on a disposable pipe;
            // the protected SCM DACL requires a separate System-host proof.
            let name = format!(r"\\.\pipe\RDC-410-operator-{}-{stamp}", std::process::id());
            let pipe = InteractionPipe::create_raw(&name, std::ptr::null()).unwrap();
            let mut frame = OperatorWindowSelection {
                session_id: 1,
                process_id: 42,
                window: 123,
                process_creation_time: 456,
                duration_seconds: 60,
                channel: [0xa5; 16],
            }
            .encode()
            .unwrap()
            .to_vec();
            if extra {
                frame.push(0);
            }
            let client = thread::spawn(move || {
                let mut client = OpenOptions::new()
                    .access_mode(
                        FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                    )
                    .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
                    .open(name)
                    .unwrap();
                client.write_all(&frame).unwrap();
                // Retain the connected peer until the server makes a verdict.
                assert!(matches!(client.read(&mut [0u8; 1]), Ok(0) | Err(_)));
            });
            let cancellation = SessionRevocation::new(0).unwrap();
            let result = receive_authenticated_request(
                &pipe,
                &cancellation,
                io::deadline(Duration::from_secs(5)).unwrap(),
                expected,
                worker,
            );
            assert_eq!(result.is_ok(), allowed);
            drop(pipe);
            client.join().unwrap();
        }
    }

    // Real test-harness subprocess, not an in-process thread or mocked SID.
    #[test]
    fn independent_same_sid_operator_client_subprocess() {
        use std::io::{Read, Write};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA, SECURITY_IDENTIFICATION,
            SECURITY_SQOS_PRESENT, SYNCHRONIZE,
        };
        // Independently service-issued process HANDLE fixture: a live child
        // remains alive while the other same-SID child connects the pipe.
        if std::env::var_os("RDC_TEST_ISSUED_OPERATOR_HOLD").is_some() {
            let _ = std::io::stdin().read(&mut [0u8; 1]);
            return;
        }
        let Ok(name) = std::env::var("RDC_TEST_UNTRUSTED_OPERATOR_PIPE") else {
            return;
        };
        let mut pipe = OpenOptions::new()
            .access_mode(FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
            .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(name)
            .unwrap();
        let frame = OperatorWindowSelection {
            session_id: 1,
            process_id: 42,
            window: 123,
            process_creation_time: 456,
            duration_seconds: 60,
            channel: [0xa5; 16],
        }
        .encode()
        .unwrap();
        pipe.write_all(&frame).unwrap();
        if std::env::var_os("RDC_TEST_OPERATOR_EXIT_AFTER_WRITE").is_some() {
            // Parent first reads the complete frame, then closes this
            // synchronization input so the client can exit before reattest.
            let _ = std::io::stdin().read(&mut [0u8; 1]);
            return;
        }
        let _ = pipe.read(&mut [0u8; 1]);
    }

    #[test]
    fn independent_unissued_same_sid_process_must_not_authorize_an_operator_selection() {
        use crate::windows_bounded_pipe_io as io;
        use std::process::{Command, Stdio};
        let actual = crate::windows_pipe_peer::observe_process_sid().unwrap();
        let worker = sid(1002);
        assert_ne!(actual, worker);
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let name = format!(r"\\.\pipe\RDC-410-foreign-{}-{stamp}", std::process::id());
        let pipe = InteractionPipe::create_raw(&name, std::ptr::null()).unwrap();
        // This live issued process and the untrusted writer have the SAME
        // Windows user SID. The issuer retains this process HANDLE, not an
        // attacker-provided PID or name. The held child is not the writer.
        let mut issued = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "windows_interaction_authorization::tests::independent_same_sid_operator_client_subprocess",
            ])
            .env("RDC_TEST_ISSUED_OPERATOR_HOLD", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "windows_interaction_authorization::tests::independent_same_sid_operator_client_subprocess"])
            .env("RDC_TEST_UNTRUSTED_OPERATOR_PIPE", &name)
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
            .spawn().unwrap();
        assert_ne!(issued.id(), child.id());
        let cancellation = SessionRevocation::new(0).unwrap();
        let verdict = receive_issued_operator_request(
            &pipe,
            &cancellation,
            io::deadline(Duration::from_secs(8)).unwrap(),
            &actual,
            &worker,
            Some(issued.as_handle()),
        );
        drop(pipe);
        assert!(
            child.wait().unwrap().success(),
            "real foreign client process failed"
        );
        drop(issued.stdin.take());
        assert!(
            issued.wait().unwrap().success(),
            "real issued process failed"
        );
        assert!(verdict.is_err(),
            "SECURITY GAP: an independently spawned process with the operator SID gained selection authority");
    }

    #[test]
    fn independent_service_issued_same_sid_client_is_bound_to_retained_live_process() {
        use crate::windows_bounded_pipe_io as io;
        use std::process::{Command, Stdio};
        let sid = crate::windows_pipe_peer::observe_process_sid().unwrap();
        let worker = sid_for_test_worker();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let name = format!(r"\\.\pipe\RDC-410-issued-{}-{stamp}", std::process::id());
        let pipe = InteractionPipe::create_raw(&name, std::ptr::null()).unwrap();
        let mut issued = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "windows_interaction_authorization::tests::independent_same_sid_operator_client_subprocess",
            ])
            .env("RDC_TEST_UNTRUSTED_OPERATOR_PIPE", &name)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn().unwrap();
        let cancel = SessionRevocation::new(0).unwrap();
        let verdict = receive_issued_operator_request(
            &pipe,
            &cancel,
            io::deadline(Duration::from_secs(8)).unwrap(),
            &sid,
            &worker,
            Some(issued.as_handle()),
        );
        drop(pipe);
        assert!(
            issued.wait().unwrap().success(),
            "real issued client failed"
        );
        let request = verdict.expect("issuer-owned live process must be admitted");
        assert_eq!((request.session, request.pid, request.window), (1, 42, 123));
        assert_eq!(request.channel, "a5".repeat(16));
    }

    #[test]
    fn independent_operator_admission_refuses_absent_issuer_before_reading_request() {
        use crate::windows_bounded_pipe_io as io;
        let sid = crate::windows_pipe_peer::observe_process_sid().unwrap();
        let worker = sid_for_test_worker();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let name = format!(r"\\.\pipe\RDC-410-noissuer-{}-{stamp}", std::process::id());
        let pipe = InteractionPipe::create_raw(&name, std::ptr::null()).unwrap();
        let cancel = SessionRevocation::new(0).unwrap();
        assert!(receive_issued_operator_request(
            &pipe,
            &cancel,
            io::deadline(Duration::from_secs(8)).unwrap(),
            &sid,
            &worker,
            None
        )
        .is_err());
    }

    #[test]
    fn issued_process_that_exits_after_sending_request_cannot_retain_authority() {
        use crate::windows_bounded_pipe_io as io;
        use std::process::{Command, Stdio};
        let account = crate::windows_pipe_peer::observe_process_sid().unwrap();
        let worker = sid_for_test_worker();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let name = format!(r"\\.\pipe\RDC-410-stale-{}-{stamp}", std::process::id());
        let pipe = InteractionPipe::create_raw(&name, std::ptr::null()).unwrap();
        let mut issued = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "windows_interaction_authorization::tests::independent_same_sid_operator_client_subprocess",
            ])
            .env("RDC_TEST_UNTRUSTED_OPERATOR_PIPE", &name)
            .env("RDC_TEST_OPERATOR_EXIT_AFTER_WRITE", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn().unwrap();
        let cancellation = SessionRevocation::new(0).unwrap();
        let request = receive_authenticated_request(
            &pipe,
            &cancellation,
            io::deadline(Duration::from_secs(8)).unwrap(),
            &account,
            &worker,
        );
        assert!(request.is_ok(), "real same-SID request was not read");
        drop(issued.stdin.take());
        assert!(
            issued.wait().unwrap().success(),
            "issued test process did not exit cleanly"
        );
        assert!(
            crate::windows_pipe_peer::verify_live_issued_peer_after_read(
                pipe.handle(),
                issued.as_handle()
            )
            .is_err(),
            "an exited issued client cannot leave a reusable pipe authorization"
        );
    }

    #[test]
    fn operator_submission_budget_covers_worker_os_consent_without_renewing_lease() {
        let before = std::time::Instant::now();
        let deadline = operator_submission_deadline().unwrap();
        let after = std::time::Instant::now();
        let budget = Duration::from_secs(30);
        assert!(deadline >= before + budget && deadline <= after + budget);
    }

    #[test]
    fn worker_wts_message_identifies_exact_session_target_and_denial() {
        let request = OperatorRequest {
            session: 3,
            pid: 42,
            window: 123,
            created: 456,
            seconds: 60,
            channel: "0123456789abcdef".repeat(2),
        };
        let body = worker_wts_message(&request);
        assert!(body.contains("\nProcess ID: 42\nWindow: 123\n"));
        assert!(body.contains("Session: 3"));
        assert!(body.contains("Process creation FILETIME: 456"));
        assert!(body.contains("Maximum duration: 60 seconds"));
        assert!(body.contains("Request channel: 0123456789abcdef0123456789abcdef"));
        assert!(body.contains("Select NO to deny"));
        assert!(!body.contains("\\n"));
    }

    #[test]
    fn invalid_or_revoked_worker_session_never_reaches_os_prompt() {
        let mut request = OperatorRequest {
            session: 0,
            pid: 42,
            window: 123,
            created: 456,
            seconds: 60,
            channel: "0123456789abcdef".repeat(2),
        };
        let revoke = SessionRevocation::new(0).unwrap();
        assert!(request_worker_wts_consent(&request, &revoke).is_err());
        request.session = u32::MAX;
        assert!(request_worker_wts_consent(&request, &revoke).is_err());
        request.session = 1;
        revoke.revoke();
        assert!(request_worker_wts_consent(&request, &revoke).is_err());
    }

    #[test]
    fn worker_wts_consent_requires_sync_explicit_yes_and_no_revocation() {
        for (response, accepted) in [
            (6, true),
            (7, false),
            (2, false),
            (32000, false),
            (32001, false),
            (0, false),
        ] {
            assert_eq!(
                worker_wts_consent_verdict(true, response, false).is_ok(),
                accepted
            );
        }
        assert!(worker_wts_consent_verdict(false, 6, false).is_err());
        assert!(worker_wts_consent_verdict(true, 6, true).is_err());
    }

    #[test]
    fn operator_request_is_exactly_one_bounded_window_selection() {
        let mut bytes = [0u8; 48];
        bytes[..4].copy_from_slice(b"RDO1");
        bytes[4..8].copy_from_slice(&1u32.to_be_bytes());
        bytes[8..12].copy_from_slice(&42u32.to_be_bytes());
        bytes[12..20].copy_from_slice(&123u64.to_be_bytes());
        bytes[20..28].copy_from_slice(&456i64.to_be_bytes());
        bytes[28..32].copy_from_slice(&60u32.to_be_bytes());
        bytes[32..].fill(0xA5);
        let request = OperatorRequest::decode(&bytes).unwrap();
        assert_eq!(request.session, 1);
        assert_eq!(request.pid, 42);
        assert_eq!(request.window, 123);
        assert_eq!(request.created, 456);
        assert_eq!(request.seconds, 60);
        assert_eq!(request.channel, "a5".repeat(16));
        for length in 0..bytes.len() {
            assert!(OperatorRequest::decode(&bytes[..length]).is_err());
        }
        let mut extra = bytes.to_vec();
        extra.push(0);
        assert!(OperatorRequest::decode(&extra).is_err());
        for (start, end) in [
            (0, 4),
            (4, 8),
            (8, 12),
            (12, 20),
            (20, 28),
            (28, 32),
            (32, 48),
        ] {
            let mut bad = bytes;
            bad[start..end].fill(0);
            assert!(OperatorRequest::decode(&bad).is_err());
        }
        bytes[28..32].copy_from_slice(&3601u32.to_be_bytes());
        assert!(OperatorRequest::decode(&bytes).is_err());
    }
}
