//! Independent restricted SCM host for the operator-admitted MCP endpoint.
//! Never runs Node under the privileged launcher or the interactive worker.
use crate::{
    windows_bounded_pipe_io as io,
    windows_interaction_authorization::set_observation_dacl,
    windows_interaction_session::SessionRevocation,
    windows_issued_client::{CrossSessionInteractionWorker, IssuedClient},
    windows_sdk_job::SdkJob,
    windows_token, IdentityDenied,
};
use std::{
    ffi::{OsStr, OsString},
    fs::{self, File, OpenOptions},
    os::windows::{
        fs::MetadataExt,
        io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr,
    time::{Duration, Instant},
};
use windows_service::{
    service::{
        ServiceAccess, ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState,
        ServiceStatus, ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle},
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use windows_sys::Win32::{
    Foundation::{INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT},
    Storage::FileSystem::{
        CreateFileW, WriteFile, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OVERLAPPED,
        FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA, OPEN_EXISTING,
        SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, SYNCHRONIZE,
    },
    System::{
        Pipes::{GetNamedPipeServerProcessId, PeekNamedPipe},
        Threading::{
            GetCurrentProcess, GetProcessId, OpenProcess, WaitForMultipleObjects,
            WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        },
        IO::OVERLAPPED,
    },
};
const SERVICE: &str = "RDesktopCommanderInteractionHost";
const LAUNCHER: &str = "RDesktopCommanderInteractionLauncher";

fn status(state: ServiceState, exit: ServiceExitCode) -> ServiceStatus {
    let pending = matches!(
        state,
        ServiceState::StartPending | ServiceState::StopPending
    );
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: exit,
        checkpoint: u32::from(pending),
        wait_hint: if pending {
            Duration::from_secs(15)
        } else {
            Duration::ZERO
        },
        process_id: None,
    }
}

// The restricted host receives only the fixed installed files and its server
// key. In particular the issuer key and remote client's private key must
// never be present in this tree. No ambient module or DLL is admitted.
pub(super) fn host_custody_inventory(root: &Path) -> Result<Vec<(PathBuf, bool)>, IdentityDenied> {
    HostPayload::check_required_layout(root).map_err(|_| IdentityDenied)?;
    let mut paths = vec![(root.to_owned(), true)];
    for (dir, expected) in [
        (
            "",
            &[
                "RDesktopCommander.InteractionHost.exe",
                "dist",
                "pki",
                "runtime",
            ][..],
        ),
        ("dist", &["interaction-host.bundle.mjs"][..]),
        (
            "pki",
            &["ca.pem", "host.pem", "port.txt", "server.key", "server.pem"][..],
        ),
        ("runtime", &["node.exe"][..]),
    ] {
        let folder = root.join(dir);
        let mut names: Vec<OsString> = fs::read_dir(&folder)
            .map_err(|_| IdentityDenied)?
            .take(expected.len() + 1)
            .map(|entry| entry.map(|e| e.file_name()).map_err(|_| IdentityDenied))
            .collect::<Result<_, _>>()?;
        names.sort();
        let mut required: Vec<OsString> = expected.iter().map(OsString::from).collect();
        required.sort();
        if names != required {
            return Err(IdentityDenied);
        }
        for name in expected {
            paths.push((
                folder.join(name),
                dir.is_empty() && matches!(*name, "dist" | "pki" | "runtime"),
            ));
        }
    }
    Ok(paths)
}

/// Pin every object of the same closed inventory at admission. The root
/// and each parent are verified before their descendants; the service
/// cannot open unexpected credential or code files.
fn verify_tree(
    root: &Path,
    sid: &[u8],
    mut completed: impl FnMut(u32, bool) -> Result<(), IdentityDenied>,
) -> Result<Vec<File>, IdentityDenied> {
    let inventory = host_custody_inventory(root)?;
    let mut pins = Vec::with_capacity(inventory.len());
    let mut entries = 0u32;
    for (path, directory) in &inventory {
        pins.push(CrossSessionInteractionWorker::open_payload(
            path, *directory, sid,
        )?);
        if path != root {
            entries += 1;
            completed(entries, false)?;
        }
    }
    if host_custody_inventory(root)? != inventory {
        return Err(IdentityDenied);
    }
    completed(entries, true)?;
    Ok(pins)
}

const HOST_IMAGE: &str = "RDesktopCommander.InteractionHost.exe";
const HOST_NODE: &str = "runtime/node.exe";
const HOST_ENTRY: &str = "dist/interaction-host.bundle.mjs";
const ENROLLMENT_FILES: [(&str, u64); 5] = [
    ("pki/ca.pem", 65536),
    ("pki/server.pem", 65536),
    ("pki/server.key", 65536),
    ("pki/host.pem", 65536),
    ("pki/port.txt", 5),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HostLayoutFailure {
    Payload,
    Enrollment,
}

pub(super) struct HostPayload {
    root: PathBuf,
    node: PathBuf,
    entry: PathBuf,
    _pins: Vec<File>,
}
impl HostPayload {
    /// Non-authoritative, read-only structural preflight before any SCM effect.
    /// Actual registration still verifies exact custody using the real host SID;
    /// the restricted endpoint independently validates the TLS identities.
    pub(super) fn check_required_layout(root: &Path) -> Result<(), HostLayoutFailure> {
        fn ordinary(path: &Path, directory: bool, max: u64) -> bool {
            fs::symlink_metadata(path).is_ok_and(|meta| {
                meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
                    && if directory {
                        meta.is_dir()
                    } else {
                        meta.is_file() && (1..=max).contains(&meta.len())
                    }
            })
        }
        for dir in [root.to_path_buf(), root.join("runtime"), root.join("dist")] {
            if !ordinary(&dir, true, 0) {
                return Err(HostLayoutFailure::Payload);
            }
        }
        for name in [HOST_IMAGE, HOST_NODE, HOST_ENTRY] {
            if !ordinary(&root.join(name), false, u64::MAX) {
                return Err(HostLayoutFailure::Payload);
            }
        }
        if !ordinary(&root.join("pki"), true, 0) {
            return Err(HostLayoutFailure::Enrollment);
        }
        for (name, max) in ENROLLMENT_FILES {
            if !ordinary(&root.join(name), false, max) {
                return Err(HostLayoutFailure::Enrollment);
            }
        }
        Ok(())
    }

    fn installed(
        sid: &[u8],
        completed: impl FnMut(u32, bool) -> Result<(), IdentityDenied>,
    ) -> Result<Self, IdentityDenied> {
        let image = std::env::current_exe().map_err(|_| IdentityDenied)?;
        Self::load_at_image(&image, sid, completed)
    }

    pub(super) fn load_at_image(
        image: &Path,
        sid: &[u8],
        completed: impl FnMut(u32, bool) -> Result<(), IdentityDenied>,
    ) -> Result<Self, IdentityDenied> {
        let root = image.parent().ok_or(IdentityDenied)?;
        let install = root.parent().ok_or(IdentityDenied)?;
        let program_files = PathBuf::from(std::env::var_os("ProgramFiles").ok_or(IdentityDenied)?);
        if root.file_name() != Some(OsStr::new("interaction-host"))
            || image.file_name() != Some(OsStr::new(HOST_IMAGE))
            || install.parent() != Some(program_files.as_path())
            || !matches!(
                install.file_name().and_then(OsStr::to_str),
                Some("RDesktopCommander" | "RDesktopCommander Managed Candidate")
            )
            || fs::symlink_metadata(&program_files)
                .map_err(|_| IdentityDenied)?
                .file_attributes()
                & FILE_ATTRIBUTE_REPARSE_POINT
                != 0
        {
            return Err(IdentityDenied);
        }
        let pins = verify_tree(root, sid, completed)?;
        let node = root.join(HOST_NODE);
        let entry = root.join(HOST_ENTRY);
        Ok(Self {
            root: root.to_owned(),
            node,
            entry,
            _pins: pins,
        })
    }
}

fn write_launcher_control(
    pipe: &OwnedHandle,
    revocation: &SessionRevocation,
    end: Instant,
    bytes: &[u8],
) -> Result<(), IdentityDenied> {
    if bytes.is_empty() || bytes.len() > 16 || revocation.is_revoked() {
        return Err(IdentityDenied);
    }
    let event = io::event()?;
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    ov.hEvent = event.as_raw_handle();
    let started = unsafe {
        WriteFile(
            pipe.as_raw_handle(),
            bytes.as_ptr(),
            bytes.len() as u32,
            ptr::null_mut(),
            &mut ov,
        )
    };
    if io::finish_cancellable(
        pipe.as_handle(),
        &mut ov,
        started,
        io::remaining(end)?,
        Some(revocation.event()),
        |_| {},
    )? != bytes.len()
    {
        return Err(IdentityDenied);
    }
    Ok(())
}

fn connect_launcher(
    revocation: &SessionRevocation,
) -> Result<(OwnedHandle, OwnedHandle, Option<OwnedHandle>), IdentityDenied> {
    use crate::windows_ordinary_handoff::HostRelease;
    use windows_sys::Win32::{
        Foundation::CompareObjectHandles,
        Storage::FileSystem::{GetFileType, FILE_TYPE_PIPE},
    };
    let manager = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)
        .map_err(|_| IdentityDenied)?;
    let service = manager
        .open_service(LAUNCHER, ServiceAccess::QUERY_STATUS)
        .map_err(|_| IdentityDenied)?;
    let status = service.query_status().map_err(|_| IdentityDenied)?;
    let pid = status
        .process_id
        .filter(|pid| *pid != 0)
        .ok_or(IdentityDenied)?;
    if status.current_state != ServiceState::Running
        || status.service_type != ServiceType::OWN_PROCESS
    {
        return Err(IdentityDenied);
    }
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if raw.is_null() {
        return Err(IdentityDenied);
    }
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    windows_token::require_interaction_launcher_process_identity(process.as_handle())
        .map_err(|_| IdentityDenied)?;
    let name: Vec<u16> = r"\\.\pipe\RDesktopCommander.InteractionHost.v1"
        .encode_utf16()
        .chain(Some(0))
        .collect();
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
        let status = service.query_status().map_err(|_| IdentityDenied)?;
        let mut server = 0;
        if revocation.is_revoked()
            || status.current_state != ServiceState::Running
            || status.process_id != Some(pid)
            || unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut server) } == 0
            || server != pid
            || unsafe { GetProcessId(process.as_raw_handle()) } != pid
            || unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } != WAIT_TIMEOUT
        {
            return Err(IdentityDenied);
        }
        windows_token::require_interaction_launcher_process_identity(process.as_handle())
            .map_err(|_| IdentityDenied)
    };
    attest()?;
    let end = io::deadline(Duration::from_secs(10))?;
    write_launcher_control(&pipe, revocation, end, b"H")?;
    let mut header = [0u8; 2];
    io::read_checked_cancellable(
        pipe.as_handle(),
        &mut header,
        end,
        Some(revocation.event()),
        &mut |_| {},
        &attest,
    )?;
    let ordinary = match header {
        [b'A', b'C'] => None,
        [b'A', b'M'] => {
            let mut rest = [0u8; 8];
            io::read_checked_cancellable(
                pipe.as_handle(),
                &mut rest,
                end,
                Some(revocation.event()),
                &mut |_| {},
                &attest,
            )?;
            let mut frame = [0u8; 10];
            frame[..2].copy_from_slice(&header);
            frame[2..].copy_from_slice(&rest);
            let HostRelease::Main(remote) = HostRelease::decode(&frame)? else {
                return Err(IdentityDenied);
            };
            let handle = remote as windows_sys::Win32::Foundation::HANDLE;
            let mut server = 0u32;
            let mut validate = || {
                if handle.is_null()
                    || handle == INVALID_HANDLE_VALUE
                    || unsafe { GetFileType(handle) } != FILE_TYPE_PIPE
                    || unsafe { CompareObjectHandles(handle, pipe.as_raw_handle()) } != 0
                    || unsafe { GetNamedPipeServerProcessId(handle, &mut server) } == 0
                    || server != pid
                {
                    return Err(IdentityDenied);
                }
                attest()
            };
            validate()?;
            // The native issuer retains the remote slot until the host has
            // verified this actual kernel object and sent a bounded receipt.
            write_launcher_control(&pipe, revocation, end, b"B")?;
            let mut acknowledgement = [0u8; 1];
            io::read_checked_cancellable(
                pipe.as_handle(),
                &mut acknowledgement,
                end,
                Some(revocation.event()),
                &mut |_| {},
                &attest,
            )?;
            if acknowledgement != *b"O" {
                return Err(IdentityDenied);
            }
            validate()?;
            // O is the exact ownership-transfer witness. Do not adopt
            // before it; otherwise issuer-side cleanup would double-close.
            Some(unsafe { OwnedHandle::from_raw_handle(handle) })
        }
        _ => return Err(IdentityDenied),
    };
    attest()?;
    Ok((pipe, process, ordinary))
}

fn startup_live(
    revocation: &SessionRevocation,
    pipe: &OwnedHandle,
    launcher: &OwnedHandle,
) -> Result<(), IdentityDenied> {
    let mut available = 0u32;
    if revocation.is_revoked()
        || unsafe { WaitForSingleObject(launcher.as_raw_handle(), 0) } != WAIT_TIMEOUT
        || unsafe {
            PeekNamedPipe(
                pipe.as_raw_handle(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                &mut available,
                ptr::null_mut(),
            )
        } == 0
        || available != 0
    {
        return Err(IdentityDenied);
    }
    Ok(())
}

fn write_checkpoint(
    pipe: &OwnedHandle,
    revocation: &SessionRevocation,
    marker: u8,
    count: u32,
) -> Result<(), IdentityDenied> {
    if revocation.is_revoked() {
        return Err(IdentityDenied);
    }
    let mut frame = [0u8; 5];
    frame[0] = marker;
    frame[1..].copy_from_slice(&count.to_be_bytes());
    let event = io::event()?;
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    ov.hEvent = event.as_raw_handle();
    let started = unsafe {
        WriteFile(
            pipe.as_raw_handle(),
            frame.as_ptr(),
            5,
            ptr::null_mut(),
            &mut ov,
        )
    };
    if io::finish_cancellable(
        pipe.as_handle(),
        &mut ov,
        started,
        10_000,
        Some(revocation.event()),
        |_| {},
    )? != frame.len()
    {
        return Err(IdentityDenied);
    }
    if revocation.is_revoked() {
        return Err(IdentityDenied);
    }
    Ok(())
}

#[repr(u32)]
#[derive(Clone, Copy)]
enum HostStage {
    Identity = 41,
    ProcessCustody = 42,
    ControlReady = 43,
    LauncherChannel = 44,
    PayloadCustody = 45,
    VerifiedCheckpoint = 46,
    RuntimePreparation = 47,
    JobCustody = 48,
    IssuedChild = 49,
    Resume = 50,
    Terminal = 51,
}

fn run_host(
    handler: &ServiceStatusHandle,
    revocation: &SessionRevocation,
    stage: &mut HostStage,
) -> Result<(), IdentityDenied> {
    windows_token::verify_interaction_host_current_identity().map_err(|_| IdentityDenied)?;
    let sid = windows_token::interaction_host_sid().map_err(|_| IdentityDenied)?;
    let sid_text = crate::windows_interaction_pipe::sid_string(&sid)?;
    *stage = HostStage::ProcessCustody;
    // Seal the SCM process before the connected capability exists. The
    // virtual account is exclusive to this fixed service; its child is
    // additionally created with explicit owner-rights ACLs and job custody.
    set_observation_dacl(
        unsafe { GetCurrentProcess() },
        &format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00101000;;;{sid_text})(A;;RC;;;OW)"),
    )?;
    *stage = HostStage::ControlReady;
    // The control handler is ready to accept STOP. No MCP endpoint or child
    // exists yet; functional readiness is a separate authenticated marker.
    handler
        .set_service_status(status(ServiceState::Running, ServiceExitCode::Win32(0)))
        .map_err(|_| IdentityDenied)?;
    *stage = HostStage::LauncherChannel;
    let (endpoint, launcher, ordinary) = connect_launcher(revocation)?;
    *stage = HostStage::PayloadCustody;
    let mut last_report = Instant::now();
    let mut last_count = 0;
    let payload = HostPayload::installed(&sid, |count, final_checkpoint| {
        startup_live(revocation, &endpoint, &launcher)?;
        // Report only completed custody checks, never artificial timer ticks.
        if final_checkpoint
            || count - last_count >= 128
            || last_report.elapsed() >= Duration::from_secs(1)
        {
            // 'V' is sent after the remaining fixed payload pins are checked.
            if !final_checkpoint {
                write_checkpoint(&endpoint, revocation, b'P', count)?;
                last_report = Instant::now();
            }
            last_count = count;
        }
        Ok(())
    })?;
    *stage = HostStage::VerifiedCheckpoint;
    startup_live(revocation, &endpoint, &launcher)?;
    write_checkpoint(&endpoint, revocation, b'V', last_count)?;
    *stage = HostStage::RuntimePreparation;
    let diagnostics = OpenOptions::new()
        .read(true)
        .write(true)
        .open("NUL")
        .map_err(|_| IdentityDenied)?;
    let root = payload.root.to_str().ok_or(IdentityDenied)?;
    let node = payload.node.to_str().ok_or(IdentityDenied)?;
    let entry = payload.entry.to_str().ok_or(IdentityDenied)?;
    if [root, node, entry].iter().any(|path| path.contains('"')) {
        return Err(IdentityDenied);
    }
    let command = if ordinary.is_some() {
        format!("\"{node}\" \"{entry}\" --issued-main")
    } else {
        format!("\"{node}\" \"{entry}\"")
    };
    let system = std::env::var("SystemRoot").map_err(|_| IdentityDenied)?;
    *stage = HostStage::JobCustody;
    let job = SdkJob::new_local()?;
    *stage = HostStage::IssuedChild;
    let environment = [
        ("SystemRoot", system.as_str()),
        ("USERPROFILE", root),
        ("HOME", root),
        ("APPDATA", root),
        ("LOCALAPPDATA", root),
        ("TEMP", root),
        ("TMP", root),
        ("DESKTOP_COMMANDER_CONFIG_DIR", root),
        ("DESKTOP_COMMANDER_DISABLE_TELEMETRY", "1"),
    ];
    let mut child = match ordinary.as_ref() {
        Some(ordinary) => IssuedClient::launch_interaction_host_main(
            &payload.node,
            OsStr::new(&command),
            &environment,
            endpoint.as_handle(),
            ordinary.as_handle(),
            diagnostics.as_handle(),
            &job,
        )?,
        None => IssuedClient::launch_interaction_host(
            &payload.node,
            OsStr::new(&command),
            &environment,
            endpoint.as_handle(),
            diagnostics.as_handle(),
            &job,
        )?,
    };
    *stage = HostStage::Resume;
    // The child is still suspended. Recheck the actual channel as well as
    // the retained launcher before allowing any Node code to execute.
    startup_live(revocation, &endpoint, &launcher)?;
    drop(endpoint);
    child.resume()?;
    // The inherited child owns a different private OS handle copy. Never
    // retain a second SCM-service-held ordinary endpoint after resume.
    drop(ordinary);
    *stage = HostStage::Terminal;
    let handles = [
        revocation.event().as_raw_handle(),
        launcher.as_raw_handle(),
        child.process_handle().as_raw_handle(),
    ];
    let wait = unsafe { WaitForMultipleObjects(3, handles.as_ptr(), 0, 3_600_000) };
    let clean = handler
        .set_service_status(status(ServiceState::StopPending, ServiceExitCode::Win32(0)))
        .map_err(|_| IdentityDenied);
    let exited = if wait == WAIT_OBJECT_0 + 2 {
        child.exit_code().and_then(|code| {
            if code == 0 {
                Ok(())
            } else {
                Err(IdentityDenied)
            }
        })
    } else {
        job.terminate()
            .and_then(|_| child.wait_for_exit(Duration::from_secs(5)))
    };
    drop(child);
    let empty = job.verify_finished();
    clean.and(exited).and(empty)
}

/// Fixed SCM service entrypoint. Ordinary console execution is rejected by
/// the binary dispatcher; no arbitrary command or credential is accepted.
pub fn run_interaction_host_service() -> Result<(), IdentityDenied> {
    let revocation = SessionRevocation::new(0)?;
    let control = revocation.clone();
    let handler = service_control_handler::register(SERVICE, move |event| match event {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            control.revoke();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })
    .map_err(|_| IdentityDenied)?;
    let mut stage = HostStage::Identity;
    let result = handler
        .set_service_status(status(
            ServiceState::StartPending,
            ServiceExitCode::Win32(0),
        ))
        .map_err(|_| IdentityDenied)
        .and_then(|_| run_host(&handler, &revocation, &mut stage));
    revocation.revoke();
    let terminal = handler
        .set_service_status(status(
            ServiceState::Stopped,
            if result.is_ok() {
                ServiceExitCode::Win32(0)
            } else {
                ServiceExitCode::ServiceSpecific(stage as u32)
            },
        ))
        .map_err(|_| IdentityDenied);
    result.and(terminal)
}
