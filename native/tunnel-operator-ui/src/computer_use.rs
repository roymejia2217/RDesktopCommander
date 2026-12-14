//! Windows Computer Use configuration from the existing egui settings window.
//! The UI can request an OS-mediated administrative operation, not issue a
//! desktop grant. Only the fixed installer-owned native coordinator mutates state.
#[cfg(windows)]
pub use crate::windows_window_selection::WindowCandidate;
use std::path::Path;
#[cfg(not(windows))]
#[derive(Clone, Debug)]
pub struct WindowCandidate {
    pub title: String,
    pub session_id: u32,
    pub process_id: u32,
    pub hwnd: u64,
    pub process_created: i64,
}

pub fn list_local_windows() -> Vec<WindowCandidate> {
    #[cfg(windows)]
    {
        crate::windows_window_selection::list_local_windows()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceObservation {
    Missing,
    Stopped,
    Running,
    Other,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ComputerUseState {
    NotConfigured,
    Prepared,
    ServiceRunning,
    Partial,
    Unverified,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagementAction {
    Prepare,
    Begin,
    Stop,
    Retire,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagementOutcome {
    Completed,
    Cancelled,
    Unverified,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagementError {
    NotManagedInstallation,
    UntrustedInstallation,
    Unavailable,
    Denied,
}

impl ComputerUseState {
    pub fn from_services(launcher: ServiceObservation, host: ServiceObservation) -> Self {
        use ServiceObservation as S;
        match (launcher, host) {
            (S::Unavailable, _) | (_, S::Unavailable) => Self::Unverified,
            (S::Missing, S::Missing) => Self::NotConfigured,
            (S::Stopped, S::Stopped) => Self::Prepared,
            (S::Running, S::Running | S::Stopped) => Self::ServiceRunning,
            (S::Stopped, S::Running) => Self::ServiceRunning,
            _ => Self::Partial,
        }
    }

    /// Even two running services cannot prove a consented desktop lease.
    pub fn proves_operator_consent(self) -> bool {
        false
    }

    /// Prevent casual duplicate provisioning or retirement in ambiguous states.
    /// The installed native coordinator independently authenticates the caller,
    /// verifies receipts, and must refuse all foreign or partial resources.
    pub fn permits(self, action: ManagementAction) -> bool {
        matches!(
            (self, action),
            (Self::NotConfigured, ManagementAction::Prepare)
                | (Self::Prepared, ManagementAction::Begin)
                | (Self::ServiceRunning, ManagementAction::Stop)
                | (
                    Self::Prepared | Self::ServiceRunning | Self::Partial | Self::Unverified,
                    ManagementAction::Retire
                )
        )
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::NotConfigured => "Not configured",
            Self::Prepared => "Prepared",
            Self::ServiceRunning => "Service running",
            Self::Partial => "Incomplete installation",
            Self::Unverified => "Status unavailable",
        }
    }

    pub fn explanation(self) -> &'static str {
        match self {
            Self::NotConfigured => "Prepare local services without granting desktop control.",
            Self::Prepared => {
                "Protected services are installed. No active desktop session is verified."
            }
            Self::ServiceRunning => "A local service is running. Desktop access is not verified.",
            Self::Partial => {
                "The services do not match. Windows must verify ownership before removal."
            }
            Self::Unverified => {
                "Windows could not read the service state. Removal requires administrator approval."
            }
        }
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::ffi::{OsStr, OsString, c_void};
    use std::fs;
    use std::os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::MetadataExt,
    };
    use std::path::PathBuf;
    use std::ptr::{self, null_mut};
    use windows_service::{
        Error as ServiceError,
        service::{ServiceAccess, ServiceState},
        service_manager::{ServiceManager, ServiceManagerAccess},
    };
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_CANCELLED, GetLastError, WAIT_OBJECT_0},
        Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT,
        System::{
            Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoTaskMemFree, CoUninitialize},
            Threading::{GetExitCodeProcess, WaitForSingleObject},
        },
        UI::Shell::{
            FOLDERID_ProgramFiles, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
            SHGetKnownFolderPath, ShellExecuteExW,
        },
    };

    const ROOT: &str = "RDesktopCommander Managed Candidate";
    const UI: &str = "jdc-tunnel-operator-ui.exe";
    const COMMISSION: &str = "RDesktopCommander.InteractionCommission.exe";
    const LAUNCHER: &str = "RDesktopCommanderInteractionLauncher";
    const HOST: &str = "RDesktopCommanderInteractionHost";
    const COORDINATOR_MAX_MS: u32 = 240_000;

    fn wide(value: &OsStr) -> Vec<u16> {
        value.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn managed_root() -> Result<PathBuf, ManagementError> {
        let mut raw: *mut u16 = null_mut();
        let status =
            unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, ptr::null_mut(), &mut raw) };
        if status < 0 || raw.is_null() {
            return Err(ManagementError::Unavailable);
        }
        let mut len = 0;
        unsafe {
            while *raw.add(len) != 0 {
                len += 1;
                if len > 32767 {
                    CoTaskMemFree(raw.cast::<c_void>());
                    return Err(ManagementError::Unavailable);
                }
            }
            let value = OsString::from_wide(std::slice::from_raw_parts(raw, len));
            CoTaskMemFree(raw.cast::<c_void>());
            Ok(PathBuf::from(value).join(ROOT))
        }
    }

    fn regular_unlinked(path: &Path) -> Result<(), ManagementError> {
        let info =
            fs::symlink_metadata(path).map_err(|_| ManagementError::UntrustedInstallation)?;
        if !info.is_file() || info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(ManagementError::UntrustedInstallation);
        }
        Ok(())
    }

    fn fixed_coordinator(ui: &Path) -> Result<PathBuf, ManagementError> {
        let root = managed_root()?;
        let expected_ui = root.join(UI);
        let coordinator = root.join("interaction-commission").join(COMMISSION);
        // A normal per-user tunnel installation has no native control rights.
        let canonical_ui =
            fs::canonicalize(ui).map_err(|_| ManagementError::NotManagedInstallation)?;
        let canonical_expected =
            fs::canonicalize(&expected_ui).map_err(|_| ManagementError::NotManagedInstallation)?;
        if canonical_ui != canonical_expected {
            return Err(ManagementError::NotManagedInstallation);
        }
        for item in [&root, &root.join("interaction-commission")] {
            let info =
                fs::symlink_metadata(item).map_err(|_| ManagementError::UntrustedInstallation)?;
            if !info.is_dir() || info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(ManagementError::UntrustedInstallation);
            }
        }
        regular_unlinked(&expected_ui)?;
        regular_unlinked(&coordinator)?;
        Ok(coordinator)
    }

    fn inspect(manager: &ServiceManager, name: &str) -> ServiceObservation {
        use ServiceObservation as S;
        match manager.open_service(name, ServiceAccess::QUERY_STATUS) {
            Ok(service) => match service.query_status() {
                Ok(status) => match status.current_state {
                    ServiceState::Stopped => S::Stopped,
                    ServiceState::Running => S::Running,
                    _ => S::Other,
                },
                Err(_) => S::Unavailable,
            },
            Err(ServiceError::Winapi(error)) if error.raw_os_error() == Some(1060) => S::Missing,
            Err(_) => S::Unavailable,
        }
    }

    pub(super) fn observe(ui: &Path) -> Result<ComputerUseState, ManagementError> {
        fixed_coordinator(ui)?;
        let manager = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)
            .map_err(|_| ManagementError::Unavailable)?;
        Ok(ComputerUseState::from_services(
            inspect(&manager, LAUNCHER),
            inspect(&manager, HOST),
        ))
    }

    /// The only permissible mutation path is Windows UAC + the exact installed
    /// coordinator. No shell commands, parameters from MCP, or role impersonation.
    pub(super) fn manage(
        ui: &Path,
        action: ManagementAction,
        choice: Option<&WindowCandidate>,
    ) -> Result<ManagementOutcome, ManagementError> {
        let coordinator = fixed_coordinator(ui)?;
        let state = observe(ui)?;
        if !state.permits(action) {
            return Err(ManagementError::Denied);
        }
        let root = coordinator
            .parent()
            .and_then(Path::parent)
            .ok_or(ManagementError::UntrustedInstallation)?;
        let verb = wide(OsStr::new("runas"));
        let executable = wide(coordinator.as_os_str());
        let args = match action {
            ManagementAction::Prepare => "--installer-provision".to_owned(),
            ManagementAction::Retire => "--installer-retire".to_owned(),
            ManagementAction::Stop => "--installer-stop-session".to_owned(),
            ManagementAction::Begin => choice
                .and_then(WindowCandidate::proposal_arguments)
                .ok_or(ManagementError::Denied)?,
        };
        let arguments = wide(OsStr::new(&args));
        let directory = wide(root.as_os_str());

        // ShellExecuteEx requires an STA on the requesting background thread.
        let initialized = unsafe { CoInitializeEx(null_mut(), COINIT_APARTMENTTHREADED as u32) };
        if initialized < 0 {
            return Err(ManagementError::Unavailable);
        }
        let result = (|| {
            let mut request: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
            request.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
            request.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
            request.lpVerb = verb.as_ptr();
            request.lpFile = executable.as_ptr();
            request.lpParameters = arguments.as_ptr();
            request.lpDirectory = directory.as_ptr();
            request.nShow = 0;
            if unsafe { ShellExecuteExW(&mut request) } == 0 {
                return if unsafe { GetLastError() } == ERROR_CANCELLED {
                    Ok(ManagementOutcome::Cancelled)
                } else {
                    Err(ManagementError::Unavailable)
                };
            }
            if request.hProcess.is_null() {
                return Ok(ManagementOutcome::Unverified);
            }
            let wait = unsafe { WaitForSingleObject(request.hProcess, COORDINATOR_MAX_MS) };
            let result = if wait == WAIT_OBJECT_0 {
                let mut code = 0u32;
                if unsafe { GetExitCodeProcess(request.hProcess, &mut code) } == 0 {
                    Ok(ManagementOutcome::Unverified)
                } else if code == 0 {
                    Ok(ManagementOutcome::Completed)
                } else {
                    Err(ManagementError::Denied)
                }
            } else {
                Ok(ManagementOutcome::Unverified)
            };
            unsafe { CloseHandle(request.hProcess) };
            result
        })();
        unsafe { CoUninitialize() };
        result
    }
}

pub fn observe_installed(ui: &Path) -> Result<ComputerUseState, ManagementError> {
    #[cfg(windows)]
    {
        windows::observe(ui)
    }
    #[cfg(not(windows))]
    {
        let _ = ui;
        Err(ManagementError::Unavailable)
    }
}

pub fn manage_installed_selected(
    ui: &Path,
    action: ManagementAction,
    selected: Option<&WindowCandidate>,
) -> Result<ManagementOutcome, ManagementError> {
    #[cfg(windows)]
    {
        windows::manage(ui, action, selected)
    }
    #[cfg(not(windows))]
    {
        let _ = (ui, action, selected);
        Err(ManagementError::Unavailable)
    }
}
pub fn manage_installed(
    ui: &Path,
    action: ManagementAction,
) -> Result<ManagementOutcome, ManagementError> {
    manage_installed_selected(ui, action, None)
}
