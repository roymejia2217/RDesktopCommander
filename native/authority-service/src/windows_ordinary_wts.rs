//! Protected LocalSystem issuer for the *ordinary* interactive-session MCP.
//!
//! This is distinct from the operator-consented native action worker.
//! The ordinary process may create bounded descendants, but only under the
//! OS-selected verified limited WTS primary token, never the SYSTEM issuer.
//! No public MCP request can select executable, environment or credentials.
use crate::{windows_interaction_pipe::InteractionPipe, windows_ordinary_job::OrdinaryProcessJob,
    windows_interaction_session::SessionLease, windows_token::InteractiveWorkerToken,
    windows_issued_client::IssuedClient, IdentityDenied};
use std::{
    ffi::{OsStr, c_void},
    fs::{File, OpenOptions},
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsHandle, AsRawHandle, BorrowedHandle},
    },
    path::{Component, Path, PathBuf},
    time::Duration,
};

use windows_sys::Win32::{
    Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG},
    Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
    },
};

const MAX_MCP_PROCESSES: u32 = 32;

/// Pins the exact installed ordinary executable and script. The protected
/// launcher supplies no arbitrary path or mutable external module imports.
pub struct FixedOrdinaryPayload {
    node: PathBuf,
    entry: PathBuf,
    _pins: Vec<File>,
}

impl FixedOrdinaryPayload {
    pub fn validate_paths(program_files: &Path, node: &Path, entry: &Path) -> Result<(), IdentityDenied> {
        let program_files = program_files.to_str().ok_or(IdentityDenied)?;
        if !Path::new(program_files).is_absolute() ||
            [program_files.as_bytes().contains(&0), node.as_os_str().is_empty(), entry.as_os_str().is_empty()].contains(&true)
        {
            return Err(IdentityDenied);
        }
        let root = Path::new(program_files).join("RDesktopCommander");
        if node != root.join("runtime").join("node.exe") ||
            entry != root.join("dist").join("ordinary-host.js") ||
            node.components().any(|c|matches!(c,Component::ParentDir | Component::CurDir)) ||
            entry.components().any(|c|matches!(c,Component::ParentDir | Component::CurDir)) ||
            program_files.contains("..")
        {
            return Err(IdentityDenied);
        }
        Ok(())
    }

    fn pin(path: &Path, directory: bool) -> Result<File, IdentityDenied> {
        let file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT |
                if directory { FILE_FLAG_BACKUP_SEMANTICS } else { 0 })
            .open(path).map_err(|_| IdentityDenied)?;
        let meta = file.metadata().map_err(|_| IdentityDenied)?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
            if directory { !meta.is_dir() } else { !meta.is_file() || meta.len()==0 } ||
            unsafe { GetFileInformationByHandle(file.as_raw_handle(),&mut info) } == 0 ||
            (!directory && info.nNumberOfLinks != 1)
        {
            return Err(IdentityDenied);
        }
        // A normal Program Files read ACE is not enough: the shipping native
        // registrar must first seal the complete executable/script tree with
        // a protected admin-owned DACL. No path is reopened after checking.
        let _ = crate::windows_acl_snapshot::trusted_file_aces(&file)?;
        Ok(file)
    }

    pub fn open_installed() -> Result<Self, IdentityDenied> {
        OrdinaryWtsIssuer::require_protected_launcher()?;
        let program_files = PathBuf::from(std::env::var_os("ProgramFiles").ok_or(IdentityDenied)?);
        let image = std::env::current_exe().map_err(|_| IdentityDenied)?;
        let root = image.parent().ok_or(IdentityDenied)?;
        if image.file_name() != Some(OsStr::new("RDesktopCommander.InteractionLauncher.exe")) ||
            root != program_files.join("RDesktopCommander") {
            return Err(IdentityDenied);
        }
        let node = root.join("runtime/node.exe");
        let entry = root.join("dist/ordinary-host.js");
        Self::validate_paths(&program_files, &node, &entry)?;
        let runtime = root.join("runtime");
        let dist = root.join("dist");
        let paths = [
            (program_files.as_path(), true),
            (root, true),
            (runtime.as_path(), true),
            (dist.as_path(), true),
            (&node, false),
            (&entry, false),
        ];
        let mut pins = Vec::with_capacity(paths.len());
        for (path,directory) in paths {
            pins.push(Self::pin(path, directory)?);
        }
        Ok(Self { node, entry, _pins:pins })
    }
}

/// Issuer must run *only* in the independently provisioned LocalSystem SCM
/// launcher. The service's live token and service SID are checked by Windows,
/// not an environment setting, CLI argument, or named-pipe name.
pub struct OrdinaryWtsIssuer {
    _private: (),
}
impl OrdinaryWtsIssuer {
    pub fn require_protected_launcher() -> Result<(), IdentityDenied> {
        crate::windows_token::require_interaction_launcher_identity().map_err(|_| IdentityDenied)
    }

    /// OS-issued CNG identifier is routing only, not authentication.
    pub fn fresh_channel_id() -> Result<(String,[u8;16]), IdentityDenied> {
        let mut nonce = [0; 16];
        if unsafe {
            BCryptGenRandom(std::ptr::null_mut(),nonce.as_mut_ptr(),nonce.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG)
        } != 0 || nonce.iter().all(|value|*value==0) { return Err(IdentityDenied); }
        let id = nonce.iter().map(|value|format!("{value:02x}")).collect();
        Ok((id,nonce))
    }
}

#[cfg(test)]
#[path = "windows_ordinary_wts_tests.rs"]
mod tests;
