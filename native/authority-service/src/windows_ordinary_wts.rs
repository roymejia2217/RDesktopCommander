//! Protected LocalSystem issuer for the *ordinary* interactive-session MCP.
//!
//! This is distinct from the operator-consented native action worker.
//! The ordinary process may create bounded descendants, but only under the
//! OS-selected verified limited WTS primary token, never the SYSTEM issuer.
//! No public MCP request can select executable, environment or credentials.
use crate::{
    windows_bounded_pipe_io as io,
    windows_interaction_pipe::InteractionPipe,
    windows_interaction_session::SessionLease,
    windows_issued_client::{environment_block, CrossSessionInteractionWorker, IssuedClient},
    windows_ordinary_job::OrdinaryProcessJob,
    windows_pipe_peer,
    windows_token::InteractiveWorkerToken,
    IdentityDenied,
};
use std::{
    ffi::{OsStr, OsString},
    fs::{File, OpenOptions},
    os::windows::{
        ffi::OsStringExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsHandle, AsRawHandle, BorrowedHandle},
    },
    path::{Component, Path, PathBuf},
    ptr,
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
const MAX_MCP_MESSAGE_BYTES: usize = 10 * 1024 * 1024;

/// Pins the exact installed ordinary executable and script. The protected
/// launcher supplies no arbitrary path or mutable external module imports.
pub struct FixedOrdinaryPayload {
    node: PathBuf,
    entry: PathBuf,
    _pins: Vec<File>,
}

impl FixedOrdinaryPayload {
    pub fn validate_paths(
        program_files: &Path,
        node: &Path,
        entry: &Path,
    ) -> Result<(), IdentityDenied> {
        let program_files = program_files.to_str().ok_or(IdentityDenied)?;
        if !Path::new(program_files).is_absolute()
            || [
                program_files.as_bytes().contains(&0),
                node.as_os_str().is_empty(),
                entry.as_os_str().is_empty(),
            ]
            .contains(&true)
        {
            return Err(IdentityDenied);
        }
        let root = node.parent().and_then(Path::parent).ok_or(IdentityDenied)?;
        if root.parent() != Some(Path::new(program_files))
            || !matches!(
                root.file_name().and_then(OsStr::to_str),
                Some("RDesktopCommander" | "RDesktopCommander Managed Candidate")
            )
            || node != root.join("runtime").join("node.exe")
            || entry != root.join("dist").join("ordinary-host.js")
            || node
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
            || entry
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
            || program_files.contains("..")
        {
            return Err(IdentityDenied);
        }
        Ok(())
    }

    fn pin(path: &Path, directory: bool) -> Result<File, IdentityDenied> {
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
        let meta = file.metadata().map_err(|_| IdentityDenied)?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || if directory {
                !meta.is_dir()
            } else {
                !meta.is_file() || meta.len() == 0
            }
            || unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
            || (!directory && info.nNumberOfLinks != 1)
        {
            return Err(IdentityDenied);
        }
        // A normal Program Files read ACE is not enough: the shipping native
        // registrar must first seal the complete executable/script tree with
        // a protected admin-owned DACL. No path is reopened after checking.
        crate::windows_ordinary_acl::ReadonlyOrdinaryAcl::verify_handle(file.as_handle())?;
        Ok(file)
    }

    pub fn open_installed() -> Result<Self, IdentityDenied> {
        OrdinaryWtsIssuer::require_protected_launcher()?;
        // Resolve the OS-owned Program Files known folder, not a mutable
        // service environment variable or caller-selected path.
        let program_files = OrdinaryWtsIssuer::system_program_files()?;
        let image = std::env::current_exe().map_err(|_| IdentityDenied)?;
        let root = image.parent().ok_or(IdentityDenied)?;
        if image.file_name() != Some(OsStr::new("RDesktopCommander.InteractionLauncher.exe"))
            || root.parent() != Some(program_files.as_path())
            || !matches!(
                root.file_name().and_then(OsStr::to_str),
                Some("RDesktopCommander" | "RDesktopCommander Managed Candidate")
            )
        {
            return Err(IdentityDenied);
        }
        let node = root.join("runtime/node.exe");
        let entry = root.join("dist/ordinary-host.js");
        Self::validate_paths(&program_files, &node, &entry)?;
        let runtime = root.join("runtime");
        let dist = root.join("dist");
        // The OS's Program Files parent normally uses an inherited DACL.
        // Requiring a protected application DACL on that machine-wide
        // directory would reject clean Windows installations. Validate its
        // non-reparse OS folder, but pin only the installer-owned subtree.
        let parent = std::fs::symlink_metadata(&program_files).map_err(|_| IdentityDenied)?;
        if !parent.is_dir() || parent.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(IdentityDenied);
        }
        let paths = [
            (root, true),
            (runtime.as_path(), true),
            (dist.as_path(), true),
            (&node, false),
            (&entry, false),
        ];
        let mut pins = Vec::with_capacity(paths.len());
        for (path, directory) in paths {
            pins.push(Self::pin(path, directory)?);
        }
        Ok(Self {
            node,
            entry,
            _pins: pins,
        })
    }
}

/// Unlike the native semantic-worker job, this job may host ordinary
/// descendants. The protected launcher alone owns the job, child and pipe.
/// Field drop order: job closes before the child process/pipe, so a crashed
/// service always kills the complete ordinary process tree.
pub struct OrdinaryWtsIssuer {
    job: OrdinaryProcessJob,
    pipe: Option<InteractionPipe>,
    child: IssuedClient,
    token: InteractiveWorkerToken,
    lease: SessionLease,
    _payload: FixedOrdinaryPayload,
    channel: [u8; 16],
    watch: Option<std::thread::JoinHandle<()>>,
}
impl OrdinaryWtsIssuer {
    pub fn require_protected_launcher() -> Result<(), IdentityDenied> {
        crate::windows_token::require_interaction_launcher_identity().map_err(|_| IdentityDenied)
    }

    pub(crate) fn matches_issued_logon(
        expected: &(Vec<u8>, u32, (u32, i32)),
        writer: &windows_pipe_peer::ClientLogon,
    ) -> bool {
        let (user, session, authentication) = expected;
        *session != 0
            && *session != u32::MAX
            && *authentication != (0, 0)
            && writer.user == *user
            && writer.session == *session
            && writer.authentication == *authentication
    }

    /// Fixed service-only launch; neither an MCP argument nor a CLI can issue
    /// a user session, executable, environment, owner pipe or token. The WTS
    /// primary token and installed image custody are both obtained here.
    pub fn start(lease: SessionLease) -> Result<Self, IdentityDenied> {
        Self::require_protected_launcher()?;
        lease.check()?;
        let token = InteractiveWorkerToken::acquire(&lease).map_err(|_| IdentityDenied)?;
        let payload = FixedOrdinaryPayload::open_installed()?;
        let (id, channel) = Self::fresh_channel_id()?;
        let mut pipe = InteractionPipe::create_ordinary(&id, token.user_sid())?;
        pipe.bind_revocation(lease.revocation());
        let job = OrdinaryProcessJob::new_bounded(MAX_MCP_PROCESSES)?;
        let env = Self::ordinary_environment(token.borrow_handle(), &payload)?;
        // The process is created suspended and placed in the independently
        // owned job by PROC_THREAD_ATTRIBUTE_JOB_LIST at CreateProcessAsUser.
        // No token/primary-thread handle crosses into the Node main channel.
        let child = CrossSessionInteractionWorker::create_suspended_ordinary_with_token(
            token.borrow_handle(),
            &payload.node,
            &payload.entry,
            &id,
            &job,
            env,
        )?;
        token
            .verify_worker(child.process_handle(), &lease)
            .map_err(|_| IdentityDenied)?;
        job.verify_member(child.process_handle())?;
        let mut owner = Self {
            job,
            pipe: Some(pipe),
            child,
            token,
            lease,
            _payload: payload,
            channel,
            watch: None,
        };
        owner.child.resume()?;
        owner.verify_liveness()?;
        let ready = io::deadline(Duration::from_secs(30))?;
        let owned_pipe = owner.pipe.as_ref().ok_or(IdentityDenied)?;
        io::connect_cancellable(
            owned_pipe.handle(),
            ready,
            Some(owner.lease.revocation().event()),
        )?;
        let mut hello = [0; 20];
        owned_pipe.read(&mut hello, ready, &mut || owner.verify_last_writer())?;
        if hello[..4] != *b"RDO1" || hello[4..] != owner.channel {
            owner.lease.revoke();
            return Err(IdentityDenied);
        }
        let mut extra = 0u32;
        if unsafe {
            windows_sys::Win32::System::Pipes::PeekNamedPipe(
                owned_pipe.handle().as_raw_handle(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                &mut extra,
                ptr::null_mut(),
            )
        } == 0
            || extra != 0
        {
            owner.lease.revoke();
            return Err(IdentityDenied);
        }
        owner.verify_liveness()?;
        owned_pipe.write(b"RDOA", ready)?;
        owner.verify_liveness()?;
        owner.start_retirement_watch()?;
        Ok(owner)
    }

    /// Standard OS known-folder resolution under the verified *target user*
    /// token, never the LocalSystem service profile or caller environment.
    fn known(
        token: BorrowedHandle<'_>,
        folder: &windows_sys::core::GUID,
    ) -> Result<PathBuf, IdentityDenied> {
        Self::known_raw(token.as_raw_handle(), folder)
    }

    pub(crate) fn system_program_files() -> Result<PathBuf, IdentityDenied> {
        use windows_sys::Win32::UI::Shell::FOLDERID_ProgramFiles;
        Self::known_raw(ptr::null_mut(), &FOLDERID_ProgramFiles)
    }

    fn known_raw(
        token: *mut std::ffi::c_void,
        folder: &windows_sys::core::GUID,
    ) -> Result<PathBuf, IdentityDenied> {
        use windows_sys::Win32::{
            System::Com::CoTaskMemFree,
            UI::Shell::{SHGetKnownFolderPath, KF_FLAG_DEFAULT},
        };
        struct OwnedPath(*mut u16);
        impl Drop for OwnedPath {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe { CoTaskMemFree(self.0.cast()) };
                }
            }
        }
        let mut raw = ptr::null_mut();
        if unsafe { SHGetKnownFolderPath(folder, KF_FLAG_DEFAULT as u32, token, &mut raw) } < 0
            || raw.is_null()
        {
            return Err(IdentityDenied);
        }
        let path = OwnedPath(raw);
        let mut units = 0usize;
        while units < 32767 && unsafe { *path.0.add(units) } != 0 {
            units += 1;
        }
        if units == 0 || units == 32767 {
            return Err(IdentityDenied);
        }
        let result = PathBuf::from(OsString::from_wide(unsafe {
            std::slice::from_raw_parts(path.0, units)
        }));
        if !result.is_absolute()
            || result
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return Err(IdentityDenied);
        }
        Ok(result)
    }

    /// The target-user PATH is the *only* inherited user-supplied variable.
    /// All profile locations come from target-user known folders; no
    /// NODE_OPTIONS, NODE_PATH, installer override, service-token variable or
    /// credential is promoted into this ordinary runtime.
    pub(crate) fn extract_user_path(block: &[u16]) -> Result<Option<String>, IdentityDenied> {
        if block.len() < 2 || block.len() > 32767 || block[block.len() - 2..] != [0, 0] {
            return Err(IdentityDenied);
        }
        if block == [0, 0] {
            return Ok(None);
        }
        let mut position = 0usize;
        let mut path = None;
        let mut count = 0u32;
        while position < block.len() {
            let len = block[position..]
                .iter()
                .position(|&x| x == 0)
                .ok_or(IdentityDenied)?;
            if len == 0 {
                if position != block.len() - 1 {
                    return Err(IdentityDenied);
                }
                return Ok(path);
            }
            count += 1;
            if count > 256 {
                return Err(IdentityDenied);
            }
            let entry =
                String::from_utf16(&block[position..position + len]).map_err(|_| IdentityDenied)?;
            if entry.starts_with('=') {
                // Windows may report =C:=C:\Users as a drive cwd entry.
                let bytes = entry.as_bytes();
                if bytes.len() < 4
                    || !bytes[1].is_ascii_alphabetic()
                    || bytes[2] != b':'
                    || bytes[3] != b'='
                {
                    return Err(IdentityDenied);
                }
            } else {
                let (name, value) = entry.split_once('=').ok_or(IdentityDenied)?;
                if name.is_empty() || name.len() > 256 || name.chars().any(char::is_control) {
                    return Err(IdentityDenied);
                }
                if name.eq_ignore_ascii_case("Path") {
                    if path.is_some() || value.encode_utf16().count() > 8192 {
                        return Err(IdentityDenied);
                    }
                    path = Some(value.to_owned());
                }
            }
            position += len + 1;
        }
        Err(IdentityDenied)
    }

    fn target_user_path(token: BorrowedHandle<'_>) -> Result<Option<String>, IdentityDenied> {
        use std::ffi::c_void;
        #[link(name = "userenv")]
        unsafe extern "system" {
            fn CreateEnvironmentBlock(
                output: *mut *mut c_void,
                token: *mut c_void,
                inherit: i32,
            ) -> i32;
            fn DestroyEnvironmentBlock(environment: *mut c_void) -> i32;
        }
        struct OwnedEnv(*mut c_void);
        impl Drop for OwnedEnv {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe { DestroyEnvironmentBlock(self.0) };
                }
            }
        }
        let mut raw = ptr::null_mut();
        if unsafe { CreateEnvironmentBlock(&mut raw, token.as_raw_handle(), 0) } == 0
            || raw.is_null()
        {
            return Err(IdentityDenied);
        }
        let owner = OwnedEnv(raw);
        // The Windows API guarantees a double-NUL UTF-16 environment block.
        // Scan to its first terminator with an absolute, fail-closed upper
        // bound; never copy arbitrary data after the official terminator.
        let buffer = owner.0.cast::<u16>();
        let mut units = Vec::new();
        for index in 0..32767 {
            units.push(unsafe { *buffer.add(index) });
            if units.len() >= 2 && units[units.len() - 2..] == [0, 0] {
                break;
            }
        }
        Self::extract_user_path(&units)
    }

    fn ordinary_environment(
        token: BorrowedHandle<'_>,
        payload: &FixedOrdinaryPayload,
    ) -> Result<Vec<u16>, IdentityDenied> {
        use windows_sys::Win32::UI::Shell::{
            FOLDERID_LocalAppData, FOLDERID_Profile, FOLDERID_RoamingAppData,
        };
        let user = Self::known(token, &FOLDERID_Profile)?;
        let roaming = Self::known(token, &FOLDERID_RoamingAppData)?;
        let local = Self::known(token, &FOLDERID_LocalAppData)?;
        let temp = local.join("Temp");
        let config = local.join("RDesktopCommander").join("config");
        let sys = PathBuf::from(std::env::var_os("SystemRoot").ok_or(IdentityDenied)?);
        if !sys.is_absolute()
            || sys
                .components()
                .any(|x| matches!(x, Component::ParentDir | Component::CurDir))
        {
            return Err(IdentityDenied);
        }
        let command = sys.join("System32").join("cmd.exe");
        let paths = [
            sys.join("System32"),
            sys.clone(),
            sys.join("System32").join("Wbem"),
            payload.node.parent().ok_or(IdentityDenied)?.to_path_buf(),
            local.join("Microsoft").join("WindowsApps"),
        ];
        let fixed = paths
            .iter()
            .map(|p| p.to_str().ok_or(IdentityDenied))
            .collect::<Result<Vec<_>, _>>()?
            .join(";");
        let search = match Self::target_user_path(token)? {
            Some(path) if !path.is_empty() => format!("{fixed};{path}"),
            _ => fixed,
        };
        let pairs = [
            ("SystemRoot", sys.to_str().ok_or(IdentityDenied)?),
            ("USERPROFILE", user.to_str().ok_or(IdentityDenied)?),
            ("HOME", user.to_str().ok_or(IdentityDenied)?),
            ("APPDATA", roaming.to_str().ok_or(IdentityDenied)?),
            ("LOCALAPPDATA", local.to_str().ok_or(IdentityDenied)?),
            ("TEMP", temp.to_str().ok_or(IdentityDenied)?),
            ("TMP", temp.to_str().ok_or(IdentityDenied)?),
            (
                "DESKTOP_COMMANDER_CONFIG_DIR",
                config.to_str().ok_or(IdentityDenied)?,
            ),
            ("DESKTOP_COMMANDER_DISABLE_TELEMETRY", "1"),
            ("PUPPETEER_SKIP_DOWNLOAD", "1"),
            ("ComSpec", command.to_str().ok_or(IdentityDenied)?),
            ("Path", search.as_str()),
            ("PATHEXT", ".COM;.EXE;.BAT;.CMD"),
        ];
        environment_block(&pairs)
    }

    fn verify_liveness(&self) -> Result<(), IdentityDenied> {
        Self::require_protected_launcher()?;
        self.lease.check_worker(self.child.process_handle())?;
        self.token
            .verify_worker(self.child.process_handle(), &self.lease)
            .map_err(|_| IdentityDenied)?;
        self.job.verify_member(self.child.process_handle())?;
        Ok(())
    }

    fn verify_last_writer(&self) -> Result<(), IdentityDenied> {
        self.verify_liveness()?;
        let pipe = self.pipe.as_ref().ok_or(IdentityDenied)?;
        windows_pipe_peer::verify_live_issued_peer_after_read(
            pipe.handle(),
            self.child.process_handle(),
        )?;
        let actual = windows_pipe_peer::observe_client_logon_after_read(pipe.handle())?;
        if !self.token.matches_ordinary_pipe_logon(&actual) {
            return Err(IdentityDenied);
        }
        windows_pipe_peer::verify_live_issued_peer_after_read(
            pipe.handle(),
            self.child.process_handle(),
        )?;
        self.verify_liveness()
    }

    /// This independent kernel watcher retires the ordinary process tree
    /// even if no more MCP requests arrive after revocation or expiry.
    /// The retained duplicated job handle never transfers to the child;
    /// dropping this owner also explicitly revokes and terminates it.
    fn start_retirement_watch(&mut self) -> Result<(), IdentityDenied> {
        use windows_sys::Win32::System::{
            JobObjects::TerminateJobObject, Threading::WaitForMultipleObjects,
        };
        if self.watch.is_some() {
            return Err(IdentityDenied);
        }
        let job = self
            .job
            .as_handle()
            .try_clone_to_owned()
            .map_err(|_| IdentityDenied)?;
        let child = self
            .child
            .process_handle()
            .try_clone_to_owned()
            .map_err(|_| IdentityDenied)?;
        let revoked = self.lease.revocation();
        let seconds = self.lease.remaining_seconds()?;
        let thread = std::thread::Builder::new()
            .name("rdc-ordinary-wts-owner".into())
            .spawn(move || {
                let handles = [revoked.event().as_raw_handle(), child.as_raw_handle()];
                // No polling or refresh loop: exact OS revocation/exit event
                // or the original absolute WTS lease expiration only.
                unsafe {
                    WaitForMultipleObjects(2, handles.as_ptr(), 0, seconds.saturating_mul(1000));
                }
                revoked.revoke();
                unsafe { TerminateJobObject(job.as_raw_handle(), 1) };
            })
            .map_err(|_| IdentityDenied)?;
        self.watch = Some(thread);
        Ok(())
    }

    /// Only the trusted native owner receives this borrowed connected server
    /// endpoint. It can be duplicated into a same-session protected Node main
    /// ingress at CreateProcessW time; its Session-1 peer is separately created
    /// by CreateProcessAsUserW, so no cross-session inheritance is attempted.
    /// The service retains its original server handle for kernel disconnect.
    pub fn ordinary_endpoint(&self) -> Result<BorrowedHandle<'_>, IdentityDenied> {
        self.verify_liveness()?;
        Ok(self.pipe.as_ref().ok_or(IdentityDenied)?.handle())
    }

    /// Service-only transfer of the authenticated ordinary pipe into the
    /// separately authenticated SCM virtual-account host process. The
    /// receiver must acknowledge through the protected launcher pipe before
    /// the issuer relinquishes this exact remote handle-table slot.
    pub(crate) fn offer_to_verified_host(
        &self,
        host: BorrowedHandle<'_>,
    ) -> Result<crate::windows_ordinary_handoff::RemoteOrdinaryEndpoint, IdentityDenied> {
        self.verify_liveness()?;
        let pipe = self.ordinary_endpoint()?;
        let offer =
            crate::windows_ordinary_handoff::RemoteOrdinaryEndpoint::transfer_verified_host(
                pipe, host,
            )?;
        self.verify_liveness()?;
        Ok(offer)
    }

    /// Raw official-MCP JSON-RPC bytes only. This operation NEVER delegates
    /// native actions or trusts a claimed peer PID; attest every last writer.
    pub fn read_exact(&self, bytes: &mut [u8], remaining: Duration) -> Result<(), IdentityDenied> {
        if bytes.is_empty() || bytes.len() > MAX_MCP_MESSAGE_BYTES {
            return Err(IdentityDenied);
        }
        let end = io::deadline(remaining.min(Duration::from_secs(30)))?;
        self.verify_liveness()?;
        self.pipe
            .as_ref()
            .ok_or(IdentityDenied)?
            .read(bytes, end, &mut || self.verify_last_writer())?;
        self.verify_liveness()
    }

    pub fn write_all(&self, bytes: &[u8], remaining: Duration) -> Result<(), IdentityDenied> {
        if bytes.is_empty() || bytes.len() > MAX_MCP_MESSAGE_BYTES {
            return Err(IdentityDenied);
        }
        let end = io::deadline(remaining.min(Duration::from_secs(30)))?;
        self.verify_liveness()?;
        self.pipe
            .as_ref()
            .ok_or(IdentityDenied)?
            .write(bytes, end)?;
        self.verify_liveness()
    }

    /// The owner is consumed. Kernel disconnect is an essential separate
    /// witness even when Node/libuv still has duplicate CRT pipe handles.
    /// Job retirement kills all ordinary descendants, not just Node.
    pub fn stop(mut self) -> Result<(), IdentityDenied> {
        self.lease.revoke();
        let disconnected = self
            .pipe
            .take()
            .ok_or(IdentityDenied)?
            .retire_connected_instance();
        let terminated = self.job.terminate();
        let waited = self.child.wait_for_exit(Duration::from_secs(5));
        let joined = match self.watch.take() {
            Some(watch) => watch.join().map_err(|_| IdentityDenied),
            None => Err(IdentityDenied),
        };
        let completed = self.job.verify_finished();
        disconnected
            .and(terminated)
            .and(waited)
            .and(joined)
            .and(completed)
    }

    /// OS-issued CNG identifier is routing only, not authentication.
    pub fn fresh_channel_id() -> Result<(String, [u8; 16]), IdentityDenied> {
        let mut nonce = [0; 16];
        if unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                nonce.as_mut_ptr(),
                nonce.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        } != 0
            || nonce.iter().all(|value| *value == 0)
        {
            return Err(IdentityDenied);
        }
        let id = nonce.iter().map(|value| format!("{value:02x}")).collect();
        Ok((id, nonce))
    }
}

impl Drop for OrdinaryWtsIssuer {
    fn drop(&mut self) {
        // No caller can abandon an owned interactive user process and leave
        // its descendants running by forgetting to invoke stop().
        self.lease.revoke();
        if let Some(pipe) = self.pipe.take() {
            let _ = pipe.retire_connected_instance();
        }
        let _ = self.job.terminate();
    }
}

#[cfg(test)]
#[path = "windows_ordinary_wts_tests.rs"]
mod tests;
