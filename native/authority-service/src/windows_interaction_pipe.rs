//! Startup exchange on a service-owned, first-instance local pipe.
//! Neither a channel identifier nor a matching account grants authority.
//! No action forwarding or SCM activation is implemented here.
use crate::windows_bounded_pipe_io as bounded_io;
use crate::{
    token_policy::bounded_sid_bytes, windows_interaction_session::SessionRevocation, IdentityDenied,
};
use std::{
    os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
    ptr,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        GetLastError, LocalFree, ERROR_BAD_PIPE, ERROR_BROKEN_PIPE, ERROR_PIPE_NOT_CONNECTED,
        INVALID_HANDLE_VALUE,
    },
    Security::{
        Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
    },
    System::Pipes::{
        CreateNamedPipeW, DisconnectNamedPipe, PeekNamedPipe, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    },
};

pub(super) fn channel_name(id: &str) -> Result<String, IdentityDenied> {
    if id.len() != 32
        || id.bytes().all(|b| b == b'0')
        || !id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(IdentityDenied);
    }
    Ok(format!(r"\\.\pipe\RDesktopCommander.Interaction.v1.{id}"))
}
pub(super) fn grant_bytes(
    pid: u32,
    hwnd: u64,
    created: i64,
    seconds: u32,
) -> Result<[u8; 28], IdentityDenied> {
    if pid == 0 || pid > i32::MAX as u32 || hwnd == 0 || created <= 0 {
        return Err(IdentityDenied);
    }
    // Both signed-by-issuer wire variants share an exact 28-byte framing
    // and one finite TTL. Never infer desktop authority from zeroed fields:
    // only the explicit RDI2 encoder can return that distinct version.
    let mut bytes = desktop_grant_bytes(seconds)?;
    bytes[..4].copy_from_slice(b"RDI1");
    bytes[4..8].copy_from_slice(&pid.to_be_bytes());
    bytes[8..16].copy_from_slice(&hwnd.to_be_bytes());
    bytes[16..24].copy_from_slice(&created.to_be_bytes());
    Ok(bytes)
}

/// A desktop-wide grant is a distinct native-issued contract. The selected
/// process, window and creation-time fields MUST all be zero; neither the
/// managed MCP tool nor the ordinary pipe may reinterpret RDI1 as RDI2.
pub(super) fn desktop_grant_bytes(seconds: u32) -> Result<[u8; 28], IdentityDenied> {
    if !(1..=3600).contains(&seconds) {
        return Err(IdentityDenied);
    }
    let mut bytes = [0u8; 28];
    bytes[..4].copy_from_slice(b"RDI2");
    bytes[24..].copy_from_slice(&seconds.to_be_bytes());
    Ok(bytes)
}

pub(super) fn sid_string(bytes: &[u8]) -> Result<String, IdentityDenied> {
    if bounded_sid_bytes(bytes) != Some(bytes.len()) || bytes[1] == 0 {
        return Err(IdentityDenied);
    }
    let mut authority = [0u8; 8];
    authority[2..].copy_from_slice(&bytes[2..8]);
    let mut text = format!("S-1-{}", u64::from_be_bytes(authority));
    for chunk in bytes[8..].chunks_exact(4) {
        text.push_str(&format!(
            "-{}",
            u32::from_le_bytes(chunk.try_into().map_err(|_| IdentityDenied)?)
        ));
    }
    if text == "S-1-5-18" || text == "S-1-5-32-544" {
        return Err(IdentityDenied);
    }
    Ok(text)
}

pub(super) struct InteractionPipe {
    handle: OwnedHandle,
    started: std::cell::Cell<bool>,
    ready: std::cell::Cell<bool>,
    revocation: Option<SessionRevocation>,
}
impl InteractionPipe {
    pub(super) fn create(id: &str, worker_sid: &[u8]) -> Result<Self, IdentityDenied> {
        Self::create_named(&channel_name(id)?, worker_sid)
    }

    /// A separate local-only, single-instance ordinary-user MCP pipe.
    /// Node's libuv connects with FILE_GENERIC_READ/WRITE, which includes
    /// FILE_CREATE_PIPE_INSTANCE. Only the OS-protected first-instance and
    /// exact one-instance cap prevent impersonation through a second server.
    /// Never substitute this broader ACL for the native action/consent pipe.
    pub(super) fn ordinary_channel_name(id: &str) -> Result<String, IdentityDenied> {
        if id.len() != 32
            || id.bytes().all(|b| b == b'0')
            || !id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(IdentityDenied);
        }
        Ok(format!(r"\\.\pipe\RDesktopCommander.OrdinaryMcp.v1.{id}"))
    }

    pub(super) fn ordinary_peer_sddl(user_sid: &[u8]) -> Result<String, IdentityDenied> {
        let sid = sid_string(user_sid)?;
        Ok(format!("O:SYD:P(A;;GA;;;SY)(A;;0x0012019f;;;{sid})"))
    }

    pub(super) fn create_ordinary(id: &str, user_sid: &[u8]) -> Result<Self, IdentityDenied> {
        let name = Self::ordinary_channel_name(id)?;
        let sddl = Self::ordinary_peer_sddl(user_sid)?;
        Self::create_with_sddl(&name, &sddl)
    }

    pub(super) fn create_operator(operator_sid: &[u8]) -> Result<Self, IdentityDenied> {
        Self::create_named(r"\\.\pipe\RDesktopCommander.Operator.v1", operator_sid)
    }

    pub(super) fn create_operator_proposal(operator_sid: &[u8]) -> Result<Self, IdentityDenied> {
        Self::create_named(
            r"\\.\pipe\RDesktopCommander.OperatorProposal.v1",
            operator_sid,
        )
    }

    pub(super) fn create_host(host_sid: &[u8]) -> Result<Self, IdentityDenied> {
        Self::create_named(r"\\.\pipe\RDesktopCommander.InteractionHost.v1", host_sid)
    }

    fn create_named(name: &str, peer_sid: &[u8]) -> Result<Self, IdentityDenied> {
        let sid = sid_string(peer_sid)?;
        // Explicit duplex data + read attributes + synchronize, no
        // FILE_CREATE_PIPE_INSTANCE, WRITE_DAC or WRITE_OWNER.
        let sddl = format!("O:SYD:P(A;;GA;;;SY)(A;;0x00100083;;;{sid})");
        Self::create_with_sddl(name, &sddl)
    }

    fn create_with_sddl(name: &str, sddl: &str) -> Result<Self, IdentityDenied> {
        let wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut raw = ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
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
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        Self::create_raw(name, &attributes)
    }

    pub(super) fn create_raw(
        name: &str,
        attributes: *const SECURITY_ATTRIBUTES,
    ) -> Result<Self, IdentityDenied> {
        let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        let raw = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                8192,
                8192,
                0,
                attributes,
            )
        };
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            return Err(IdentityDenied);
        }
        Ok(Self {
            handle: unsafe { OwnedHandle::from_raw_handle(raw) },
            started: false.into(),
            ready: false.into(),
            revocation: None,
        })
    }

    pub(super) fn handle(&self) -> std::os::windows::io::BorrowedHandle<'_> {
        self.handle.as_handle()
    }

    pub(super) fn bind_revocation(&mut self, revocation: SessionRevocation) {
        debug_assert!(!self.started.get() && self.revocation.is_none());
        self.revocation = Some(revocation);
    }

    /// Retire this owned server instance, not merely its Rust handle.
    /// An inherited Windows stdio endpoint may have an additional CRT
    /// reference even after libuv closes its duplicate. DisconnectNamedPipe
    /// invalidates the entire connected instance regardless of those copies.
    /// Consume the owner so it cannot reconnect or authorize a new exchange.
    pub(super) fn retire_connected_instance(self) -> Result<(), IdentityDenied> {
        if let Some(revocation) = &self.revocation {
            revocation.revoke();
        }
        let handle = self.handle.as_raw_handle();
        if unsafe { DisconnectNamedPipe(handle) } == 0 {
            let error = unsafe { GetLastError() };
            if !matches!(error, ERROR_PIPE_NOT_CONNECTED | ERROR_BROKEN_PIPE) {
                #[cfg(test)]
                eprintln!("INTERACTION_PIPE_DISCONNECT_ERROR={error}");
                return Err(IdentityDenied);
            }
        }
        // Require an actual kernel observation, not a timeout or JS receipt.
        let peek = unsafe {
            PeekNamedPipe(
                handle,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        let error = if peek == 0 {
            unsafe { GetLastError() }
        } else {
            0
        };
        // A successfully disconnected server instance reports ERROR_BAD_PIPE
        // on real Windows, even when client copies have not been closed.
        if peek != 0
            || !matches!(
                error,
                ERROR_PIPE_NOT_CONNECTED | ERROR_BROKEN_PIPE | ERROR_BAD_PIPE
            )
        {
            #[cfg(test)]
            eprintln!("INTERACTION_PIPE_DISCONNECTED_PEEK={peek} ERROR={error}");
            return Err(IdentityDenied);
        }
        Ok(())
    }

    fn cancel(&self) -> Option<std::os::windows::io::BorrowedHandle<'_>> {
        self.revocation.as_ref().map(SessionRevocation::event)
    }

    pub(super) fn read(
        &self,
        bytes: &mut [u8],
        end: Instant,
        attest: &mut impl FnMut() -> Result<(), IdentityDenied>,
    ) -> Result<(), IdentityDenied> {
        match self.cancel() {
            Some(cancel) => bounded_io::read_checked_cancellable(
                self.handle(),
                bytes,
                end,
                Some(cancel),
                &mut |_| {},
                attest,
            ),
            None => bounded_io::read_checked(self.handle(), bytes, end, &mut |_| {}, attest),
        }
    }

    pub(super) fn write(&self, bytes: &[u8], end: Instant) -> Result<(), IdentityDenied> {
        use windows_sys::Win32::{Storage::FileSystem::WriteFile, System::IO::OVERLAPPED};
        if self
            .revocation
            .as_ref()
            .is_some_and(SessionRevocation::is_revoked)
        {
            return Err(IdentityDenied);
        }
        let event = bounded_io::event()?;
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = event.as_raw_handle();
        let millis = bounded_io::remaining(end)?;
        let started = unsafe {
            WriteFile(
                self.handle().as_raw_handle(),
                bytes.as_ptr().cast(),
                bytes.len() as u32,
                ptr::null_mut(),
                &mut ov,
            )
        };
        if bounded_io::finish_cancellable(
            self.handle(),
            &mut ov,
            started,
            millis,
            self.cancel(),
            |_| {},
        )? != bytes.len()
        {
            return Err(IdentityDenied);
        }
        Ok(())
    }

    /// One startup exchange under an absolute deadline; callers must drop
    /// the pipe and worker on failure. Auth is checked after actual reads.
    pub(super) fn exchange(
        &self,
        grant: &[u8; 28],
        mut attest: impl FnMut() -> Result<(), IdentityDenied>,
        mut live: impl FnMut() -> Result<(), IdentityDenied>,
    ) -> Result<(), IdentityDenied> {
        if self.started.replace(true) {
            return Err(IdentityDenied);
        }
        let end = bounded_io::deadline(Duration::from_secs(5))?;
        live()?;
        match self.cancel() {
            Some(cancel) => bounded_io::connect_cancellable(self.handle(), end, Some(cancel))?,
            None => bounded_io::connect(self.handle(), end)?,
        }
        let mut ready = [0u8; 1];
        self.read(&mut ready, end, &mut attest)?;
        if ready != *b"R" {
            return Err(IdentityDenied);
        }
        live()?;
        self.write(grant, end)?;
        let mut ack = [0u8; 1];
        self.read(&mut ack, end, &mut attest)?;
        if ack != *b"A" || Instant::now() >= end {
            return Err(IdentityDenied);
        }
        live()?;
        self.ready.set(true);
        Ok(())
    }

    pub(super) fn is_ready(&self) -> bool {
        self.ready.get()
    }

    /// One bounded exchange over the already admitted private worker.
    /// Any transport or attestation failure after entry retires the channel;
    /// callers must treat an action's outcome as unknown and never replay it.
    pub(super) fn roundtrip(
        &self,
        request: &[u8],
        mut attest: impl FnMut() -> Result<(), IdentityDenied>,
        mut live: impl FnMut() -> Result<(), IdentityDenied>,
    ) -> Result<Vec<u8>, IdentityDenied> {
        if !self.ready.replace(false) || !(1..=32 * 1024).contains(&request.len()) {
            return Err(IdentityDenied);
        }
        let end = bounded_io::deadline(Duration::from_secs(15))?;
        live()?;
        let mut frame = Vec::with_capacity(4 + request.len());
        frame.extend_from_slice(&(request.len() as u32).to_be_bytes());
        frame.extend_from_slice(request);
        for chunk in frame.chunks(16 * 1024) {
            live()?;
            self.write(chunk, end)?;
        }
        let mut header = [0; 4];
        self.read(&mut header, end, &mut attest)?;
        let length = u32::from_be_bytes(header) as usize;
        if !(1..=8 * 1024 * 1024).contains(&length) {
            return Err(IdentityDenied);
        }
        let mut bytes = vec![0; length];
        self.read(&mut bytes, end, &mut attest)?;
        live()?;
        if Instant::now() >= end {
            return Err(IdentityDenied);
        }
        let reply: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| IdentityDenied)?;
        match reply.get("status").and_then(serde_json::Value::as_str) {
            Some(
                "snapshot" | "applied" | "invalidRequest" | "staleSnapshot" | "denied"
                | "unsupported" | "cancelled",
            ) => self.ready.set(true),
            Some("outcomeUnknown") => {}
            _ => return Err(IdentityDenied),
        }
        Ok(bytes)
    }
}

#[cfg(test)]
#[path = "windows_interaction_pipe_tests.rs"]
mod tests;
