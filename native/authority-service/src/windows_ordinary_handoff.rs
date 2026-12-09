//! RAII ownership of one already-authenticated ordinary MCP server HANDLE
//! duplicated into a distinct, independently attested Windows SCM host.
//!
//! This is a raw kernel transport helper, NOT a source of consent, trust in
//! a caller-provided PID, or an MCP tool. The protected launcher must verify
//! both the WTS child and the target host's *real* SCM service identity before
//! calling this API. The numeric HANDLE must travel ONLY on their privately
//! authenticated local control channel. It cannot grant any native action.
use crate::IdentityDenied;
use std::{
    os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    ptr,
};
use windows_sys::Win32::{
    Foundation::{
        DuplicateHandle, GetHandleInformation, DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS,
        HANDLE, HANDLE_FLAG_INHERIT, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Storage::FileSystem::{
        GetFileType, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_TYPE_PIPE, FILE_WRITE_DATA,
        SYNCHRONIZE,
    },
    System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, GetProcessId, WaitForSingleObject,
        PROCESS_DUP_HANDLE, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    },
};

/// A *private already-authenticated* launcher-to-host capability receipt.
/// The encoded HANDLE is meaningful only in the destination process's
/// private Windows handle table; this is NEVER permission by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HostRelease {
    ComputerOnly,
    Main(usize),
}
impl HostRelease {
    pub(crate) fn encode(self) -> Result<Vec<u8>, IdentityDenied> {
        match self {
            Self::ComputerOnly => Ok(b"AC".to_vec()),
            Self::Main(value) => {
                if value == 0 || value == usize::MAX {
                    return Err(IdentityDenied);
                }
                let mut frame = Vec::with_capacity(10);
                frame.extend_from_slice(b"AM");
                frame.extend_from_slice(
                    &u64::try_from(value)
                        .map_err(|_| IdentityDenied)?
                        .to_le_bytes(),
                );
                Ok(frame)
            }
        }
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, IdentityDenied> {
        match bytes {
            b"AC" => Ok(Self::ComputerOnly),
            [b'A', b'M', rest @ ..] if rest.len() == 8 => {
                let value = u64::from_le_bytes(rest.try_into().map_err(|_| IdentityDenied)?);
                let value = usize::try_from(value).map_err(|_| IdentityDenied)?;
                if value == 0 || value == usize::MAX {
                    return Err(IdentityDenied);
                }
                Ok(Self::Main(value))
            }
            _ => Err(IdentityDenied),
        }
    }
}

pub(crate) struct RemoteOrdinaryEndpoint {
    // Pin the exact process's kernel object across the entire handoff.
    // Never reopen by a client-supplied or post-hoc PID.
    target: OwnedHandle,
    // A HANDLE table entry in the *target* SCM service process, NOT a
    // directly usable local HANDLE. Must be removed on failure or ACK.
    remote: Option<HANDLE>,
}
impl RemoteOrdinaryEndpoint {
    /// Only the independently attested SCM virtual-account host may receive
    /// the ordinary OS-owned channel. The low-level transfer primitive is
    /// intentionally NOT authority; this boundary verifies the actual
    /// retained process token before and after the Windows duplication.
    pub(crate) fn transfer_verified_host(
        pipe: BorrowedHandle<'_>,
        process: BorrowedHandle<'_>,
    ) -> Result<Self, IdentityDenied> {
        crate::windows_token::verify_interaction_host_process_identity(process)
            .map_err(|_| IdentityDenied)?;
        let ticket = Self::transfer(pipe, process)?;
        crate::windows_token::verify_interaction_host_process_identity(process)
            .map_err(|_| IdentityDenied)?;
        if unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } != WAIT_TIMEOUT {
            return Err(IdentityDenied);
        }
        Ok(ticket)
    }

    pub(crate) fn transfer(
        pipe: BorrowedHandle<'_>,
        process: BorrowedHandle<'_>,
    ) -> Result<Self, IdentityDenied> {
        let origin = pipe.as_raw_handle();
        let process = process.as_raw_handle();
        let current = unsafe { GetCurrentProcess() };
        let mut flags = 0u32;
        if origin.is_null()
            || origin == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE
            || process.is_null()
            || process == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE
            || unsafe { GetFileType(origin) } != FILE_TYPE_PIPE
            || unsafe { GetHandleInformation(origin, &mut flags) } == 0
            || flags & HANDLE_FLAG_INHERIT != 0
        {
            return Err(IdentityDenied);
        }
        let mut owned_target = ptr::null_mut();
        // Require the source handle to already possess DUP_HANDLE rights;
        // a mere PROCESS_QUERY right cannot transfer any handles.
        if unsafe {
            DuplicateHandle(
                current,
                process,
                current,
                &mut owned_target,
                PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                0,
            )
        } == 0
            || owned_target.is_null()
        {
            return Err(IdentityDenied);
        }
        let target = unsafe { OwnedHandle::from_raw_handle(owned_target) };
        let pid = unsafe { GetProcessId(target.as_raw_handle()) };
        if pid == 0
            || pid == unsafe { GetCurrentProcessId() }
            || unsafe { WaitForSingleObject(target.as_raw_handle(), 0) } != WAIT_TIMEOUT
        {
            return Err(IdentityDenied);
        }
        let mut remote = ptr::null_mut();
        // Reduce the target's rights to ordinary bidirectional stream I/O,
        // never WRITE_DAC/WRITE_OWNER or FILE_CREATE_PIPE_INSTANCE. The
        // issuer retains the original full server handle for kernel revoke.
        if unsafe {
            DuplicateHandle(
                current,
                origin,
                target.as_raw_handle(),
                &mut remote,
                FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                0,
                0,
            )
        } == 0
            || remote.is_null()
        {
            return Err(IdentityDenied);
        }
        let mut ticket = Self {
            target,
            remote: Some(remote),
        };
        if unsafe { WaitForSingleObject(ticket.target.as_raw_handle(), 0) } != WAIT_TIMEOUT {
            let _ = ticket.retire();
            return Err(IdentityDenied);
        }
        Ok(ticket)
    }

    /// This is an opaque process-relative HANDLE slot for an authenticated
    /// service channel, NEVER a transferable authorization token.
    pub(crate) fn remote_value(&self) -> usize {
        self.remote.map(|value| value as usize).unwrap_or(0)
    }

    /// Only after the authenticated SCM receiver has sent an exact receipt
    /// (and the issuer has rechecked that receiver's pinned OS identity)
    /// does the issuer relinquish the remote handle-table entry. At that
    /// point the receiver must already hold the slot as an OwnedHandle.
    ///
    /// The method itself is not an authority check: callers MUST verify
    /// the receipt through the protected pipe before calling it.
    pub(crate) fn release_after_verified_receipt(&mut self) -> Result<(), IdentityDenied> {
        if self.remote.is_none()
            || unsafe { WaitForSingleObject(self.target.as_raw_handle(), 0) } != WAIT_TIMEOUT
        {
            return Err(IdentityDenied);
        }
        self.remote.take();
        Ok(())
    }

    /// Consume the host SCM process's temporary copy after explicit host
    /// receipt. Its independently inherited Node child copy stays live
    /// until the source owner's kernel DisconnectNamedPipe retirement.
    pub(crate) fn retire(&mut self) -> Result<(), IdentityDenied> {
        let Some(remote) = self.remote.take() else {
            return Err(IdentityDenied);
        };
        let mut local = ptr::null_mut();
        let status = unsafe {
            DuplicateHandle(
                self.target.as_raw_handle(),
                remote,
                GetCurrentProcess(),
                &mut local,
                0,
                0,
                DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE,
            )
        };
        if status == 0 || local.is_null() {
            // Win32 closes the source even when DUPLICATE_CLOSE_SOURCE
            // reports an error. An exited target has itself closed all
            // handles; never retry a potentially reused numeric HANDLE.
            if unsafe { WaitForSingleObject(self.target.as_raw_handle(), 0) } == WAIT_OBJECT_0 {
                return Ok(());
            }
            return Err(IdentityDenied);
        }
        drop(unsafe { OwnedHandle::from_raw_handle(local) });
        Ok(())
    }
}
impl Drop for RemoteOrdinaryEndpoint {
    fn drop(&mut self) {
        if self.remote.is_some() {
            let _ = self.retire();
        }
    }
}

#[cfg(test)]
#[path = "windows_ordinary_handoff_tests.rs"]
mod tests;
