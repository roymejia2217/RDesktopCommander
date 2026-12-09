//! Independent job custody for the ordinary user-session MCP process tree.
//! Unlike the protected SDK/semantic worker's exact-one-process SdkJob,
//! ordinary tools may spawn bounded descendants that must all die with this
//! OS-owned job. This module neither selects a token, creates a process,
//! reads credentials, creates a pipe, installs a service nor admits a grant.
//!
//! A separate independently authenticated native issuer MUST provide the
//! exact primary token, verified executable, creation-time JOB_LIST binding,
//! and retained root handle. Callers must never assign an already-running
//! arbitrary process to the job or treat a matching PID as authority.
use crate::IdentityDenied;
use std::{
    mem::size_of,
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    ptr,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        GetHandleInformation, GetLastError, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, WAIT_TIMEOUT,
    },
    System::{
        JobObjects::{
            CreateJobObjectW, IsProcessInJob, JobObjectAssociateCompletionPortInformation,
            JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation,
            QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
            JOBOBJECT_ASSOCIATE_COMPLETION_PORT, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        },
        SystemServices::JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO,
        Threading::{GetProcessMitigationPolicy, ProcessChildProcessPolicy},
        IO::{CreateIoCompletionPort, GetQueuedCompletionStatus},
    },
};

const LIMITS: u32 = JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
const MIN_ACTIVE: u32 = 2;
const MAX_ACTIVE: u32 = 128;
const TERMINAL_BOUND: Duration = Duration::from_secs(5);

/// One unnamed OS job and its private completion port. Drop order is
/// deliberate: close the last job handle before the completion port so
/// KILL_ON_JOB_CLOSE always retires the live process tree.
pub(crate) struct OrdinaryProcessJob {
    job: OwnedHandle,
    port: OwnedHandle,
    cap: u32,
}
impl OrdinaryProcessJob {
    pub(crate) fn new_bounded(active_limit: u32) -> Result<Self, IdentityDenied> {
        if !(MIN_ACTIVE..=MAX_ACTIVE).contains(&active_limit) {
            return Err(IdentityDenied);
        }
        let raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if raw.is_null() {
            return Err(IdentityDenied);
        }
        let job_handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        let port = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, ptr::null_mut(), 0, 1) };
        if port.is_null() {
            return Err(IdentityDenied);
        }
        let owner = Self {
            job: job_handle,
            port: unsafe { OwnedHandle::from_raw_handle(port) },
            cap: active_limit,
        };
        for handle in [raw, port] {
            let mut flags = 0;
            if unsafe { GetHandleInformation(handle, &mut flags) } == 0
                || flags & HANDLE_FLAG_INHERIT != 0
            {
                return Err(IdentityDenied);
            }
        }
        let port_binding = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
            CompletionKey: raw,
            CompletionPort: port,
        };
        if unsafe {
            SetInformationJobObject(
                raw,
                JobObjectAssociateCompletionPortInformation,
                (&port_binding as *const JOBOBJECT_ASSOCIATE_COMPLETION_PORT).cast(),
                size_of::<JOBOBJECT_ASSOCIATE_COMPLETION_PORT>() as u32,
            )
        } == 0
        {
            return Err(IdentityDenied);
        }
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = LIMITS;
        limits.BasicLimitInformation.ActiveProcessLimit = active_limit;
        if unsafe {
            SetInformationJobObject(
                raw,
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        } == 0
        {
            return Err(IdentityDenied);
        }
        owner.verify_limits()?;
        owner.verify_empty()?;
        Ok(owner)
    }

    /// Only for a trusted issuer's STARTUPINFOEXW/JOB_LIST creation path.
    /// It is not a handle that may be placed on a public MCP channel.
    pub(crate) fn as_handle(&self) -> BorrowedHandle<'_> {
        self.job.as_handle()
    }

    #[cfg(test)]
    fn completion_port(&self) -> BorrowedHandle<'_> {
        self.port.as_handle()
    }

    fn verify_limits(&self) -> Result<(), IdentityDenied> {
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        let mut used = 0;
        if unsafe {
            QueryInformationJobObject(
                self.job.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&mut limits as *mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                &mut used,
            )
        } == 0
            || used != size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32
            || limits.BasicLimitInformation.LimitFlags != LIMITS
            || limits.BasicLimitInformation.ActiveProcessLimit != self.cap
        {
            return Err(IdentityDenied);
        }
        Ok(())
    }

    pub(crate) fn accounting(&self) -> Result<(u32, u32), IdentityDenied> {
        let mut counts = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        let mut used = 0;
        if unsafe {
            QueryInformationJobObject(
                self.job.as_raw_handle(),
                JobObjectBasicAccountingInformation,
                (&mut counts as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                &mut used,
            )
        } == 0
            || used != size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32
            || counts.ActiveProcesses > self.cap
        {
            return Err(IdentityDenied);
        }
        Ok((counts.TotalProcesses, counts.ActiveProcesses))
    }

    pub(crate) fn verify_empty(&self) -> Result<(), IdentityDenied> {
        self.verify_limits()?;
        if self.accounting()? != (0, 0) {
            return Err(IdentityDenied);
        }
        Ok(())
    }

    /// Check a real retained kernel process handle, not a PID/string.
    /// The ordinary process and descendants MUST remain able to spawn
    /// children; the protected SdkJob independently requires the opposite.
    pub(crate) fn verify_member(&self, process: BorrowedHandle<'_>) -> Result<(), IdentityDenied> {
        self.verify_limits()?;
        let mut member = 0;
        if unsafe {
            IsProcessInJob(
                process.as_raw_handle(),
                self.job.as_raw_handle(),
                &mut member,
            )
        } == 0
            || member == 0
        {
            return Err(IdentityDenied);
        }
        let mut policy = 0u32;
        if unsafe {
            GetProcessMitigationPolicy(
                process.as_raw_handle(),
                ProcessChildProcessPolicy,
                (&mut policy as *mut u32).cast(),
                size_of::<u32>(),
            )
        } == 0
            || policy & 1 != 0
        {
            return Err(IdentityDenied);
        }
        Ok(())
    }

    pub(crate) fn terminate(&self) -> Result<(), IdentityDenied> {
        if unsafe { TerminateJobObject(self.job.as_raw_handle(), 1) } == 0 {
            return Err(IdentityDenied);
        }
        Ok(())
    }

    /// Call only after the original root's process-exit witness is signaled
    /// and its retained creation handles have been released. Notification
    /// delivery is a wake-up signal, never the sole terminal evidence.
    pub(crate) fn verify_finished(&self) -> Result<(), IdentityDenied> {
        self.verify_limits()?;
        let (total, active) = self.accounting()?;
        if total == 0 {
            return Err(IdentityDenied);
        }
        if active == 0 {
            return Ok(());
        }
        let start = Instant::now();
        loop {
            let Some(remaining) = TERMINAL_BOUND.checked_sub(start.elapsed()) else {
                break;
            };
            if remaining.is_zero() {
                break;
            }
            let millis = u32::try_from(remaining.as_nanos().div_ceil(1_000_000))
                .map_err(|_| IdentityDenied)?;
            let mut message = 0;
            let mut key = 0;
            let mut payload = ptr::null_mut();
            if unsafe {
                GetQueuedCompletionStatus(
                    self.port.as_raw_handle(),
                    &mut message,
                    &mut key,
                    &mut payload,
                    millis,
                )
            } == 0
            {
                if unsafe { GetLastError() } != WAIT_TIMEOUT {
                    return Err(IdentityDenied);
                }
                break;
            }
            if key != self.job.as_raw_handle() as usize {
                return Err(IdentityDenied);
            }
            if message == JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO {
                if !payload.is_null() {
                    return Err(IdentityDenied);
                }
                break;
            }
        }
        self.verify_limits()?;
        let (after_total, after_active) = self.accounting()?;
        if after_total < total || after_active != 0 {
            return Err(IdentityDenied);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "windows_ordinary_job_tests.rs"]
mod tests;
