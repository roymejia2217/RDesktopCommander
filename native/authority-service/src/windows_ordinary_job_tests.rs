use super::*;
use std::{
    ffi::OsStr,
    mem::{size_of, zeroed},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    },
    ptr,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{GetLastError, ERROR_INSUFFICIENT_BUFFER, WAIT_OBJECT_0},
    System::{
        SystemServices::JOB_OBJECT_MSG_NEW_PROCESS,
        Threading::{
            CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess, GetProcessId,
            InitializeProcThreadAttributeList, OpenProcess, ResumeThread,
            UpdateProcThreadAttribute, WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED,
            EXTENDED_STARTUPINFO_PRESENT, PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_SYNCHRONIZE, PROC_THREAD_ATTRIBUTE_JOB_LIST, STARTUPINFOEXW,
        },
        IO::GetQueuedCompletionStatus,
    },
};

fn absolute_wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

// A real OS child is assigned at CreateProcessW time, not adopted after
// execution. The fixed system-image command is a disposable native fixture
// only; production ordinary users require a verified WTS primary token.
fn launch_descendant_fixture(job: &OrdinaryProcessJob) -> (OwnedHandle, OwnedHandle) {
    let system = std::env::var_os("SystemRoot").expect("OS SystemRoot");
    let exe = std::path::PathBuf::from(system)
        .join("System32")
        .join("cmd.exe");
    assert!(exe.is_file());
    let application = absolute_wide(exe.as_os_str());
    let mut command = absolute_wide(OsStr::new(&format!(
        "\"{}\" /d /c ping -n 30 127.0.0.1 >NUL",
        exe.display()
    )));
    let mut needed = 0usize;
    assert_eq!(
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut needed) },
        0
    );
    assert_eq!(unsafe { GetLastError() }, ERROR_INSUFFICIENT_BUFFER);
    assert!((1..=65536).contains(&needed));
    let mut storage = vec![0usize; needed.div_ceil(size_of::<usize>())];
    let list = storage.as_mut_ptr().cast();
    assert_ne!(
        unsafe { InitializeProcThreadAttributeList(list, 1, 0, &mut needed) },
        0
    );
    struct Attributes(*mut std::ffi::c_void);
    impl Drop for Attributes {
        fn drop(&mut self) {
            unsafe { DeleteProcThreadAttributeList(self.0) };
        }
    }
    let attributes = Attributes(list);
    let handles = [job.as_handle().as_raw_handle()];
    assert_ne!(
        unsafe {
            UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
                handles.as_ptr().cast(),
                size_of_val(&handles),
                ptr::null_mut(),
                ptr::null(),
            )
        },
        0
    );
    let mut startup: STARTUPINFOEXW = unsafe { zeroed() };
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.lpAttributeList = list;
    let mut info: PROCESS_INFORMATION = unsafe { zeroed() };
    assert_ne!(
        unsafe {
            CreateProcessW(
                application.as_ptr(),
                command.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                0,
                CREATE_SUSPENDED | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
                ptr::null(),
                ptr::null(),
                &startup.StartupInfo,
                &mut info,
            )
        },
        0
    );
    let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess) };
    let thread = unsafe { OwnedHandle::from_raw_handle(info.hThread) };
    drop(attributes);
    assert_eq!(job.verify_member(process.as_handle()), Ok(()));
    assert_ne!(unsafe { ResumeThread(thread.as_raw_handle()) }, u32::MAX);
    (process, thread)
}

fn descendant_process(job: &OrdinaryProcessJob, root: u32) -> OwnedHandle {
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "real descendant creation timed out");
        let mut message = 0u32;
        let mut key = 0usize;
        let mut value = ptr::null_mut();
        let timeout = u32::try_from(remaining.as_millis().max(1)).unwrap();
        let ok = unsafe {
            GetQueuedCompletionStatus(
                job.completion_port().as_raw_handle(),
                &mut message,
                &mut key,
                &mut value,
                timeout,
            )
        };
        assert_ne!(ok, 0, "kernel job completion not delivered: {:?}", unsafe {
            GetLastError()
        });
        assert_eq!(key, job.as_handle().as_raw_handle() as usize);
        if message != JOB_OBJECT_MSG_NEW_PROCESS {
            continue;
        }
        let pid = value as usize as u32;
        if pid == root {
            continue;
        }
        let process = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            )
        };
        if process.is_null() {
            continue;
        }
        let owned = unsafe { OwnedHandle::from_raw_handle(process) };
        if job.verify_member(owned.as_handle()).is_ok() {
            return owned;
        }
    }
}

#[test]
fn ordinary_job_rejects_unsafe_limits_and_unrelated_processes() {
    for bad in [0, 1, 129, u32::MAX] {
        assert!(
            OrdinaryProcessJob::new_bounded(bad).is_err(),
            "bad limit {bad}"
        );
    }
    let job = OrdinaryProcessJob::new_bounded(8).unwrap();
    job.verify_empty().unwrap();
    let current = unsafe { BorrowedHandle::borrow_raw(GetCurrentProcess()) };
    assert!(
        job.verify_member(current).is_err(),
        "ambient issuer is not ordinary member"
    );
    assert_eq!(job.accounting().unwrap(), (0, 0));
}

#[test]
fn ordinary_job_admits_real_descendants_and_retires_complete_tree() {
    let job = OrdinaryProcessJob::new_bounded(8).unwrap();
    let (root, thread) = launch_descendant_fixture(&job);
    let root_pid = unsafe { GetProcessId(root.as_raw_handle()) };
    assert_ne!(root_pid, 0);
    let child = descendant_process(&job, root_pid);
    assert_ne!(unsafe { GetProcessId(child.as_raw_handle()) }, root_pid);
    job.verify_member(child.as_handle()).unwrap();
    let (total, active) = job.accounting().unwrap();
    assert!(total >= 2 && active >= 2 && total <= 8);
    job.terminate().unwrap();
    assert_eq!(
        unsafe { WaitForSingleObject(root.as_raw_handle(), 5000) },
        WAIT_OBJECT_0
    );
    assert_eq!(
        unsafe { WaitForSingleObject(child.as_raw_handle(), 5000) },
        WAIT_OBJECT_0
    );
    drop(thread);
    drop(root);
    drop(child);
    job.verify_finished().unwrap();
    assert_eq!(job.accounting().unwrap().1, 0);
    println!("T011_WINDOWS_ORDINARY_JOB_DESCENDANTS_PASS_NONRELEASE");
}

#[test]
fn ordinary_job_close_kills_real_descendants_without_parent_adoption() {
    let job = OrdinaryProcessJob::new_bounded(8).unwrap();
    let (root, thread) = launch_descendant_fixture(&job);
    let root_pid = unsafe { GetProcessId(root.as_raw_handle()) };
    let child = descendant_process(&job, root_pid);
    drop(job);
    assert_eq!(
        unsafe { WaitForSingleObject(root.as_raw_handle(), 5000) },
        WAIT_OBJECT_0
    );
    assert_eq!(
        unsafe { WaitForSingleObject(child.as_raw_handle(), 5000) },
        WAIT_OBJECT_0
    );
    drop(thread);
}
