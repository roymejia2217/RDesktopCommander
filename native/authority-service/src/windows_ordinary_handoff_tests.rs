use crate::{
    windows_interaction_pipe::InteractionPipe, windows_ordinary_handoff::RemoteOrdinaryEndpoint,
};
use std::{
    fs::OpenOptions,
    os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
    path::PathBuf,
    process::{Child, Command, Stdio},
    ptr,
};
use windows_sys::Win32::{
    Foundation::{CompareObjectHandles, DuplicateHandle, DUPLICATE_SAME_ACCESS},
    System::Threading::{
        GetCurrentProcess, OpenProcess, PROCESS_DUP_HANDLE, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SYNCHRONIZE,
    },
};
struct OwnedChild(Child);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
// A closed HANDLE slot may immediately be reused by another thread in the
// receiving process. Only the kernel object's identity proves that the
// transferred pipe was retired; numeric invalidity is not a Win32 invariant.
fn assert_remote_pipe_retired(target: &OwnedHandle, remote: usize, original: &InteractionPipe) {
    use windows_sys::Win32::{Foundation::WAIT_TIMEOUT, System::Threading::WaitForSingleObject};
    assert_ne!(remote, 0, "test must retain the original remote slot");
    assert_eq!(
        unsafe { WaitForSingleObject(target.as_raw_handle(), 0) },
        WAIT_TIMEOUT
    );
    let mut candidate = ptr::null_mut();
    let result = unsafe {
        DuplicateHandle(
            target.as_raw_handle(),
            remote as *mut _,
            GetCurrentProcess(),
            &mut candidate,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if result != 0 {
        assert!(!candidate.is_null());
        let candidate = unsafe { OwnedHandle::from_raw_handle(candidate) };
        assert_eq!(
            unsafe {
                CompareObjectHandles(original.handle().as_raw_handle(), candidate.as_raw_handle())
            },
            0,
            "retired slot must not still refer to the transferred pipe"
        );
    }
    assert_eq!(
        unsafe { WaitForSingleObject(target.as_raw_handle(), 0) },
        WAIT_TIMEOUT
    );
}

#[test]
fn native_server_pipe_is_transferred_to_a_live_process_without_exporting_the_original() {
    // Nonrelease same-token kernel acceptance. The installed service also
    // requires SCM-pinned distinct host identity before calling this.
    let node = std::env::var_os("JDC_T011_NODE")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
        });
    let mut command = Command::new(&node);
    if node
        .file_name()
        .unwrap()
        .to_string_lossy()
        .eq_ignore_ascii_case("node.exe")
    {
        command.args([
            "--input-type=module",
            "--eval",
            "await new Promise(resolve => setTimeout(resolve, 15000));",
        ]);
    } else {
        command.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Start-Sleep -Seconds 15",
        ]);
    }
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("fixed temporary child required");
    let child = OwnedChild(child);
    let raw = unsafe {
        OpenProcess(
            PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            child.0.id(),
        )
    };
    assert!(!raw.is_null());
    let target = unsafe { OwnedHandle::from_raw_handle(raw) };
    let name = format!(
        r"\\.\pipe\RDC-ordinary-transfer-{}-{}",
        std::process::id(),
        child.0.id()
    );
    let server = InteractionPipe::create_raw(&name, ptr::null())
        .expect("kernel first-instance local server");
    let mut ticket = RemoteOrdinaryEndpoint::transfer(server.handle(), target.as_handle())
        .expect("real kernel cross-process duplication");
    assert_ne!(ticket.remote_value(), 0);
    // HANDLE integers are process-table-local: numeric inequality is not a
    // provenance check. Compare the actual kernel object after duplication.
    let remote = ticket.remote_value();
    let mut echoed = ptr::null_mut();
    assert_ne!(
        unsafe {
            DuplicateHandle(
                target.as_raw_handle(),
                remote as *mut _,
                GetCurrentProcess(),
                &mut echoed,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        },
        0
    );
    let echoed = unsafe { OwnedHandle::from_raw_handle(echoed) };
    assert_ne!(
        unsafe { CompareObjectHandles(server.handle().as_raw_handle(), echoed.as_raw_handle()) },
        0,
        "both processes must refer to the *same* kernel pipe object"
    );
    ticket
        .retire()
        .expect("remote service copy must be closed after owned handoff");
    assert_eq!(ticket.remote_value(), 0);
    assert_remote_pipe_retired(&target, remote, &server);
    drop(echoed);
    let regular = OpenOptions::new()
        .read(true)
        .write(true)
        .open("NUL")
        .unwrap();
    assert!(
        RemoteOrdinaryEndpoint::transfer(regular.as_handle(), target.as_handle()).is_err(),
        "non-pipe data handles must never enter main ingress"
    );
    let stopped = unsafe {
        windows_sys::Win32::System::Threading::OpenProcess(
            PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            u32::MAX,
        )
    };
    assert!(stopped.is_null());
    println!("T011_WINDOWS_REMOTE_ORDINARY_HANDLE_PASS_NONRELEASE");
}

#[test]
fn native_transfer_ownership_has_one_ack_and_no_issuer_double_close() {
    // The issuer retains the remote handle until a verified SCM host receipt.
    // On success it relinquishes it exactly once; the host owns the slot.
    let image = PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
    let child = Command::new(image)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Start-Sleep -Seconds 10",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("fixed host peer");
    let child = OwnedChild(child);
    let raw = unsafe {
        OpenProcess(
            PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            child.0.id(),
        )
    };
    assert!(!raw.is_null());
    let target = unsafe { OwnedHandle::from_raw_handle(raw) };
    let name = format!(
        r"\\.\pipe\RDC-transfer-ack-{}-{}",
        std::process::id(),
        child.0.id()
    );
    let server = InteractionPipe::create_raw(&name, ptr::null()).unwrap();
    let mut transfer =
        RemoteOrdinaryEndpoint::transfer(server.handle(), target.as_handle()).unwrap();
    let remote = transfer.remote_value();
    transfer.release_after_verified_receipt().unwrap();
    assert_eq!(transfer.remote_value(), 0);
    assert!(transfer.release_after_verified_receipt().is_err());
    drop(transfer);
    // Dropping a transferred ticket must not close the host's owned slot.
    let mut copied = ptr::null_mut();
    assert_ne!(
        unsafe {
            DuplicateHandle(
                target.as_raw_handle(),
                remote as *mut _,
                GetCurrentProcess(),
                &mut copied,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        },
        0
    );
    assert_ne!(
        unsafe { CompareObjectHandles(server.handle().as_raw_handle(), copied) },
        0
    );
    drop(unsafe { OwnedHandle::from_raw_handle(copied) });
    // The receiving service owns ordinary terminal cleanup after ACK.
    let mut reclaimed = ptr::null_mut();
    assert_ne!(
        unsafe {
            DuplicateHandle(
                target.as_raw_handle(),
                remote as *mut _,
                GetCurrentProcess(),
                &mut reclaimed,
                0,
                0,
                DUPLICATE_SAME_ACCESS | windows_sys::Win32::Foundation::DUPLICATE_CLOSE_SOURCE,
            )
        },
        0
    );
    let reclaimed = unsafe { OwnedHandle::from_raw_handle(reclaimed) };
    assert_ne!(
        unsafe { CompareObjectHandles(server.handle().as_raw_handle(), reclaimed.as_raw_handle()) },
        0,
        "the receiver must reclaim the exact original pipe"
    );
    assert_remote_pipe_retired(&target, remote, &server);
    drop(reclaimed);
}

#[test]
fn forged_unprivileged_host_token_cannot_receive_ordinary_mcp_pipe() {
    let child = Command::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Start-Sleep -Seconds 10",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let child = OwnedChild(child);
    let raw = unsafe {
        OpenProcess(
            PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            child.0.id(),
        )
    };
    assert!(!raw.is_null());
    let target = unsafe { OwnedHandle::from_raw_handle(raw) };
    let name = format!(
        r"\\.\pipe\RDC-host-forgery-{}-{}",
        std::process::id(),
        child.0.id()
    );
    let pipe = InteractionPipe::create_raw(&name, ptr::null()).unwrap();
    assert!(
        RemoteOrdinaryEndpoint::transfer_verified_host(pipe.handle(), target.as_handle(),).is_err(),
        "same-user process with PROCESS_DUP_HANDLE is not an SCM host"
    );
}

#[test]
fn native_host_handoff_frames_are_unambiguous_and_bounded() {
    use crate::windows_ordinary_handoff::HostRelease;
    assert_eq!(HostRelease::ComputerOnly.encode().unwrap(), b"AC");
    assert_eq!(
        HostRelease::decode(b"AC").unwrap(),
        HostRelease::ComputerOnly
    );
    let main = HostRelease::Main(0x123456);
    let frame = main.encode().unwrap();
    assert_eq!(&frame[..2], b"AM");
    assert_eq!(frame.len(), 10);
    assert_eq!(HostRelease::decode(&frame).unwrap(), main);
    for bad in [
        b"A".as_slice(),
        b"AR",
        b"AM",
        b"AC\0",
        b"AM\0",
        b"AX\0\0\0\0\0\0\0\0",
        b"AM\0\0\0\0\0\0\0\0",
    ] {
        assert!(
            HostRelease::decode(bad).is_err(),
            "unexpected or ambiguous SCM handoff must not be accepted"
        );
    }
}
