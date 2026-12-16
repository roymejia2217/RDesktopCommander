use super::*;
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    os::windows::fs::OpenOptionsExt,
    thread,
};
use windows_sys::Win32::Storage::FileSystem::{SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT};

#[test]
fn grant_wire_is_exact_and_rejects_invalid_bounds() {
    let mut expected = *b"RDI1\0\0\0\x2a\0\0\0\0\0\0\0\x7b\0\0\0\0\0\0\x01\x00\0\0\0\x3c";
    assert_eq!(grant_bytes(42, 123, 256, 60).unwrap(), expected);
    for (pid, hwnd, created, seconds) in [
        (0, 123, 256, 60),
        (42, 0, 256, 60),
        (42, 123, 0, 60),
        (42, 123, 256, 0),
        (42, 123, 256, 3601),
        (u32::MAX, 123, 256, 60),
    ] {
        assert!(grant_bytes(pid, hwnd, created, seconds).is_err());
    }
    expected[0] = b'X';
    assert_ne!(grant_bytes(42, 123, 256, 60).unwrap(), expected);
}

#[test]
fn native_desktop_grant_has_exact_distinct_worker_wire_and_no_selected_window() {
    // RDI2 is not a permissive interpretation of a legacy RDI1 grant.
    // The payload contains only version, reserved-zero process/window/time
    // positions, and a finite native lease bounded by SessionLease.
    let mut expected = [0u8; 28];
    expected[..4].copy_from_slice(b"RDI2");
    expected[24..].copy_from_slice(&600u32.to_be_bytes());
    assert_eq!(desktop_grant_bytes(600).unwrap(), expected);
    assert_ne!(
        desktop_grant_bytes(600).unwrap(),
        grant_bytes(42, 123, 256, 600).unwrap()
    );
    for seconds in [0, 3601, u32::MAX] {
        assert!(
            desktop_grant_bytes(seconds).is_err(),
            "must reject unbounded desktop grant"
        );
    }
    assert_eq!(&desktop_grant_bytes(1).unwrap()[4..24], &[0u8; 20]);
}

#[test]
fn channel_ids_are_canonical_and_not_grants() {
    assert!(channel_name(&"a".repeat(32)).is_ok());
    for invalid in ["0".repeat(32), "A".repeat(32), "a".repeat(31), "../".into()] {
        assert!(channel_name(&invalid).is_err());
    }
}

#[test]
fn real_pipe_bootstrap_authenticates_before_grant_and_requires_exact_ack() {
    for grant in [
        grant_bytes(42, 123, 256, 60).unwrap(),
        desktop_grant_bytes(60).unwrap(),
    ] {
        for (ready, ack, authorized, succeeds) in [
            (b'R', b'A', true, true),
            (b'X', b'A', true, false),
            (b'R', b'D', true, false),
            (b'R', b'A', false, false),
        ] {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let name = format!(r"\\.\pipe\RDC-410-bootstrap-{}-{stamp}", std::process::id());
            let pipe = InteractionPipe::create_raw(&name, ptr::null()).unwrap();
            let bytes = grant;
            let child = thread::spawn(move || {
                let mut client = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
                    .open(name)
                    .unwrap();
                client.write_all(&[ready]).unwrap();
                let mut received = [0; 28];
                if ready == b'R' && authorized {
                    client.read_exact(&mut received).unwrap();
                    assert_eq!(received, bytes);
                    client.write_all(&[ack]).unwrap();
                } else {
                    assert!(matches!(client.read(&mut received), Ok(0) | Err(_)));
                }
            });
            let result = pipe.exchange(
                &bytes,
                || {
                    if authorized {
                        Ok(())
                    } else {
                        Err(IdentityDenied)
                    }
                },
                || Ok(()),
            );
            assert_eq!(result.is_ok(), succeeds);
            drop(pipe);
            child.join().unwrap();
        }
    }
}

#[test]
fn admitted_pipe_roundtrip_is_bounded_and_terminal_after_unattested_reply() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!(r"\\.\pipe\RDC-410-roundtrip-{}-{stamp}", std::process::id());
    let pipe = InteractionPipe::create_raw(&name, ptr::null()).unwrap();
    let grant = grant_bytes(42, 123, 256, 60).unwrap();
    let request = br#"{"method":"inspect","maxDepth":3,"maxElements":20}"#;
    let response = br#"{"status":"denied"}"#;
    let child = thread::spawn(move || {
        let mut client = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(name)
            .unwrap();
        client.write_all(b"R").unwrap();
        let mut received = [0; 28];
        client.read_exact(&mut received).unwrap();
        assert_eq!(received, grant);
        client.write_all(b"A").unwrap();
        for reply_index in 0..2 {
            let mut header = [0; 4];
            client.read_exact(&mut header).unwrap();
            let mut input = vec![0; u32::from_be_bytes(header) as usize];
            client.read_exact(&mut input).unwrap();
            assert_eq!(input, request);
            let reply = (|| -> std::io::Result<()> {
                client.write_all(&(response.len() as u32).to_be_bytes())?;
                client.write_all(response)
            })();
            if reply_index == 0 {
                reply.unwrap(); // The authenticated roundtrip must complete.
            } else if let Err(error) = reply {
                // Once the second response reaches a denied after-read
                // attestation, the service may close before its body is sent.
                assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
                return;
            }
        }
        assert!(matches!(client.read(&mut [0; 1]), Ok(0) | Err(_)));
    });
    pipe.exchange(&grant, || Ok(()), || Ok(())).unwrap();
    assert_eq!(
        pipe.roundtrip(request, || Ok(()), || Ok(())).unwrap(),
        response
    );
    let mut checked_after_read = false;
    assert!(pipe
        .roundtrip(
            request,
            || {
                checked_after_read = true;
                Err(IdentityDenied)
            },
            || Ok(())
        )
        .is_err());
    assert!(
        checked_after_read,
        "unattested reply must fail after an actual kernel read"
    );
    assert!(pipe.roundtrip(request, || Ok(()), || Ok(())).is_err());
    drop(pipe);
    child.join().unwrap();
}

#[test]
fn unknown_outcome_retires_the_channel_without_replay() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!(r"\\.\pipe\RDC-410-unknown-{}-{stamp}", std::process::id());
    let pipe = InteractionPipe::create_raw(&name, ptr::null()).unwrap();
    let grant = grant_bytes(42, 123, 256, 60).unwrap();
    let request = br#"{"method":"act","snapshotId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","elementId":"e1","kind":"invoke"}"#;
    let response = br#"{"status":"outcomeUnknown"}"#;
    let child = thread::spawn(move || {
        let mut client = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(name)
            .unwrap();
        client.write_all(b"R").unwrap();
        let mut received = [0; 28];
        client.read_exact(&mut received).unwrap();
        client.write_all(b"A").unwrap();
        let mut header = [0; 4];
        client.read_exact(&mut header).unwrap();
        let mut input = vec![0; u32::from_be_bytes(header) as usize];
        client.read_exact(&mut input).unwrap();
        assert_eq!(input, request);
        client
            .write_all(&(response.len() as u32).to_be_bytes())
            .unwrap();
        client.write_all(response).unwrap();
        assert!(matches!(client.read(&mut [0; 1]), Ok(0) | Err(_)));
    });
    pipe.exchange(&grant, || Ok(()), || Ok(())).unwrap();
    assert_eq!(
        pipe.roundtrip(request, || Ok(()), || Ok(())).unwrap(),
        response
    );
    assert!(pipe.roundtrip(request, || Ok(()), || Ok(())).is_err());
    drop(pipe);
    child.join().unwrap();
}

#[test]
fn pending_reply_cancels_when_service_revokes_session() {
    use std::sync::mpsc;
    // A private kernel event from the same revocation implementation that
    // SCM will hold; this fixture does not acquire a desktop grant.
    let revocation = crate::windows_interaction_session::SessionRevocation::new(1).unwrap();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!(r"\\.\pipe\RDC-410-cancel-{}-{stamp}", std::process::id());
    let mut pipe = InteractionPipe::create_raw(&name, ptr::null()).unwrap();
    pipe.bind_revocation(revocation.clone());
    let grant = grant_bytes(42, 123, 256, 60).unwrap();
    let (entered, observed) = mpsc::sync_channel(0);
    let (release, released) = mpsc::sync_channel(0);
    let child = thread::spawn(move || {
        let mut client = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(name)
            .unwrap();
        client.write_all(b"R").unwrap();
        let mut received = [0; 28];
        client.read_exact(&mut received).unwrap();
        assert_eq!(received, grant);
        client.write_all(b"A").unwrap();
        let mut header = [0; 4];
        client.read_exact(&mut header).unwrap();
        let mut input = vec![0; u32::from_be_bytes(header) as usize];
        client.read_exact(&mut input).unwrap();
        entered.send(()).unwrap();
        released.recv_timeout(Duration::from_secs(20)).unwrap();
        assert!(matches!(client.read(&mut [0; 1]), Ok(0) | Err(_)));
    });
    pipe.exchange(&grant, || Ok(()), || Ok(())).unwrap();
    let signal = thread::spawn(move || {
        observed.recv_timeout(Duration::from_secs(5)).unwrap();
        revocation.session_changed(2);
        assert!(!revocation.is_revoked());
        revocation.session_changed(1);
        assert!(revocation.is_revoked());
    });
    let start = Instant::now();
    assert!(pipe.roundtrip(b"{}", || Ok(()), || Ok(())).is_err());
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "revocation must interrupt the pending reply, not wait for the 15s deadline"
    );
    assert!(pipe.roundtrip(b"{}", || Ok(()), || Ok(())).is_err());
    drop(pipe);
    release.send(()).unwrap();
    signal.join().unwrap();
    child.join().unwrap();
}

#[test]
#[ignore = "requires pinned Node runtime and built local ordinary host; real Windows named-pipe kernel proof"]
fn real_ordinary_mcp_hello_requires_owner_attestation_before_sdk_start() {
    use std::{
        os::windows::io::{AsHandle, AsRawHandle},
        process::{Child, Command, Stdio},
    };
    use windows_sys::Win32::{
        Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
        Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG},
        System::Threading::WaitForSingleObject,
    };
    struct OwnedChild(Child);
    impl Drop for OwnedChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let node =
        std::path::PathBuf::from(std::env::var_os("JDC_T011_NODE").expect("absolute pinned Node"));
    let entry = std::path::PathBuf::from(
        std::env::var_os("JDC_T011_ORDINARY_HOST").expect("compiled local ordinary-host.js"),
    );
    assert!(node.is_absolute() && node.is_file());
    assert!(entry.is_absolute() && entry.is_file());
    let sid = crate::windows_pipe_peer::observe_process_sid().unwrap();
    let work = tempfile::tempdir().unwrap();
    for acknowledgement in [b"RDOA", b"NOPE"] {
        let mut nonce = [0u8; 16];
        assert_eq!(
            unsafe {
                BCryptGenRandom(
                    std::ptr::null_mut(),
                    nonce.as_mut_ptr(),
                    nonce.len() as u32,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            },
            0,
            "Windows CNG must issue the random pipe identifier",
        );
        let id = nonce.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let name = format!(r"\\.\pipe\RDesktopCommander.OrdinaryMcp.v1.{id}");
        // This is a same-token *nonrelease* fixture: an ordinary user
        // cannot claim the SYSTEM-owned SDDL of the real SCM service.
        // Native first-instance creation and the restricted client ACE
        // are exercised with the current OS user as local test owner.
        let own_sid = sid_string(&sid).unwrap();
        // Node/libuv opens a duplex named-pipe client with Win32 generic file
        // rights; the original 0x00100083 service-only client mask denies
        // this connection. This ACL is ordinary-MCP-only, never the native
        // Computer Use grant pipe. First-instance/max-instance=1 remain mandatory.
        let sddl = format!("D:P(A;;0x0012019f;;;{own_sid})");
        let wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
        let mut raw = ptr::null_mut();
        use windows_sys::Win32::{
            Foundation::LocalFree,
            Security::{
                Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
                SECURITY_ATTRIBUTES,
            },
        };
        assert_ne!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide.as_ptr(),
                    1,
                    &mut raw,
                    ptr::null_mut(),
                )
            },
            0
        );
        struct OwnerDescriptor(*mut std::ffi::c_void);
        impl Drop for OwnerDescriptor {
            fn drop(&mut self) {
                unsafe { LocalFree(self.0) };
            }
        }
        let owner = OwnerDescriptor(raw);
        let attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: owner.0,
            bInheritHandle: 0,
        };
        let pipe = InteractionPipe::create_raw(&name, &attrs)
            .expect("native owner must create the first instance with limited DACL");
        // Even with the generic-write bit required by libuv, the issuer's
        // exact single-instance limit must refuse a second server owner.
        let wide_name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        use windows_sys::Win32::{
            Foundation::INVALID_HANDLE_VALUE,
            Storage::FileSystem::{FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX},
            System::Pipes::{
                CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
                PIPE_WAIT,
            },
        };
        let competing = unsafe {
            CreateNamedPipeW(
                wide_name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                8192,
                8192,
                0,
                ptr::null(),
            )
        };
        assert_eq!(
            competing, INVALID_HANDLE_VALUE,
            "a generic-write client must never create a second instance"
        );

        let child = Command::new(&node)
            .arg(&entry)
            .arg(&id)
            .env("HOME", work.path())
            .env("USERPROFILE", work.path())
            .env("APPDATA", work.path())
            .env("LOCALAPPDATA", work.path())
            .env("DESKTOP_COMMANDER_CONFIG_DIR", work.path())
            .env("DESKTOP_COMMANDER_DISABLE_TELEMETRY", "1")
            .env("PUPPETEER_SKIP_DOWNLOAD", "1")
            .env("NODE_OPTIONS", "")
            .env("DC_FLAG_URL", "http://127.0.0.1:9/")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("fixed ordinary host must start");
        let mut child = OwnedChild(child);
        let end = bounded_io::deadline(Duration::from_secs(15)).unwrap();
        bounded_io::connect(pipe.handle(), end).expect("exact first-instance ordinary pipe");
        let mut hello = [0u8; 20];
        pipe.read(&mut hello, end, &mut || {
            // This check runs after the real kernel read; no PID supplied by
            // the client can substitute for the retained spawn handle.
            crate::windows_pipe_peer::verify_live_issued_peer_after_read(
                pipe.handle(),
                child.0.as_handle(),
            )
            .map_err(|_| {
                eprintln!("ORDINARY_PIPE_PROCESS_ORIGIN_REFUSED");
                IdentityDenied
            })?;
            let actual = crate::windows_pipe_peer::observe_client_logon_after_read(pipe.handle())
                .map_err(|_| {
                eprintln!("ORDINARY_PIPE_LAST_WRITER_TOKEN_REFUSED");
                IdentityDenied
            })?;
            if actual.user != sid {
                eprintln!("ORDINARY_PIPE_LAST_WRITER_USER_REFUSED");
                return Err(IdentityDenied);
            }
            use windows_sys::Win32::System::{
                RemoteDesktop::ProcessIdToSessionId, Threading::GetProcessId,
            };
            let issued_pid = unsafe { GetProcessId(child.0.as_raw_handle()) };
            let mut issued_session = u32::MAX;
            if issued_pid == 0
                || unsafe { ProcessIdToSessionId(issued_pid, &mut issued_session) } == 0
                || issued_session == u32::MAX
                || actual.session != issued_session
            {
                eprintln!("ORDINARY_PIPE_LAST_WRITER_SESSION_REFUSED");
                return Err(IdentityDenied);
            }
            if actual.authentication == (0, 0) {
                eprintln!("ORDINARY_PIPE_LAST_WRITER_LOGON_REFUSED");
                return Err(IdentityDenied);
            }
            Ok(())
        })
        .expect("after-read principal and process custody");
        assert_eq!(&hello[..4], b"RDO1");
        assert_eq!(&hello[4..], nonce.as_slice());
        assert_eq!(
            unsafe { WaitForSingleObject(child.0.as_raw_handle(), 0) },
            WAIT_TIMEOUT
        );
        pipe.write(acknowledgement, end).unwrap();
        if acknowledgement == b"NOPE" {
            assert_eq!(
                unsafe { WaitForSingleObject(child.0.as_raw_handle(), 10000) },
                WAIT_OBJECT_0,
                "forged ACK must terminate before MCP starts",
            );
            assert!(!child.0.wait().unwrap().success());
            drop(pipe);
        } else {
            assert_eq!(
                unsafe { WaitForSingleObject(child.0.as_raw_handle(), 0) },
                WAIT_TIMEOUT,
                "verified ACK allows ordinary SDK to stay connected",
            );
            pipe.retire_connected_instance()
                .expect("service-owned disconnect must invalidate ordinary Node copies");
            assert_eq!(
                unsafe { WaitForSingleObject(child.0.as_raw_handle(), 10000) },
                WAIT_OBJECT_0,
                "native retirement must close the ordinary MCP process",
            );
        }
    }
    println!("T011_WINDOWS_ISSUED_ORDINARY_PIPE_PASS_NONRELEASE");
}

#[test]
fn owner_retirement_invalidates_all_client_handle_copies_and_unconnected_instance() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    for (connected, retain_client) in [(false, false), (true, false), (true, true)] {
        let name = format!(
            r"\\.\pipe\RDC-410-retire-{}-{stamp}-{connected}-{retain_client}",
            std::process::id()
        );
        let revocation = SessionRevocation::new(1).unwrap();
        let mut pipe = InteractionPipe::create_raw(&name, ptr::null()).unwrap();
        pipe.bind_revocation(revocation.clone());
        let copies = if connected {
            let client = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
                .open(&name)
                .unwrap();
            bounded_io::connect(
                pipe.handle(),
                bounded_io::deadline(Duration::from_secs(3)).unwrap(),
            )
            .unwrap();
            if retain_client {
                Some((client.try_clone().unwrap(), client))
            } else {
                drop(client);
                None
            }
        } else {
            None
        };
        pipe.retire_connected_instance().unwrap();
        assert!(revocation.is_revoked());
        if let Some((mut first, mut second)) = copies {
            assert!(first.write_all(b"no reuse").is_err());
            assert!(second.write_all(b"no reuse").is_err());
        }
        assert!(OpenOptions::new()
            .read(true)
            .write(true)
            .open(&name)
            .is_err());
    }
}

#[test]
fn installed_ordinary_pipe_uses_distinct_prefix_and_real_node_duplex_mask() {
    let user = crate::windows_pipe_peer::observe_process_sid().unwrap();
    let id = "a".repeat(32);
    let name = InteractionPipe::ordinary_channel_name(&id).unwrap();
    assert_eq!(
        name,
        format!(r"\\.\pipe\RDesktopCommander.OrdinaryMcp.v1.{id}")
    );
    let text = InteractionPipe::ordinary_peer_sddl(&user).unwrap();
    assert!(text.starts_with("O:SYD:P(A;;GA;;;SY)"));
    assert!(
        text.contains("(A;;0x0012019f;;;S-1-5-"),
        "libuv generic access must be explicit"
    );
    assert!(
        !text.contains("0x00100083"),
        "native action pipe uses different rights"
    );
    for invalid in ["0".repeat(32), "A".repeat(32), "a".repeat(31), "../".into()] {
        assert!(InteractionPipe::ordinary_channel_name(&invalid).is_err());
    }
}
