use super::*;
use std::path::Path;

#[test]
fn production_issuer_requires_fixed_installed_image_paths() {
    let pf = Path::new(r"C:\Program Files");
    let root = pf.join("RDesktopCommander");
    let node = root.join("runtime").join("node.exe");
    let entry = root.join("dist").join("ordinary-host.js");
    assert!(FixedOrdinaryPayload::validate_paths(pf, &node, &entry).is_ok());
    let candidate = pf.join("RDesktopCommander Managed Candidate");
    assert!(
        FixedOrdinaryPayload::validate_paths(
            pf,
            &candidate.join("runtime/node.exe"),
            &candidate.join("dist/ordinary-host.js"),
        )
        .is_ok(),
        "isolated release candidate must have the same exact custody"
    );
    let fake = pf.join("RDesktopCommander Untrusted");
    assert!(FixedOrdinaryPayload::validate_paths(
        pf,
        &fake.join("runtime/node.exe"),
        &fake.join("dist/ordinary-host.js"),
    )
    .is_err());
    for (image, source) in [
        (root.join("runtime").join("cmd.exe"), entry.clone()),
        (node.clone(), root.join("dist").join("index.js")),
        (root.join(r"..\evil\runtime\node.exe"), entry.clone()),
        (
            Path::new(r"C:\Users\Public\node.exe").to_path_buf(),
            entry.clone(),
        ),
        (
            node.clone(),
            Path::new(r"C:\Users\Public\ordinary-host.js").to_path_buf(),
        ),
    ] {
        assert!(
            FixedOrdinaryPayload::validate_paths(pf, &image, &source).is_err(),
            "a foreign image, source or path component must be refused"
        );
    }
}

#[test]
fn production_wts_issuer_requires_nonzero_cng_channels() {
    let mut ids = std::collections::HashSet::new();
    for _ in 0..100 {
        let (id, binary) = OrdinaryWtsIssuer::fresh_channel_id().unwrap();
        assert_eq!(id.len(), 32);
        assert_ne!(id, "0".repeat(32));
        assert!(ids.insert(id.clone()));
        assert_eq!(hex_decode(&id), binary);
    }
}

fn hex_decode(value: &str) -> [u8; 16] {
    let mut out = [0; 16];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).unwrap();
    }
    out
}

#[test]
fn non_launcher_cannot_issue_an_ordinary_wts_process() {
    // Local dev and GitHub hosted fixtures must never fabricate a SYSTEM
    // SCM origin even if the caller can inspect an interactive session.
    assert!(OrdinaryWtsIssuer::require_protected_launcher().is_err());
}

#[test]
fn last_writer_must_match_exact_target_logon_not_only_sid() {
    let user = vec![
        1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0,
    ];
    let expected = (user.clone(), 3u32, (41u32, 19i32));
    let mut peer = crate::windows_pipe_peer::ClientLogon {
        user: user.clone(),
        session: 3,
        authentication: (41, 19),
    };
    assert!(OrdinaryWtsIssuer::matches_issued_logon(&expected, &peer));
    peer.authentication.0 += 1;
    assert!(!OrdinaryWtsIssuer::matches_issued_logon(&expected, &peer));
    peer.authentication = (41, 19);
    peer.session = 4;
    assert!(!OrdinaryWtsIssuer::matches_issued_logon(&expected, &peer));
    peer.session = 3;
    peer.user[16] += 1;
    assert!(!OrdinaryWtsIssuer::matches_issued_logon(&expected, &peer));
}

#[test]
fn authenticated_userenv_parser_preserves_user_path_without_node_injection() {
    let source = "SystemRoot=C:\\Windows\0NODE_OPTIONS=--require attacker.js\0Path=C:\\Tools;C:\\Windows\\System32\0APPDATA=C:\\Users\\user\\AppData\0\0";
    let units: Vec<u16> = source.encode_utf16().collect();
    assert_eq!(
        OrdinaryWtsIssuer::extract_user_path(&units).unwrap(),
        Some("C:\\Tools;C:\\Windows\\System32".to_string()),
    );
    let system_drive = "=C:=C:\\Users\\user\0Path=C:\\Tools\0\0";
    assert_eq!(
        OrdinaryWtsIssuer::extract_user_path(&system_drive.encode_utf16().collect::<Vec<_>>())
            .unwrap(),
        Some("C:\\Tools".to_string()),
    );
    for malformed in [
        "Path=C:\\Tools\0PATH=C:\\Else\0\0",
        "Path\0\0",
        "Path=C:\\Tools\0",
        "Path=C:\\Tools\0PATH=C:\\Windows\0\0",
    ] {
        let units: Vec<u16> = malformed.encode_utf16().collect();
        assert!(OrdinaryWtsIssuer::extract_user_path(&units).is_err());
    }
}

#[test]
#[ignore = "explicit real Windows Userenv test; current-process token is not an issued limited WTS grant"]
fn native_userenv_returns_target_user_path_without_inheriting_system_secrets() {
    use std::os::windows::io::{AsHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::{
        Security::{TOKEN_DUPLICATE, TOKEN_QUERY},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    let mut raw = std::ptr::null_mut();
    assert_ne!(
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut raw) },
        0
    );
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    let actual = OrdinaryWtsIssuer::target_user_path(token.as_handle()).unwrap();
    assert!(actual.as_ref().is_some_and(|p| !p.is_empty()));
    println!("T011_WINDOWS_NATIVE_USERENV_PATH_PASS_NONRELEASE");
}
