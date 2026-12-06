//! Local administrator-only enrollment import; no certificate generation,
//! remote endpoint, or session grant. Source keys never cross the MCP boundary.
use super::*;
use crate::windows_interaction_authorization::open_pinned;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use windows_sys::Win32::{
    Foundation::WAIT_OBJECT_0,
    Storage::FileSystem::{
        CreateDirectoryW, MoveFileExW, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ,
        MOVEFILE_WRITE_THROUGH,
    },
    System::Threading::WaitForSingleObject,
};

const FILES: [(&str, u64); 5] = [
    ("ca.pem", 65536),
    ("server.pem", 65536),
    ("server.key", 65536),
    ("host.pem", 65536),
    ("port.txt", 5),
];

pub(super) fn absent(path: &Path) -> Result<(), IdentityDenied> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(IdentityDenied),
    }
}

fn inventory(path: &Path, expected: &[&str], partial: bool) -> Result<(), IdentityDenied> {
    let mut names = Vec::new();
    for entry in fs::read_dir(path)
        .map_err(|_| IdentityDenied)?
        .take(expected.len() + 1)
    {
        let name = entry.map_err(|_| IdentityDenied)?.file_name();
        if !expected
            .iter()
            .any(|candidate| name == OsStr::new(candidate))
        {
            return Err(IdentityDenied);
        }
        names.push(name);
    }
    if names.len() > expected.len() || (!partial && names.len() != expected.len()) {
        return Err(IdentityDenied);
    }
    Ok(())
}

pub(super) fn admin_pin(path: &Path, directory: bool) -> Result<File, IdentityDenied> {
    let file = open_pinned(path, directory)?;
    if !exact_policy_acl(&crate::windows_acl_snapshot::trusted_file_aces(&file)?) {
        return Err(IdentityDenied);
    }
    Ok(file)
}

pub(super) fn path_wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

pub(super) fn new_dir(path: &Path) -> Result<(), IdentityDenied> {
    let descriptor = Descriptor::parse(RECEIPT_ACL)?;
    let attrs = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    if unsafe { CreateDirectoryW(path_wide(path).as_ptr(), &attrs) } == 0 {
        return Err(IdentityDenied);
    }
    admin_pin(path, true)?;
    Ok(())
}

pub(super) fn new_file(path: &Path, bytes: &[u8]) -> Result<(), IdentityDenied> {
    let descriptor = Descriptor::parse(RECEIPT_ACL)?;
    let attrs = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let raw = unsafe {
        CreateFileW(
            path_wide(path).as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            &attrs,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(IdentityDenied);
    }
    let mut file = unsafe { File::from_raw_handle(raw) };
    verify_receipt_file(&file)?;
    file.write_all(bytes).map_err(|_| IdentityDenied)?;
    file.sync_all().map_err(|_| IdentityDenied)
}

fn read_inputs(inbox: &Path) -> Result<Vec<(File, Vec<u8>)>, IdentityDenied> {
    let names: Vec<_> = FILES.iter().map(|(name, _)| *name).collect();
    inventory(inbox, &names, false)?;
    let mut inputs = Vec::new();
    for (name, max) in FILES {
        let file = admin_pin(&inbox.join(name), false)?;
        let len = file.metadata().map_err(|_| IdentityDenied)?.len();
        if !(1..=max).contains(&len) {
            return Err(IdentityDenied);
        }
        let mut bytes = Vec::new();
        (&file)
            .take(max + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| IdentityDenied)?;
        if bytes.len() as u64 != len {
            return Err(IdentityDenied);
        }
        inputs.push((file, bytes));
    }
    inventory(inbox, &names, false)?;
    Ok(inputs)
}

// Pin the independently prepared, administrator-only fixed host tree before
// copying or launching anything. No extra code, modules, credentials or DLLs.
pub(super) fn pin_unenrolled_host(host: &Path) -> Result<Vec<File>, IdentityDenied> {
    // The retained root denies deletion/rename but must allow the filesystem
    // to open it for creating and renaming children. Only SYSTEM and admins
    // have mutation rights, verified on this same handle.
    let root = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(host)
        .map_err(|_| IdentityDenied)?;
    let metadata = root.metadata().map_err(|_| IdentityDenied)?;
    if !metadata.is_dir()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || !exact_policy_acl(&crate::windows_acl_snapshot::trusted_file_aces(&root)?)
    {
        return Err(IdentityDenied);
    }
    let mut pins = vec![root];
    inventory(
        host,
        &["RDesktopCommander.InteractionHost.exe", "runtime", "dist"],
        false,
    )?;
    for (relative, directory) in [
        ("RDesktopCommander.InteractionHost.exe", false),
        ("runtime", true),
        ("runtime/node.exe", false),
        ("dist", true),
        ("dist/interaction-host.bundle.mjs", false),
    ] {
        let file = admin_pin(&host.join(relative), directory)?;
        if !directory && file.metadata().map_err(|_| IdentityDenied)?.len() == 0 {
            return Err(IdentityDenied);
        }
        pins.push(file);
    }
    inventory(&host.join("runtime"), &["node.exe"], false)?;
    inventory(&host.join("dist"), &["interaction-host.bundle.mjs"], false)?;
    Ok(pins)
}

pub(super) fn validate_staged(host: &Path) -> Result<(), IdentityDenied> {
    // Resolve the real system directory through the OS, not an inherited
    // environment variable supplied by an unelevated launcher.
    let mut windows = [0u16; 260];
    let len = unsafe {
        windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW(
            windows.as_mut_ptr(),
            windows.len() as u32,
        )
    } as usize;
    if len == 0 || len >= windows.len() {
        return Err(IdentityDenied);
    }
    let system = OsString::from_wide(&windows[..len]);
    let node = host.join("runtime/node.exe");
    let bundle = host.join("dist/interaction-host.bundle.mjs");
    // Fixed absolute paths and a cleared environment; no PATH lookup, inherited
    // NODE_OPTIONS, caller-supplied module, stdin or diagnostic material.
    let mut child = Command::new(node)
        .arg(bundle)
        .arg("--validate-enrollment")
        .env_clear()
        .env("SystemRoot", system)
        .env("USERPROFILE", host)
        .env("HOME", host)
        .env("APPDATA", host)
        .env("LOCALAPPDATA", host)
        .env("TEMP", host)
        .env("TMP", host)
        .current_dir(host)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(0x08000000) // CREATE_NO_WINDOW
        .spawn()
        .map_err(|_error| {
            #[cfg(test)]
            eprintln!("ENROLLMENT_VALIDATOR_SPAWN={:?}", _error.raw_os_error());
            IdentityDenied
        })?;
    if unsafe { WaitForSingleObject(child.as_raw_handle(), 15000) } != WAIT_OBJECT_0 {
        // Termination is bounded and confirmed before we report a timeout.
        // In either case the protected pending directory is retained.
        child.kill().map_err(|_| IdentityDenied)?;
        if unsafe { WaitForSingleObject(child.as_raw_handle(), 5000) } == WAIT_OBJECT_0 {
            child.wait().map_err(|_| IdentityDenied)?;
        }
        return Err(IdentityDenied);
    }
    let status = child.wait().map_err(|_| IdentityDenied)?;
    if !status.success() {
        #[cfg(test)]
        eprintln!("ENROLLMENT_VALIDATOR_EXIT={:?}", status.code());
        return Err(IdentityDenied);
    }
    Ok(())
}

pub(super) fn stage_and_publish(
    host: &Path,
    inbox: &Path,
    validate: impl FnOnce(&Path) -> Result<(), IdentityDenied>,
) -> Result<(), IdentityDenied> {
    let _host_pins = pin_unenrolled_host(host)?;
    let _inbox_pin = admin_pin(inbox, true)?;
    let inputs = read_inputs(inbox)?;
    let pending = host.join("pki.pending");
    let final_dir = host.join("pki");
    absent(&pending)?;
    absent(&final_dir)?;
    // The fixed pending directory is a recovery witness. Failure never
    // publishes a partial enrollment and never adopts or overwrites existing keys.
    new_dir(&pending)?;
    let pending_pin = admin_pin(&pending, true)?;
    for ((name, _), (_, bytes)) in FILES.iter().zip(&inputs) {
        new_file(&pending.join(name), bytes)?;
    }
    let staged = read_inputs(&pending)?;
    validate(host)?;
    // All bytes remain pinned through validation. Recheck before dropping the
    // pins needed for rename; the administrator-only parent remains pinned.
    inventory(&pending, &FILES.map(|(name, _)| name), false)?;
    if !inputs.iter().zip(&staged).all(|(a, b)| a.1 == b.1) {
        return Err(IdentityDenied);
    }
    drop(staged);
    drop(pending_pin);
    if unsafe {
        MoveFileExW(
            path_wide(&pending).as_ptr(),
            path_wide(&final_dir).as_ptr(),
            MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        #[cfg(test)]
        eprintln!("ENROLLMENT_MOVE_ERROR={}", unsafe {
            windows_sys::Win32::Foundation::GetLastError()
        });
        return Err(IdentityDenied);
    }
    host_custody_inventory(host)?;
    let _final_pin = admin_pin(&final_dir, true)?;
    read_inputs(&final_dir)?;
    Ok(())
}

pub(super) fn delete_pin(path: &Path, directory: bool) -> Result<File, IdentityDenied> {
    let file = OpenOptions::new()
        .access_mode(GENERIC_READ | DELETE)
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
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || meta.is_dir() != directory
        || !exact_policy_acl(&crate::windows_acl_snapshot::trusted_file_aces(&file)?)
    {
        return Err(IdentityDenied);
    }
    if !directory {
        verify_receipt_file(&file)?;
    }
    Ok(file)
}

pub(super) fn discard_owned(host: &Path) -> Result<(), IdentityDenied> {
    let _host_pin = admin_pin(host, true)?;
    let mut dirs = Vec::new();
    for name in ["pki.pending", "pki"] {
        let path = host.join(name);
        if absent(&path).is_ok() {
            continue;
        }
        let directory = delete_pin(&path, true)?;
        inventory(&path, &FILES.map(|(name, _)| name), true)?;
        let mut files = Vec::new();
        for (name, _) in FILES {
            let file = path.join(name);
            if absent(&file).is_err() {
                files.push(delete_pin(&file, false)?);
            }
        }
        dirs.push((directory, files));
    }
    // Validate every existing object before deleting the first one.
    for (directory, files) in dirs {
        for file in files {
            delete_receipt(file)?;
        }
        delete_receipt(directory)?;
    }
    for name in ["pki.pending", "pki"] {
        absent(&host.join(name))?;
    }
    Ok(())
}

fn with_unregistered_installation(
    action: impl FnOnce(&Path, &OperatorPolicy) -> Result<(), IdentityDenied>,
) -> Result<(), IdentityDenied> {
    let _lock = CommissionLock::acquire()?;
    let root = fixed_root()?;
    let policy =
        OperatorPolicy::load_at_image(&root.join("RDesktopCommander.InteractionLauncher.exe"))?;
    absent(&root.join(RECEIPT))?;
    let manager = manager()?;
    let plan = RegistrationPlan::fixed(&root, &random_instance()?)?;
    ensure_absent(&manager, &plan)?;
    action(&root, &policy)
}

/// Import the independently issued fixed inbox. Only the public CA and
/// client certificate and host's own key are copied. Never starts SCM.
pub fn import_enrollment() -> Result<(), IdentityDenied> {
    with_unregistered_installation(|root, policy| {
        // New credentials require currently enabled and independently
        // admitted accounts. Retirement below must remain possible even
        // after either account has been disabled or revoked.
        super::identity::validate_existing_policy(policy.operator_sid(), policy.worker_sid())?;
        let commission = root.join("interaction-commission");
        let _commission_pin = admin_pin(&commission, true)?;
        stage_and_publish(
            &root.join("interaction-host"),
            &commission.join("enrollment-inbox"),
            validate_staged,
        )
    })
}

/// Explicit local retirement of admin-only imported or interrupted material.
/// Existing service records and receipts must be retired first. The inbox
/// belongs to the independent issuer and is never deleted by this command.
pub fn discard_enrollment() -> Result<(), IdentityDenied> {
    with_unregistered_installation(|root, _policy| discard_owned(&root.join("interaction-host")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "creates disposable administrator-owned NTFS enrollment; requires explicit administrative acceptance"]
    fn real_enrollment_stage_refuses_extra_keys_rolls_back_and_never_overwrites() {
        let temp = tempfile::tempdir().unwrap();
        let host = temp.path().join("interaction-host");
        let inbox = temp.path().join("inbox");
        new_dir(&host).unwrap();
        new_dir(&inbox).unwrap();
        new_dir(&host.join("runtime")).unwrap();
        new_dir(&host.join("dist")).unwrap();
        for name in [
            "RDesktopCommander.InteractionHost.exe",
            "runtime/node.exe",
            "dist/interaction-host.bundle.mjs",
        ] {
            new_file(&host.join(name), b"fixture").unwrap();
        }
        for (name, _) in FILES {
            new_file(
                &inbox.join(name),
                if name == "port.txt" {
                    b"44321"
                } else {
                    b"fixture"
                },
            )
            .unwrap();
        }
        new_file(&inbox.join("host.key"), b"never import").unwrap();
        assert!(stage_and_publish(&host, &inbox, |_| panic!("untrusted inbox admitted")).is_err());
        absent(&host.join("pki.pending")).unwrap();
        fs::remove_file(inbox.join("host.key")).unwrap();
        assert!(stage_and_publish(&host, &inbox, |_| Err(IdentityDenied)).is_err());
        absent(&host.join("pki")).unwrap();
        assert!(host.join("pki.pending/server.key").is_file());
        assert!(stage_and_publish(&host, &inbox, |_| panic!("pending adopted")).is_err());
        discard_owned(&host).unwrap();
        stage_and_publish(&host, &inbox, |root| {
            assert_eq!(
                fs::read(root.join("pki.pending/port.txt")).unwrap(),
                b"44321"
            );
            Ok(())
        })
        .unwrap();
        assert!(host.join("pki/server.key").is_file());
        assert!(
            stage_and_publish(&host, &inbox, |_| panic!("existing enrollment overwritten"))
                .is_err()
        );
        discard_owned(&host).unwrap();
        assert!(inbox.join("server.key").is_file());
        println!("WINDOWS_INTERACTION_ENROLLMENT_STAGING_PASS_NONRELEASE");
    }

    #[test]
    #[ignore = "requires real test PKI and exact built Node host bundle"]
    fn real_enrollment_import_validates_before_atomic_publish() {
        let fixture = PathBuf::from(std::env::var_os("RDC_TEST_ENROLLMENT_FIXTURE").unwrap());
        let node = PathBuf::from(std::env::var_os("RDC_TEST_ENROLLMENT_NODE").unwrap());
        let bundle = PathBuf::from(std::env::var_os("RDC_TEST_ENROLLMENT_BUNDLE").unwrap());
        assert!(fixture.is_absolute() && node.is_absolute() && bundle.is_absolute());
        let temp = tempfile::tempdir().unwrap();
        let host = temp.path().join("interaction-host");
        let inbox = temp.path().join("inbox");
        for dir in [&host, &inbox, &host.join("runtime"), &host.join("dist")] {
            new_dir(dir).unwrap();
        }
        new_file(
            &host.join("RDesktopCommander.InteractionHost.exe"),
            b"fixture",
        )
        .unwrap();
        new_file(&host.join("runtime/node.exe"), &fs::read(node).unwrap()).unwrap();
        new_file(
            &host.join("dist/interaction-host.bundle.mjs"),
            &fs::read(bundle).unwrap(),
        )
        .unwrap();
        for (name, _) in FILES {
            new_file(&inbox.join(name), &fs::read(fixture.join(name)).unwrap()).unwrap();
        }
        let server_key = inbox.join("server.key");
        fs::write(&server_key, fs::read(fixture.join("host.key")).unwrap()).unwrap();
        assert!(stage_and_publish(&host, &inbox, validate_staged).is_err());
        absent(&host.join("pki")).unwrap();
        assert!(host.join("pki.pending/server.key").is_file());
        discard_owned(&host).unwrap();
        fs::write(&server_key, fs::read(fixture.join("server.key")).unwrap()).unwrap();
        stage_and_publish(&host, &inbox, validate_staged).unwrap();
        assert_eq!(
            fs::read(host.join("pki/server.key")).unwrap(),
            fs::read(&server_key).unwrap()
        );
        discard_owned(&host).unwrap();
        assert!(server_key.is_file());
        println!("WINDOWS_INTERACTION_ENROLLMENT_CRYPTO_IMPORT_PASS_NONRELEASE");
    }
}
