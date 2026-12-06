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
    System::Threading::{WaitForSingleObject, CREATE_NO_WINDOW},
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
    validate_node_enrollment(host, "--validate-enrollment")
}

// A read-only pre-registration gate retains all twelve administrator-only
// host objects while Node validates the independently issued active keys.
// No network listener, service, or interactive token is started here.
pub(super) fn verify_installed_at(host: &Path) -> Result<(), IdentityDenied> {
    let _custody = HostCustodyTransition::prepare(host, None)?;
    validate_node_enrollment(host, "--verify-installed")
}

fn validate_node_enrollment(host: &Path, mode: &'static str) -> Result<(), IdentityDenied> {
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
        .arg(mode)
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
        .creation_flags(CREATE_NO_WINDOW)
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

// The fixed registrar executable and its parent form one closed installed
// identity. The issuer's inbox is the only permitted additional child.
const COMMISSION_EXE: &str = "RDesktopCommander.InteractionCommission.exe";
const INBOX: &str = "enrollment-inbox";
fn inspect_commission(root: &Path, expect_inbox: bool) -> Result<(File, File), IdentityDenied> {
    let commission = root.join("interaction-commission");
    inventory(
        &commission,
        if expect_inbox {
            &[COMMISSION_EXE, INBOX]
        } else {
            &[COMMISSION_EXE]
        },
        false,
    )?;
    let directory = open_host_acl_object(&commission, true)?;
    let executable = open_host_acl_object(&commission.join(COMMISSION_EXE), false)?;
    if executable.metadata().map_err(|_| IdentityDenied)?.len() == 0 {
        return Err(IdentityDenied);
    }
    Ok((directory, executable))
}
fn admin_or_trusted_installer(file: &File, admin: &Descriptor) -> Result<bool, IdentityDenied> {
    if file_has_acl(file, admin).unwrap_or(false) {
        return Ok(true);
    }
    super::identity::verify_installer_acl(file)?;
    Ok(false)
}
/// Prepare only an empty local administrator-only inbox. No issuer credentials
/// are created, imported, opened or adopted by this operation.
pub(super) fn prepare_inbox_at(root: &Path) -> Result<(), IdentityDenied> {
    let commission = root.join("interaction-commission");
    let inbox = commission.join(INBOX);
    let existing = absent(&inbox).is_err();
    let (directory, executable) = inspect_commission(root, existing)?;
    let admin = Descriptor::parse(RECEIPT_ACL)?;
    // An existing inbox is accepted only when it is exactly empty and already
    // administrator-owned; do not silently adopt any preinstalled credential.
    let _existing_pin = if existing {
        let file = admin_pin(&inbox, true)?;
        inventory(&inbox, &[], false)?;
        Some(file)
    } else {
        None
    };
    let dir_admin = admin_or_trusted_installer(&directory, &admin)?;
    let exe_admin = admin_or_trusted_installer(&executable, &admin)?;
    if !dir_admin {
        set_file_dacl(&directory, &admin)?;
    }
    if !exe_admin {
        set_file_dacl(&executable, &admin)?;
    }
    if !existing {
        new_dir(&inbox)?;
    }
    for file in [&directory, &executable] {
        if !file_has_acl(file, &admin)? {
            return Err(IdentityDenied);
        }
    }
    admin_pin(&inbox, true)?;
    inventory(&inbox, &[], false)?;
    inventory(&commission, &[COMMISSION_EXE, INBOX], false)?;
    Ok(())
}
/// Explicit post-revocation retirement. Only exact owned files are deleted;
/// the independently issued CA and remote-client keys never enter this path.
pub(super) fn discard_inbox_at(root: &Path) -> Result<(), IdentityDenied> {
    let commission = root.join("interaction-commission");
    let inbox = commission.join(INBOX);
    let (parent, exe) = inspect_commission(root, true)?;
    let admin = Descriptor::parse(RECEIPT_ACL)?;
    for file in [&parent, &exe] {
        if !file_has_acl(file, &admin)? {
            return Err(IdentityDenied);
        }
    }
    let _inbox_pin = admin_pin(&inbox, true)?;
    inventory(&inbox, &FILES.map(|(name, _)| name), true)?;
    let mut files = Vec::new();
    for (name, _) in FILES {
        let path = inbox.join(name);
        if absent(&path).is_err() {
            files.push(delete_pin(&path, false)?);
        }
    }
    // Inspect all objects before deleting anything. Foreign file names,
    // links, trustees, or open handles preserve every existing file.
    inventory(&inbox, &FILES.map(|(name, _)| name), true)?;
    drop(_inbox_pin);
    for file in files {
        delete_receipt(file)?;
    }
    let dir = delete_pin(&inbox, true)?;
    delete_receipt(dir)?;
    absent(&inbox)?;
    Ok(())
}
/// Transfer only the five bounded files from a separate, pre-protected local
/// issuer directory into the already prepared fixed inbox. An interruption
/// leaves a visible, protected partial inbox; it can only be discarded by
/// explicit administrative action. This does not validate trust or start TLS:
/// the separate import-enrollment operation must still validate all keys.
pub(super) fn stage_issuer_at(root: &Path, source: &Path) -> Result<(), IdentityDenied> {
    if !source.is_absolute() {
        return Err(IdentityDenied);
    }
    let issuer = fs::canonicalize(source).map_err(|_| IdentityDenied)?;
    let protected = fs::canonicalize(root).map_err(|_| IdentityDenied)?;
    if issuer.starts_with(&protected) {
        return Err(IdentityDenied);
    }
    let _issuer_pin = admin_pin(&issuer, true)?;
    let issued = read_inputs(&issuer)?;
    let commission = root.join("interaction-commission");
    let (directory, executable) = inspect_commission(root, true)?;
    let admin = Descriptor::parse(RECEIPT_ACL)?;
    for file in [&directory, &executable] {
        if !file_has_acl(file, &admin)? {
            return Err(IdentityDenied);
        }
    }
    let inbox = commission.join(INBOX);
    let _inbox_pin = admin_pin(&inbox, true)?;
    inventory(&inbox, &[], false)?;
    for ((name, _), (_, bytes)) in FILES.iter().zip(&issued) {
        new_file(&inbox.join(name), bytes)?;
    }
    let transferred = read_inputs(&inbox)?;
    if !issued.iter().zip(&transferred).all(|(a, b)| a.1 == b.1) {
        return Err(IdentityDenied);
    }
    inventory(&issuer, &FILES.map(|(name, _)| name), false)?;
    Ok(())
}
/// The issuer source must contain exactly five administrator-owned files.
/// No other file name, signing key, client key or mutable directory is read.
pub fn stage_external_issuer(source: &Path) -> Result<(), IdentityDenied> {
    with_unregistered_installation(|root, policy| {
        super::identity::validate_existing_policy(policy.operator_sid(), policy.worker_sid())?;
        absent(&root.join("interaction-host/pki"))?;
        absent(&root.join("interaction-host/pki.pending"))?;
        stage_issuer_at(root, source)
    })
}

/// Under a single admin confirmation and the existing global commission lock,
/// prepare the dedicated issuer inbox after installing the independent policy.
pub fn prepare_enrollment_inbox() -> Result<(), IdentityDenied> {
    with_unregistered_installation(|root, policy| {
        super::identity::validate_existing_policy(policy.operator_sid(), policy.worker_sid())?;
        absent(&root.join("interaction-host/pki"))?;
        absent(&root.join("interaction-host/pki.pending"))?;
        prepare_inbox_at(root)
    })
}
/// In this explicit operation only, delete the local issuer staging copies.
/// No external CA/server/client secret or actual issuer material is touched.
pub fn discard_enrollment_inbox() -> Result<(), IdentityDenied> {
    with_unregistered_installation(|root, _policy| {
        absent(&root.join("interaction-host/pki"))?;
        absent(&root.join("interaction-host/pki.pending"))?;
        discard_inbox_at(root)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "disposable Program Files registrar custody; explicit admin acceptance"]
    fn real_installed_issuer_inbox_is_prepared_and_retired_only_with_local_consent() {
        let root = tempfile::Builder::new()
            .prefix("RDC-Inbox-Bootstrap-")
            .tempdir_in(std::env::var_os("ProgramFiles").unwrap())
            .unwrap();
        let commission = root.path().join("interaction-commission");
        fs::create_dir(&commission).unwrap();
        fs::write(
            commission.join("RDesktopCommander.InteractionCommission.exe"),
            b"fixture",
        )
        .unwrap();
        let extra = commission.join("unapproved.dll");
        fs::write(&extra, b"foreign").unwrap();
        assert!(prepare_inbox_at(root.path()).is_err());
        assert!(!commission.join("enrollment-inbox").exists());
        fs::remove_file(extra).unwrap();
        prepare_inbox_at(root.path()).unwrap();
        prepare_inbox_at(root.path()).unwrap();
        let admin = Descriptor::parse(RECEIPT_ACL).unwrap();
        for (path, directory) in [
            (commission.clone(), true),
            (
                commission.join("RDesktopCommander.InteractionCommission.exe"),
                false,
            ),
            (commission.join("enrollment-inbox"), true),
        ] {
            assert!(
                file_has_acl(&open_host_acl_object(&path, directory).unwrap(), &admin).unwrap()
            );
        }
        let inbox = commission.join("enrollment-inbox");
        let extra = inbox.join("ca.key");
        new_file(&extra, b"must never leave").unwrap();
        assert!(discard_inbox_at(root.path()).is_err());
        assert!(extra.is_file());
        fs::remove_file(extra).unwrap();
        let other = tempfile::tempdir().unwrap();
        let issuer = other.path().join("issued");
        new_dir(&issuer).unwrap();
        for (name, _) in FILES {
            new_file(
                &issuer.join(name),
                if name == "port.txt" {
                    b"44321"
                } else {
                    b"fixture"
                },
            )
            .unwrap();
        }
        new_file(&issuer.join("ca.key"), b"foreign issuer signing key").unwrap();
        assert!(stage_issuer_at(root.path(), &issuer).is_err());
        assert_eq!(fs::read_dir(&inbox).unwrap().count(), 0);
        fs::remove_file(issuer.join("ca.key")).unwrap();
        // A subdirectory of the installed product cannot masquerade as a
        // separate issuer, even with the exact five protected files.
        let embedded = root.path().join("embedded-issuer");
        new_dir(&embedded).unwrap();
        for (name, _) in FILES {
            new_file(
                &embedded.join(name),
                if name == "port.txt" {
                    b"44321"
                } else {
                    b"fixture"
                },
            )
            .unwrap();
        }
        assert!(stage_issuer_at(root.path(), &embedded).is_err());
        fs::remove_dir_all(embedded).unwrap();
        stage_issuer_at(root.path(), &issuer).unwrap();
        assert!(stage_issuer_at(root.path(), &issuer).is_err());
        for (name, _) in FILES {
            assert_eq!(
                fs::read(inbox.join(name)).unwrap(),
                fs::read(issuer.join(name)).unwrap()
            );
        }
        assert!(prepare_inbox_at(root.path()).is_err());
        discard_inbox_at(root.path()).unwrap();
        assert!(!inbox.exists());
        assert!(commission
            .join("RDesktopCommander.InteractionCommission.exe")
            .is_file());
        println!("WINDOWS_INTERACTION_INSTALLED_INBOX_LIFECYCLE_PASS_NONRELEASE");
    }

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
