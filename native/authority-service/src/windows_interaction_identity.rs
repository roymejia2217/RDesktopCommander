//! Administrator-only enrollment of two distinct, pre-existing Windows users.
//! The policy and authorization ACLs are committed as a recoverable transaction.
use super::*;
#[path = "windows_interaction_identity_accounts.rs"]
mod accounts;
#[path = "windows_interaction_host_bootstrap.rs"]
mod host_bootstrap;
#[path = "windows_interaction_installer_acl.rs"]
mod installer_acl;
pub(super) fn verify_installer_acl(file: &File) -> Result<(), IdentityDenied> {
    installer_acl::trusted_baseline(file)
}
use host_bootstrap::bootstrap_host_at;
#[cfg(test)]
use host_bootstrap::host_pre_enrollment_objects;
fn validate_selected_identities(pair: &IdentityPair) -> Result<(), IdentityDenied> {
    validate_existing_policy(&pair.operator, &pair.worker)
}
pub(super) fn validate_pre_activation_operator(sid: &[u8]) -> Result<(), IdentityDenied> {
    accounts::validate_local_user_status(sid, true, true)
}
pub(super) fn validate_worker_sid(sid: &[u8]) -> Result<(), IdentityDenied> {
    accounts::validate_local_user(sid, false)
}
pub(super) fn validate_existing_policy(
    operator: &[u8],
    worker: &[u8],
) -> Result<(), IdentityDenied> {
    if operator == worker {
        return Err(IdentityDenied);
    }
    accounts::validate_local_user(operator, true)?;
    accounts::validate_local_user(worker, false)
}
use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_WRITE_THROUGH};

#[derive(Clone)]
struct IdentityPair {
    operator: Vec<u8>,
    worker: Vec<u8>,
    operator_text: String,
    worker_text: String,
}
impl IdentityPair {
    fn from_text(operator: &str, worker: &str) -> Result<Self, IdentityDenied> {
        use crate::windows_interaction_authorization::parse_account_sid;
        let operator_sid = parse_account_sid(operator)?;
        let worker_sid = parse_account_sid(worker)?;
        if operator_sid == worker_sid {
            return Err(IdentityDenied);
        }
        Ok(Self {
            operator: operator_sid,
            worker: worker_sid,
            operator_text: operator.into(),
            worker_text: worker.into(),
        })
    }
    fn bytes(&self) -> Result<Vec<u8>, IdentityDenied> {
        let wire = serde_json::json!({
            "version":1, "operatorSid":self.operator_text,
            "workerSid":self.worker_text,
        });
        let bytes = serde_json::to_vec(&wire).map_err(|_| IdentityDenied)?;
        if bytes.is_empty() || bytes.len() > 2048 {
            return Err(IdentityDenied);
        }
        Ok(bytes)
    }
}
fn policy_objects(root: &Path) -> Vec<(PathBuf, bool)> {
    vec![
        (root.into(), true),
        (
            root.join("RDesktopCommander.InteractionLauncher.exe"),
            false,
        ),
        (root.join("interaction-worker"), true),
        (
            root.join("interaction-worker/RDesktopCommander.InteractionWorker.exe"),
            false,
        ),
        (root.join("interaction-operator"), true),
        (
            root.join("interaction-operator/RDesktopCommander.InteractionOperator.exe"),
            false,
        ),
        (
            root.join("interaction-operator/RDesktopCommander.IssuedInteractionOperator.exe"),
            false,
        ),
    ]
}
// The installed root has ordinary maintenance descendants. Only the
// administrator and SYSTEM ACEs inherit; worker and operator grants never do.
const ROOT_MAINTENANCE_ACL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

fn role_acl(pair: &IdentityPair, index: usize) -> Result<Descriptor, IdentityDenied> {
    let role = if index < 4 {
        &pair.worker_text
    } else {
        &pair.operator_text
    };
    // Only the installed root contains ordinary inherited maintenance
    // descendants (native commissioner, uninstaller, runtime and package
    // metadata). Preserve inheritable SYSTEM/Administrators custody there.
    // Protected worker/operator objects still receive their own exact
    // noninheriting DACLs, and the worker's RX root ACE never propagates.
    let base = if index == 0 {
        ROOT_MAINTENANCE_ACL
    } else {
        RECEIPT_ACL
    };
    Descriptor::parse(&format!("{base}(A;;0x1200a9;;;{role})"))
}
fn policy_pin(path: &Path) -> Result<(File, IdentityPair), IdentityDenied> {
    let file = enrollment::admin_pin(path, false)?;
    let mut bytes = Vec::new();
    (&file)
        .take(2049)
        .read_to_end(&mut bytes)
        .map_err(|_| IdentityDenied)?;
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Wire {
        version: u8,
        operator_sid: String,
        worker_sid: String,
    }
    let wire: Wire = serde_json::from_slice(&bytes).map_err(|_| IdentityDenied)?;
    if wire.version != 1 {
        return Err(IdentityDenied);
    }
    let pair = IdentityPair::from_text(&wire.operator_sid, &wire.worker_sid)?;
    if pair.bytes()? != bytes {
        return Err(IdentityDenied);
    }
    Ok((file, pair))
}
fn inventory_role_directory(
    root: &Path,
    role: &str,
    executables: &[&str],
) -> Result<(), IdentityDenied> {
    let folder = root.join(role);
    let mut expected = executables
        .iter()
        .copied()
        .map(OsStr::new)
        .collect::<Vec<_>>();
    for entry in fs::read_dir(&folder).map_err(|_| IdentityDenied)? {
        let name = entry.map_err(|_| IdentityDenied)?.file_name();
        let index = expected
            .iter()
            .position(|item| *item == name.as_os_str())
            .ok_or(IdentityDenied)?;
        expected.swap_remove(index);
    }
    if expected.is_empty() {
        Ok(())
    } else {
        Err(IdentityDenied)
    }
}
struct RolePin {
    file: File,
    admin: bool,
    role: Descriptor,
}
fn pin_roles(
    root: &Path,
    pair: &IdentityPair,
    allow_partial: bool,
) -> Result<Vec<RolePin>, IdentityDenied> {
    inventory_role_directory(
        root,
        "interaction-worker",
        &["RDesktopCommander.InteractionWorker.exe"],
    )?;
    inventory_role_directory(
        root,
        "interaction-operator",
        &[
            "RDesktopCommander.InteractionOperator.exe",
            "RDesktopCommander.IssuedInteractionOperator.exe",
        ],
    )?;
    let admin = Descriptor::parse(RECEIPT_ACL)?;
    let mut objects = Vec::with_capacity(policy_objects(root).len());
    for (index, (path, directory)) in policy_objects(root).iter().enumerate() {
        let file = open_host_acl_object(path, *directory)?;
        if !directory && file.metadata().map_err(|_| IdentityDenied)?.len() == 0 {
            return Err(IdentityDenied);
        }
        let role = role_acl(pair, index)?;
        let admin_only = file_has_acl(&file, &admin).unwrap_or(false);
        let enrolled = file_has_acl(&file, &role).unwrap_or(false);
        if enrolled && !allow_partial {
            return Err(IdentityDenied);
        }
        if !admin_only && !enrolled {
            // A clean installer may inherit the standard read-only
            // Program Files ACL. Reject unknown trustees or any other
            // nonadministrative write access before changing one object.
            installer_acl::trusted_baseline(&file)?;
        }
        objects.push(RolePin {
            file,
            admin: !enrolled,
            role,
        });
    }
    Ok(objects)
}
// Decommissioning must not cut off the installed commissioner and Inno
// uninstaller. Keep maintenance inheritance on the root, but never propagate
// worker/operator grants or relax any role-specific executable DACL.
fn admin_restoration_acl(index: usize) -> Result<Descriptor, IdentityDenied> {
    Descriptor::parse(if index == 0 {
        ROOT_MAINTENANCE_ACL
    } else {
        RECEIPT_ACL
    })
}
fn restore_admin(objects: &[RolePin]) -> Result<(), IdentityDenied> {
    let expected: Vec<_> = (0..objects.len())
        .map(admin_restoration_acl)
        .collect::<Result<_, _>>()?;
    let mut failed = false;
    for (object, admin) in objects.iter().zip(expected.iter()).rev() {
        if !file_has_acl(&object.file, admin).unwrap_or(false)
            && set_file_dacl(&object.file, admin).is_err()
        {
            failed = true;
        }
    }
    if failed
        || objects
            .iter()
            .zip(expected.iter())
            .any(|(object, admin)| !file_has_acl(&object.file, admin).unwrap_or(false))
    {
        return Err(IdentityDenied);
    }
    Ok(())
}
fn stage_policy_at(
    root: &Path,
    pair: &IdentityPair,
    after_grant: impl FnOnce() -> Result<(), IdentityDenied>,
) -> Result<(), IdentityDenied> {
    let final_file = root.join("interaction-policy.json");
    let pending = root.join("interaction-policy.pending");
    enrollment::absent(&final_file)?;
    let pending_present = fs::symlink_metadata(&pending).is_ok();
    if pending_present {
        let (_pin, previous) = policy_pin(&pending)?;
        if previous.bytes()? != pair.bytes()? {
            return Err(IdentityDenied);
        }
    } else {
        enrollment::absent(&pending)?;
    }
    let objects = pin_roles(root, pair, pending_present)?;
    if !pending_present {
        enrollment::new_file(&pending, &pair.bytes()?)?;
    }
    let result = (|| {
        for object in &objects {
            if object.admin {
                set_file_dacl(&object.file, &object.role)?;
            }
        }
        for object in &objects {
            if !file_has_acl(&object.file, &object.role)? {
                return Err(IdentityDenied);
            }
        }
        after_grant()?;
        Ok(())
    })();
    if result.is_err() {
        // The pending file is the durable retry witness. No active policy.
        restore_admin(&objects)?;
        return result;
    }
    drop(objects);
    let (_pin, current) = policy_pin(&pending)?;
    if current.bytes()? != pair.bytes()? {
        return Err(IdentityDenied);
    }
    drop(_pin);
    if unsafe {
        MoveFileExW(
            enrollment::path_wide(&pending).as_ptr(),
            enrollment::path_wide(&final_file).as_ptr(),
            MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        let objects = pin_roles(root, pair, true)?;
        restore_admin(&objects)?;
        return Err(IdentityDenied);
    }
    let (_pin, saved) = policy_pin(&final_file)?;
    if saved.bytes()? != pair.bytes()? {
        return Err(IdentityDenied);
    }
    let objects = pin_roles(root, pair, true)?;
    if objects
        .iter()
        .any(|o| !file_has_acl(&o.file, &o.role).unwrap_or(false))
    {
        return Err(IdentityDenied);
    }
    Ok(())
}
fn discard_policy_at(root: &Path) -> Result<(), IdentityDenied> {
    let policy = root.join("interaction-policy.json");
    let pending = root.join("interaction-policy.pending");
    let final_exists = enrollment::absent(&policy).is_err();
    let stage_exists = enrollment::absent(&pending).is_err();
    if final_exists && stage_exists {
        return Err(IdentityDenied);
    }
    let source = if final_exists {
        &policy
    } else if stage_exists {
        &pending
    } else {
        return Err(IdentityDenied);
    };
    let (file, pair) = policy_pin(source)?;
    let objects = pin_roles(root, &pair, true)?;
    restore_admin(&objects)?;
    drop(objects);
    drop(file);
    let delete = enrollment::delete_pin(source, false)?;
    delete_receipt(delete)?;
    enrollment::absent(source)?;
    Ok(())
}
// One deterministic clean-install transition: harden host executable custody
// first, then publish the role-specific identity policy. An interrupted host
// hardening step is safely idempotent and never creates a usable policy.
fn prepare_fixed_installed_at(root: &Path, pair: &IdentityPair) -> Result<(), IdentityDenied> {
    bootstrap_host_at(&root.join("interaction-host"))?;
    stage_policy_at(root, pair, || Ok(()))
}
/// Read-only SAM admission check before installing or changing any role ACL.
pub fn check_provisioned_identities(operator: &str, worker: &str) -> Result<(), IdentityDenied> {
    let pair = IdentityPair::from_text(operator, worker)?;
    validate_selected_identities(&pair)
}
pub fn prepare_identities(operator: &str, worker: &str) -> Result<(), IdentityDenied> {
    let pair = IdentityPair::from_text(operator, worker)?;
    validate_selected_identities(&pair)?;
    let _lock = CommissionLock::acquire()?;
    let root = fixed_root()?;
    enrollment::absent(&root.join(RECEIPT))?;
    let manager = manager()?;
    ensure_absent(
        &manager,
        &RegistrationPlan::fixed(&root, &random_instance()?)?,
    )?;
    prepare_fixed_installed_at(&root, &pair)
}
pub fn discard_identities() -> Result<(), IdentityDenied> {
    let _lock = CommissionLock::acquire()?;
    let root = fixed_root()?;
    enrollment::absent(&root.join(RECEIPT))?;
    enrollment::absent(&root.join("interaction-host/pki"))?;
    enrollment::absent(&root.join("interaction-host/pki.pending"))?;
    enrollment::absent(&root.join("interaction-commission/enrollment-inbox"))?;
    let manager = manager()?;
    ensure_absent(
        &manager,
        &RegistrationPlan::fixed(&root, &random_instance()?)?,
    )?;
    discard_policy_at(&root)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn read_only_identity_role_preflight_refuses_same_sid_and_unknown_sam_users() {
        let operator = "S-1-5-21-10-20-30-1001";
        let worker = "S-1-5-21-10-20-30-1002";
        assert!(check_provisioned_identities(operator, operator).is_err());
        assert!(check_provisioned_identities(operator, worker).is_err());
    }

    #[test]
    fn operator_directory_requires_exact_console_and_issued_images() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("interaction-operator");
        fs::create_dir(&directory).unwrap();
        let expected = [
            "RDesktopCommander.InteractionOperator.exe",
            "RDesktopCommander.IssuedInteractionOperator.exe",
        ];
        fs::write(directory.join(expected[0]), b"fixture").unwrap();
        assert!(inventory_role_directory(root.path(), "interaction-operator", &expected).is_err());
        fs::write(directory.join(expected[1]), b"fixture").unwrap();
        assert!(inventory_role_directory(root.path(), "interaction-operator", &expected).is_ok());
        fs::write(directory.join("extra.exe"), b"fixture").unwrap();
        assert!(inventory_role_directory(root.path(), "interaction-operator", &expected).is_err());
    }

    #[test]
    fn installed_root_worker_acl_allows_only_admin_inheritance_and_loader_accepts_it() {
        use crate::windows_issued_client::CrossSessionInteractionWorker as Worker;
        let roles =
            IdentityPair::from_text("S-1-5-21-10-20-30-1001", "S-1-5-21-10-20-30-1002").unwrap();
        let root = role_acl(&roles, 0).unwrap().aces().unwrap();
        let image = role_acl(&roles, 1).unwrap().aces().unwrap();
        assert!(!Worker::exact_image_acl(&root, &roles.worker));
        assert!(Worker::exact_root_acl(&root, &roles.worker));
        assert!(Worker::exact_image_acl(&image, &roles.worker));
        assert!(!Worker::exact_root_acl(&image, &roles.worker));
        let mut inherited_worker = root.clone();
        let worker_ace = inherited_worker
            .iter_mut()
            .find(|ace| ace[8..] == roles.worker)
            .unwrap();
        worker_ace[1] = 3; // An inheritable desktop/user grant is forbidden.
        assert!(!Worker::exact_root_acl(&inherited_worker, &roles.worker));
        let mut unauthorized_admin_flags = root.clone();
        unauthorized_admin_flags[0][1] |= 0x10; // No foreign inheritance flags.
        assert!(!Worker::exact_root_acl(
            &unauthorized_admin_flags,
            &roles.worker
        ));
    }
    #[test]
    fn installed_role_root_preserves_admin_inheritance_for_unmodified_maintenance_files() {
        // The installer, native commissioner and runtime are not themselves
        // assigned worker/operator role ACLs. They must keep inherited SYSTEM
        // and Administrators access after the root is protected. Without OI/CI
        // admin entries, Windows resolves their inherited DACL to *zero* ACEs
        // and even the official receipt-owned uninstaller becomes inaccessible.
        let pair =
            IdentityPair::from_text("S-1-5-21-10-20-30-1001", "S-1-5-21-10-20-30-1002").unwrap();
        let root = role_acl(&pair, 0).unwrap();
        let entries = root.aces().unwrap();
        assert_eq!(entries.len(), 3, "root retains exact three-role ACL");
        let inherited = entries
            .iter()
            .map(|ace| ace[1] & 0x03) // OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
            .collect::<Vec<_>>();
        assert_eq!(
            inherited.iter().filter(|&&flag| flag == 0x03).count(),
            2,
            "SYSTEM and Administrators must propagate read/write maintenance custody"
        );
        assert_eq!(
            inherited.iter().filter(|&&flag| flag == 0).count(),
            1,
            "the interactive worker must not inherit into private descendants"
        );
        for index in 1..8 {
            assert!(
                role_acl(&pair, index)
                    .unwrap()
                    .aces()
                    .unwrap()
                    .iter()
                    .all(|ace| ace[1] & 0x03 == 0),
                "role-specific files and directories must remain noninheriting"
            );
        }
    }

    #[test]
    fn role_retirement_preserves_inheritable_admin_root_and_denies_worker_inheritance() {
        let root = admin_restoration_acl(0).unwrap().aces().unwrap();
        assert_eq!(
            root.len(),
            2,
            "retired root contains only SYSTEM and Administrators"
        );
        assert_eq!(
            root.iter().filter(|ace| ace[1] & 0x03 == 0x03).count(),
            2,
            "SYSTEM and Administrators must inherit into unmodified native maintenance files"
        );
        for index in 1..7 {
            let restored = admin_restoration_acl(index).unwrap().aces().unwrap();
            assert_eq!(restored.len(), 2);
            assert!(
                restored.iter().all(|ace| ace[1] & 0x03 == 0),
                "worker/operator role objects must remain noninheriting"
            );
        }
    }

    #[test]
    fn identity_roles_reject_same_account_and_noncanonical_sid() {
        let operator = "S-1-5-21-10-20-30-1001";
        let worker = "S-1-5-21-10-20-30-1002";
        assert!(IdentityPair::from_text(operator, operator).is_err());
        assert!(IdentityPair::from_text("S-1-5-21-01-20-30-1001", worker).is_err());
        assert!(IdentityPair::from_text(operator, "S-1-5-18").is_err());
        assert!(IdentityPair::from_text(operator, worker).is_ok());
    }

    #[test]
    #[ignore = "actual clean Program Files native layout and ACLs, no system service"]
    fn real_clean_install_prepares_host_and_identities_in_one_transaction() {
        let root = tempfile::Builder::new()
            .prefix("RDC-Full-Identity-")
            .tempdir_in(std::env::var_os("ProgramFiles").unwrap())
            .unwrap();
        for path in [
            "interaction-host",
            "interaction-host/runtime",
            "interaction-host/dist",
            "interaction-worker",
            "interaction-operator",
            "interaction-commission",
        ] {
            fs::create_dir(root.path().join(path)).unwrap();
        }
        for path in [
            "RDesktopCommander.InteractionLauncher.exe",
            "interaction-worker/RDesktopCommander.InteractionWorker.exe",
            "interaction-operator/RDesktopCommander.InteractionOperator.exe",
            "interaction-operator/RDesktopCommander.IssuedInteractionOperator.exe",
            "interaction-host/RDesktopCommander.InteractionHost.exe",
            "interaction-host/runtime/node.exe",
            "interaction-host/dist/interaction-host.bundle.mjs",
            "interaction-commission/RDesktopCommander.InteractionCommission.exe",
            "unins000.exe",
        ] {
            fs::write(root.path().join(path), b"fixture").unwrap();
        }
        let maintenance = [
            "interaction-commission/RDesktopCommander.InteractionCommission.exe",
            "unins000.exe",
        ];
        let pair =
            IdentityPair::from_text("S-1-5-21-10-20-30-1001", "S-1-5-21-10-20-30-1002").unwrap();
        let extra = root.path().join("interaction-host/dist/unapproved.js");
        fs::write(&extra, b"unapproved").unwrap();
        assert!(prepare_fixed_installed_at(root.path(), &pair).is_err());
        assert!(enrollment::absent(&root.path().join("interaction-policy.pending")).is_ok());
        fs::remove_file(extra).unwrap();
        prepare_fixed_installed_at(root.path(), &pair).unwrap();
        // Real NTFS regression: the DACL returned by Windows on the actual
        // Program Files directory must be accepted as a root, never an EXE.
        let pinned_root = open_host_acl_object(root.path(), true).unwrap();
        let actual_root_aces =
            crate::windows_acl_snapshot::trusted_file_aces(&pinned_root).unwrap();
        let worker_acl =
            crate::windows_issued_client::CrossSessionInteractionWorker::exact_root_acl(
                &actual_root_aces,
                &pair.worker,
            );
        assert!(
            worker_acl,
            "legitimate native root maintenance inheritance rejected"
        );
        assert!(
            !crate::windows_issued_client::CrossSessionInteractionWorker::exact_image_acl(
                &actual_root_aces,
                &pair.worker,
            )
        );
        drop(pinned_root);
        for name in maintenance {
            assert_eq!(
                fs::read(root.path().join(name)).unwrap(),
                b"fixture",
                "activation must not sever admin access to the commissioner or uninstaller"
            );
        }
        let admin = Descriptor::parse(RECEIPT_ACL).unwrap();
        for (path, directory) in host_pre_enrollment_objects(&root.path().join("interaction-host"))
        {
            assert!(
                file_has_acl(&open_host_acl_object(&path, directory).unwrap(), &admin).unwrap()
            );
        }
        assert!(enrollment::pin_unenrolled_host(&root.path().join("interaction-host")).is_ok());
        let (_policy, persisted) =
            policy_pin(&root.path().join("interaction-policy.json")).unwrap();
        assert_eq!(persisted.bytes().unwrap(), pair.bytes().unwrap());
        let roles = pin_roles(root.path(), &pair, true).unwrap();
        assert!(roles
            .iter()
            .all(|role| file_has_acl(&role.file, &role.role).unwrap()));
        drop(roles);
        drop(_policy);
        discard_policy_at(root.path()).unwrap();
        assert!(enrollment::absent(&root.path().join("interaction-policy.json")).is_ok());
        for name in maintenance {
            assert_eq!(
                fs::read(root.path().join(name)).unwrap(),
                b"fixture",
                "native decommission must retain admin access for actual uninstallation"
            );
        }
        println!("WINDOWS_INTERACTION_CLEAN_INSTALLED_IDENTITY_BOOTSTRAP_PASS_NONRELEASE");
    }

    #[test]
    #[ignore = "actual clean Program Files ACL, fixed Node validation and disposable test PKI"]
    fn real_clean_install_to_independent_crypto_enrollment_and_retirement() {
        let fixture = PathBuf::from(std::env::var_os("RDC_TEST_ENROLLMENT_FIXTURE").unwrap());
        let node = PathBuf::from(std::env::var_os("RDC_TEST_ENROLLMENT_NODE").unwrap());
        let bundle = PathBuf::from(std::env::var_os("RDC_TEST_ENROLLMENT_BUNDLE").unwrap());
        assert!(fixture.is_absolute() && node.is_absolute() && bundle.is_absolute());
        let temp = tempfile::Builder::new()
            .prefix("RDC-Full-Enrollment-")
            .tempdir_in(std::env::var_os("ProgramFiles").unwrap())
            .unwrap();
        let root = temp.path();
        let host = root.join("interaction-host");
        for path in [
            "interaction-host",
            "interaction-host/dist",
            "interaction-host/runtime",
            "interaction-operator",
            "interaction-worker",
        ] {
            fs::create_dir(root.join(path)).unwrap();
        }
        for path in [
            "RDesktopCommander.InteractionLauncher.exe",
            "interaction-operator/RDesktopCommander.InteractionOperator.exe",
            "interaction-operator/RDesktopCommander.IssuedInteractionOperator.exe",
            "interaction-worker/RDesktopCommander.InteractionWorker.exe",
            "interaction-host/RDesktopCommander.InteractionHost.exe",
        ] {
            fs::write(root.join(path), b"fixture").unwrap();
        }
        fs::write(host.join("runtime/node.exe"), fs::read(node).unwrap()).unwrap();
        fs::write(
            host.join("dist/interaction-host.bundle.mjs"),
            fs::read(bundle).unwrap(),
        )
        .unwrap();
        let pair =
            IdentityPair::from_text("S-1-5-21-10-20-30-1001", "S-1-5-21-10-20-30-1002").unwrap();
        prepare_fixed_installed_at(root, &pair).unwrap();
        let commission = root.join("interaction-commission");
        enrollment::new_dir(&commission).unwrap();
        enrollment::new_file(
            &commission.join("RDesktopCommander.InteractionCommission.exe"),
            b"fixture",
        )
        .unwrap();
        enrollment::prepare_inbox_at(root).unwrap();
        let inbox = commission.join("enrollment-inbox");
        let issuer = tempfile::tempdir().unwrap();
        let issued = issuer.path().join("independent");
        enrollment::new_dir(&issued).unwrap();
        for name in ["ca.pem", "server.pem", "server.key", "host.pem", "port.txt"] {
            enrollment::new_file(&issued.join(name), &fs::read(fixture.join(name)).unwrap())
                .unwrap();
        }
        enrollment::stage_issuer_at(root, &issued).unwrap();
        enrollment::stage_and_publish(&host, &inbox, enrollment::validate_staged).unwrap();
        enrollment::verify_installed_at(&host).unwrap();
        // The active enrollment must remain invalid if the actual installed
        // server key is replaced; no listener or service can be started.
        let installed_key = host.join("pki/server.key");
        let valid_key = fs::read(&installed_key).unwrap();
        fs::write(&installed_key, b"replaced-key").unwrap();
        assert!(enrollment::verify_installed_at(&host).is_err());
        fs::write(&installed_key, valid_key).unwrap();
        enrollment::verify_installed_at(&host).unwrap();
        // Exact preflight rejects unexpected executable content or a signing
        // key inside the active tree, even when the five issued files are valid.
        for unexpected in ["dist/unapproved.js", "pki/ca.key"] {
            let path = host.join(unexpected);
            fs::write(&path, b"not-authorized").unwrap();
            assert!(enrollment::verify_installed_at(&host).is_err());
            fs::remove_file(path).unwrap();
            enrollment::verify_installed_at(&host).unwrap();
        }
        assert!(crate::windows_interaction_host::HostPayload::check_required_layout(&host).is_ok());
        assert_eq!(
            crate::windows_interaction_host::host_custody_inventory(&host)
                .unwrap()
                .len(),
            12
        );
        assert!(!host.join("pki/ca.key").exists());
        assert!(!host.join("pki/host.key").exists());
        enrollment::discard_owned(&host).unwrap();
        // The protected local staging copy and externally issued source have
        // distinct ownership and separate explicit retirement operations.
        assert!(inbox.join("server.key").is_file());
        enrollment::discard_inbox_at(root).unwrap();
        assert!(issued.join("server.key").is_file());
        discard_policy_at(root).unwrap();
        assert!(!root.join("interaction-policy.json").exists());
        assert!(!host.join("pki").exists());
        assert!(!inbox.exists());
        println!("WINDOWS_INTERACTION_CLEAN_INSTALL_CRYPTO_RETIREMENT_PASS_NONRELEASE");
    }

    #[test]
    #[ignore = "disposable actual Program Files host tree and ACL changes; explicit admin acceptance"]
    fn real_installed_host_bootstrap_hardens_only_exact_safe_files() {
        let program_files = PathBuf::from(std::env::var_os("ProgramFiles").unwrap());
        let dir = tempfile::Builder::new()
            .prefix("RDC-Host-Bootstrap-")
            .tempdir_in(&program_files)
            .unwrap();
        let host = dir.path().join("interaction-host");
        fs::create_dir(&host).unwrap();
        fs::create_dir(host.join("runtime")).unwrap();
        fs::create_dir(host.join("dist")).unwrap();
        for name in [
            "RDesktopCommander.InteractionHost.exe",
            "runtime/node.exe",
            "dist/interaction-host.bundle.mjs",
        ] {
            fs::write(host.join(name), b"fixture").unwrap();
        }
        let admin = Descriptor::parse(RECEIPT_ACL).unwrap();
        let host_root = open_host_acl_object(&host, true).unwrap();
        assert!(!file_has_acl(&host_root, &admin).unwrap_or(false));
        drop(host_root);
        let extra = host.join("dist/extra.js");
        fs::write(&extra, b"unapproved").unwrap();
        assert!(bootstrap_host_at(&host).is_err());
        assert!(
            !file_has_acl(&open_host_acl_object(&host, true).unwrap(), &admin).unwrap_or(false)
        );
        fs::remove_file(&extra).unwrap();
        // A crash after protecting only one original installer object must
        // not prevent identical retry from protecting the other five.
        let partial = open_host_acl_object(&host.join("runtime/node.exe"), false).unwrap();
        set_file_dacl(&partial, &admin).unwrap();
        drop(partial);
        bootstrap_host_at(&host).unwrap();
        bootstrap_host_at(&host).unwrap();
        for (path, directory) in host_pre_enrollment_objects(&host) {
            assert!(
                file_has_acl(&open_host_acl_object(&path, directory).unwrap(), &admin).unwrap()
            );
        }
        assert!(enrollment::pin_unenrolled_host(&host).is_ok());
        assert!(!host.join("pki").is_dir());
        println!("WINDOWS_INTERACTION_HOST_INSTALL_BOOTSTRAP_PASS_NONRELEASE");
    }

    #[test]
    #[ignore = "inspects a disposable real Program Files inheritance; requires admin"]
    fn real_programfiles_baseline_is_safe_to_prepare_without_modifying_package_acl() {
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let root = PathBuf::from(std::env::var_os("ProgramFiles").unwrap()).join(format!(
            "RDC-Installer-Baseline-{}",
            random_instance().unwrap()
        ));
        fs::create_dir(&root).unwrap();
        let cleanup = Cleanup(root.clone());
        let file = root.join("fixture.exe");
        fs::write(&file, b"fixture").unwrap();
        let dir_handle = open_host_acl_object(&root, true).unwrap();
        let file_handle = open_host_acl_object(&file, false).unwrap();
        installer_acl::trusted_baseline(&dir_handle).unwrap();
        installer_acl::trusted_baseline(&file_handle).unwrap();
        drop(file_handle);
        drop(dir_handle);
        drop(cleanup);
        assert!(!root.exists());
        println!("WINDOWS_INTERACTION_REAL_PROGRAMFILES_INHERITANCE_PASS_NONRELEASE");
    }

    #[test]
    #[ignore = "disposable real Win32 ACL bootstrap; requires explicit administrative acceptance"]
    fn real_inherited_installer_readonly_custody_is_hardened_without_adopting_writers() {
        use windows_sys::Win32::{
            Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE},
            Security::SECURITY_ATTRIBUTES,
            Storage::FileSystem::{
                CreateDirectoryW, CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL,
                FILE_FLAG_OPEN_REPARSE_POINT,
            },
        };
        let temp = tempfile::tempdir().unwrap();
        let parent = temp.path().join("protected-parent");
        enrollment::new_dir(&parent).unwrap();
        let root = parent.join("installed");
        let safe = Descriptor::parse(
            "O:BAD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;0x1200a9;;;S-1-5-32-545)(A;ID;0x1200a9;;;AC)(A;ID;0x1200a9;;;S-1-15-2-2)").unwrap();
        let unsafe_acl =
            Descriptor::parse("O:BAD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;S-1-5-32-545)")
                .unwrap();
        let attributes = |acl: &Descriptor| SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: acl.0,
            bInheritHandle: 0,
        };
        let create_dir = |path: &Path, acl: &Descriptor| {
            assert_ne!(
                unsafe { CreateDirectoryW(enrollment::path_wide(path).as_ptr(), &attributes(acl)) },
                0
            );
        };
        let create_file = |path: &Path, acl: &Descriptor| {
            let raw = unsafe {
                CreateFileW(
                    enrollment::path_wide(path).as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    &attributes(acl),
                    CREATE_NEW,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                    ptr::null_mut(),
                )
            };
            assert_ne!(raw, INVALID_HANDLE_VALUE);
            let mut file = unsafe { File::from_raw_handle(raw) };
            file.write_all(b"fixture").unwrap();
            file.sync_all().unwrap();
        };
        create_dir(&root, &safe);
        for name in ["interaction-worker", "interaction-operator"] {
            create_dir(&root.join(name), &safe);
        }
        for name in [
            "RDesktopCommander.InteractionLauncher.exe",
            "interaction-worker/RDesktopCommander.InteractionWorker.exe",
            "interaction-operator/RDesktopCommander.InteractionOperator.exe",
            "interaction-operator/RDesktopCommander.IssuedInteractionOperator.exe",
        ] {
            create_file(&root.join(name), &safe);
        }
        let pair =
            IdentityPair::from_text("S-1-5-21-10-20-30-1001", "S-1-5-21-10-20-30-1002").unwrap();
        assert!(stage_policy_at(&root, &pair, || Ok(())).is_ok());
        assert!(root.join("interaction-policy.json").is_file());
        discard_policy_at(&root).unwrap();
        let bad = parent.join("untrusted");
        create_dir(&bad, &unsafe_acl);
        for name in ["interaction-worker", "interaction-operator"] {
            create_dir(&bad.join(name), &safe);
        }
        for name in [
            "RDesktopCommander.InteractionLauncher.exe",
            "interaction-worker/RDesktopCommander.InteractionWorker.exe",
            "interaction-operator/RDesktopCommander.InteractionOperator.exe",
            "interaction-operator/RDesktopCommander.IssuedInteractionOperator.exe",
        ] {
            create_file(&bad.join(name), &safe);
        }
        assert!(stage_policy_at(&bad, &pair, || Ok(())).is_err());
        assert!(!bad.join("interaction-policy.pending").exists());
        println!("WINDOWS_INTERACTION_INSTALLER_ACL_HARDENING_PASS_NONRELEASE");
    }

    #[test]
    #[ignore = "creates disposable protected NTFS objects; explicit admin acceptance"]
    fn real_identity_policy_is_recoverable_and_uses_minimum_roles() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("RDC identity test");
        enrollment::new_dir(&root).unwrap();
        for name in ["interaction-worker", "interaction-operator"] {
            enrollment::new_dir(&root.join(name)).unwrap();
        }
        for name in [
            "RDesktopCommander.InteractionLauncher.exe",
            "interaction-worker/RDesktopCommander.InteractionWorker.exe",
            "interaction-operator/RDesktopCommander.InteractionOperator.exe",
            "interaction-operator/RDesktopCommander.IssuedInteractionOperator.exe",
        ] {
            enrollment::new_file(&root.join(name), b"fixture").unwrap();
        }
        let pair =
            IdentityPair::from_text("S-1-5-21-10-20-30-1001", "S-1-5-21-10-20-30-1002").unwrap();
        assert!(stage_policy_at(&root, &pair, || Err(IdentityDenied)).is_err());
        assert!(root.join("interaction-policy.pending").is_file());
        assert!(!root.join("interaction-policy.json").exists());
        // A second principal may never claim another principal's durable
        // witness, even when the service has not been registered.
        let unrelated =
            IdentityPair::from_text("S-1-5-21-10-20-30-1003", "S-1-5-21-10-20-30-1002").unwrap();
        assert!(stage_policy_at(&root, &unrelated, || Ok(())).is_err());
        // Simulate abrupt interruption after exactly one DACL was updated
        // rather than an ordinary failure path that restored all DACLs.
        let partial = pin_roles(&root, &pair, true).unwrap();
        set_file_dacl(&partial[0].file, &partial[0].role).unwrap();
        drop(partial);
        stage_policy_at(&root, &pair, || Ok(())).unwrap();
        assert!(root.join("interaction-policy.json").is_file());
        assert!(stage_policy_at(&root, &pair, || Ok(())).is_err());
        let admin = Descriptor::parse(RECEIPT_ACL).unwrap();
        assert!(file_has_acl(
            &open_host_acl_object(&root.join("interaction-policy.json"), false).unwrap(),
            &admin
        )
        .unwrap());
        discard_policy_at(&root).unwrap();
        assert!(!root.join("interaction-policy.json").exists());
        assert!(!root.join("interaction-policy.pending").exists());
        for (index, (path, directory)) in policy_objects(&root).into_iter().enumerate() {
            let file = open_host_acl_object(&path, directory).unwrap();
            let expected = admin_restoration_acl(index).unwrap();
            assert!(
                file_has_acl(&file, &expected).unwrap(),
                "retired object must have its exact maintenance ACL: {}",
                path.display()
            );
            assert!(
                !file_has_acl(&file, &role_acl(&pair, index).unwrap()).unwrap(),
                "retired object must not retain role grants: {}",
                path.display()
            );
        }
        println!("WINDOWS_INTERACTION_IDENTITY_POLICY_PASS_NONRELEASE");
    }
}
