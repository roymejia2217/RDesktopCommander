use crate::windows_interaction_service_registration::*;
use std::{ffi::OsStr, path::Path};
use windows_service::service::{ServiceSidType, ServiceStartType};

#[test]
fn clean_host_layout_refuses_missing_or_invalid_enrollment_before_registration() {
    use crate::windows_interaction_host::{HostLayoutFailure, HostPayload};
    use std::fs;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("interaction-host");
    assert_eq!(
        HostPayload::check_required_layout(&root),
        Err(HostLayoutFailure::Payload)
    );
    for name in ["runtime", "dist"] {
        fs::create_dir_all(root.join(name)).unwrap();
    }
    for name in [
        "RDesktopCommander.InteractionHost.exe",
        "runtime/node.exe",
        "dist/interaction-host.bundle.mjs",
    ] {
        fs::write(root.join(name), b"fixture").unwrap();
    }
    assert_eq!(
        HostPayload::check_required_layout(&root),
        Err(HostLayoutFailure::Enrollment)
    );
    fs::create_dir(root.join("pki")).unwrap();
    for name in ["ca.pem", "server.pem", "server.key", "host.pem"] {
        fs::write(root.join("pki").join(name), b"fixture").unwrap();
    }
    let port = root.join("pki/port.txt");
    fs::write(&port, b"44321").unwrap();
    assert_eq!(HostPayload::check_required_layout(&root), Ok(()));
    fs::write(root.join("pki/server.key"), []).unwrap();
    assert_eq!(
        HostPayload::check_required_layout(&root),
        Err(HostLayoutFailure::Enrollment)
    );
    fs::write(root.join("pki/server.key"), vec![0u8; 65537]).unwrap();
    assert_eq!(
        HostPayload::check_required_layout(&root),
        Err(HostLayoutFailure::Enrollment)
    );
    fs::write(root.join("pki/server.key"), b"fixture").unwrap();
    fs::remove_file(&port).unwrap();
    fs::create_dir(&port).unwrap();
    assert_eq!(
        HostPayload::check_required_layout(&root),
        Err(HostLayoutFailure::Enrollment)
    );
}

#[test]
fn fixed_registration_defines_two_distinct_disabled_services_without_launch_arguments() {
    let root = Path::new(r"C:\Program Files\RDesktopCommander Managed Candidate");
    let plan = RegistrationPlan::fixed(root, "0123456789abcdef0123456789abcdef").unwrap();
    let launcher = plan.launcher.info();
    let host = plan.host.info();
    assert_eq!(
        launcher.name,
        OsStr::new("RDesktopCommanderInteractionLauncher")
    );
    assert_eq!(host.name, OsStr::new("RDesktopCommanderInteractionHost"));
    assert_eq!(launcher.account_name, None);
    assert_eq!(
        host.account_name.as_deref(),
        Some(OsStr::new(r"NT SERVICE\RDesktopCommanderInteractionHost"))
    );
    assert_eq!(launcher.start_type, ServiceStartType::Disabled);
    assert_eq!(host.start_type, ServiceStartType::Disabled);
    assert!(launcher.launch_arguments.is_empty() && host.launch_arguments.is_empty());
    assert_eq!(plan.launcher.sid_type, ServiceSidType::Unrestricted);
    assert_eq!(plan.host.sid_type, ServiceSidType::Restricted);
    assert_eq!(plan.host.privileges, &["SeChangeNotifyPrivilege"]);
    assert_ne!(launcher.display_name, host.display_name);
    assert!(RegistrationPlan::fixed(root, "bad").is_err());
}

#[test]
#[ignore = "creates and removes two disposable SCM records; requires explicit administrative acceptance"]
fn real_scm_registration_is_on_demand_collision_safe_and_rolls_back_on_failure() {
    let dir = tempfile::Builder::new()
        .prefix("RDC SCM registration ")
        .tempdir()
        .unwrap();
    let suffix = dir
        .path()
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .split_whitespace()
        .last()
        .unwrap();
    let launcher = format!("RDCRegistrationTestLauncher{suffix}");
    let host = format!("RDCRegistrationTestHost{suffix}");
    let plan = test_registration_plan(
        dir.path(),
        "0123456789abcdef0123456789abcdef",
        &launcher,
        &host,
    );
    test_receipt_lifecycle(dir.path()).unwrap();
    test_deferred_delete(&plan).unwrap();
    test_register_and_remove(&plan, true).unwrap();
    test_register_and_remove(&plan, false).unwrap();
    println!("WINDOWS_INTERACTION_REGISTRATION_ROLLBACK_PASS_NONRELEASE");
}
