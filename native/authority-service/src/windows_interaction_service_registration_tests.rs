use crate::windows_interaction_host::host_custody_inventory;
use crate::windows_interaction_service_registration::*;
use std::{ffi::OsStr, path::Path};
use windows_service::service::{ServiceSidType, ServiceStartType, ServiceState};

#[test]
fn owned_service_deactivation_has_explicit_fail_closed_transitions() {
    assert_eq!(
        quiescence_action(ServiceState::Stopped).unwrap(),
        QuiescenceAction::Complete
    );
    assert_eq!(
        quiescence_action(ServiceState::Running).unwrap(),
        QuiescenceAction::StopAndVerify
    );
    assert_eq!(
        quiescence_action(ServiceState::StopPending).unwrap(),
        QuiescenceAction::VerifyExit
    );
    for ambiguous in [
        ServiceState::StartPending,
        ServiceState::PausePending,
        ServiceState::Paused,
        ServiceState::ContinuePending,
    ] {
        assert!(quiescence_action(ambiguous).is_err(), "{ambiguous:?}");
    }
}

#[test]
fn decommission_sequence_is_resumable_and_rejects_unowned_service_state() {
    let base = DecommissionSnapshot::default();
    assert_eq!(
        next_decommission_stage(base).unwrap(),
        DecommissionStage::Complete
    );
    assert!(next_decommission_stage(DecommissionSnapshot {
        service_count: 1,
        ..base
    })
    .is_err());
    assert_eq!(
        next_decommission_stage(DecommissionSnapshot {
            receipt: true,
            service_count: 2,
            ..base
        })
        .unwrap(),
        DecommissionStage::RetireServices
    );
    assert_eq!(
        next_decommission_stage(DecommissionSnapshot {
            receipt: true,
            service_count: 1,
            ..base
        })
        .unwrap(),
        DecommissionStage::RetireServices
    );
    assert!(next_decommission_stage(DecommissionSnapshot {
        enrollment: true,
        ..base
    })
    .is_err());
    assert_eq!(
        next_decommission_stage(DecommissionSnapshot {
            enrollment: true,
            policy: true,
            ..base
        })
        .unwrap(),
        DecommissionStage::RetireEnrollment
    );
    assert_eq!(
        next_decommission_stage(DecommissionSnapshot {
            inbox: true,
            policy: true,
            ..base
        })
        .unwrap(),
        DecommissionStage::RetireInbox
    );
    assert_eq!(
        next_decommission_stage(DecommissionSnapshot {
            policy: true,
            ..base
        })
        .unwrap(),
        DecommissionStage::RetireIdentities
    );
    assert_eq!(
        next_decommission_stage(DecommissionSnapshot {
            operator: true,
            ..base
        })
        .unwrap(),
        DecommissionStage::RetireOperator
    );
    assert_eq!(
        next_decommission_stage(DecommissionSnapshot {
            operator: true,
            policy: true,
            ..base
        })
        .unwrap(),
        DecommissionStage::RetireIdentities
    );
    assert_eq!(
        next_decommission_stage(DecommissionSnapshot {
            local_pki: true,
            private_root: true,
            ..base
        })
        .unwrap(),
        DecommissionStage::RetireLocalIssuer
    );
    assert_eq!(
        next_decommission_stage(DecommissionSnapshot {
            private_root: true,
            ..base
        })
        .unwrap(),
        DecommissionStage::RetirePrivateRoot
    );
}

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
fn enrollment_inventory_is_exact_and_rejects_private_issuer_or_client_keys() {
    use std::fs;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("interaction-host");
    for folder in ["runtime", "dist", "pki"] {
        fs::create_dir_all(root.join(folder)).unwrap();
    }
    for name in [
        "RDesktopCommander.InteractionHost.exe",
        "runtime/node.exe",
        "dist/interaction-host.bundle.mjs",
        "pki/ca.pem",
        "pki/server.pem",
        "pki/server.key",
        "pki/host.pem",
        "pki/port.txt",
    ] {
        let bytes: &[u8] = if name == "pki/port.txt" {
            b"44321"
        } else {
            b"fixture"
        };
        fs::write(root.join(name), bytes).unwrap();
    }
    assert_eq!(host_custody_inventory(&root).unwrap().len(), 12);
    for name in [
        "pki/ca.key",
        "pki/host.key",
        "dist/extra.js",
        "runtime/extra.dll",
    ] {
        fs::write(root.join(name), b"unexpected").unwrap();
        assert!(host_custody_inventory(&root).is_err(), "{name}");
        fs::remove_file(root.join(name)).unwrap();
    }
    fs::remove_file(root.join("pki/host.pem")).unwrap();
    assert!(host_custody_inventory(&root).is_err());
}

#[test]
#[ignore = "creates disposable protected files and SCM records; requires explicit administrative acceptance"]
fn real_host_custody_is_granted_and_retired_for_only_the_registered_service_sid() {
    let dir = tempfile::Builder::new()
        .prefix("RDC Host Custody ")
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
    let plan = test_registration_plan(
        dir.path(),
        "0123456789abcdef0123456789abcdef",
        &format!("RDCCustodyTestLauncher{suffix}"),
        &format!("RDCCustodyTestHost{suffix}"),
    );
    test_host_custody_lifecycle(&plan).unwrap();
    println!("WINDOWS_INTERACTION_HOST_CUSTODY_PASS_NONRELEASE");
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
