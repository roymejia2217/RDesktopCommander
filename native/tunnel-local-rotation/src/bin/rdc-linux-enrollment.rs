#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
fn main() {
    use std::io::Write;
    use tunnel_local_rotation::{
        check_installed_enrollment_authority, check_installed_rotation_authority,
        control_installed, enroll_installed, package_quiesce, package_resume,
        recover_installed_rotation, remove_installed, rotate_installed, EnrollmentInput,
        EnrollmentOutcome, ServiceAction, ServiceOutcome,
    };
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if rustix::process::geteuid().as_raw() != 0 || rustix::process::getuid().as_raw() != 0 {
        std::process::exit(1);
    }
    let mode = args
        .first()
        .and_then(|v| v.to_str())
        .filter(|_| args.len() == 1);
    let action = match mode {
        Some("--start") => Some(ServiceAction::Start),
        Some("--stop") => Some(ServiceAction::Stop),
        Some("--restart") => Some(ServiceAction::Restart),
        _ => None,
    };
    if let Some(action) = action {
        match control_installed(action) {
            Ok(ServiceOutcome::Completed) => println!("state=operation_complete"),
            Ok(ServiceOutcome::RequiresInspection) => {
                println!("state=requires_inspection");
                std::process::exit(2);
            }
            Err(_) => {
                println!("state=denied");
                std::process::exit(1);
            }
        }
        return;
    }
    if mode == Some("--recover") {
        emit_rotation(recover_installed_rotation());
        return;
    }
    if mode == Some("--rotate") {
        use std::io::Read;
        if check_installed_rotation_authority().is_err() {
            println!("state=denied");
            std::process::exit(1);
        }
        println!("state=awaiting_input");
        if std::io::stdout().flush().is_err() {
            std::process::exit(1);
        }
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let mut key = zeroize::Zeroizing::new(Vec::with_capacity(8193));
            let result = std::io::stdin()
                .lock()
                .take(8193)
                .read_to_end(&mut key)
                .map(|_| key)
                .map_err(|_| tunnel_local_rotation::RotationDenied);
            let _ = sender.send(result);
        });
        let result = match receiver.recv_timeout(std::time::Duration::from_secs(30)) {
            Ok(Ok(key)) => rotate_installed(key),
            _ => Err(tunnel_local_rotation::RotationDenied),
        };
        emit_rotation(result);
        return;
    }
    let result = match mode {
        Some("--disconnect") => Some(remove_installed(false)),
        Some("--package-remove") => Some(remove_installed(true)),
        Some("--package-quiesce") => Some(package_quiesce()),
        Some("--package-resume") => Some(package_resume()),
        Some("--enroll") => None,
        _ => std::process::exit(1),
    };
    if let Some(result) = result {
        if result.is_ok() {
            println!("state=operation_complete");
        } else {
            println!("state=requires_inspection");
            std::process::exit(2);
        }
        return;
    }
    if check_installed_enrollment_authority().is_err() {
        println!("state=denied");
        std::process::exit(1);
    }
    println!("state=awaiting_input");
    if std::io::stdout().flush().is_err() {
        std::process::exit(1);
    }
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let result = EnrollmentInput::read_from(std::io::stdin().lock());
        let _ = sender.send(result);
    });
    let outcome = match receiver.recv_timeout(std::time::Duration::from_secs(30)) {
        Ok(result) => result.and_then(enroll_installed),
        Err(_) => Err(tunnel_local_rotation::RotationDenied),
    };
    match outcome {
        Ok(EnrollmentOutcome::LocalServiceStartedRemoteUnverified) => {
            println!("state=local_service_started_remote_unverified")
        }
        Ok(EnrollmentOutcome::RequiresInspection) => {
            println!("state=requires_inspection");
            std::process::exit(2);
        }
        Err(_) => {
            println!("state=denied");
            std::process::exit(1);
        }
    }
}

#[cfg(target_os = "linux")]
fn emit_rotation(
    result: Result<tunnel_local_rotation::RotationOutcome, tunnel_local_rotation::RotationDenied>,
) {
    use tunnel_local_rotation::RotationOutcome::*;
    let (state, status) = match result {
        Ok(ConfirmedRemoteUnverified) => ("rotation_confirmed_remote_unverified", 0),
        Ok(RecoveredProviderUnverified) => ("rotation_recovered_provider_unverified", 0),
        Ok(RejectedPriorRestored) => ("rotation_rejected_prior_restored", 2),
        Ok(UnverifiedPriorRestored) => ("rotation_unverified_prior_restored", 2),
        Ok(RequiresInspection) => ("requires_inspection", 2),
        Err(_) => ("denied", 1),
    };
    println!("state={state}");
    std::process::exit(status);
}

#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(1);
}
