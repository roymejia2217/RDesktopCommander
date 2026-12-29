#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
fn main() {
    use std::io::Write;
    use tunnel_local_rotation::{
        check_installed_enrollment_authority, control_installed, enroll_installed, package_quiesce,
        package_resume, remove_installed, EnrollmentInput, EnrollmentOutcome, ServiceAction,
        ServiceOutcome,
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

#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(1);
}
