//! Local administrative commissioning of already protected files.
#[cfg(windows)]
fn main() -> std::process::ExitCode {
    use jdc_authority_service::windows_interaction_service_registration as registration;
    use std::io::{self, BufRead, IsTerminal, Write};
    use std::process::ExitCode;
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args == ["--help"] {
        println!("rdc-interaction-commission check | register | remove-stopped");
        println!(
            "Check reports prerequisites only; it does not enroll identities or start services."
        );
        println!("Registration and removal require a locally prepared protected installation and administrative consent.");
        return ExitCode::SUCCESS;
    }
    if args.len() != 1
        || (args[0] != "check" && args[0] != "register" && args[0] != "remove-stopped")
    {
        return ExitCode::from(2);
    }
    let input = io::stdin();
    let output = io::stdout();
    if !input.is_terminal() || !output.is_terminal() {
        eprintln!("Interactive administrative console required.");
        return ExitCode::from(3);
    }
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    let mut session = 0;
    if unsafe { ProcessIdToSessionId(std::process::id(), &mut session) } == 0 || session == 0 {
        return ExitCode::from(3);
    }
    if args[0] == "check" {
        return match registration::check_prepared_installation() {
            Ok(()) => {
                println!("PREREQUISITES_PRESENT: no service or session started. Host custody and TLS still require independent verification.");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("{}", error.code());
                ExitCode::from(4)
            }
        };
    }
    let remove = args[0] == "remove-stopped";
    println!(
        "{}",
        if remove {
            "Remove only receipt-owned stopped interaction services?"
        } else {
            "Register independently prepared interaction services on demand?"
        }
    );
    print!("Type CONFIRM and press Enter: ");
    if output.lock().flush().is_err() {
        return ExitCode::from(3);
    }
    let mut answer = Vec::new();
    use std::io::Read;
    if input
        .lock()
        .take(16)
        .read_until(b'\n', &mut answer)
        .is_err()
        || (answer != b"CONFIRM\n" && answer != b"CONFIRM\r\n")
    {
        return ExitCode::from(3);
    }
    let result = if remove {
        registration::remove_stopped_services().map_err(|_| "E_INTERACTION_COMMISSION_INCOMPLETE")
    } else {
        registration::register_prepared_services().map_err(|error| error.code())
    };
    match result {
        Ok(()) => {
            println!("SCM operation complete. No session started.");
            ExitCode::SUCCESS
        }
        Err(code) => {
            eprintln!(
                "{code}. Preserve any ownership receipt; do not adopt or remove unknown services."
            );
            ExitCode::from(4)
        }
    }
}
#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
