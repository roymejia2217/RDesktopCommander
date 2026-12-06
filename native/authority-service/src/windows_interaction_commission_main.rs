//! Local administrative commissioning of already protected files.
#[cfg(windows)]
fn main() -> std::process::ExitCode {
    use jdc_authority_service::windows_interaction_service_registration as registration;
    use std::io::{self, BufRead, IsTerminal, Write};
    use std::process::ExitCode;
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args == ["--help"] {
        println!("rdc-interaction-commission register | remove-stopped");
        println!("Requires a locally prepared protected installation and administrative consent. Does not start services.");
        return ExitCode::SUCCESS;
    }
    if args.len() != 1 || (args[0] != "register" && args[0] != "remove-stopped") {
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
        registration::remove_stopped_services()
    } else {
        registration::register_prepared_services()
    };
    if result.is_ok() {
        println!("SCM operation complete. No session started.");
        ExitCode::SUCCESS
    } else {
        eprintln!("E_INTERACTION_COMMISSION_INCOMPLETE. Preserve the ownership receipt; do not adopt or remove unknown services.");
        ExitCode::from(4)
    }
}
#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
