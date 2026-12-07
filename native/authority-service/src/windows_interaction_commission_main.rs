//! Local administrative commissioning of already protected files.
#[cfg(windows)]
fn main() -> std::process::ExitCode {
    use jdc_authority_service::windows_interaction_service_registration as registration;
    use std::io::{self, BufRead, IsTerminal, Write};
    use std::process::ExitCode;
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args == ["--help"] {
        println!("rdc-interaction-commission check-identities <operator SID> <worker SID> | prepare-identities <operator SID> <worker SID> | prepare-inbox | stage-inbox <issuer-directory> | import-enrollment | verify-enrollment | discard-enrollment | discard-inbox | discard-identities | check | register | quiesce-owned | decommission-owned | remove-stopped");
        println!(
            "Check reports prerequisites only; it does not enroll identities or start services."
        );
        println!("Registration and removal require a locally prepared protected installation and administrative consent.");
        return ExitCode::SUCCESS;
    }
    let prepare = args.len() == 3
        && args[0] == "prepare-identities"
        && args[1].to_str().is_some()
        && args[2].to_str().is_some();
    let check_roles = args.len() == 3
        && args[0] == "check-identities"
        && args[1].to_str().is_some()
        && args[2].to_str().is_some();
    let stage_issuer = args.len() == 2 && args[0] == "stage-inbox";
    if !prepare
        && !check_roles
        && !stage_issuer
        && (args.len() != 1
            || (args[0] != "check"
                && args[0] != "register"
                && args[0] != "remove-stopped"
                && args[0] != "quiesce-owned"
                && args[0] != "decommission-owned"
                && args[0] != "import-enrollment"
                && args[0] != "verify-enrollment"
                && args[0] != "discard-enrollment"
                && args[0] != "prepare-inbox"
                && args[0] != "discard-inbox"
                && args[0] != "discard-identities"))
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
    if check_roles {
        return match registration::check_provisioned_identities(
            args[1].to_str().unwrap(),
            args[2].to_str().unwrap(),
        ) {
            Ok(()) => {
                println!("IDENTITY_ROLES_ELIGIBLE: both independently provisioned local SAM accounts validated; no installed objects changed.");
                ExitCode::SUCCESS
            }
            Err(_) => {
                eprintln!("E_INTERACTION_IDENTITY_ROLE_OR_SAM_REJECTED");
                ExitCode::from(4)
            }
        };
    }
    if args[0] == "check" || args[0] == "verify-enrollment" {
        let verify_tls = args[0] == "verify-enrollment";
        let verdict = if verify_tls {
            registration::verify_prepared_enrollment()
        } else {
            registration::check_prepared_installation()
        };
        return match verdict {
            Ok(()) => {
                if verify_tls {
                    println!("ENROLLMENT_READINESS_VERIFIED: installed TLS and host custody valid; no listener, service or session started.");
                } else {
                    println!("PREREQUISITES_PRESENT: no service or session started. Host custody and TLS still require independent verification.");
                }
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("{}", error.code());
                ExitCode::from(4)
            }
        };
    }
    let remove = args[0] == "remove-stopped";
    let quiesce = args[0] == "quiesce-owned";
    let decommission = args[0] == "decommission-owned";
    let create_inbox = args[0] == "prepare-inbox";
    let retire_inbox = args[0] == "discard-inbox";
    let import = args[0] == "import-enrollment";
    let discard = args[0] == "discard-enrollment";
    let retire_identities = args[0] == "discard-identities";
    println!(
        "{}",
        if remove {
            "Remove only receipt-owned stopped interaction services?"
        } else if quiesce {
            "Disable and stop exactly the receipt-owned interaction services, verifying both stopped?"
        } else if decommission {
            "Retire all verified and owned Computer Use services, keys, enrollment and identity policy?"
        } else if prepare {
            "Bind two existing, distinct local Windows identities with protected read-only executable custody?"
        } else if retire_identities {
            "Retire local identity policy after revoking services and enrollment?"
        } else if create_inbox {
            "Prepare an empty restricted administrator-only issuer inbox without creating any credentials?"
        } else if retire_inbox {
            "Delete only the administrator-owned local issuer inbox after retiring services and imported credentials?"
        } else if stage_issuer {
            "Transfer exactly five administrator-protected local issuer files into the empty owned inbox without starting TLS?"
        } else if import {
            "Import and validate independent certificates and server key from the protected enrollment-inbox?"
        } else if discard {
            "Delete only the protected imported or pending enrollment? External credentials must be revoked independently."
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
    } else if quiesce {
        registration::quiesce_owned_services().map_err(|_| "E_INTERACTION_QUIESCENCE_INCOMPLETE")
    } else if decommission {
        registration::decommission_owned_interaction()
            .map_err(|_| "E_INTERACTION_DECOMMISSION_INCOMPLETE")
    } else if prepare {
        registration::prepare_identities(args[1].to_str().unwrap(), args[2].to_str().unwrap())
            .map_err(|_| "E_INTERACTION_IDENTITY_PREPARATION_INCOMPLETE")
    } else if retire_identities {
        registration::discard_identities()
            .map_err(|_| "E_INTERACTION_IDENTITY_RETIREMENT_INCOMPLETE")
    } else if create_inbox {
        registration::prepare_enrollment_inbox()
            .map_err(|_| "E_INTERACTION_ENROLLMENT_INBOX_PREPARATION_INCOMPLETE")
    } else if stage_issuer {
        registration::stage_external_issuer(std::path::Path::new(args[1].as_os_str()))
            .map_err(|_| "E_INTERACTION_ISSUER_STAGING_INCOMPLETE")
    } else if retire_inbox {
        registration::discard_enrollment_inbox()
            .map_err(|_| "E_INTERACTION_ENROLLMENT_INBOX_RETIREMENT_INCOMPLETE")
    } else if import {
        registration::import_enrollment().map_err(|_| "E_INTERACTION_ENROLLMENT_IMPORT_INCOMPLETE")
    } else if discard {
        registration::discard_enrollment()
            .map_err(|_| "E_INTERACTION_ENROLLMENT_DISCARD_INCOMPLETE")
    } else {
        registration::register_prepared_services().map_err(|error| error.code())
    };
    match result {
        Ok(()) => {
            println!("Administrative operation complete. No session started.");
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
