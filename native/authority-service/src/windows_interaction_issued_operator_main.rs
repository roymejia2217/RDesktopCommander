#![cfg_attr(windows, windows_subsystem = "windows")]
//! Dedicated headless operator child. The launcher must retain the actual
//! process/thread creation handles; manually running this image grants nothing.
#[cfg(windows)]
mod windows_interaction_operator_args;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    use jdc_authority_service::{
        windows_interaction_lifecycle::request_issued_operator_window_diagnosed, IdentityDenied,
    };
    use std::process::ExitCode;
    let args = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string().map_err(|_| IdentityDenied))
        .collect::<Result<Vec<_>, _>>();
    let Ok(args) = args else {
        return ExitCode::from(2);
    };
    let Ok(selection) =
        windows_interaction_operator_args::parse_selection(&args, "--issued-approval")
    else {
        return ExitCode::from(2);
    };
    match request_issued_operator_window_diagnosed(&selection) {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => ExitCode::from(code),
    }
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
#[cfg(all(test, windows))]
mod tests {
    use super::windows_interaction_operator_args::parse_selection;
    #[test]
    fn issued_child_accepts_only_issued_command_and_canonical_selection() {
        let mut args = [
            "--issued-approval",
            "1",
            "42",
            "123",
            "456",
            "60",
            "0123456789abcdef0123456789abcdef",
        ]
        .map(String::from);
        assert!(parse_selection(&args, "--issued-approval").is_ok());
        args[0] = "approve".into();
        assert!(parse_selection(&args, "--issued-approval").is_err());
    }
}
