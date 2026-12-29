use jdc_tunnel_operator_ui::computer_use::{
    ComputerUseState, ManagementAction, ServiceObservation,
};

#[test]
fn service_pair_never_proves_a_control_session() {
    use ServiceObservation::*;
    assert_eq!(
        ComputerUseState::from_services(Missing, Missing),
        ComputerUseState::NotConfigured
    );
    assert_eq!(
        ComputerUseState::from_services(Stopped, Stopped),
        ComputerUseState::Prepared
    );
    assert_eq!(
        ComputerUseState::from_services(Running, Stopped),
        ComputerUseState::ServiceRunning
    );
    assert_eq!(
        ComputerUseState::from_services(Stopped, Running),
        ComputerUseState::ServiceRunning
    );
    assert_eq!(
        ComputerUseState::from_services(Running, Running),
        ComputerUseState::ServiceRunning
    );
    for state in [
        ComputerUseState::NotConfigured,
        ComputerUseState::Prepared,
        ComputerUseState::ServiceRunning,
        ComputerUseState::Partial,
        ComputerUseState::Unverified,
    ] {
        assert!(
            !state.proves_operator_consent(),
            "SCM state must not confer a native grant"
        );
    }
}

#[test]
fn inconsistent_or_unobservable_services_fail_closed() {
    use ServiceObservation::*;
    for (launcher, host) in [
        (Missing, Stopped),
        (Stopped, Missing),
        (Running, Missing),
        (Missing, Running),
        (Other, Stopped),
        (Stopped, Other),
    ] {
        assert_eq!(
            ComputerUseState::from_services(launcher, host),
            ComputerUseState::Partial
        );
    }
    for (launcher, host) in [
        (Unavailable, Unavailable),
        (Stopped, Unavailable),
        (Unavailable, Running),
        (Missing, Unavailable),
    ] {
        assert_eq!(
            ComputerUseState::from_services(launcher, host),
            ComputerUseState::Unverified
        );
    }
}

#[test]
fn ui_actions_are_bounded_to_safe_service_states() {
    assert!(ComputerUseState::NotConfigured.permits(ManagementAction::Prepare));
    assert!(!ComputerUseState::NotConfigured.permits(ManagementAction::Retire));
    assert!(ComputerUseState::Prepared.permits(ManagementAction::Retire));
    assert!(!ComputerUseState::Prepared.permits(ManagementAction::Prepare));
    assert!(ComputerUseState::ServiceRunning.permits(ManagementAction::Retire));
    for state in [ComputerUseState::Partial, ComputerUseState::Unverified] {
        assert!(!state.permits(ManagementAction::Prepare));
        assert!(state.permits(ManagementAction::Retire));
    }
}

#[cfg(windows)]
#[test]
fn standalone_operator_binary_cannot_observe_or_mutate_managed_services() {
    use jdc_tunnel_operator_ui::computer_use::{
        ManagementError, manage_installed, observe_installed,
    };
    let independent_test_binary = std::env::current_exe().expect("test binary location");
    assert_eq!(
        observe_installed(&independent_test_binary),
        Err(ManagementError::NotManagedInstallation)
    );
    assert_eq!(
        manage_installed(&independent_test_binary, ManagementAction::Retire),
        Err(ManagementError::NotManagedInstallation)
    );
}

#[test]
fn session_start_and_stop_follow_exact_service_states() {
    use ComputerUseState::*;
    use ManagementAction::*;
    assert!(Prepared.permits(Begin));
    assert!(!NotConfigured.permits(Begin));
    assert!(!ServiceRunning.permits(Begin));
    assert!(!Partial.permits(Begin));
    assert!(!Unverified.permits(Begin));
    assert!(ServiceRunning.permits(Stop));
    assert!(!Prepared.permits(Stop));
    assert!(!NotConfigured.permits(Stop));
    assert!(!Partial.permits(Stop));
    assert!(!Unverified.permits(Stop));
}
