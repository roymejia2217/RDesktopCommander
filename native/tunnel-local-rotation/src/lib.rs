//! Experimental OS-native local file transaction for issue #248.
//! Only synthetic fixture tests are authorized until registered service
//! identity, native operator authority, and provider authentication are wired.
//! No remote MCP route, CLI, key issuer, or installed service invokes this.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::{
    publish_initial_local_file, recover_local_file, InitialPublication, LocalFileRotation,
    RecoveryOutcome, RotationDenied,
};

#[cfg(target_os = "linux")]
mod enrollment;
#[cfg(target_os = "linux")]
pub use enrollment::{prepare_root_enrollment, EnrollmentInput, RootPreparation};

#[cfg(target_os = "linux")]
mod operator;
#[cfg(target_os = "linux")]
pub use operator::DesktopPrincipal;

#[cfg(target_os = "linux")]
mod rotation_intent;

#[cfg(target_os = "linux")]
mod rotation_evidence;

#[cfg(target_os = "linux")]
mod activation;
#[cfg(target_os = "linux")]
pub use activation::{
    check_installed_enrollment_authority, check_installed_rotation_authority, control_installed,
    enroll_installed, package_quiesce, package_resume, recover_installed_rotation,
    remove_installed, rotate_installed, EnrollmentOutcome, RotationOutcome, ServiceAction,
    ServiceOutcome,
};
