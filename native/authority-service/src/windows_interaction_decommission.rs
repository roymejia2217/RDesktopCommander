//! Bounded native retirement of the receipt-owned Computer Use component.
//! This leaves the unrelated ChatGPT tunnel, profiles and package registration alone.
use super::*;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct DecommissionSnapshot {
    pub receipt: bool,
    pub service_count: u8,
    pub enrollment: bool,
    pub inbox: bool,
    pub policy: bool,
    pub operator: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DecommissionStage {
    RetireServices,
    RetireEnrollment,
    RetireInbox,
    RetireIdentities,
    RetireOperator,
    Complete,
}
pub(crate) fn next_decommission_stage(
    state: DecommissionSnapshot,
) -> Result<DecommissionStage, IdentityDenied> {
    if state.service_count > 2 || (!state.receipt && state.service_count != 0) {
        return Err(IdentityDenied);
    }
    if state.receipt {
        return Ok(DecommissionStage::RetireServices);
    }
    if !state.policy && (state.enrollment || state.inbox) {
        return Err(IdentityDenied);
    }
    if state.enrollment {
        return Ok(DecommissionStage::RetireEnrollment);
    }
    if state.inbox {
        return Ok(DecommissionStage::RetireInbox);
    }
    if state.policy {
        return Ok(DecommissionStage::RetireIdentities);
    }
    if state.operator {
        return Ok(DecommissionStage::RetireOperator);
    }
    Ok(DecommissionStage::Complete)
}
fn present(root: &Path, name: &str) -> bool {
    // symlink_metadata via absent() considers even dangling links present.
    enrollment::absent(&root.join(name)).is_err()
}

fn inspect_installed(root: &Path) -> Result<DecommissionSnapshot, IdentityDenied> {
    let manager = manager()?;
    let plan = RegistrationPlan::fixed(root, "00000000000000000000000000000000")?;
    let service_count = u8::from(open_existing(&manager, &plan.launcher.name)?.is_some())
        + u8::from(open_existing(&manager, &plan.host.name)?.is_some());
    Ok(DecommissionSnapshot {
        receipt: present(root, RECEIPT),
        service_count,
        enrollment: present(root, "interaction-host/pki")
            || present(root, "interaction-host/pki.pending"),
        inbox: present(root, "interaction-commission/enrollment-inbox"),
        policy: present(root, "interaction-policy.json")
            || present(root, "interaction-policy.pending"),
        operator: present(root, "interaction-operator-account.receipt")
            || present(root, "interaction-operator-account.pending"),
    })
}
/// One native administrative transaction, resumable after a verified stage.
/// Each stage reacquires the exact existing native commissioning mutex,
/// pins OS-owned records and never treats an unknown failure as success.
pub fn decommission_owned_interaction() -> Result<(), IdentityDenied> {
    let root = fixed_root()?;
    // These are progress transitions, never periodic checks of a running job.
    // Four mutations are possible; the fifth observation proves completion.
    for _ in 0..6 {
        let snapshot = inspect_installed(&root)?;
        match next_decommission_stage(snapshot)? {
            DecommissionStage::RetireServices => {
                if snapshot.service_count == 2 {
                    quiescence::quiesce_owned_services()?;
                }
                // With a partial pair, only the already-stopped and
                // receipt-owned member can be retired; no arbitrary stop.
                remove_stopped_services()?;
            }
            DecommissionStage::RetireEnrollment => enrollment::discard_enrollment()?,
            DecommissionStage::RetireInbox => enrollment::discard_enrollment_inbox()?,
            DecommissionStage::RetireIdentities => identity::discard_identities()?,
            DecommissionStage::RetireOperator => {
                operator_account::retire_installed_operator()?;
            }
            DecommissionStage::Complete => return Ok(()),
        }
    }
    Err(IdentityDenied)
}
