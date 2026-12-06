# Windows interaction commissioning (unpublished candidate)

## Boundary and prerequisites

The protected installer delivers the fixed launcher, worker, restricted host,
operator and administrative registrar. The ordinary per-user installer delivers
none of these. Installation does not register, start, or authorize a service.

The registrar is a local administrative console, not an MCP tool. It requires
an independently prepared, protected installation and explicit confirmation in
a nonzero interactive session. Redirected stdin/stdout are refused. It accepts
`check`, `register`, or `remove-stopped`; `--help` is nonmutating. The `check`
command requires an interactive console but no confirmation because it creates
no service or ownership receipt. No command starts a service or authorizes a
window.

The protected root, operator/worker identity policy, exact ACLs, independently
issued PKI and fixed host payload must already pass native custody checks.
Credentials are not included in the installer or artifact manifest. The
registrar does not create accounts, issue certificates, configure a tunnel, or
grant remote ingress. Do not use fixture credentials or proof executables as
production enrollment. This is not yet an end-to-end commissioning solution.

## Pre-registration diagnostics

Run `RDesktopCommander.InteractionCommission.exe check` from a local interactive
administrative console. Registration uses the same prerequisites under the
commissioning lock. Missing or structurally invalid host enrollment files are
refused before SCM mutation or creation of the ownership receipt. A successful
check does not prove cryptographic enrollment, host ACL custody, or admission.
The host SID and exact custody are verified during registration; TLS is verified
at endpoint startup. Fixed diagnostic codes identify the failing stage without
printing credentials, SIDs, or installation paths. A conflicting receipt must
be resolved through the existing recovery procedure, not overwritten.

## Ownership and recovery

The registrar fences concurrent install/uninstall with the shared named mutex,
writes an exclusive protected ownership receipt before SCM effects, and creates
only the fixed service records. Both are configured disabled and verified before
on-demand registration. Existing services are never adopted. The receipt binds
the unique instance identifier to the service display identities. A failed or
interrupted operation is not a successful enrollment.

Removal requires independently revoked and stopped services and the exact
ownership receipt. A mismatching or running service is refused. A native SCM
database notification confirms deletion; a deadline or unknown status preserves
the receipt. The installer refuses removal while the receipt, services, or
commissioning lock exist. Removal of service records alone does not revoke
external credentials or remove independently owned policy and key material.

## Acceptance

The real SCM test creates disposable uniquely named service records, verifies
disabled/on-demand configuration, collision refusal, rollback, deferred deletion
and exclusive receipt custody. It never starts the fixture services. Run it only
on an explicitly authorized test Windows host or ephemeral runner:

```powershell
cargo +1.91.1 test --locked --manifest-path native/authority-service/Cargo.toml --lib windows_interaction_service_registration_tests::real_scm_registration_is_on_demand_collision_safe_and_rolls_back_on_failure -- --ignored --exact --nocapture
```

Hosted installer acceptance separately checks the installed bytes, unprivileged
mutation denial, noninteractive registrar refusal under both privilege levels,
and refusal to uninstall with a commissioning receipt or held lock. Full
installed interactive enrollment, independently authorized ingress, credential
retirement and graphical effect on an eligible test desktop remain mandatory
before production use. No unpublished candidate is a stable release.
