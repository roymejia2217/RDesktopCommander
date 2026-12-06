# Windows interaction commissioning (unpublished candidate)

## Boundary and prerequisites

The protected installer delivers the fixed launcher, worker, restricted host,
operator and administrative registrar. The ordinary per-user installer delivers
none of these. Installation does not register, start, or authorize a service.

The registrar is a local administrative console, not an MCP tool. It requires
an independently prepared, protected installation and explicit confirmation in
a nonzero interactive session. Redirected stdin/stdout are refused. It accepts
`import-enrollment`, `discard-enrollment`, `check`, `register`, or `remove-stopped`; `--help` is nonmutating. The `check`
command requires an interactive console but no confirmation because it creates
no service or ownership receipt. No command starts a service or authorizes a
window.

The protected root, operator/worker identity policy, exact ACLs, independently
issued PKI and fixed host payload must already pass native custody checks.
The host tree must contain exactly its three directories, fixed executable,
Node executable, isolated bundle and five enrollment files. It may initially
have administrator/SYSTEM-only protected ACLs. The registrar grants read/execute
to the actual restricted service SID only after creating the disabled service.
It rejects a foreign trustee, reparse point, hardlink or additional file,
including the CA key or remote client private key. Credentials are not included
in the installer or artifact manifest. The registrar does not create accounts,
issue certificates, configure a tunnel, or grant remote ingress.
Do not use fixture credentials or proof executables as production enrollment.
This is not yet an end-to-end commissioning solution.

## Independent enrollment import and retirement

After preparing the protected operator policy and host payload ACLs, an
administrator places exactly five independently issued files under the fixed
administrator/SYSTEM-only protected `interaction-commission/enrollment-inbox`:
`ca.pem`, `server.pem`, `server.key`, `host.pem` and `port.txt`.
The final file contains a canonical decimal port from 1024 through 65535.
Neither CA nor remote-client private keys belong in this directory.

Run the installed registrar's `import-enrollment` command in an interactive
administrative console. It refuses existing services, a receipt, an existing
enrollment or a pending directory. It creates exclusively owned staging files,
retains read pins, validates the certificate roles, key match and trust chain
using the fixed bundled Node runtime without starting an endpoint, and renames
the protected directory without replacing any existing target. A failure leaves
a protected pending directory for explicit recovery, never a silent retry.
The input inbox remains independently owned.

After stopping and removing receipt-owned services and externally revoking
credentials, use `discard-enrollment` to remove only the exact admin-owned
imported/pending files. This is logical filesystem deletion, not secure media
erasure. The administrator must retire the issuer's inbox separately. The
uninstaller refuses while any of these three directories exist. Installation
still does not create accounts or provision identity ACLs automatically.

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
ownership receipt. A mismatching or running service is refused. The registrar
disables fresh service starts, removes the host SID from all retained fixed
host objects and verifies administrator/SYSTEM-only custody before deleting
the service records. Partial ACL retirement is recoverable while the same
owned service record exists. If the host record is already absent, only exact
administrator/SYSTEM-only host custody is accepted; unknown ACLs require
independent administrative recovery. A native SCM database notification confirms
deletion; a deadline or unknown status preserves the receipt. The installer
refuses removal while the receipt, services, or commissioning lock exist.
Removal does not revoke external credentials or erase independently issued
policy and key material.

## Acceptance

The real SCM test creates disposable uniquely named service records, verifies
disabled/on-demand configuration, collision refusal, rollback, deferred deletion
and exclusive receipt custody. It never starts the fixture services. Run it only
on an explicitly authorized test Windows host or ephemeral runner:

```powershell
cargo +1.91.1 test --locked --manifest-path native/authority-service/Cargo.toml --lib windows_interaction_service_registration_tests::real_scm_registration_is_on_demand_collision_safe_and_rolls_back_on_failure -- --ignored --exact --nocapture
```

The custody acceptance also exercises real protected files and a disposable SCM
service SID, exact grant and retirement, and rollback before service deletion.
It is required by the Windows interaction payload producer:

```powershell
cargo +1.91.1 test --locked --manifest-path native/authority-service/Cargo.toml --lib windows_interaction_service_registration_tests::real_host_custody_is_granted_and_retired_for_only_the_registered_service_sid -- --ignored --exact --nocapture
```

Hosted installer acceptance separately checks the installed bytes, unprivileged
mutation denial, noninteractive registrar refusal under both privilege levels,
and refusal to uninstall with a commissioning receipt or held lock. Full
installed interactive enrollment, independently authorized ingress, credential
retirement and graphical effect on an eligible test desktop remain mandatory
before production use. No unpublished candidate is a stable release.
