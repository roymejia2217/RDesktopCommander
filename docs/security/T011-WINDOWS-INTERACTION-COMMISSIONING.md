# Windows interaction commissioning (unpublished candidate)

## Boundary and prerequisites

The protected installer delivers the fixed launcher, worker, restricted host,
operator and administrative registrar. The ordinary per-user installer delivers
none of these. The protected installer offers an unchecked, locally consented
Computer Use task; only that selection registers the protected service pair.
Installation never starts an interactive session or grants desktop authority.

The registrar is a local administrative console, not an MCP tool. It requires
an independently prepared, protected installation and explicit confirmation in
a nonzero interactive session. Redirected stdin/stdout are refused. Its new
`quiesce-owned` stage validates both receipt-owned SCM services and their
ACLs before fencing new starts, requesting STOP and waiting for exact process
exit with one bounded Windows kernel wait (no polling). The
`decommission-owned` stage resumes the bounded sequence of receipt-owned
service removal, imported TLS enrollment retirement, inbox retirement and
identity-policy retirement. It refuses unowned SCM records and unknown state.
Neither legacy command removes independently held issuer/client keys or SAM
accounts, uninstalls the application, or revokes provider credentials. The
protected installed candidate instead invokes the fixed
--installer-retire coordinator automatically during uninstall. It performs
receipt-scoped decommissioning, including the owned local identity and private
material; its exit and post-removal absence are checked independently.
This behavior is not evidence of the full isolated Windows release acceptance.
It accepts
`check-identities`, `prepare-identities`, `prepare-inbox`, `stage-inbox`, `import-enrollment`, `verify-enrollment`, `register`, `quiesce-owned`, `decommission-owned`, `remove-stopped`, `discard-enrollment`, `discard-inbox`, `discard-identities`, or `check`; `--help` is nonmutating. Both `check` and `check-identities`
require an interactive console but no confirmation because neither creates a
service, ownership receipt, identity policy, or filesystem ACL. These legacy diagnostic commands start no service and authorize no window.
The fixed --installer-begin-session entrypoint is separate: after a visible
egui confirmation and Windows UAC, it validates an existing protected
installation, the selected user-session window, and a receipt-owned independent
operator identity. It starts the fixed SCM launcher and submits an operator
proposal without passing credentials to egui. Only the launcher-issued child
and independently accepted Windows WTS consent can admit a real Computer Use
session. --installer-stop-session revokes the owned running service. Neither
command accepts an executable path or a caller SID.

The clean protected installer provides the fixed native payload and no
identities or certificates. Before service registration, use the native
`prepare-identities` command to bind two independently existing local Windows
accounts and secure the role-specific executable custody; then import the
separately issued PKI. Each transition is fenced by the commissioning lock.
Exact custody is verified again before service registration.
The host tree must contain exactly its three directories, fixed executable,
Node executable, isolated bundle and five enrollment files. It may initially
have administrator/SYSTEM-only protected ACLs. The registrar grants read/execute
to the actual restricted service SID only after creating the disabled service.
It rejects a foreign trustee, reparse point, hardlink or additional file,
including the CA key or remote client private key. Credentials are not included
in the installer or artifact manifest. The legacy interactive diagnostic commands do not create accounts, issue
certificates, configure a tunnel or grant remote ingress. The separate fixed
installer provisioner does create the product-owned operator and local TLS
material with native SAM and LSA custody, as specified below.
Do not use fixture credentials or proof executables as production enrollment.
This is not yet an end-to-end commissioning solution.

## Native Windows operator-secret custody (foundation, not yet activation)

The Rust operator-secret vault uses Windows LSA **local** private data (`L$`),
the product's fixed per-installation 128-bit hexadecimal key namespace and the
existing administrator/SYSTEM commissioning mutex. The native vault rejects
invalid instance identifiers, secrets outside its bounded ASCII policy,
unknown LSA state and collisions; an existing private value is **never
overwritten** by a create request. Private UTF-16 buffers are explicitly
zeroed before release. Removal requires matching the actual issued secret,
and a native SCM/identity ownership receipt remains a separate prerequisite.

Disposable elevated Windows LSA acceptance has validated create, read,
duplicate-store rejection, wrong-secret removal denial, exact removal and
post-removal absence against the real Windows security subsystem. No secret
value enters the CLI, UI, test output, ChatGPT or the repository.

**Native account lifecycle now implemented and independently accepted.**
The Rust coordinator pairs that vault with a locally created Windows SAM
operator using documented NetUserAdd/NetUserSetInfo/NetUserDel and group APIs.
The account starts disabled with a CSPRNG-generated password and gains
membership in the locale-resolved built-in Users group. A protected
`interaction-operator-account.pending` ownership witness is written before
creating the account. Its cryptographic LSA proof, canonical per-installation
identifier and Windows-issued SID are verified before the finalized
`interaction-operator-account.receipt` permits enablement.

Four real Windows acceptance cases verify full provision/reentry/
retirement, recovery from an interrupted disabled precommit stage, recovery
after the durable SID receipt but before enablement, and refusal to adopt a
same-named foreign SAM account without a trusted ownership receipt. All
verify real test-account removal and no orphan SAM identities.
The coordinator retires the exact owned account after SCM services and
authorization policy are retired, and Windows DeleteProfileW handles an
owned SID-bound profile rather than recursive path deletion. A foreign SAM
account or missing ownership proof is rejected. Windows may report a freshly
created **disabled** account as USER_PRIV_GUEST until it joins Users; only
this exact preactivation state is temporarily admitted, not an enabled guest
or an administrator account. The Windows native CI payload producer requires
these real acceptance cases as build gates.

### OS machine-private receipts and locally issued TLS

The native lifecycle stores account and TLS ownership receipts under the
Windows-known ProgramData directory
`RDesktopCommander\ComputerUse`, protected exclusively for SYSTEM and
Administrators. `SHGetKnownFolderPath(FOLDERID_ProgramData)` supplies its
real OS path; the application binaries remain in Program Files with ordinary
executable-read permissions. The coordinator refuses pre-existing directories
with altered ACLs or reparse-point custody, and retires only exact empty owned
directories. The protected candidate uninstaller now refuses retirement if
that machine-private namespace still exists.

The native local issuer uses the maintained Rust `rcgen` crate with ECDSA
P-256 keys to create a new per-installation constrained CA, loopback server
certificate and independently issued client certificate. TLS Extended Key
Usage distinguishes server and client roles; the server certificate identifies
localhost/127.0.0.1. The CA signing key is never persisted. The server key
and public issuer/client certificates are admitted via the existing five-file
administrator-only enrollment inbox and atomic Node host verifier; the client
private key lives solely in a separate Windows LSA local secret namespace.
Certificate and private-key fingerprints are recorded in canonical protected
pending/committed receipts. The issuance and cleanup transactions reject
collisions, altered certificates, unverified accounts, foreign files, extra
issuer secrets and inconsistent LSA content.

Actual Windows acceptance has passed disposable ProgramData custody, generated
certificate chain and EKU verification, protected five-file staging, LSA
client-key collision/removal, exact ownership receipt issuance/removal and the
full Rust-issued certificate -> real managed Node host cryptographic validator
-> installed certificate -> native retirement path. Windows native artifact CI
requires these independent results as build gates.

### Installer ownership: native opt-in provisioning and automatic retirement

The protected Inno Setup candidate now offers one **unchecked** Computer Use
wizard task. Provisioning requires a task-check interaction on the visible
Additional Tasks page and the task still selected at postinstall. Scripted
preselection via `/TASKS`, `/MERGETASKS`, or `/LOADINF` and silent installation
are not authorization. An explicit selection in a non-silent local installer
authorizes a single elevated `--installer-provision` call to the installed native registrar.
The registrar verifies its actual administrator token and its own interactive
session matches the Windows console; it identifies the desktop worker from
Windows WTS and SAM, not the elevated installer's username, environment or a
caller-supplied SID. It creates/resumes an owned nonadministrative SAM operator,
binds separate worker/operator role ACLs, issues local protected TLS, validates
the real Node interaction host and registers the two SCM services. Those
services are **demand-start, never started by installation**; per-session
interactive consent remains mandatory before any Computer Use authority.

A failed optional postinstall enrollment now attempts immediate native
exact-owner rollback before displaying the failure. The installed candidate
is never marked Computer Use ready unless both launcher and host SCM
members exist; a partial pair, missing private root or denied SCM lookup
triggers verified retirement, not a false-positive success. If rollback
cannot prove ownership, all unmatched material is preserved for recovery
and the installer explicitly reports failure. Inno Setup cannot abort its
already entered `ssPostInstall` phase, so failed opt-in enrollment or failed
post-enrollment verification sets a dedicated failure state; its documented
`GetCustomSetupExitCode` returns **42** instead of zero after those errors.
The ordinary unselected Computer Use task does not enter that failure state.

For an explicitly selected installation, the elevated native provisioner
returns **only a fixed phase exit status** when a safeguard fails. Inno
records `E_PROTECTED_INTERACTION_NATIVE_PROVISION_EXIT_<status>` before
attempting its unchanged exact-owner rollback. Exit **4** means the
administrator check failed. The eleven safe, nonsecret phase statuses are:
21 console session, 22 WTS worker identity, 23 protected install root,
24 SCM/resource preflight, 25 machine-private root/instance, 26 native SAM
operator provision, 27 independent identity admission, 28 installed
identity policy/role ACLs, 29 local TLS issuance, 30 enrollment verification,
31 stopped SCM registration. The original **29** category now also has
strictly numeric child classifications for the actual installed TLS path:
32 commissioning mutex, 33 protected installation/service preflight,
34 installed identity policy, 35 exact receipt-owned SAM operator,
36 issuance and LSA credential publication, and 37 host enrollment staging
and cryptographic validation. None contain OS error text or key material.
An unlaunchable native binary is recorded separately as
`E_PROTECTED_INTERACTION_NATIVE_EXECUTION_FAILED`.
No account, SID, key, certificate, directory or private OS error is logged.
Inno's outer failure exit remains **42**; phase codes are diagnostic, not
new installation success conditions. These markers must be reproduced with
real user-selected opt-in before assigning a product root cause.

A nonzero installer exit does not falsely claim that the base package was
rolled back: any owner-verifiable remainder stays installed for safe recovery.

The protected Inno uninstaller first observes the complete protected
receipt, policy, enrollment, private-root and SCM service set. If every
resource is demonstrably absent, the clean installation needs no native
retirement process. A present resource or an unknown/denied observation
instead requires the same native registrar's `--installer-retire` path;
only an elevated local Windows administrator can enter it. Native service
quiescence and exact-owned receipt/LSA/SAM/PKI retirement run when needed.
Inno then acquires its commissioning mutex and independently rechecks that no
services, enrollment, policy or ProgramData private root remain. If either
native retirement or that independent inventory fails, the package and
remaining ownership evidence are preserved, not falsely declared removed.
No tunnel credential, profile or unrelated existing RDC installation is
read, migrated, revoked or destroyed by this transaction.

**Not yet a release approval:** the native and installer contracts now compile
and have passed focused tests, but the *same packaged* Windows installer must
still pass interactive opt-in provision -> real consent -> bounded Computer Use
effect -> disable -> automatic uninstall -> zero-residue on an isolated VM
with an eligible split-token desktop user. Windows hosted CI's SCM fixture
currently refuses an unsplit elevated desktop token; this is an accurate
security refusal, not permission to waive the control. The native control UI,
provider routing/revocation and upgrade/migration also need complete E2E
evidence. Release remains NO-GO until verified.

## Independent local identity preparation and retirement

The administrator selects two distinct, existing, enabled local SAM users:
one nonadministrative operator and one interactive worker. The registrar
accepts canonical local account SIDs only, verifies actual SID-to-SAM
ownership using Windows and NetAPI, rejects service/builtin/domain identities,
disabled accounts, passwordless/locked accounts, and direct or indirect
membership of the operator in the local Administrators alias. The worker
may be the interactive machine owner, but runtime WTS token selection must
still prove the limited identity; an elevated unsplit token is never admitted.

Before any ACL change, run `RDesktopCommander.InteractionCommission.exe check-identities`
with the operator SID followed by the worker SID in a local interactive
administrative console. The command is strictly read-only: it validates the
two actual pre-existing SAM identities, does not require confirmation and
returns `IDENTITY_ROLES_ELIGIBLE` only for independently admitted roles.
Invalid/missing/disabled/locked/privileged or password-optional operator
accounts are rejected with a fixed code and without disclosing account data.

**Windows provisioning requirement:** a password assigned to a new account
does not necessarily set the separate `PasswordRequired` SAM flag. PowerShell
issue #11965 documents `New-LocalUser -Password` creating accounts that still
report `PasswordRequired=False`. The operator must be a real standard local
account with `PasswordRequired=True`, not merely a populated password field.
An administrator can inspect this read-only using `Get-LocalUser` and
`Get-CimInstance Win32_UserAccount`; if required, use Windows' documented
built-in `net user <dedicated-local-operator> /passwordreq:yes` on that account
before rerunning `check-identities`. Do not change the interactive worker's
password flags or use a production user for disposable acceptance. The
registrar deliberately does not create accounts or change SAM security flags.
The Windows **unpublished CI payload producer** separately exercises real
two-account SAM admission with an ephemeral local standard test account.
It generates a cryptographically random password, uses the built-in Windows
LocalAccounts cmdlets and `net.exe` to require a password, explicitly
binds the disposable account to the built-in **Users** group by SID
`S-1-5-32-545`, and verifies that group's actual member SID before native
SAM admission. A fresh `New-LocalUser` account is not guaranteed to belong to
Users until separately provisioned. The test binds the real runner account
as the distinct worker. Its `finally` must remove and
verify removal of the exact disposable SID **before** payload creation.
Any admission or cleanup failure blocks the artifact. Neither the account nor
password is packaged; this does not replace limited WTS-session acceptance.
Reference: https://github.com/PowerShell/PowerShell/issues/11965 and
Microsoft's `USER_INFO_4` / `NetUserSetInfo` documentation.

Run `RDesktopCommander.InteractionCommission.exe prepare-identities` with
the operator SID followed by the worker SID in a local administrative console.
Before writing the identity policy, the registrar hardens the six exact
pre-enrollment host objects (host directory, executable, Node runtime
directory/file, bundle directory/file). It validates inherited
Program Files read-only ACLs, refuses any extra module or credential and
restricts every host object to administrators/SYSTEM only. This operation
only decreases available filesystem access, is idempotent and can be
safely retried if interrupted; it never publishes a partial key.
A real Program Files fixture exercises this complete transition and confirms
that the identity policy cannot appear while the host inventory is unsafe.

After explicit consent and absence of registered services, the registrar
checks the six fixed root, launcher, worker and operator file/directory
objects. It accepts a clean admin/SYSTEM-only protected ACL or a bounded
Windows Program Files installer inheritance with only enumerated,
read-only nonadministrative trustees, a trusted administrative owner,
no reparse point or linked executable, and no additional executable
in either role directory. Unknown trustees or write-capable inherited
permissions are refused before any ACL mutation.

The registrar writes an administrator/SYSTEM-only
`interaction-policy.pending` witness, grants read/execute only to the
role's exact account SID on each owned object, verifies those ACLs and
atomically publishes `interaction-policy.json`. A crash leaves a
protected pending witness; repeating the same exact SID selection
completes the transaction, while a different selection is refused.
Failures restore administrator-only custody where possible, without
discarding the witness. No Windows account or password is created.

After independently revoking and removing the owned services and
discarding PKI enrollment, the administrative `discard-identities`
command restores the exact administrator/SYSTEM-only ACLs and deletes
only the owned policy or pending witness. It does not delete OS users,
change their passwords or loosen a system security policy. The
uninstaller refuses while either identity policy file remains.

## Installed-enrollment readiness gate

After `import-enrollment` and before `register`, use the native
`verify-enrollment` command in an interactive administrative console.
Unlike `check` (structural prerequisites only), this read-only preflight
requires both distinct local Windows accounts, exact launcher/worker/operator
custody, an unregistered SCM service pair, absent ownership receipt, and the
closed protected host inventory with administrator/SYSTEM-only ACLs.

The registrar retains the verified native file handles while executing the
fixed bundled Node validator on the installed `pki` directory with a cleared
environment, null standard streams and a bounded deadline. The validator
checks independently issued certificate roles, keys, CA and canonical port.
It does not bind a listener, accept an inherited channel, create an operator
grant, change an ACL or register a service. Errors fail closed with a stable
diagnostic code. A successful preflight is not proof of graphical session
admission or SDK effect, and the registrar repeats the custody checks when
registration is requested.

## Independent enrollment import and retirement

After preparing the protected operator policy and host payload ACLs, run the
native `prepare-inbox` command, which verifies the sole registrar executable
and exact safe read-only Windows installer ACLs, hardens the registrar
directory and executable to administrator/SYSTEM-only access, and creates
one empty administrator/SYSTEM-owned `interaction-commission/enrollment-inbox`.
The action is idempotent only while the inbox is empty; unexpected DLLs, files,
keys, or ACLs are refused before authorizing any existing credential.

The independent certificate issuer keeps exactly five issued files in a
separate administrator/SYSTEM-only protected directory outside the installed
product. Run the native interactive `stage-inbox <issuer-directory>` command
to copy these bounded files by pinned handles into the empty owned inbox,
with no issuer CA or client private key, no symlink, no hardlink, no foreign
trustee and no overwrite. The native registrar refuses additional files and
requires an explicit `discard-inbox` to recover a partial transfer; it never
modifies or retires the external issuer's originals. The five files are:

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
The input inbox remains independently owned. A native and Node.js acceptance
test proves the complete clean Program Files sequence: host hardening, distinct
role ACLs, validated TLS key import, exact protected host inventory, issuer
inbox retention, and explicit removal of imported and policy material.

After stopping and removing receipt-owned services and externally revoking
credentials, use `discard-enrollment` to remove only the exact admin-owned
imported/pending files. This is logical filesystem deletion, not secure media
erasure. The administrator must explicitly retire the local issuer inbox with
`discard-inbox` after the services, imported credentials and external trust
have been revoked. This second local command refuses any foreign file, link,
trustee or unrecognized content and never deletes the issuer's external source
files. The uninstaller refuses while any of these three directories exist. Installation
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

## Operator-origin and independent worker consent (release blocker)

A matching local account SID proves only the sender's Windows account; it
does not distinguish two independent processes belonging to that account.
The fixed service requires a retained `IssuedClient` (owned process and
primary-thread handles from independent protected process creation) before
an operator selection can be admitted. The request's actual pipe client
process must equal the living issued process **after the request is read**.
The same issuer is checked again during the B/C receipts and readiness.

The non-release Rust acceptance spawns two real processes under one SID.
It admits the exact live issuer-owned child, rejects a different live child
with that SID, rejects an absent issuer, and rejects an issued client that
exits after submitting a real complete request. This proof is more specific than
a thread-only SID or PID assertion; it does not prove protection against
delegated/duplicated pipe handles without the process/thread object ACL
acceptance.

The independent WTS-session confirmation additionally requires a synchronous
explicit **Yes** by the worker session owner. The service emits `P` only as a
non-authorizing pending indicator and `A` only after the operating system
confirms that decision. No/Cancel/timeout, failed WTS message, cancellation
and worker session drift deny. The operator's B/C receipts never renew the
underlying session grant.

The candidate launcher separates account-authenticated proposals from granting
receipts. The public console command and the service-issued headless client are
separate fixed binaries in the same protected operator directory. Commissioning
pins both images and denies missing or additional entries. The package manifest
requires Windows CUI for the public command and Windows GUI for the issued
client; the latter creates no console or interactive desktop window. It checks the connector's kernel account, logon and session against
a verified limited primary token, launches the fixed protected operator image,
and retains the actual process/thread handles and job. Only that issued child
may use the grant pipe; its selection must match the original proposal exactly.
A proposal may trigger a consent request but cannot itself authorize an action.
The worker's independent WTS confirmation remains mandatory.

**Deployment remains blocked:** successful native tests do not establish full
installed cross-account issuance, graphical effect, independent user approval
or cleanup. The SCM identity fixture is nonrelease and is not an authorization
substitute. A real eligible Windows acceptance session and positive/negative
end-to-end evidence are required before the runtime can be promoted.

## Integrated egui settings entrypoint (nonrelease)

The installed jdc-tunnel-operator-ui.exe is the sole settings window for
both the ordinary tunnel and local Computer Use preparation. Tunnel diagnostics
stay read-only. On Windows, the Computer Use page verifies that it runs from
the fixed managed Program Files root, queries the fixed SCM service pair and
never interprets a running service as an approved desktop session.

The user can explicitly choose Prepare or Remove from a modal confirmation.
The settings process then requests normal Windows UAC elevation for the fixed
installed RDesktopCommander.InteractionCommission.exe and one literal
--installer-provision or --installer-retire argument. The graphical process
has no protected credential, service mutation handle or native lease. The
installed coordinator repeats privilege and receipt-owned custody checks.
An unknown result remains blocked from automatic retry.

A normal installation can prepare Computer Use through the optional Inno
checkbox. Users can prepare it later from the same egui settings window,
without typing administrator commands. Uninstall invokes exact owned
retirement automatically; neither the GUI nor uninstall adopts foreign
services or removes independently owned files.

This is local lifecycle configuration only. There is no implicit WTS session
grant or main-channel semantic interaction. Native operator issuance, human
WTS consent and a real ChatGPT action still require separate installed
acceptance in an authorized isolated Windows environment. No signature or
stable release is claimed by the settings controls.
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

### Native Settings session and acceptance gates

The existing Windows egui Settings application now offers local Computer Use
preparation, a top-level window picker, a bounded consented session request,
explicit STOP, and native removal. The picker only enumerates visible windows
in the current active console session. It never uses coordinates, untrusted
executable paths, credentials, or remote requests. The elevated coordinator
verifies HWND, process ID, creation time, WTS session, protected service
definitions and ownership receipts again before starting the independent
operator process.

UI status is deliberately conservative: a running SCM service is not proof
of an admitted desktop session. Unknown outcomes block new session requests.
STOP requires an observed running service and exact native ownership checks.
The native absolute session lease is not extended by UI operation.

The standardized desktop acceptance project lives in
companion/windows-ui/RDesktopCommander.Settings.Acceptance.Tests. MSTest and
FlaUI.UIA3 exercise actual egui windows and installed Start Menu shortcuts,
including confirmation cancellation and process shutdown. The project refuses
Session 0 and never treats mocked controls or synthetic WTS consent as success.
The gated rdc-interactive-lab workflow builds independently reviewed source
and runs source navigation tests in a real interactive Windows session.

Release still requires an independently approved disposable Windows host,
a signed installed package, a genuine limited WTS worker token, separate
human approval, actual computer_interact effect, STOP and full uninstall with
zero owned residue. Passing unit tests or a noninteractive distribution build
does not replace this acceptance.