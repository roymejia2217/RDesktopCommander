# Binding decision: Windows product lifecycle for RDesktopCommander

Status: **design approved, implementation incomplete, release NO-GO**.
Owner: #248 (product lifecycle) and #410 (protected Computer Use); no separate shadow workstream.
This is a **shipping-product contract**, not a procedure for an agent to configure an individual PC.

## Product architecture

1. Retain the pinned, currently accepted **Inno Setup** Windows installer. One distributable,
   one installer-owned application identity and one Add/Remove Programs entry will own the
   standard runtime and optional protected Computer Use component. The experimental
   “Managed Candidate” identity, auxiliary installer and manual PKI are **not shipping architecture**.
2. The privileged feature uses an **installed native Rust lifecycle coordinator**, not shell,
   Node/Python provisioning scripts or commands typed by the customer. The installer and
   native management UI call the same typed, versioned lifecycle API.
3. A supported system-wide installation root is fixed under Program Files; machine-private
   ownership receipts and credentials live under a fixed protected ProgramData namespace.
   User preferences/caches live under the product-specific per-user app namespace.
   The installer owns the complete inventory of these locations, not every file on the device.
4. A supported per-user existing installation is migrated by a versioned, owner-confirmed
   one-time transaction before the prior uninstall registration is retired. Neither migration
   nor upgrade silently adopts an unidentified installation, service, account or secret.
5. The full Windows application and Computer Use lifecycle must be **locally usable
   independently of any OpenAI Platform tunnel, subscription, hosted plugin or cloud login**.
   The existing official `tunnel-client` remains an optional private development connector,
   never a silently shared transport, per-device vendor credential or distribution promise.
   OpenAI's Secure MCP Tunnel does not support public plugin submission/distribution:
   https://developers.openai.com/api/docs/guides/secure-mcp-tunnels
   Desktop-only local MCP plugin submission currently requires an approved/allowlisted
   partner and a supported desktop session:
   https://developers.openai.com/plugins/deploy/desktop-only
   Public ChatGPT distribution is a **separately gated integration** using an officially
   supported authenticated HTTPS MCP endpoint, or an authorized desktop-local plugin.
   No public proxy, API key expense or extra tunnel is added without a product decision.
   In every mode, only the natively authorized broker may expose scoped Computer Use
   tools; never grant ambient shell/UI access or treat plain MCP transport as consent.
## Installation and activation

6. Installation is standard GUI EXE + one OS elevation when the protected feature is chosen.
   Installation is complete or rolled back; an interrupted setup never leaves an enabled
   service, reusable ingress, provisioned account or executable with elevated exposure.
7. The lifecycle coordinator creates, pins and records **only product-owned** Windows
   resources before modifying them. Every record includes instance identity, source build,
   exact OS/SAM SID or service identity, resource kind and recovery phase. A marker alone
   never proves authority for deleting an OS account, service or another user's files.
8. Where the existing security contract requires a distinct nonadministrative operator,
   provision it **automatically** using supported Windows SAM APIs and OS CSPRNG.
   Require a password, prohibit Administrators membership, validate by SID and NetAPI,
   store any required logon secret in an OS-protected machine secret store, and never
   display, log, export or request this password from the customer. This account is
   product-owned and must be retired by its exact verified SID, never by fuzzy name.
9. The interactive worker remains the **logged-in desktop owner**, including an admin
   account with an OS-issued limited WTS token. Never disable UAC, forge a split token,
   bypass native OS consent or use an admin account as the independent operator.
10. Issue separate, per-installation local TLS identities in the native coordinator
    using audited cryptographic APIs. Never ship fixed keys or require installed
    OpenSSL, human-issued PEMs or test-fixture credentials. Custody, pinning, rotation,
    exact key location and revocation are product-owned, with least-privilege ACLs.
11. A fresh installation is **disabled by default**. Enabling Computer Use is an explicit
    local UI action. Every graphical grant is scoped to a selected window, subject to
    independently verified session consent, limited semantics and bounded expiry.
    “Disable” revokes all issued grants, stops owned workers/listeners and blocks new
    requests before returning success. Unknown results remain UNKNOWN, never success.
## Upgrade, uninstall and complete device cleanup

12. Upgrade is versioned and recoverable: validate immutable candidate identity and custody;
    stage new bytes independently; deny new grants; drain/revoke live sessions; switch only
    receipt-owned services and credentials; verify real service/MCP readiness; retire the
    previous package only after commit. Any failed cutover restores the previous **known-safe**
    version or reports an owned recoverable blocked state, never an unverified half-upgrade.
13. Add/Remove Programs calls the native **decommission transaction** as an installer-owned
    stage before removing files. Sequence: fence new ingress/restarts; revoke grants; stop
    and prove absence of workers, listeners and tunnel instances; disable and delete exact
    receipt-owned SCM services/tasks; retire associated independent identities by SID;
    retire all issued application keys/certificates and protected machine/user secrets;
    remove owned profiles, autorun, shortcuts and app-private data; then let Inno remove
    the package tree and uninstall registration. No catch-all recursive OS or user-profile
    deletion and no deletion based only on a matching process/service name.
14. A crash, access denial, unknown owner, live session, remote failure or missing receipt
    cannot produce “uninstall complete” while an owned executable/service/listener remains
    active. Failed operations retain bounded recovery evidence and a resumable uninstall;
    never delete files that would leave an active service with no safe removal path.
15. Normal uninstall defaults to removing **all application-owned data and local access**.
    Non-secret user documents may be preserved only via explicit opt-in, never live
    credentials, autostart, tunnel grants or protected broker state. Windows system audit
    trails and unrelated files are not product property and will not be tampered with.
16. Local tunnel/keys can be revoked and removed without Internet. Provider-side credential
    revocation is attempted **only** through an official authorized API when supported;
    if unavailable/offline, surface the distinct REMOTE_REVOCATION_UNKNOWN state.
    Do not claim remote revocation from merely deleting a local credential.
## Mandatory release acceptance: real installed lifecycle

The same exact signed Windows artifact must pass these on isolated clean Windows VMs:
- Clean install -> disabled -> user enable -> real WTS consent -> SDK tools/list and
  one bounded UI effect -> explicit disable -> verify no listener/grant -> uninstall ->
  compare pre/post SCM, SAM, tasks, app paths, key stores, registry, profiles and ports.
- Install -> cancel/deny UAC; install -> injected file/ACL/SCM failure; service crash
  during activation; power-loss recovery; cancellation during uninstall; repeat uninstall.
- Upgrade from supported old version with active tunnel: authorized migration, one
  healthy instance, no old secrets; failed upgrade rolls back and remains manageable.
- Foreign/preexisting account, service, task, profile, symlink/junction, key, mutated ACL,
  stale receipt, locked file and unexpected path each **refuse ownership and deletion**.
- Offline enable/disable/uninstall and provider authentication failure keep accurate states;
  no false-green “complete” result and no silent provider-key reuse.
- Windows CI including independent GUI/token eligibility, native security, package lifecycle,
  CLI/UI accessibility, Rust checks and official SDK acceptance all green at exact source SHA.

## Current evidence, NOT a release approval

The native Rust coordinator implements local operator SAM/LSA identity
provisioning and exact retirement, with immutable SID-based ownership receipts,
CSPRNG passwords, interrupted-precommit/postcommit recovery and foreign-account
collision refusal. Four elevated real Windows acceptance cases passed without
orphan operator accounts. Its installed APIs locate machine-private receipts via
Windows `SHGetKnownFolderPath(FOLDERID_ProgramData)`, not under normal-reading
Program Files. Disposable protected ProgramData lifecycle acceptance passed;
the protected Inno candidate now refuses uninstall while the exact OS
machine-private root remains, including any account or TLS ownership receipt.

The native local TLS issuer now generates per-installation ECDSA P-256
role-separated certificates, keeping the CA private key ephemeral and the
client TLS private key under its own Windows LSA secret name. The approved host
receives exactly five issuer/server files through its existing protected
import, validated by the **actual Node host**; the canonical pending and
committed receipts bind all resulting material to its instance. Real Windows
acceptance confirmed cryptographic roles/signatures, private-key custody,
nonoverwrite, negative tamper cases, correct OS ACLs and complete retirement
without residue. The Windows native payload CI now gates on the actual tests.

The protected Inno installer now exposes a user-selected, unchecked and
non-silent Computer Use provisioning task. It invokes the elevated native
registrar to derive the real local desktop worker from WTS/SAM, create or
resume the owned SAM operator, issue TLS and register **demand-start,
not-running** SCM services. A separate native uninstall entrypoint
automatically retires exact-owned services, TLS/LSA keys, SAM policy, account
and profile before Inno independently allows filesystem removal; no optional
manual command is required for normal decommission. Both paths have
fail-closed mutex, privilege and ownership contracts. Inno Setup also
requires both exact named SCM service members after registration; a partial
pair or missing protected root is rejected. A failed opt-in install attempts
native exact-owner rollback before reporting failure. Foreign or unverified
objects are preserved for recovery rather than silently deleted.

These remain **unpublished integration changes, not product release
approval**. The *same binary* must pass an interactive VM installation,
opt-in registration, user consent, actual bounded Computer Use action,
disable, automatic uninstall, full inventory and migration test. The
hosted SCM cross-session action currently rejects an unsplit elevated
Windows runner token; this is a real NO-GO until the acceptance environment
has a securely limited OS worker. CodeQL FFI diagnostics remain a required
re-verification after the memory-owner refactor, not a waived check.
The original per-user RDC runtime and ChatGPT tunnel were not mutated.

The existing unpublished protected candidate's **unactivated** install/uninstall passed:
exit 0, exact product files and uninstall registration removed, no service/account, current
main RDC runtime and tunnel unaffected. Ad hoc external experimental PKI produced during
development was inventoried and removed separately. **No activated lifecycle has passed**.
The current protected Inno uninstall explicitly refuses an enrolled instance; it does not
decommission it. The existing registrar requires manually prepared SAM identities/PKI;
this violates the shipping contract. Release stays NO-GO until the native coordinator,
installer integration, UI and real activated uninstall acceptance all meet this decision.
