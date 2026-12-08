# Windows composed interaction acceptance (nonrelease)

The protected launcher accepts a single exact selection from a separately provisioned operator account. The worker is a verified limited interactive token in the selected session. The restricted host is a separate SCM virtual account; the independently issued TLS client is pinned. The general MCP server is not an action authority.

## Readiness and termination

The candidate uses a proposal-only pipe for the bounded RDO1 selection and progress notifications. The launcher issues the fixed protected operator process, checks its exact selection on the separate grant pipe, and requires independent worker-session WTS consent before A/B admission receipt. In the protected production path, a worker bootstrap ACK and authenticated host R (actual TLS bind) must both occur before the launcher emits R on the retained operator pipe. The operator re-attests the SCM process, replies C, and receives D after the launcher checks the current identity and liveness. Only then may requests enter the native relay. Any timeout, invalid receipt, disconnect or revocation before readiness retires the grant. A returned readiness verdict is not a guarantee of future liveness.

Explicit SCM STOP can complete successfully only before dispatching the next request. A prior failure is not rewritten by a later stop. In-flight uncertainty remains an error and is never replayed. All owned resources must be retired independently of the primary result.

## Local acceptance

Use the locked Rust 1.91.1 native builds, locked .NET fixture/worker publish, and the existing Node build. Run the following from an elevated console in the already active interactive session, not session zero:

`powershell.exe -NoProfile -File test/security/t011-windows-interaction-host-acceptance.ps1 -LocalComposedFixture`

The explicit local fixture uses the production launcher and host binaries in the disposable protected candidate directory. It creates one temporary standard operator account with an in-memory random password, one fixed WinForms window and ephemeral test PKI. Its proof-only executable reads the administrator-staged selection under an exact ACL and uses the same production operator request implementation. The general console operator continues to require interactive confirmation. No permanent account is enabled.

The composed driver verifies the fixed fixture process, creation time, session, title and HWND from its shown witness. If necessary it requests ordinary shell activation of that exact process once; the separate foreground-ready witness still requires the live HWND. The proof client creates no console window. Never press the fixture button manually. The actual SDK checks the exact two-tool catalog, rejects absent/unpinned client certificates, inspects the selected PID and invokes only the named fixture button. Success requires both the applied response and the WinForms click witness, terminal SCM status, listener closure and cleanup. A missing foreground selection or an ineligible token is a failure, not a skip.

The proof-only binary and fixtures are not production artifacts. The acceptance does not provision the shipping installer, configure persistent credentials, enable a managed ingress, or authorize a release.

## Post-install local Computer Use activation (nonrelease)

After a protected candidate has been installed without selecting Computer Use, the physically logged-on Windows console user can enable its local prerequisites **without reinstalling**. Open an elevated interactive Windows terminal in that same console session and run:

`& "C:\Program Files\RDesktopCommander Managed Candidate\interaction-commission\RDesktopCommander.InteractionCommission.exe" activate-local`

Read the stated operation and type `CONFIRM` at the terminal. The native coordinator independently checks the real administrator token and derives the worker identity from the active Windows console, not from user-provided arguments. Unattended, remote service-session and non-console activation is refused. A successful command creates verified, receipt-owned local identities and TLS material and registers demand-start services; **it does not start a Computer Use session or grant remote control**. To retire these resources, use the same elevated interactive native command with `decommission-owned`, confirm and verify retirement before uninstalling.

This path does not substitute for an independent per-session worker consent, a real SDK action, the separately reviewed ChatGPT provider channel, code signing or release eligibility. The existing native operator UI remains read-only until its authorization boundary is independently accepted.

## Dedicated CI lab (infrastructure prerequisite)

The reusable workflow `.github/workflows/t011-composed-interaction-lab.yml` runs only from a separate private repository with an explicit manual dispatch. Pin the reusable workflow itself to an independently reviewed full commit SHA. Pass the reviewed RDC source SHA in `source_sha`. Configure the caller's `rdc-interactive-lab` environment with required independent reviewers, prohibit self-approval, and restrict deployment branches. An independent environment administrator must set the protected environment variable `RDC_REVIEWED_SOURCE_SHA` to the exact reviewed 40-character lowercase commit SHA before dispatch; a missing, malformed, or mismatched value fails before checkout. Do not define this variable at repository or organization scope, and do not grant the dispatching identity permission to change it. These settings must be verified in the private caller; the public workflow cannot establish them itself.

Allocate a single-use Windows x64 VM, with a fresh eligible interactive session (UAC enabled and OS-provided limited token), Git/OpenSSL, Rustup and standard .NET prerequisites. Register a one-job ephemeral runner scoped only to the private lab repository, with the `rdc-disposable-ui-lab` label. Start it interactively in the disposable desktop, not as a session-zero service. Do not connect a personal computer, shared persistent runner or production credentials. Destroy the VM and its temporary registration after the job, including on cancellation. The workflow does not provision the VM or establish the caller environment.

The approved private lab now gates **both** the hosted source acquisition job and the separate Windows execution job on the protected `rdc-interactive-lab` environment. Each job independently requires reviewer approval. The hosted job rejects missing or mismatched `RDC_REVIEWED_SOURCE_SHA` **before** acquiring source. No GitHub `actions/checkout` action interprets a dynamic ref in this reusable workflow: a fresh unprivileged Ubuntu runner initializes a new Git repository and fetches only the independently approved immutable SHA over HTTPS, with non-HTTPS Git protocols refused. The Windows job revalidates the SHA, artifact ID, archive digest and Git tree before executing it. Neither approval may be inferred from a previous test or the requester's ChatGPT authorization.

The private lab performs **two separate, mandatory positive tests** after verifying the independently reviewed source: (1) `t011-windows-interaction-host-acceptance.ps1 -DedicatedLabFixture`, which proves native launcher, real SDK effect and complete cleanup, and (2) `t011-windows-interaction-scm-acceptance.ps1 -DedicatedLabFixture`, which proves the separate SCM-issued worker's real WinForms effect, a permitted Windows-issued token and complete terminal cleanup. Both scripts hard-deny public PRs, hosted runners and mismatched source reviews before creating protected fixtures; neither has `continue-on-error`. The second test requires both `T011_WINDOWS_SCM_INTERACTION_ACTUAL_EFFECT_PASS_NONRELEASE` and `T011_WINDOWS_SCM_INTERACTION_CLEANUP_PASS_NONRELEASE` with a zero exit status. A refusal, missing foreground witness or unsupported token is never counted as a positive result.

The fixture uses ordinary shell activation of its verified test window and requires the real foreground HWND. A dedicated uncontended desktop is intended to remove interference from unrelated applications; if Windows does not activate it, the job fails. Earlier local fixture evidence predates independent WTS consent and the issued operator child. It does not establish acceptance of this candidate. An independent human must approve the actual worker-session request. A green public PR build cannot substitute for a real positive run of this separate private lab; release promotion remains blocked until its evidence, signing and installed provider authorization have been independently reviewed.

GitHub's standard hosted Windows runner cannot supply the required UAC split token in the observed SCM proof, and the failure classification remains explicit rather than being suppressed or converted into a positive result. The private lab must actually provision and register an independently approved **single-use interactive Windows runner**; this reusable workflow does not create a VM or grant its own reviewer approval. At the time of this change no such runner is registered in the public repository, and no dedicated lab execution has been completed.

## Hosted token rejection triage

The native SCM proof reports only fixed non-sensitive failure classifications.
Exit 126 means inconsistent or unsupported elevation observations; 134 and
135 identify failure to query the elevation type or flag respectively; 136
identifies an elevated token without an OS-provided split counterpart. Earlier
builds used 126 for all four cases. None authorizes a worker.

**Public hosted CI is a mandatory negative security gate, not release
acceptance.** Its explicit `-HostedDenyUnsplitToken` path may return success
only after observing exactly the native SCM service-specific exit **136**,
confirming that neither the WinForms Click event nor the service-applied witness
fired, and independently cleaning the owned service, task and protected stage.
Any other failure, any actual action, missing evidence or failed cleanup
**fails the hosted CI**. It emits only
`T011_WINDOWS_SCM_HOSTED_UNSPLIT_DENIED_NONRELEASE` and
`T011_WINDOWS_SCM_HOSTED_DENIAL_CLEANUP_PASS_NONRELEASE`. It never emits a
positive SCM effect verdict. This prevents the known unsplittable hosted
administrator account from producing a permanently misleading red build while
preserving a required test of token rejection; it does **not** promote the
candidate to production. The two separate positive SCM effect and cleanup
markers remain mandatory in the independent disposable private CI lab. Never
manufacture a lower-privilege token, change UAC or treat the public workflow
as a substitute for the independently approved lab and user consent.
