# T011 — Windows Secure MCP Tunnel runtime cutover

Status: **non-release, locally staged acceptance only**. Owner: #248 / #410.

## Product boundary

The official Secure MCP Tunnel permits exactly one destination for
`channel=main`. Replacing its pinned local runtime can disconnect the
only management connection. The existing Task Scheduler restart policy
(Windows `RestartOnFailure`, `IgnoreNew`) does **not** roll back a bad
profile or executable. This subsystem deliberately does not change that
scheduler policy or interpret a boot-time restart as transaction completion.

The local maintenance CLI `dist/index.js tunnel cutover-*` coordinates one
versioned operation. The online endpoint is not an authorization principal
for scheduling, installing, selecting a process, issuing native GUI control,
or declaring the new runtime ready. There is no externally callable MCP
method that can issue a cutover plan or a protected Computer Use grant.

The fixed Windows Task Scheduler primary task is
`Desktop Commander Windows Tunnel`. Separate transaction-owned tasks
`RDesktopCommander Tunnel Runtime Cutover` (on-demand) and
`RDesktopCommander Tunnel Runtime Rollback` (single local TimeTrigger)
perform only their assigned operations under the least-privilege **S4U**
identity. Neither task action uses PowerShell, cmd.exe, an injected command,
or an ambient shell. A bounded, read-only system PowerShell COM query observes
the actual registered definition, enabled state and running instance count.
Only the two fixed maintenance names are queried; an explicit file-not-found
HRESULT is the sole absence result. The local coordinator checks both exact
receipt-bound task definitions before retirement, verifies disable and stop,
and confirms removal. This coordinates cooperative RDC callers, not concurrent
external administrator replacement. Transaction state is guarded by the fixed Windows global
mutex `RDesktopCommander-Tunnel-Cutover-v1`. An abandoned mutex refuses
ordinary cutover/commit, while the independent rollback path can reconcile
it from verified receipts and OS task ownership.

## Admission and phases

The exact versioned plan includes the previous and target source SHA,
canonical old/next runtime roots, the SHA-256 of the official tunnel client,
the intended original/new private profile directories and exact profile
name, an independently copied recovery helper and its SHA-256, the
SHA-256 of the original Task Scheduler XML and its exclusive recovery
location, one transaction ID, explicit Task Scheduler principal SID,
one receipt path, and a bounded future rollback trigger.

The preparation checks **every file of both portable candidate inventories**
against their SHA-256 manifests, clean source provenance and user-owned
paths. It checks that the official-client bytes have not changed, that both
YAML profiles use only `channel=main`, and that the new profile differs
from the original only by the two versioned Node runtime references.
The official client `doctor` must accept the target profile. No signing
certificate or manifest file alone authorizes native GUI actions.

The recovery executable is copied once, by verified digest, outside the
new candidate. The recovery receipt is created exclusively and flushed
before registering the rollback task. The rollback task is registered
**before** the cutover task starts. A foreign, dirty or already-owned
recovery folder is refused, not force-adopted. Uncertain staging results
are not retried blindly and leave recovery evidence for exact inspection.

The independent cutover process verifies the original task XML
byte-for-byte and checks its S4U principal, restart policy, triggers,
and sole executable action. It then stops only that task without
persisting an operator STOP, re-registers the original XML with exactly
one profile directory substitution using native Task Scheduler APIs,
and starts the task. The previous runtime and original profile remain
intact. No second `main` destination is introduced. Re-registration
does **not** invoke the provider or reinstall the restart supervisor.

The recovery task uses the **previous, signed Node executable**, reads
only the fixed receipt and its self-hash, re-verifies the **entire prior
runtime inventory**, and dynamically imports only the previous verified
code. It does not read any file from the new runtime. It accepts only
the exact previous/target task registration and preserves an explicit
operator-disabled STOP. It independently validates the original XML
saved outside the target runtime, then compares the active task's
principal, triggers, settings and action with the exact expected
previous or target XML, ignoring only the validated task Enabled transition
so that deliberate STOP is retained. Registration, policy and enabled state
are derived from one Scheduler export; they are rechecked before restoration
and restart. The forward and offline recovery paths share one reversible
XML text substitution, including the native Scheduler apostrophe encoding.
If the previous registration remains after
a partial cutover, it requests a real start; registration alone is not
a successful connection. If the new one is installed, it restores
the original XML through native Task Scheduler, entirely offline,
after stop and requests restart. Unknown identity,
corrupted previous runtime, missing receipt, altered helper or changed
official client always deny without a local process grant.

An explicit operator commit requires a separate genuine ChatGPT MCP
`tunnel_probe` roundtrip with a fresh nonce and target `sourceCommit`
observed by the operator. CLI-supplied source, challenge and echo are
**operator testimony, not cryptographic remote attestation**: they cannot
authorize Computer Use or an OS identity. The commit requires exact target task registration, source testimony
before the scheduled fallback deadline, fences and retires the apply task
before disabling and retiring the rollback task, then deletes its receipt.
Any failed stage must surface a nonzero
outcome and retain bounded recovery evidence. After an actual rollback,
`cutover-abort --receipt` is the local, explicit cleanup operation: it
requires the exact previous task registration, fences the pending
cutover task **before** retiring recovery, and deletes exactly the owned
helper, original XML and receipt after hash validation. Unknown files,
symlinks, changed hashes or foreign task registrations prevent cleanup;
operator STOP is preserved.

## Acceptance and exclusions

Automated tests cover strict typed plan and CLI inputs, forged authority
metadata, full candidate hash verification, profile isolation,
receipt single creation, scheduler XML boundaries, recovery-before-cutover,
operator STOP preservation, foreign task refusal, uncertain recovery,
a target runtime disappearing, and the actual previous Node running the
separately staged recovery image in a fail-closed offline probe. The
Windows distribution job additionally runs the rollback contract tests and
a disposable native S4U registration/disable/profile replacement/restore
fixture. It verifies actual Scheduler XML, preserves STOP and removes the
fixture; it does not execute a tunnel action or use the primary task.

Before using this on the connected operator PC: an independently
authorized disposable Windows VM must demonstrate a real cutover,
loss of the new executable, rollback via the scheduled **previous runtime**,
remote MCP source verification, task cleanup, same-user limited S4U
behavior and retention of an explicit STOP. This subsystem is not a
signed application installer, SCM protected Computer Use issuer, or
stable product release. A green build, 36 visible MCP tools and even a
successful tunnel cutover do **not** make `computer_interact` operable:
that still requires an independently OS-issued, consented native lease.
