# JDC local operator console — release-critical interface contract

Status: IN PROGRESS, **NOT a release authorization**. Issue #270 owns the
installed Windows/Linux backend + native Rust/egui frontend; #248 owns
full user acceptance. Security issues #124, #139, #148 remain independent P0s.

## Architecture boundary

- A **single** operations backend owns OS lifecycle, credential transactions,
  desired-state fencing and official tunnel-client verification. No GUI-owned
  service controller, unauthenticated loopback HTTP server or duplicate state machine.
- The native Rust/egui app is a presentation client. It may display **read-only**
  diagnostic evidence without any permission to mutate service state or keys.
- Privileged backend operations later require independent interactive operator
  authorization, validated installed instance identity and exact target custody.
  Same SID/UID as a remotely controlled MCP process is **not authorization**.
- Invoke the packaged backend **without a shell**, with a pinned executable
  identity, fixed arguments, bounded stdout/stderr and a versioned response.
  Do not let a user-configurable path, environment value or profile edit
  select a privileged executable. Never put a key on argv or in the environment.

## Current incremental contract (Windows observer)

Command: `desktop-commander tunnel overview` — no flags, **read-only**.
Versioned object: `tunnel_operator_overview_v1`; schema owner:
`src/platform/tunnel-operator-overview.ts`.
Fields are bounded and enumerable: `platform`, `capabilities`,
`observedAt` (local sample wall clock, not remote delivery proof),
`taskRegistration`, `localHealth`, `mcpInitialize`,
`toolDiscovery`, `controlPlane`, `remoteDelivery` and a typed
`verdict.state` plus `verdict.reasonCode`. No profile path, URL, token,
provider message, raw task XML or account metadata is serialized.

- Registration observed: the registered task was read; **not** proof that
  the executable is running or entitled to rotate credentials.
- Local ready: observed client health; **not** remote MCP availability.
- Control-plane `credential_rejected` / 401: a rejected credential, **not**
  proof of expiration. 403 and 429 must be represented separately.
- The remote round trip remains `not_observed` until an independently
  authenticated remote request/result witness exists. Never show Healthy
  from a readiness endpoint or local tools/list alone.
- Unavailable or contradictory sources produce fixed `unverified` reason
  codes. Do not include exception text; GUI must show remediation actions
  based only on code and verified provenance, not raw provider strings.

## Cross-platform compatibility

The Windows GUI consumes `tunnel_operator_overview_v1` with
`platform: win32`. Linux now exposes an independently versioned, read-only
CLI projection via `desktop-commander tunnel overview`:
`tunnel_operator_linux_overview_v1` with `platform: linux`,
`serviceRegistration` (not the Windows `taskRegistration`),
and the same bounded observational evidence categories. It reuses
the existing Linux `status` and `diagnose` custody/OS readers for legacy installations; the installed split service uses the bounded invocation-bound health projection below. If a
read fails or observations conflict, the result stays unverified.
It does not include source paths, profile names, secret references,
raw provider errors, or a claimed remote ChatGPT MCP round trip.

The Windows GUI schema is unchanged. The Rust GUI now requires the exact
platform-bound Linux contract before presenting `serviceRegistration`; an
incompatible Windows/Linux payload is rejected rather than coerced. The
unpublished Linux .deb candidate includes the GUI and its desktop
entry, with package install/remove and headless CLI evidence gates.
Actual Linux Wayland/X11 visual usability, screen reader accessibility, and
independent operator authentication/privileged controls are **not proven**.
Live remote acceptance and complete #150/#248 closure remain separate work.
Do not infer interactive Linux parity or release approval from a .deb smoke.

## Linux protected first-run lifecycle (unpublished candidate)

The installable Debian candidate now includes the native Rust/egui Settings
form, the fixed root-owned `rdc-linux-enrollment` helper, Polkit actions,
systemd units, a dedicated provider account definition and controlled package
hooks. No terminal or permanent foreground process is required for the intended
operator flow:

1. Install the verified Debian package using the OS package manager.
2. Launch RDesktopCommander, which opens Connection Setup on Linux. The
   official OpenAI tunnel, runtime key and ChatGPT connector links are fixed
   destinations. The operator supplies the tunnel ID and runtime key locally.
3. Select Connect, independently approve the OS administrator prompt, and
   wait for the bounded local observer. The key is transmitted only through
   bounded stdin after helper authorization and readiness; never argv,
   environment, desktop profile, log or remote MCP.
4. Create or verify the ChatGPT connector while the service is running.
   Local health and a recent successful control-plane poll are not remote
   delivery evidence; a separate real MCP invocation is required.
5. Start, Stop or Restart through explicitly confirmed local administrator
   actions. Stop disables automatic startup and preserves credentials; Start
   restores automatic startup. Restart replaces the service invocation. Stop
   and Restart interrupt active remote work. Ambiguous results require
   inspection rather than automatic retries. These actions are serialized with
   enrollment and package transitions; they are not remotely callable MCP tools.
6. Disconnect through the explicitly confirmed authorized GUI action, or
   uninstall through the package manager. The controlled retirement stops the
   tunnel, health timer and accepted socket instances, removes the dedicated
   key, profile, policy and provider-owned state; it does not delete desktop
   files, unrelated services or the user's OpenAI cloud tunnel or API key.
   Cloud credentials must be revoked by their owner if no longer needed.

The split principal is deliberate: root owns the persistent credential
(`/etc/rdc/tunnel/private/control-plane-api-key`, mode 0600 under a private
directory) and systemd exposes it only to the dedicated provider UID via
LoadCredential. The official tunnel client uses a fixed stdio relay to a
root-owned Unix socket; each accepted MCP instance runs under the independently
authorized ordinary desktop UID/GID, with NoNewPrivileges. No same-UID
credential assumption is necessary. This is not an absolute sandbox against an
administrator or unrelated host authorization policies. The local GUI cannot
claim that a desktop environment's administrator authentication works until
the operator actually approves the prompt on the target machine.

The Rust helper creates an unnamed mode-0600 O_TMPFILE, fsyncs then publishes
without replacement, anchors private parents and serializes lifecycle
operations. Unknown partial mutations require inspection. The GUI masks the
credential and clears owned mutable bytes; this does not claim the OS
clipboard or input method can be erased. The health observer emits only a
bounded v2 status projection, bound to the current service invocation.
It reads the pinned client's documented `/health?details=true` over the
existing private Unix socket, reuses the cross-platform functional diagnostics
parser, and projects historical same-child stdio initialize/catalog evidence
and classified control-plane errors. Unsupported, stale or missing detail
remains unverified; an observed provider error takes precedence over a
recent successful poll. No active MCP probes, provider response bodies, tool
names, credentials or remote success claims are published. An old v1
projection is rejected until the timer produces the current v2 schema.

The native producer builds the helper from the exact event source in a
separate artifact retained for one day. The package consumer verifies its
immutable same-run artifact identity and SHA-256. The hosted fixture exercises
real installed systemd units with a synthetic version-matched local control
plane, returning real MCP results under separate UIDs and testing credential
denial and reconnection. This is still a test until its exact candidate run
passes; it does not imply actual OpenAI authentication or user-host acceptance.
Stable release, interactive Linux accessibility, real external connection,
and clean target-machine removal remain required before closing the issue.

## User-test milestones and required ordering

1. **Read-only real UX early:** ship Windows native Rust/egui Overview and
   Diagnose that consume the versioned backend output, show provenance,
   freshness, offline/stale/unknown states, keyboard focus and accessible
   labels. No Rotate, Start or Restart action is authorized by this milestone.
2. **Authorization boundary:** Windows token SID, registered Task Scheduler
   principal and actual file/ancestor custody; Linux UID/systemd-user and
   effective profile/environment provenance. Prove remote same-user MCP
   processes cannot invoke local privileged actions.
3. **Transactional operations backend:** safe Windows file exchange and Linux
   installed transaction binding, bounded one-shot secret input, serial lease,
   durable STOP, cancellation, crash recovery and rollback with real OS tests.
4. **Controlled UX actions:** enable credential rotation and lifecycle only
   when gated backend operations pass. Show transaction progress, failure,
   unknown outcome and manual recovery; never show an unproven success badge.
5. **Installable acceptance:** Windows signed/verifiable .exe and Linux .deb
   bundle their matching backend and UI; headless Linux exposes equivalent
   CLI. Clean machine install/uninstall, offline recovery, provider 401/403/429,
   actual official client authentication and separate remote ChatGPT MCP
   end-to-end acceptance are required before closing #270/#248/#150.

Work at most one independently reviewable PR per operations lane. Evidence
must include RED/GREEN tests, real Windows/Linux host checks as applicable,
exact-SHA CI, protected squash with blank body and new-main postmerge CI.
No polling loop or release from synthetic/screenshot-only evidence.
