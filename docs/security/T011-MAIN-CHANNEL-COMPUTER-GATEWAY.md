# T011 — Main-channel Computer Use gateway contract

The official Secure MCP Tunnel permits **one** destination per logical channel.
ChatGPT web uses the `main` channel for the installed Desktop Commander app.
Adding a second `main` destination is rejected by the official client; a
different channel does not, by itself, extend the existing app's tool catalog.

## Implemented integration boundary

`createMainChannelJdcServerFactory(gateway)` composes the ordinary Desktop
Commander MCP catalog with three **additional** tools:
`computer_inspect_scoped`, `computer_interact`, and `computer_session_stop`. The existing read-only
`computer_inspect` stays unchanged and cannot provide native action snapshots.
`computer_interact` requires an issued session's snapshot and semantic element
reference; it never accepts coordinates or general key injection.
`computer_session_stop` is a revocation-only operation: it cannot start, enroll or
renew a native session. Its closure verdict is bounded and cannot turn an
unverified native shutdown into success.

`createMainChannelComputerGateway()` is a startup-only capability owner.
No MCP method or request metadata can admit, replace or revive a native lease.
Without an independently admitted session both new tools deny. A single
admitted session has one native operation, revocation signal and close method.
The same signal cannot be re-admitted after retirement. An ambiguous action
retires and closes the whole native session; all later calls deny. The scoped
dispatcher is shared across all MCP connections, serializes requests and never
replays unknown outcomes. Existing terminal/filesystem/browser tools keep their
original contracts and are **not** made available inside the protected native
service process.

The SDK tests exercise the actual merged `tools/list` and `tools/call`, an
issued length-framed native stream, concurrency, spoofed authority metadata,
revocation, an unknown result and continuity of ordinary MCP tools. The
distribution acceptance also exercises the **official pinned tunnel-client
0.0.21** in its disposable `dev proxy` configuration with exactly
`channel=main`, a separate ordinary-user mTLS listener and an explicitly
synthetic issued-native frame peer. This proves official client transport and
tool catalog merging; it is **not** operator WTS identity, independent consent
or installed ChatGPT connection acceptance.

## Mandatory OS-to-main binding — not yet implemented

This gateway **cannot authorize itself**. A reviewed native host must deliver
an independently issued, authenticated and revocable
`MainChannelComputerLease` to the **ordinary main MCP process** without
disclosing the protected mTLS private key to that process and without allowing
a same-user process to impersonate the native issuer. The secure transition
must bind the true Windows OS identity, exact running process and session,
the approved **scope** (legacy selected-window RDI1 or separately enrolled
desktop-wide RDI2), failure/STOP and the single shared main-channel lifetime. A plain current-user named pipe, environment flag, caller-provided
port or service-side legacy shell proxy is not sufficient.

## Persistent unattended owner authority — separate release contract

The approved owner requirement in [issue #410](https://github.com/roymejia2217/RDesktopCommander/issues/410) supersedes per-window human prompts for an explicitly enrolled unattended installation. Installing a runtime or seeing a tool in the MCP catalog is never itself proof of enrollment. Existing selected-window `RDI1` installations must **not** silently gain `RDI2` authority during an upgrade.

The independently issued Windows worker already decodes `RDI2` as a distinct 28-byte desktop-wide lease (all selected-process fields zero; finite lifetime). A source-level UIA3 test also proves cross-application interaction with such an issued lease. **Neither establishes remote authorization.** The release path must bind a native machine-private, durable one-time owner opt-in, an authenticated and revocable paired owner/client identity, eligible active interactive WTS logon, service-issued `RDI2` receipt and exact retirement. Remote BEGIN/RESUME must fail closed on absent/expired/revoked identity or unsupported Windows session; legacy WTS selection is not reused as an undocumented remote bypass.

The protected channel must be usable from the approved connected ChatGPT account/device without requiring a new decision on the host for each application, while leaving secure desktop, UAC elevation, locked/absent sessions and other OS boundaries outside its authority. Receipt-scoped STOP, upgrade migrations and full uninstall must retire both the granted session and persistent enrollment; no user-held credential or private key may be exported in CI artifacts. Only the independently approved disposable Windows lab can establish end-to-end production acceptance of that chain.

## Default stdio discovery without authority — independently tested

The standard `src/index.ts` now composes one main-channel gateway before
connecting to the normal MCP stdio transport. Tool discovery advertises two
**unavailable-by-default** semantic methods beside the unchanged legacy
catalog, because the official tunnel cannot bind a second `main` target.
**Discovery is not activation or consent**: no native session is constructed,
no listener is opened, no certificate or LSA secret is read, and both scoped
calls return `E_COMPUTER_AUTHORITY_UNAVAILABLE` until an independently issued
native grant is admitted in the owning process. Caller-supplied `_meta`,
environment settings or an MCP request cannot grant authority.

This explicitly changes the earlier discoverability-only restriction for
the **non-release** gateway: the names may appear in `tools/list` before
local opt-in, but their actions remain entirely unavailable. The real
native issuer must still be independently reviewed and accepted before
these methods can ever succeed. The new actual-stdio SDK regression test
asserts normal-tool continuity, a real challenge echo, initial denial,
and attempted metadata spoofing denial. Do not describe a discoverable
but denied tool as working Computer Use. The current installed tunnel is
not switched by this code change. No alternative channel may be called
ChatGPT-web acceptance.

## Protected ingress composition (nonrelease implementation)

The ordinary process must not hold a protected host key or a native lease
unless its independent OS custody has actually been established. To avoid
placing the legacy server (including terminal and filesystem tools) in the
protected process, the separated ingress implementation uses the SDK MCP
client and server on opposite sides of an independently issued transport.

- `createIssuedLegacyMcpTransport` accepts only already connected owned byte
  streams. It uses bounded SDK JSON-RPC framing, observes EOF and closes the
  streams on failure. It cannot launch a process, look up a pipe or reconnect.
- `createProtectedMainIngress` pins the ordinary tool catalog at startup,
  rejects duplicate names, replaces reserved scoped descriptors with local
  definitions and never forwards scoped calls to the ordinary process.
  Ordinary calls, UI resources and prompts are delegated using the SDK;
  progress tokens are translated per request and cancellation is propagated.
  A lost ordinary connection retires ingress and native lease. Native
  revocation by itself leaves ordinary tools available.
- `startProtectedMainIngressEndpoint` owns one loopback mTLS listener and
  uses the existing pinned enrollment and listener custody. Shutdown retires
  both ingress and listener. There is no public startup flag or automatic
  activation. The separate upstream uses the full ordinary tool catalog;
  client-specific legacy meta-tool filtering is not an authority mechanism.

The Windows native issuer remains a distinct mandatory integration gate.
A protected ingress owner must independently launch and retain the ordinary
nonprivileged process and its channel, pin immutable payload/process identity
and job lifetime, own the protected listener and official tunnel client
credentials, and receive the actual native operator-admitted lease without
exposing its channel to the ordinary process. The existing on-demand
interaction host must not be repurposed to run the legacy server or leave
ordinary tools disconnected when a grant is revoked. No same-user pipe,
caller-provided PID, port, key or environment flag is authority.

The SDK tests use a real ordinary stdio subprocess, paired byte streams,
malformed-frame and catalog-spoofing cases. The existing official pinned
tunnel transport suite also exercises a separately created ordinary process
over the preconnected stream adapter, with disposable mTLS credentials and
a synthetic scoped operation. This is an actual transport/composition proof,
not an OS identity, real window effect, independent human consent, signed
installer, or live ChatGPT acceptance. The default stdio entrypoint remains
fail closed; the new endpoint is not installed or activated by these tests.

## Inherited Windows main-channel custody (nonrelease)

The protected main ingress now has a concrete two-channel launch contract.
A Windows creation-time handle list can supply a preconnected native duplex
channel on fd 0, a distinct ordinary MCP duplex channel on fd 1, and
diagnostics on fd 2. The native owner must create and authenticate the two
separate endpoints, pin the child and its job before resume, and close its
copies. Reject duplicate handle aliases, non-pipe data handles, and missing
job custody. Handle inequality alone does not prove principal or endpoint
provenance.

On a freshly issued native channel, R announces that the main ingress is
ready. Only the independent native owner's G release, after operator
authorization, can admit the lease; A is the exact admission receipt before
the relay reads semantic frames. Each attachment is one-shot. A later
attachment requires a fresh independently issued channel and verified
retirement of the prior lease. The single-session inherited entrypoint remains a compatibility proof.
The separate persistent inherited entrypoint accepts fresh channels from
its independently authenticated owner without restarting ordinary MCP. No public
RPC, caller metadata, path, credential or environment variable creates
or installs a lease.

Windows libuv duplicates standard descriptors for stream ownership and
intentionally retains the original CRT descriptors (including on
filesystem close). Consequently JavaScript socket destruction is not
kernel pipe retirement. The native server-side owner consumes its instance,
signals revocation, invokes DisconnectNamedPipe, verifies the actual
disconnected kernel state and destroys the server handle. The existing
interaction host relay uses the same verified retirement before its service
and child-job cleanup verdict. A call racing EOF may report unknown;
an action must never be retried on that channel.

The real Windows same-token proof creates both pipe instances, launches
the ordinary runtime separately, creates the protected child suspended
with job and explicit handle-list custody, uses actual mTLS MCP SDK calls,
checks pre-release denial and native semantic framing, verifies owner-side
kernel disconnect, confirms ordinary process continuity and checks job
retirement. A separate native test holds duplicate client handles through
retirement and confirms neither can write again. This is not a distinct
SCM principal, legitimate limited WTS token, real consent, desktop effect,
installer or live ChatGPT authorization proof. The existing installed
computer-only host retains its fixed entrypoint until the persistent main
owner, isolated ordinary process and official tunnel credential custody
are implemented and accepted.

## Persistent native control and reissue (nonrelease)

The persistent variant of the inherited startup accepts a private control
stream instead of treating fd 0 as the semantic session itself. The
ordinary process still occupies a distinct preconnected duplex channel.
The controller uses bounded fixed-length fields and the existing semantic
R/G/A handshake, not a new public MCP method.

- R on the control stream means the main listener and ordinary SDK are ready.
- I consists of the tag, 16 random bytes identifying a fresh local lease
  pipe, and 32 random bytes for a one-use server proof. The issuer creates
  the first-instance server before sending the offer. The protected
  child connects only in the fixed MainLease.v1 namespace.
- The child sends H; the native owner must independently attest the actual
  connecting process through a retained process handle, verify the expected
  protected token and live custody, and only then disclose the server proof.
  The child compares it in constant time with the private inherited offer.
  Knowing a pipe name or writing a marker is not authority.
- The existing R/G/A semantic admission follows; G may be sent only after
  the actual independent operator authorization and liveness checks.
- Native retirement consumes and disconnects the owned kernel pipe. T plus
  the exact 16-byte ID acknowledges JS session teardown and gateway fence
  completion, not kernel retirement. The owner must verify both before
  issuing a new offer. Never reuse an ID, secret, instance or lease.
- Overlapping offers, replay, malformed or incorrect proof, control EOF and
  ambiguous actions retire the appropriate owner or session. Losing the
  persistent control retires the ingress; retiring an individual session
  preserves ordinary MCP. The control is bounded to 1024 unique offers
  per owner lifetime; a supervised clean restart is required at exhaustion.

Windows libuv opens named pipe clients with generic read/write access.
The installed native issuer must explicitly provision the fresh server's
exact access policy for the independently protected service identity;
do not broaden the worker's existing pipe DACL or grant ordinary users
those rights. The same-token fixture uses a default DACL strictly for
disposable kernel/SDK proof, not as an installed service policy.

The required native proof creates two distinct kernel pipe instances with
Windows CNG randomness, checks the actual fresh connector against the
creation-time protected child and its job, completes two real SDK call
round-trips with a synthetic semantic result, disconnects each owned
instance, waits for matching T, verifies the same ordinary process
identity and observes protected child/job retirement. The JavaScript
regression suite additionally tests counterfeit proof, overlapping
offers, replay and control loss during an active lease. The actual
persistent SCM owner, protected endpoint ACL and independent worker
consent integration are still mandatory production gates.

## Release proof

The exact installed, signed Windows candidate must pass clean install,
local opt-in, legitimate limited WTS token, independent operator consent,
real semantic SDK effect through ChatGPT web's `main` channel, revocation,
STOP, uninstall, zero-owned-residue, upgrade and rollback in a disposable
isolated Windows VM. Green SDK mocks, compilation, local positive fixture and
public CI are separate evidence and do not replace that acceptance.


## Privately issued SCM main-host composition (9 Dec 2026; nonrelease)

The installed interaction launcher and virtual-account interaction host are distinct
native Windows services; neither ordinary MCP nor a ChatGPT request may choose
a token, executable, handle, user account, PKI key or consent state.

1. A **real** operator proposal and authenticated, active, unlocked, nonzero
   Windows session produce one SessionLease. A cloned lease shares its original
   absolute expiry and revocation fence, without creating a new approval.
2. OrdinaryWtsIssuer::start requires the installed LocalSystem SCM launcher
   identity. It pins fixed runtime/node.exe and dist/ordinary-host.js using
   Win32 owner/DACL checks, permitting standard read-only Program Files user
   ACEs but rejecting foreign writer ACEs, links or aliases. It creates Node
   under the verified limited WTS primary token, CNG-selected first-instance
   named pipe and independently bounded ordinary job at CreateProcessAsUserW
   time. User folders and PATH come from OS Userenv/Known Folders, never
   protected service environment variables or NODE_OPTIONS.
3. The launcher reads RDO1 + CNG channel from the actual ordinary process,
   checking retained process handle, WTS primary token, logon LUID, SID,
   session, connected named-pipe last writer and job membership before RDOA.
   No ordinary MCP frame precedes this exact authenticated receipt.
4. The launcher starts the fixed restricted SCM host, validates its service
   process/token, duplicates **only the owned ordinary pipe** into its
   process with reduced rights and sends private AM + HANDLE. The host
   validates the actual named-pipe kernel object and its launcher server
   PID before sending B; the issuer relinquishes the remote handle only
   after this receipt and returns O to permit adoption. A numeric HANDLE,
   pipe name or ordinary MCP response is not authorization. The existing
   computer-only proof receives AC, without any foreign process handle.
5. The restricted host passes two preconnected *different* Win32 handles
   to fixed Node at creation (fd0 SCM semantic and fd1 ordinary WTS MCP),
   with diagnostics separate. The installed interaction-host.bundle.mjs
   contains the main-ingress adapter and official MCP SDK but no ordinary
   shell execution handlers. R means mTLS + official upstream are ready.
   **Only after real operator ready.confirm** does the launcher write G;
   Node returns A before any native semantic action. Disconnect, STOP and
   expiry retire both process jobs.

**Evidence scope:** pinned Rust Clippy, real Windows CNG / after-read process
and pipe checks, cross-process DuplicateHandle identity and cleanup, real
OS Program Files inherited ACL acceptance, official SDK over two real
Windows kernel channels and mTLS, and the *actual built installed bundle*
under a same-token fixture (exact marker
T011_WINDOWS_INSTALLED_MAIN_BUNDLE_PASS_NONRELEASE). Hosted Native Security
must build/run this bundle as a mandatory step. Same-token transport is
**not** distinct-SCM deployment or genuine operator consent. Interactive
isolated Windows acceptance, full installation/rollback/uninstall, signing
and the ChatGPT App's published computer_interact tool catalog remain
separate release gates; none is declared PASS by this section.
