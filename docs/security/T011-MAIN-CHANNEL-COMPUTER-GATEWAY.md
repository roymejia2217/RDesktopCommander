# T011 — Main-channel Computer Use gateway contract

The official Secure MCP Tunnel permits **one** destination per logical channel.
ChatGPT web uses the `main` channel for the installed Desktop Commander app.
Adding a second `main` destination is rejected by the official client; a
different channel does not, by itself, extend the existing app's tool catalog.

## Implemented integration boundary

`createMainChannelJdcServerFactory(gateway)` composes the ordinary Desktop
Commander MCP catalog with two **additional** scoped tools:
`computer_inspect_scoped` and `computer_interact`. The existing read-only
`computer_inspect` stays unchanged and cannot provide native action snapshots.
`computer_interact` requires an issued session's snapshot and semantic element
reference; it never accepts coordinates or general key injection.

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
approved window, consent, failure/STOP and the single shared main-channel
lifetime. A plain current-user named pipe, environment flag, caller-provided
port or service-side legacy shell proxy is not sufficient.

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

## Release proof

The exact installed, signed Windows candidate must pass clean install,
local opt-in, legitimate limited WTS token, independent operator consent,
real semantic SDK effect through ChatGPT web's `main` channel, revocation,
STOP, uninstall, zero-owned-residue, upgrade and rollback in a disposable
isolated Windows VM. Green SDK mocks, compilation, local positive fixture and
public CI are separate evidence and do not replace that acceptance.
