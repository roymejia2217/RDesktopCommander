# JDC Native Local Tunnel Operator (development acceptance)

This is the **cross-platform settings UI candidate**, not a signed production
release or an authorization primitive. The parent task is #270, with final
acceptance owned by #248; #124/#139/#148 and Linux #150 remain open gates.

## Toolchain and build

Use **Rust 1.95** and the checked-in `Cargo.lock` with `eframe =0.37.0`.
Do not silently reuse an older 1.91 native T011 toolchain for this crate.

```text
cargo +1.95.0 test --locked --all-targets
cargo +1.95.0 clippy --locked --all-targets -- -D warnings
cargo +1.95.0 fmt --all -- --check
cargo +1.95.0 build --locked
```

## Tunnel diagnostics and Windows Computer Use setup

The UI executable must be installed at a **fixed package root** next to
`runtime/node.exe` on Windows (on Linux: `runtime/node`) and `dist/index.js`.
It invokes the installed backend with literal `tunnel overview` arguments,
`shell=false`, closed stdin, fixed bounded process timeout and stdout,
no NODE_OPTIONS/NODE_PATH injection and no stderr/provider text disclosure.
Displayed fields require exact platform-bound contracts:
`tunnel_operator_overview_v1` on Windows with `taskRegistration` and
`tunnel_operator_linux_overview_v1` on Linux with `serviceRegistration`.
Cross-platform field substitution, unknown data and invented remote success
are rejected before the GUI displays any evidence.
On Linux, the installed Settings window refreshes the bounded, local-only
status observation every five seconds while a tunnel view is open. No
overlapping observation is allowed, and a transient failure can recover on
the next interval; this neither contacts OpenAI directly nor changes service
state. On Windows, manual Refresh remains available. Diagnostics shows the backend
observation timestamp and observation age; the Tunnel screen prioritizes
current local status and the applicable next action. Missing, invalid, stale or
conflicting observations must remain unverified.

Linux presents **Connected locally** only when the current service-bound health
snapshot reports readiness and a recent successful control-plane poll. A
successful request to the configured ChatGPT connector independently proves
remote delivery; local readiness does not. The underlying read-only contract
continues to report remote delivery as not observed. A confirmed fault or
stale observation takes priority over any historical enrollment success.

**Tunnel controls:** the tunnel page is read-only. It cannot start, stop,
rotate credentials or modify the connected MCP runtime.

**Connection setup (Linux Debian candidate):** install the package, launch
RDesktopCommander, use the fixed official links to obtain a tunnel ID and
runtime key, enter both once, and select Connect. The installed enrollment
authority obtains local administrator approval through Polkit and configures
the protected systemd services. The provider runs under its dedicated service
identity; the desktop MCP process remains under the selected desktop user.
No long-running terminal, Node installation, or manual service command is
required for this supported path. After enrollment, the key field is removed
from the form; closing Settings does not stop the tunnel. Use Diagnostics for
service faults rather than repeatedly replacing credentials. Disconnect is an
explicit, confirmed operation removing the local credential, not revoking the
key at OpenAI. Windows credential entry remains governed separately.

A Linux package candidate was installed through the graphical package
manager on Mint and enrolled through Settings. Actual remote MCP tool
execution was observed after the previous foreground tunnel had been closed.
Hosted Linux acceptance also exercised installation, protected identities,
official client/relay round trip and package removal using a synthetic
provider. Physical Mint reboot persistence was verified on ad533f8; graphical
reinstallation and reconnection without permission repair were verified on
2cbf686. Neither proves release signing, assistive technology or final-head
distribution acceptance.

**Windows Computer Use:** the same egui window can inspect the fixed managed
installation's local service state and request the native coordinator to
prepare or remove its owned resources. An explicit UI confirmation precedes
the standard Windows UAC dialog. Only the installed native coordinator performs
the operation; the egui process never holds a protected credential or calls
a native service grant endpoint. Its executable path is bound to the
OS Program Files known folder and the managed install root. No arbitrary
command line, user-selected executable, or shell is accepted.

The status view is intentionally limited to service observations. A running
service never proves desktop consent, a valid native lease or ChatGPT delivery.
A local timeout has an unknown outcome and is never retried automatically.
UAC rejection does not authorize a change. Interrupted setup and retirement
remain subject to exact native ownership receipts, exclusive locking and
fail-closed recovery. The managed installer owns complete uninstall cleanup.

The present settings work does **not** implement native session request
bootstrap or prove an interactive SDK action through ChatGPT. The full signed
install, WTS consent, native action, revoke, uninstall and zero-residue gate
remains mandatory before release.
## Local appearance

Appearance supports system, light and dark themes using the versioned RDC design tokens. Preferences are visual only, saved atomically in the current user's LocalAppData or XDG configuration directory under `RDesktopCommander/appearance-v1.json`. Reset removes only the preference file and cannot revoke a remote session. An invalid or unavailable preference falls back to the system theme with an explicit notice. Closing the egui window is not a runtime shutdown or revocation. Per-user preference cleanup during uninstall remains a separately governed acceptance item.

## Native interface design

The interface is an operational settings tool, not a marketing surface.
Use the existing RDC tokens, native egui controls, deliberate spacing and
a single primary reading path per page. Keep technical evidence in
Diagnostics; do not imply verified remote delivery from local readiness.
Keep enrollment links visible when needed, field labels persistent, and
destructive actions explicit. Review light/dark and minimum/default window
sizes; retain keyboard focus and the protected confirmation flow.

Design references used for this refinement (development-only, not included
in the runtime): Impeccable
`4216d6b1d942f86182a098b63badabaff4019138` (Operate, Layout, Clarify,
Craft Floor), UI/UX Pro Max `336a501bafa5d34c3d91f39b45d35636d410252b`,
[GNOME HIG](https://developer.gnome.org/hig/) and
[Windows design guidance](https://learn.microsoft.com/en-us/windows/apps/design/).
The pinned egui_kittest dev dependency exercises the actual status view
without the provider or a graphical desktop. It complements, not replaces,
the existing installed Windows UIA and Linux acceptance gates.

## Acceptance remaining before a distributable user UI

- Bind GUI executable to verified install provenance and integrated package
  candidate manifest (not just relative filenames). Unit tests and a manually
  staged development binary are not evidence of a signed installer.
- Prove real GUI startup, keyboard navigation/focus, offline/unavailable state,
  visual legibility and screen reader semantics in a Windows interactive
  session. A running process alone is not proof of usable UX.
- Preserve Windows/Linux exact Rust 1.95 source-build CI and real package
  installation/uninstallation smoke, independently of any visual acceptance.
- Prove an actual Linux GUI desktop-session startup, keyboard interaction,
  application launcher usability and supported assistive technology. The
  headless `--check-installation` test does not establish these conditions.
- Verify the managed Windows settings controls against the exact installed
  native coordinator, real UAC approval, rollback, removal and owned-residue
  checks. The settings UI must never issue a desktop authorization.

Existing Windows installed runtime remains immutable. Never copy a test UI
binary into the protected installed runtime or rotate live credentials during
CI. Report exact SHA and the remaining NO-GO gates.

## 2026-11-06 interactive Windows acceptance evidence

The first Glow executable failed in the noninteractive service context with
`egui_glow requires opengl 2.0+`. This alone was not evidence of a GPU defect.
In the actual logged-on Roy console session (session 2), the initial default
WGPU/Vulkan build **crashed with 0xC0000005** in the Intel Vulkan driver
`igvk64.dll` version `30.0.100.9805` (Windows Application Error event 1000).
The ephemeral **development-only** Task Scheduler registration was removed
and no trial UI process remained. No installed tunnel task was touched.

The implementation now configures the official wgpu instance backends
explicitly: **Direct3D 12 only on Windows** (avoiding the crashing Vulkan ICD)
and Vulkan or GL on Linux. This choice is verified by a Rust unit test;
compilation and unit tests are **not** visual acceptance. The Windows GUI
uses the Windows subsystem to avoid an unwanted companion console window,
so the native UI can become the foreground interactive window.

The isolated Windows worktree staging copied the built UI and Node executable
under the worktree solely for tests; it is not installed or production signed.
A prior PowerShell stage-preexistence check was malformed and did not run as
designed; subsequent tests explicitly guarded and checked development paths.
Do not interpret the absence of production modification as proof that the
visual journey has been accepted. Acceptance requires an actual window and
UI Automation evidence, with test process/task cleanup and no driver changes.

### Interactive DX12 validation - initial display verified

After explicitly selecting Direct3D 12 and using the Windows GUI subsystem,
the development binary started in the real interactive console session 2.
Windows UI Automation confirmed a foreground window titled
`RDesktopCommander - Tunnel Operator` and the actual app controls:
Overview, Diagnostics, enabled Refresh, and **disabled** Credentials
and Service. The application rendered the backend's real
`UNVERIFIED / MCP_TOOLS_LIST_UNVERIFIED` verdict and distinct local/MCP/
remote evidence, including a stale-sample warning after 30 seconds.
The native GUI test task and its one-shot foreground helper were both
unregistered, and the development process was terminated without touching
the installed production tunnel. This is **not** proof of complete keyboard
navigation, screen reader interaction, safe credential rotation, remote MCP
round trip, installable packaging or Linux parity. Those remain release gates.

### Dependency and font-license acceptance checkpoint

The first exact-SHA GitHub Windows/Linux supply-chain audits failed legitimately:
`epaint_default_fonts 0.37.0` combines MIT/Apache code with OFL-1.1 and
Ubuntu-font-1.0 font licenses; `foldhash 0.2.0` and the Linux clipboard dependency `foldhash 0.1.5` use Zlib; Windows clipboard dependencies `clipboard-win 5.4.3` and `error-code 3.4.0` use BSL-1.0; this local crate
initially lacked the repository's MIT license declaration. These are
corrected with the root MIT declaration and a **crate-local exact-version**
`deny.toml` covering the actual allowed license terms; the repository's
existing global/native policy remains unchanged. Future installers **MUST**
carry the precise default-font license notices, verified with the installed
bundle. A source-only binary CI success is not distribution-law acceptance.

October 2026 RustSec notices RUSTSEC-2026-0370/0371/0372 mark pre-zbus-6
`zvariant`, `zbus_names`, `zvariant_derive` unmaintained, introduced through
Linux AccessKit/AT-SPI. To avoid ignoring these notices, Linux native UI
builds currently **do not enable the accesskit feature**; Windows still does,
and real Windows UI Automation proved its accessibility tree exists. The
Linux screen-reader milestone remains **BLOCKED** until the vetted upstream
AT-SPI adapter migrates to zbus 6 (or an independently security-reviewed
supported alternative). Do not advertise Linux assistive-technology support.
Each GitHub CI runner audits its own exact target graph without suppressing
vulnerability or unmaintained advisories; cross-target Cargo.lock entries
must not be mistaken for shipped libraries. No `advisories.ignore` entries.

## Windows installer candidate (non-release)

A reusable CI workflow builds this crate from the exact checked-out
commit with Rust 1.95 and the committed Cargo.lock. The Node packaging
job only downloads this same-run artifact after checking its inventory. It stages
`jdc-tunnel-operator-ui.exe` next to the installed Node runtime and bundles
the exact font notices shipped by `epaint_default_fonts=0.37.0` plus the
`foldhash=0.2.0` Zlib license. The one-purpose
`scripts/operator-ui-bundle.mjs` records seven allowlisted files and
SHA-256 byte digests, rejects extra/symlink/tampered inputs, and checks
installed copy contents before uninstall. Installed GUI remains **read-only**.

A byte inventory is NOT a publisher signature, code-signing certificate,
Windows identity proof or authorization to rotate credentials. Every CI
candidate remains **unpublished** with `releaseEligible:false`; P0 security,
remote ChatGPT MCP evidence, Windows recovery and Linux interactive
accessibility acceptance remain separate release blockers.

## Linux .deb read-only UI candidate

A separate pinned Rust 1.95 CI build stages the Linux ELF64 AMD64 operator
interface with the same fixed license notices and a closed, SHA-256-inventoried
`linux-x64` source overlay. The nFPM .deb includes the binary at
`/opt/r-desktop-commander/jdc-tunnel-operator-ui`, a system-menu desktop
entry, and the exact inventory and font/hash licenses. The native GUI reuses
the already installed, version-pinned Node backend and reads `tunnel overview`
without executing local service changes. The .deb install/remove acceptance
must independently verify installed hashes, the `--check-installation`
headless probe, executable bits and removal of all UI files. No new
daemon, systemd activation, postinstall hook or privileged broker is allowed.

The reusable Linux GUI job accepts only an exact-SHA, same-repository
`pull_request` head or an exact-SHA `push` to protected `main`.
It excludes fork-sourced heads and privileged event callers, runs on a
fresh GitHub-hosted Ubuntu runner with read-only repository permissions,
disables persisted checkout credentials and publishes no release.
The T011 artifact policy tests reject weakening this event/source boundary.
These controls limit CI exposure; they do not make arbitrary PR code trusted.

A green headless acceptance does **not** demonstrate a functional Linux
Wayland/X11 session, screen reader or accessibility support. Linux AT-SPI
remains disabled pending the separately reviewed upstream dependency path.
The full feature and security release gates in #124/#139/#148/#248/#270/#150
remain open.
