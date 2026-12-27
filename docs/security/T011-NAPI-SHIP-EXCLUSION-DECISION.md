# T011 #124 — Exclude JDC N-API capability from portable distribution

**Decision:** research binary stays in the separate native feasibility workflow; the unpublished portable Node candidate does **not** carry `native/jdc-capability-probe.node`. **Non-release**; not a resolution of #124, nor an endorsement of a new broker.

## Owner-approved bounded risk disposition — 2026-12-27

The owner has directed that RDC continue with the Rust implementation for
the operations it can cover, with explicitly accepted residual risk rather
than blocking unrelated development on an unproven universal N-API proof.

**Scope:** CodeQL alerts #39 and #40 (`rust/access-invalid-pointer`, HIGH)
in the non-shipping `test/security/napi-receiver-ffi/src/lib.rs` derive
expansions (lines 9 and 70 at PR #432 head 55747d27). The original #124
receiver-lifetime research remains open; no assertion of memory soundness,
false positive, or remediation is made. Residual invalid-pointer/alias
risk in isolated research and any execution of that fixture is accepted
for that research only. It is not a risk acceptance for a production
privileged receiver, arbitrary native code, or a different alert.

**Compensating controls and evidence:** the capability addon remains
deny-only and is excluded from normal portable candidates; the receiver
fixture is never shipped. The candidate builder and verifier now reject
known research artifact identities even under permitted payload roots
and with a matching inventory. The out-of-process Rust authority service
and native Rust operator UI have no N-API dependency in their committed
lock graphs or checked Linux Cargo trees. On the owner machine the actual
.deb from acceptance run 50799492985 (head 55747d27) had 17,861 listed
entries, no receiver fixture or capability addon path; the Windows/Linux
package acceptance jobs on that run succeeded. Seven real Node 24.23.0
receiver regression tests passed in the isolated fixture, without proving
all pointer lifetimes. The RED/GREEN packaging test and related 26 tests
passed locally after hardening. Exact new-head CI remains required.

**Disposition:** treat these two research-only findings as accepted
residual risk (not fixed). Keep CodeQL, Miri, native regression checks,
branch protection and shipping exclusion enabled. Reopen the risk
decision if the exclusion changes, the fixture gains authority/reachability,
or a shipping component acquires the N-API receiver dependency. Do not
interpret this narrowly scoped disposition as closure of #139, #148,
operator authentication, package lifecycle acceptance, or authorization
to sign/publish a production release. The out-of-process Rust components
remain subject to their own installed and cross-principal acceptance.

## Basis

The protected-main `native/capability-probe/src/lib.rs` intentionally exports only `restrictedCapabilityUnavailable()`, which throws `E_CAPABILITY_UNAVAILABLE`. It contains no `RootCapability` class. The unsafe receiver/lifetime investigations and original adversarial tests remain in research PR #131. A passing native addon smoke test cannot prove FFI soundness, and the presence of a deny-only binary inside a candidate unnecessarily creates a native artifact that has no released filesystem operation to serve.

## Enforced candidate behavior

The Windows/Linux `distribution-candidate.yml` no longer compiles an experimental Rust addon that is categorically excluded from its payload. The existing independent `t011-capability-feasibility.yml` workflow still compiles the exact locked Rust native library, verifies deny-only exports on **both Node 22.19 and Node 24** and runs platform-native security tests. Both workflows continue to run on protected-`main` pushes and pull requests targeting `main`. The staging step remains opted OUT of the native addon. The executable `scripts/distribution-candidate.mjs` refuses `JDC_CANDIDATE_INCLUDE_NATIVE=1` before performing any operation, and no longer supplies `nativeAddon` to the candidate builder. The builder/validator checks native addons in isolated negative/inventory tests, but the governed CLI never includes that optional argument.

The candidate manifest must omit `nativeCapabilityAddon`, the candidate root must omit the `native/` directory, and the file inventory/TAR round-trip verifier rejects any newly introduced native path. The standard Node runtime, original MCP tool contracts, complete SHA-256 inventory, source-commit build attestation, symlink guard, detached TAR round-trip and external MCP smoke gates remain unchanged.

## Explicit limits / production gates

- This is a **distribution surface reduction**, not proof that the original N-API receiver implementation is safe. Do not re-enable a native capability class because the metadata/build gates pass.
- The N-API research crate and Rust dependency checks remain mandatory in the independent T011 feasibility workflow, not in the shipping payload's packaging job. The workflow is not bypassed, weakened or marked optional. Any future native interface requires an independent security-reviewed ownership contract, real cross-platform native acceptance and issue #124 disposition.
- The proposed OS-authenticated Rust IPC service (#139) is NOT live or integrated into production handlers. `native/authority-service/src/main.rs` remains fail-closed. Existing portable Node tools do not inherit a new native capability or extra privileges from this change.
- Issue #148 requires independently demonstrated cross-root hardlink object isolation. Experimental PR #175 is not a production fix.
- No main-branch commit, deployed plugin, Windows SCM, Linux systemd unit or npm public release is modified by this DRAFT change.

**Gate:** `releaseEligible:false` until #124, #139 and #148 have independent documented dispositions and the full repository CI + hosted Windows/Linux candidate round-trip tests pass at the exact merged commit.
