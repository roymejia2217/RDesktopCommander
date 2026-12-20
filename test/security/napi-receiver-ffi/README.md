# Issue #124 receiver acceptance (temporary/nonrelease)

This standalone research fixture contains numeric state only. It is not the
product native addon, has no filesystem or OS authority and must never enter
the installed runtime or portable artifacts. The evidence commit is based on
product candidate `3bbafdf4ca50e78b281a26ab4f60f4b49afa5e09` (parent
`56131842a727613c40981a9f98f5828fd6505ff8`), and does not modify that ref.

The exact historical research PR #131 was closed without merge. Its original
Miri model was RED under both Stacked and Tree Borrows for overlapping
`Box::leak(Box::from_raw(this_ptr))` receivers, independently evidenced at
run 39486845708 / head 9c2c9476e2d1625fc096c793929fe3de28a1c69b.
That experiment is preserved in its historical branch and is not rerun,
suppressed, changed or merged here. Its hypothetical inline-borrowed return
was RED in Stacked and GREEN in Tree Borrows. A passing new model does not
waive the old diagnostic.

Upstream napi-rs #3760 (merged c4a1a2aeac40b7bc76893e2079ef1352ac268fbf)
replaces synchronous owning Box receiver reconstruction with local-anchor
raw-pointer reborrows. The exact candidate lock contains napi 3.17.0,
napi-derive 3.8.0, napi-derive-backend 9.0.0, napi-build 2.7.0 and
napi-sys 3.4.1. Cargo generates a separate fixture lock seeded from that
candidate graph and attests its digest; all real fixture jobs must restore
and verify the same bytes before using `--locked`.

The Miri model isolates the new synchronous helper; it is not Node-API FFI.
The Node tests exercise real native shared/exclusive receiver methods,
GC/finalization, exceptions, class/argument/null rejection and an owned
array's return-conversion reentry. Normal GC and bounded finalization tests
do not prove arbitrary environment teardown, malicious native modules,
async/worker/Wasm receivers or unsupported host contracts.
The product addon remains deny-only. No release/security disposition is
authorized by this temporary workflow, even if all jobs pass.
