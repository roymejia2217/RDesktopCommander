# N-API receiver regression tests

The numeric test class has no filesystem or desktop authority. Keep both test
crates out of all distributed artifacts. The product probe remains deny-only.

The workflow compares the locked N-API versions of the product and fixture,
checks generated synchronous receivers, and exercises the native addon with
Node 22 and 24 on Windows and Linux. The worker test keeps a receiver alive
until normal environment exit, checks a single drop, and reuses the main
environment after each worker. Forced termination and asynchronous receiver
lifetimes are outside that test.

Miri runs the isolated synchronous reborrow model under Stacked and Tree
Borrows. It assumes a live allocation and compatible borrow guards. It
cannot execute Node-API or establish the safety of unrelated native code.

Historical evidence for issue #124 is preserved in Actions run 39486845708.
The earlier overlapping owning-Box model failed under both borrow models.
Run 50670543072 exercised the replacement and the first six native cases.
When changing dependencies, regenerate the fixture lock with Cargo and
review the graph alongside the product lock before accepting new results.
