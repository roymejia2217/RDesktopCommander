'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { Worker } = require('node:worker_threads');
const { test } = require('node:test');
const { setImmediate: nextTurn } = require('node:timers/promises');

assert.equal(typeof global.gc, 'function', 'run with node --expose-gc --test');
const releaseDir = path.join(__dirname, 'target', 'release');
const library = path.join(releaseDir, process.platform === 'win32'
  ? 'jdc_napi_receiver_fixture.dll' : 'libjdc_napi_receiver_fixture.so');
const addonPath = path.join(releaseDir, 'jdc-napi-receiver-fixture.node');
assert.ok(fs.statSync(library).isFile(), 'fixture must be freshly compiled');
fs.copyFileSync(library, addonPath);
const addon = require(addonPath);
const { ReceiverFixture, OtherFixture } = addon;
const conflict = /borrow|mutably|exclusive|active/i;

test('shared receiver survives nested shared calls and denies exclusive aliases', () => {
  const a = new ReceiverFixture(7, false);
  const b = new ReceiverFixture(8, false);
  let callbacks = 0;
  for (let i = 0; i < 6; i++) {
    assert.equal(a.readAfterCallback(() => {
      callbacks++;
      global.gc();
      assert.equal(a.read(), 7);
      assert.equal(a.readAfterCallback(() => assert.equal(a.read(), 7)), 7);
      assert.equal(a.compare(a), true);
      assert.equal(a.compare(b), false);
      assert.throws(() => a.write(99), conflict);
      b.write(8); // independent receiver remains mutable
    }), 7);
    a.write(7);
  }
  assert.equal(callbacks, 6);
});

test('exclusive receiver rejects nested shared and exclusive calls and recovers', () => {
  const a = new ReceiverFixture(7, false);
  let callbackEntered = false;
  assert.equal(a.writeAfterCallback(8, () => {
    callbackEntered = true;
    global.gc();
    assert.throws(() => a.read(), conflict);
    assert.throws(() => a.write(99), conflict);
  }), 8);
  assert.equal(callbackEntered, true);
  assert.equal(a.read(), 8);
  a.write(9);
  assert.equal(a.read(), 9);
});

test('callback exceptions release both native borrow kinds without mutation', () => {
  const a = new ReceiverFixture(7, false);
  assert.throws(() => a.readAfterCallback(() => {
    throw new Error('RDC_SHARED_CALLBACK_FAILURE');
  }), /RDC_SHARED_CALLBACK_FAILURE/);
  a.write(8);
  assert.throws(() => a.writeAfterCallback(99, () => {
    throw new Error('RDC_MUT_CALLBACK_FAILURE');
  }), /RDC_MUT_CALLBACK_FAILURE/);
  assert.equal(a.read(), 8);
  a.write(9);
  assert.equal(a.read(), 9);
});

test('invalid receivers, wrong-class typed arguments, and null native borrows fail closed', () => {
  const a = new ReceiverFixture(7, false);
  const b = new OtherFixture(7);
  for (const invalid of [{}, Object.create(ReceiverFixture.prototype), Buffer.alloc(16), b]) {
    // Node may reject before generated code through the V8 method signature.
    assert.throws(() => ReceiverFixture.prototype.read.call(invalid), Error);
    // Actual typed-argument conversion is checked separately.
    assert.throws(() => a.compare(invalid), Error);
  }
  assert.throws(() => addon.probeNullNativeBorrow(false), /null native value/);
  assert.throws(() => addon.probeNullNativeBorrow(true), /null native value/);
  assert.equal(a.read(), 7);
  assert.equal(b.read(), 7);
  a.write(8);
});

test('owned return conversion permits shared entry, denies mutable entry, and releases after errors', () => {
  const a = new ReceiverFixture(7, false);
  const previous = Object.getOwnPropertyDescriptor(Array.prototype, '1');
  assert.equal(previous, undefined, 'fixture needs a clean Array prototype');
  let inside = false;
  let nested = 0;
  let fail = false;
  let exceptionObserved = false;
  Object.defineProperty(Array.prototype, '1', {
    configurable: true,
    set(value) {
      // Only react to a unique value produced by this fixture's conversion.
      if (inside && value === 'RDC-OWNED-SECOND') {
        if (fail) {
          exceptionObserved = true;
          throw new Error('RDC_RETURN_CONVERSION_FAILURE');
        }
        nested++;
        assert.equal(a.read(), 7);
        assert.throws(() => a.write(99), conflict);
        global.gc();
      }
      Object.defineProperty(this, '1', {
        configurable: true, enumerable: true, writable: true, value,
      });
    },
  });
  let result;
  try {
    inside = true;
    result = a.ownedValues();
    inside = false;
    assert.equal(nested, 1, 'the actual Node-API array conversion must enter JS');
    a.write(7);
    fail = true;
    inside = true;
    assert.throws(() => a.ownedValues(), /RDC_RETURN_CONVERSION_FAILURE/);
    inside = false;
    assert.equal(exceptionObserved, true);
  } finally {
    inside = false;
    delete Array.prototype[1];
  }
  assert.deepEqual(result, ['7', 'RDC-OWNED-SECOND']);
  a.write(8);
  assert.equal(a.read(), 8);
});

test('ordinary GC cannot finalize receiver inside live synchronous callback; later drop once', { timeout: 15_000 }, async () => {
  const before = addon.trackedDropCount();
  let a = new ReceiverFixture(7, true);
  const result = a.readAfterCallback(() => {
    a = null; // do not retain a named JS reference throughout GC
    global.gc();
    global.gc();
    assert.equal(addon.trackedDropCount(), before);
  });
  assert.equal(result, 7);
  assert.equal(a, null);
  // GC/finalizer scheduling is nondeterministic; bounded attempts are evidence
  // gathering, not a guarantee. An unobserved finalizer fails this test.
  for (let i = 0; i < 30 && addon.trackedDropCount() === before; i++) {
    await nextTurn();
    global.gc();
  }
  assert.equal(addon.trackedDropCount(), before + 1);
  for (let i = 0; i < 3; i++) {
    await nextTurn();
    global.gc();
  }
  assert.equal(addon.trackedDropCount(), before + 1, 'tracked allocation must be destroyed once');
});

test('worker teardown drops a live receiver exactly once and preserves the main environment',
  { timeout: 30000 }, async (t) => {
    const before = addon.trackedDropCount();
    const parent = new ReceiverFixture(17, false);
    for (let round = 1; round <= 2; round++) {
      const worker = new Worker(path.join(__dirname, 'receiver-worker.cjs'), {
        workerData: { addonPath, round },
      });
      t.after(() => worker.terminate());
      const messages = [];
      const code = await new Promise((resolve, reject) => {
        worker.on('message', (value) => messages.push(value));
        worker.once('error', reject);
        worker.once('exit', resolve);
      });
      assert.equal(code, 0);
      assert.deepEqual(messages, [{ value: round, drops: before + round - 1 }]);
      assert.equal(addon.trackedDropCount(), before + round);
      assert.equal(parent.read(), 17);
    }
  });
