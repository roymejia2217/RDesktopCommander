import test from 'node:test';
import assert from 'node:assert/strict';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createJdcServer, createManagedJdcServerFactory, createMainChannelJdcServerFactory } from '../dist/server.js';
import { createMainChannelComputerGateway } from '../dist/security/main-channel-computer-gateway.js';

const id = 'a'.repeat(32);
const inspection = {
  snapshotId: id, capturedAt: '2026-12-04T12:00:00.000Z', sessionId: 1,
  foregroundProcessId: 42, foregroundProcessName: 'fixture', foregroundTitle: 'Fixture',
  foregroundBounds: { x: 0, y: 0, width: 100, height: 100 }, truncated: false,
  elements: [{ id: 'e1', name: 'Fixture button', automationId: null, controlType: 'Button',
    className: null, enabled: true, offscreen: false, keyboardFocusable: true,
    hasKeyboardFocus: false, bounds: {x: 0, y: 0, width: 10, height: 10},
    patterns: ['Invoke'], depth: 0, parentId: null }], screenshot: null,
};
const call = (client, name, args) => client.callTool({ name, arguments: args });
const act = { snapshotId: id, elementId: 'e1', kind: 'invoke' };
async function withClient(server, run) {
  const [a, b] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'rdc-scoped-computer-test', version: '1' });
  try {
    await server.connect(a);
    await client.connect(b);
    await run(client);
  } finally { await client.close(); await server.close(); }
}

test('only startup composition exposes scoped actions, and never ambient filesystem or shell access', async () => {
  await withClient(createJdcServer(), async client => {
    const ordinary = (await client.listTools()).tools;
    assert.ok(!ordinary.some(tool => tool.name === 'computer_interact'));
    assert.ok(!ordinary.some(tool => tool.name === 'computer_session_stop'),
      'remote STOP belongs only to an authenticated protected main channel');
    const result = await call(client, 'computer_inspect', { action: 'click' });
    assert.equal(result.isError, true);
  });
  const received = [];
  const operation = async (request) => {
    received.push(request);
    return request.method === 'inspect' ? { status: 'snapshot', snapshot: inspection } : { status: 'applied' };
  };
  const factory = createManagedJdcServerFactory({ managedComputer: operation });
  await withClient(factory(), async client => {
    const tools = (await client.listTools()).tools;
    assert.ok(tools.some(tool => tool.name === 'computer_interact' && tool.annotations?.readOnlyHint === false));
    assert.deepEqual(tools.map(tool => tool.name).sort(), ['computer_inspect', 'computer_interact']);
    const snapshot = await call(client, 'computer_inspect', { action: 'snapshot', includeScreenshot: false });
    assert.equal(snapshot.isError, undefined);
    assert.equal(snapshot.structuredContent.snapshotId, id);
    const wrong = await call(client, 'computer_interact', { ...act, x: 10 });
    assert.equal(wrong.isError, true);
    const valid = await call(client, 'computer_interact', act);
    assert.equal(valid.structuredContent.status, 'applied');
    const shell = await call(client, 'start_process', { command: 'echo fixture' });
    assert.equal(shell.isError, true);
    assert.deepEqual(received.map(r => r.method), ['inspect', 'act']);
  });
});

test('uncertain action retires authority across new SDK sessions and denies retry', async () => {
  let submitted = 0;
  const operation = async request => {
    if (request.method === 'inspect') return { status: 'snapshot', snapshot: inspection };
    submitted++;
    throw Error('private fixture provider details');
  };
  const factory = createManagedJdcServerFactory({ managedComputer: operation });
  await withClient(factory(), async client => {
    await call(client, 'computer_inspect', { action: 'snapshot', includeScreenshot: false });
    const result = await call(client, 'computer_interact', act);
    assert.equal(result.structuredContent.error.code, 'E_COMPUTER_OUTCOME_UNKNOWN');
    assert.ok(!JSON.stringify(result).includes('private fixture'));
  });
  await withClient(factory(), async client => {
    const result = await call(client, 'computer_interact', act);
    assert.equal(result.structuredContent.error.code, 'E_COMPUTER_OUTCOME_UNKNOWN');
    assert.equal((await call(client, 'computer_inspect', { action: 'snapshot' })).isError, true);
    assert.equal(submitted, 1);
  });
});

import { PassThrough } from 'node:stream';
import { createIssuedScopedComputerOperation } from '../dist/handlers/scoped-computer.js';

test('issued native session retires idle EOF, unsolicited data and closed output without a tool call', { timeout: 3000 }, async () => {
  const { createIssuedScopedComputerSession } = await import('../dist/handlers/scoped-computer.js');
  for (const disconnect of [
    (input, _output) => input.end(),
    (input, _output) => input.write(Buffer.from([1])),
    (_input, output) => output.destroy(),
    (_input, output) => output.end(),
  ]) {
    const input = new PassThrough();
    const output = new PassThrough();
    let releases = 0;
    const session = createIssuedScopedComputerSession(input, output, () => { releases++; });
    const revoked = new Promise(resolve => session.signal.addEventListener('abort', resolve, { once: true }));
    disconnect(input, output);
    await revoked;
    assert.equal(session.signal.aborted, true);
    await assert.rejects(session.execute({ method: 'act', ...act }, new AbortController().signal));
    session.close();
    assert.equal(releases, 1);
    assert.equal(input.destroyed, true);
    assert.equal(output.destroyed, true);
  }
});

test('native outcomeUnknown retires the channel rather than keeping an idle grant', async () => {
  const { createIssuedScopedComputerSession } = await import('../dist/handlers/scoped-computer.js');
  const input = new PassThrough();
  const output = new PassThrough();
  let releases = 0;
  const session = createIssuedScopedComputerSession(input, output, () => { releases++; });
  output.on('data', () => {
    const payload = Buffer.from(JSON.stringify({ status: 'outcomeUnknown' }));
    const header = Buffer.alloc(4);
    header.writeUInt32BE(payload.length);
    input.write(Buffer.concat([header, payload]));
  });
  try {
    const reply = await session.execute({ method: 'act', ...act }, new AbortController().signal);
    assert.deepEqual(reply, { status: 'outcomeUnknown' });
    assert.equal(session.signal.aborted, true);
    await assert.rejects(session.execute({ method: 'act', ...act }, new AbortController().signal));
    assert.equal(releases, 1);
  } finally { session.close(); }
});

test('issued channel accepts fragmented framed replies and closes permanently on malformed reply', async () => {
  const fromNative = new PassThrough();
  const toNative = new PassThrough();
  let closed = 0;
  let submitted = 0;
  const operation = createIssuedScopedComputerOperation(fromNative, toNative, () => {
    closed++;
    fromNative.destroy();
    toNative.destroy();
  });
  toNative.on('data', frame => {
    assert.equal(frame.readUInt32BE(0), frame.length - 4);
    const request = JSON.parse(frame.subarray(4).toString('utf8'));
    assert.equal(request.method, 'act');
    submitted++;
    if (submitted === 1) {
      const payload = Buffer.from(JSON.stringify({ status: 'applied' }));
      const header = Buffer.alloc(4);
      header.writeUInt32BE(payload.length);
      fromNative.write(header.subarray(0, 2));
      fromNative.write(header.subarray(2));
      fromNative.write(payload.subarray(0, 3));
      fromNative.write(payload.subarray(3));
    } else {
      fromNative.write(Buffer.alloc(4)); // invalid zero length
    }
  });
  const signal = new AbortController().signal;
  const request = { method: 'act', ...act };
  assert.deepEqual(await operation(request, signal), { status: 'applied' });
  await assert.rejects(operation(request, signal));
  await assert.rejects(operation(request, signal));
  assert.equal(submitted, 2);
  assert.equal(closed, 1);
});

test('concurrent requests are denied before submission and cancellation retires an entered action', async () => {
  const { createScopedComputerDispatcher } = await import('../dist/handlers/scoped-computer.js');
  let entered, release;
  const started = new Promise(resolve => { entered = resolve; });
  const pending = new Promise(resolve => { release = resolve; });
  let submissions = 0;
  const dispatch = createScopedComputerDispatcher(async () => {
    submissions++;
    entered();
    return pending;
  });
  const controller = new AbortController();
  const active = dispatch('computer_interact', act, controller.signal);
  try {
    await started;
    const independent = new AbortController().signal;
    const busy = await dispatch('computer_inspect', { action: 'snapshot' }, independent);
    assert.equal(busy.structuredContent.error.code, 'E_COMPUTER_BUSY');
    controller.abort();
    assert.equal((await active).structuredContent.error.code, 'E_COMPUTER_OUTCOME_UNKNOWN');
    release({ status: 'applied' });
    assert.equal((await dispatch('computer_interact', act, independent)).structuredContent.error.code, 'E_COMPUTER_OUTCOME_UNKNOWN');
    assert.equal(submissions, 1);
  } finally { release({ status: 'applied' }); }
});

test('main MCP preserves standard tools and admits semantic computer interaction only from a live native lease', async () => {
  const gateway = createMainChannelComputerGateway();
  const factory = createMainChannelJdcServerFactory(gateway);
  let ordinaryCatalog;
  await withClient(createJdcServer(), async client => {
    ordinaryCatalog = (await client.listTools()).tools;
  });
  const observations = [];
  const grant = new AbortController();
  let closed = 0;
  await withClient(factory(), async client => {
    const tools = (await client.listTools()).tools;
    for (const name of ['tunnel_probe','start_process','computer_inspect','computer_inspect_scoped','computer_interact']) {
      assert.ok(tools.some(tool => tool.name === name), 'missing main-channel tool: ' + name);
    }
    assert.equal(tools.filter(tool => tool.name === 'computer_inspect').length, 1);
    assert.deepEqual(tools.slice(0, ordinaryCatalog.length), ordinaryCatalog,
      'the ordinary main-channel catalog and tool schemas must not change');
    assert.equal(tools.find(tool => tool.name === 'computer_interact').annotations?.readOnlyHint, false);
    const denied = await call(client, 'computer_interact', act);
    assert.equal(denied.structuredContent.error.code, 'E_COMPUTER_AUTHORITY_UNAVAILABLE');
    const spoof = await client.callTool({ name: 'computer_interact', arguments: act,
      _meta: { 'jdc.nativeAuthorityRequired': true } });
    assert.equal(spoof.isError, true, 'caller metadata cannot create a native lease');
    const noSnapshot = await call(client, 'computer_inspect_scoped', { action: 'snapshot', includeScreenshot: false });
    assert.equal(noSnapshot.structuredContent.error.code, 'E_COMPUTER_AUTHORITY_UNAVAILABLE');
    const ping = await call(client, 'tunnel_probe', { challenge: 'c'.repeat(32) });
    assert.equal(ping.isError, undefined);
    assert.equal(ping.structuredContent.challenge, 'c'.repeat(32));
    gateway.admit({
      execute: async (request) => {
        observations.push(request);
        return request.method === 'inspect' ? { status: 'snapshot', snapshot: inspection } : { status: 'applied' };
      }, signal: grant.signal, close() { closed++; },
    });
    const admitted = await call(client, 'computer_inspect_scoped', { action: 'snapshot', includeScreenshot: false });
    assert.equal(admitted.structuredContent.snapshotId, id);
    const invalid = await call(client, 'computer_interact', { ...act, x: 1 });
    assert.equal(invalid.structuredContent.error.code, 'E_COMPUTER_INVALID_REQUEST');
    const effect = await call(client, 'computer_interact', act);
    assert.equal(effect.structuredContent.status, 'applied');
    assert.deepEqual(observations.map(x => x.method), ['inspect', 'act']);
    grant.abort();
    assert.equal((await call(client, 'computer_interact', act)).structuredContent.error.code,
      'E_COMPUTER_AUTHORITY_UNAVAILABLE');
    assert.equal((await call(client, 'tunnel_probe', { challenge: 'd'.repeat(32) })).structuredContent.challenge,
      'd'.repeat(32));
  });
  assert.equal(closed, 1, 'revocation releases exactly one native lease');
});

test('main-channel composition refuses a runtime gateway missing its native STOP contract', () => {
  assert.throws(() => createMainChannelJdcServerFactory({
    admit() {}, revoke() {}, async dispatch() { return { status: 'applied' }; },
  }), /E_COMPUTER_GATEWAY_UNAVAILABLE/,
  'a partial or older gateway cannot silently expose an inoperable STOP tool');
});

test('main-channel remote STOP awaits native closure, refuses forged args and keeps ordinary tools usable', async () => {
  const gateway = createMainChannelComputerGateway();
  const factory = createMainChannelJdcServerFactory(gateway);
  let closed = 0, executed = 0;
  let release;
  const closing = new Promise(resolve => { release = resolve; });
  await withClient(factory(), async client => {
    const tools = (await client.listTools()).tools;
    assert.equal(tools.filter(t => t.name === 'computer_session_stop').length, 1);
    assert.equal((await call(client, 'computer_session_stop', {})).structuredContent.status, 'notActive');
    gateway.admit({
      execute: async () => { executed++; return { status: 'applied' }; },
      signal: new AbortController().signal,
      close: async () => { closed++; await closing; },
    });
    assert.equal((await call(client, 'computer_session_stop', { admin: true })).structuredContent.error.code,
      'E_COMPUTER_INVALID_REQUEST');
    assert.equal(closed, 0);
    const stop = call(client, 'computer_session_stop', {});
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(closed, 1, 'one native close should start immediately');
    assert.equal((await call(client, 'computer_interact', act)).structuredContent.error.code,
      'E_COMPUTER_AUTHORITY_UNAVAILABLE');
    assert.throws(() => gateway.admit({
      execute: async () => ({ status: 'applied' }), signal: new AbortController().signal,
      close() {},
    }), /E_COMPUTER_SHUTDOWN_IN_PROGRESS/);
    release();
    assert.equal((await stop).structuredContent.status, 'stopped');
    assert.equal((await call(client, 'computer_session_stop', {})).structuredContent.status, 'notActive');
    assert.equal(executed, 0, 'STOP never dispatches an ordinary native UIA action');
    assert.equal((await call(client, 'tunnel_probe', { challenge: 'e'.repeat(32) })).structuredContent.challenge,
      'e'.repeat(32));
  });
});

test('main MCP native lease is single-owner, fails closed after uncertain outcome, and requires explicit fresh admission', async () => {
  const gateway = createMainChannelComputerGateway();
  const factory = createMainChannelJdcServerFactory(gateway);
  const first = new AbortController();
  const second = new AbortController();
  let submissions = 0;
  let closes = 0;
  const operation = async request => {
    if (request.method === 'inspect') return { status: 'snapshot', snapshot: inspection };
    submissions++;
    throw Error('sensitive backend diagnostic');
  };
  gateway.admit({ execute: operation, signal: first.signal, close() { closes++; } });
  assert.throws(() => gateway.admit({
    execute: async () => ({ status: 'applied' }), signal: second.signal, close() { closes++; },
  }), /E_COMPUTER_SESSION_ALREADY_ACTIVE/);
  await withClient(factory(), async client => {
    await call(client, 'computer_inspect_scoped', { action: 'snapshot', includeScreenshot: false });
    const uncertain = await call(client, 'computer_interact', act);
    assert.equal(uncertain.structuredContent.error.code, 'E_COMPUTER_OUTCOME_UNKNOWN');
    assert.ok(!JSON.stringify(uncertain).includes('sensitive'));
    assert.equal(closes, 1, 'unknown outcome must automatically retire the native lease');
  });
  await withClient(factory(), async client => {
    assert.equal((await call(client, 'computer_interact', act)).structuredContent.error.code, 'E_COMPUTER_AUTHORITY_UNAVAILABLE');
  });
  assert.equal(submissions, 1);
  gateway.revoke();
  assert.equal(closes, 1);
  assert.throws(() => gateway.admit({ execute: operation, signal: first.signal, close() {} }),
    /E_COMPUTER_SESSION_REVOKED/);
  gateway.admit({ execute: async req => req.method === 'inspect'
    ? { status: 'snapshot', snapshot: inspection } : { status: 'applied' },
    signal: second.signal, close() { closes++; } });
  await withClient(factory(), async client => {
    assert.equal((await call(client, 'computer_interact', act)).structuredContent.status, 'applied');
  });
  gateway.revoke();
  assert.equal(closes, 2);
});

test('official MCP client gets a typed desktop-unavailable result without losing an issued native lease', async () => {
  const { createIssuedScopedComputerSession } = await import('../dist/handlers/scoped-computer.js');
  const gateway = createMainChannelComputerGateway();
  const toNative = new PassThrough();
  const fromNative = new PassThrough();
  let submissions = 0;
  toNative.on('data', frame => {
    const request = JSON.parse(frame.subarray(4).toString('utf8'));
    submissions++;
    const response = submissions === 1
      ? { status: 'desktopUnavailable' }
      : { status: 'snapshot', snapshot: inspection };
    assert.equal(request.method, 'inspect');
    const payload = Buffer.from(JSON.stringify(response));
    const header = Buffer.alloc(4);
    header.writeUInt32BE(payload.length);
    fromNative.write(Buffer.concat([header, payload]));
  });
  let retired = 0;
  const session = createIssuedScopedComputerSession(fromNative, toNative, () => { retired++; });
  gateway.admit(session);
  try {
    await withClient(createMainChannelJdcServerFactory(gateway)(), async client => {
      const unavailable = await call(client, 'computer_inspect_scoped',
        { action: 'snapshot', includeScreenshot: false });
      assert.equal(unavailable.isError, true);
      assert.equal(unavailable.structuredContent.error.code, 'E_COMPUTER_DESKTOP_UNAVAILABLE');
      assert.equal(retired, 0, 'No action entered, so a still-current lease can inspect again.');
      assert.equal((await call(client, 'tunnel_probe', { challenge: 'f'.repeat(32) }))
        .structuredContent.challenge, 'f'.repeat(32));
      const recovered = await call(client, 'computer_inspect_scoped',
        { action: 'snapshot', includeScreenshot: false });
      assert.equal(recovered.structuredContent.snapshotId, id);
      assert.equal(submissions, 2);
    });
  } finally {
    gateway.revoke();
    session.close();
  }
  assert.equal(retired, 1);
});

test('native desktopUnavailable after UIA action is uncertain and cannot be replayed on the same lease', async () => {
  const { createIssuedScopedComputerSession } = await import('../dist/handlers/scoped-computer.js');
  const gateway = createMainChannelComputerGateway();
  const toNative = new PassThrough();
  const fromNative = new PassThrough();
  let submissions = 0;
  let retired = 0;
  toNative.on('data', frame => {
    const request = JSON.parse(frame.subarray(4).toString('utf8'));
    assert.equal(request.method, 'act');
    submissions++;
    const payload = Buffer.from(JSON.stringify({ status: 'desktopUnavailable' }));
    const header = Buffer.alloc(4);
    header.writeUInt32BE(payload.length);
    fromNative.write(Buffer.concat([header, payload]));
  });
  const issued = createIssuedScopedComputerSession(fromNative, toNative, () => { retired++; });
  gateway.admit(issued);
  try {
    await withClient(createMainChannelJdcServerFactory(gateway)(), async client => {
      const action = await call(client, 'computer_interact', act);
      assert.equal(action.structuredContent.error.code, 'E_COMPUTER_OUTCOME_UNKNOWN',
        'Once an action enters the worker, a missing desktop cannot attest to zero side effects.');
      assert.equal((await call(client, 'computer_interact', act)).structuredContent.error.code,
        'E_COMPUTER_AUTHORITY_UNAVAILABLE', 'uncertain effect retires the exact lease');
      assert.equal(submissions, 1, 'no retries after uncertain native action');
      const ordinary = await call(client, 'tunnel_probe', { challenge: '1'.repeat(32) });
      assert.equal(ordinary.structuredContent.challenge, '1'.repeat(32));
    });
  } finally {
    await gateway.revoke();
    issued.close();
  }
  assert.equal(retired, 1);
});

test('official MCP concurrent remote STOP cannot turn an in-flight UIA action into a confirmed success', async () => {
  const gateway = createMainChannelComputerGateway();
  const owner = new AbortController();
  let entered;
  let finish;
  const started = new Promise(resolve => { entered = resolve; });
  const provider = new Promise(resolve => { finish = resolve; });
  let submissions = 0;
  let closeCalls = 0;
  gateway.admit({
    signal: owner.signal,
    execute: async request => {
      submissions++;
      if (request.method === 'act') entered();
      return provider;
    },
    close: () => { closeCalls++; owner.abort(); },
  });
  await withClient(createMainChannelJdcServerFactory(gateway)(), async client => {
    const action = call(client, 'computer_interact', act);
    try {
      await started;
      const stopped = await call(client, 'computer_session_stop', {});
      assert.equal(stopped.structuredContent.status, 'stopped');
      finish({ status: 'applied' });
      const uncertain = await action;
      assert.equal(uncertain.structuredContent.error.code, 'E_COMPUTER_OUTCOME_UNKNOWN',
        'STOP before provider acknowledgement must never claim applied');
      assert.equal(closeCalls, 1);
      assert.equal((await call(client, 'computer_interact', act)).structuredContent.error.code,
        'E_COMPUTER_AUTHORITY_UNAVAILABLE');
      assert.equal((await call(client, 'tunnel_probe', { challenge: 'b'.repeat(32) }))
        .structuredContent.challenge, 'b'.repeat(32));
      assert.equal(submissions, 1, 'no duplicated provider entry after ambiguous STOP');
    } finally { finish({ status: 'applied' }); }
  });
});

test('main MCP routes an actual framed issued-native channel without leaking transport into the ordinary tools', async () => {
  const { createIssuedScopedComputerSession } = await import('../dist/handlers/scoped-computer.js');
  const gateway = createMainChannelComputerGateway();
  const toNative = new PassThrough();
  const fromNative = new PassThrough();
  const frames = [];
  let releases = 0;
  toNative.on('data', frame => {
    assert.equal(frame.readUInt32BE(0), frame.length - 4);
    const request = JSON.parse(frame.subarray(4).toString('utf8'));
    frames.push(request);
    const response = request.method === 'inspect'
      ? { status: 'snapshot', snapshot: inspection } : { status: 'applied' };
    const bytes = Buffer.from(JSON.stringify(response));
    const header = Buffer.alloc(4);
    header.writeUInt32BE(bytes.length);
    fromNative.write(Buffer.concat([header, bytes]));
  });
  const session = createIssuedScopedComputerSession(fromNative, toNative, () => { releases++; });
  gateway.admit(session);
  try {
    await withClient(createMainChannelJdcServerFactory(gateway)(), async client => {
      const visible = (await client.listTools()).tools.map(t => t.name);
      assert.ok(visible.includes('computer_inspect_scoped') && visible.includes('start_process'));
      const snapshot = await call(client, 'computer_inspect_scoped', { action: 'snapshot', includeScreenshot: false });
      assert.equal(snapshot.structuredContent.snapshotId, id);
      const effect = await call(client, 'computer_interact', act);
      assert.equal(effect.structuredContent.status, 'applied');
      assert.deepEqual(frames.map(r => r.method), ['inspect', 'act']);
      assert.deepEqual(frames[1], { method: 'act', ...act });
    });
  } finally {
    gateway.revoke();
    session.close();
  }
  assert.equal(releases, 1);
  assert.equal(fromNative.destroyed, true);
  assert.equal(toNative.destroyed, true);
});

test('main MCP cannot replay an in-flight native action after operator cancellation', async () => {
  const gateway = createMainChannelComputerGateway();
  const grant = new AbortController();
  let dispatches = 0;
  let starts;
  let resolveNative;
  const started = new Promise(resolve => { starts = resolve; });
  const pending = new Promise(resolve => { resolveNative = resolve; });
  gateway.admit({
    signal: grant.signal,
    execute: async request => {
      if (request.method === 'inspect') return { status: 'snapshot', snapshot: inspection };
      dispatches++;
      starts();
      return pending;
    },
    close() { grant.abort(); },
  });
  const factory = createMainChannelJdcServerFactory(gateway);
  const first = factory();
  const second = factory();
  const [a, b] = InMemoryTransport.createLinkedPair();
  const [c, d] = InMemoryTransport.createLinkedPair();
  const client1 = new Client({ name: 'rdc-main-1', version: '1' });
  const client2 = new Client({ name: 'rdc-main-2', version: '1' });
  try {
    await Promise.all([first.connect(a), second.connect(c)]);
    await Promise.all([client1.connect(b), client2.connect(d)]);
    const inflight = call(client1, 'computer_interact', act);
    await started;
    const concurrent = await call(client2, 'computer_interact', act);
    assert.equal(concurrent.structuredContent.error.code, 'E_COMPUTER_BUSY');
    gateway.revoke();
    assert.equal((await inflight).structuredContent.error.code, 'E_COMPUTER_OUTCOME_UNKNOWN');
    resolveNative({ status: 'applied' });
    assert.equal((await call(client2, 'computer_interact', act)).structuredContent.error.code,
      'E_COMPUTER_AUTHORITY_UNAVAILABLE');
    assert.equal(dispatches, 1);
  } finally {
    resolveNative({ status: 'applied' });
    gateway.revoke();
    await Promise.allSettled([client1.close(), client2.close(), first.close(), second.close()]);
  }
});

test('native shutdown fences reentrant revocation and admission before invoking owner cleanup', async () => {
  const gateway = createMainChannelComputerGateway();
  let release;
  const cleanup = new Promise(resolve => { release = resolve; });
  let nested, admissionError, closes = 0;
  const replacement = {
    execute: async () => { throw Error('unexpected dispatch'); },
    signal: new AbortController().signal,
    close() {},
  };
  gateway.admit({
    execute: async () => { throw Error('unexpected dispatch'); },
    signal: new AbortController().signal,
    close() {
      closes++;
      nested = gateway.revoke();
      try { gateway.admit(replacement); } catch (error) { admissionError = error; }
      return cleanup;
    },
  });
  const outer = gateway.revoke();
  try {
    assert.match(admissionError?.message ?? '', /E_COMPUTER_SHUTDOWN_IN_PROGRESS/);
    assert.equal(nested, outer, 'all revocations must await the same native cleanup');
    assert.equal(closes, 1);
    let completed = false;
    void nested.then(() => { completed = true; });
    await Promise.resolve();
    assert.equal(completed, false, 'no revocation can confirm retirement before native cleanup');
  } finally {
    release();
    await outer;
    await gateway.revoke();
  }
  gateway.admit(replacement);
  await gateway.revoke();
});

test('synchronous native cleanup failure remains terminal for a reentrant revocation', async () => {
  const gateway = createMainChannelComputerGateway();
  let nested;
  gateway.admit({
    execute: async () => { throw Error('unexpected dispatch'); },
    signal: new AbortController().signal,
    close() {
      nested = gateway.revoke();
      throw Error('native cleanup failed');
    },
  });
  const outer = gateway.revoke();
  assert.equal(nested, outer);
  await assert.rejects(outer, /E_COMPUTER_SHUTDOWN_UNVERIFIED/);
  await assert.rejects(nested, /E_COMPUTER_SHUTDOWN_UNVERIFIED/);
  assert.throws(() => gateway.admit({
    execute: async () => { throw Error('unexpected dispatch'); },
    signal: new AbortController().signal,
    close() {},
  }), /E_COMPUTER_SHUTDOWN_UNVERIFIED/);
});
