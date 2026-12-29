import assert from 'node:assert/strict';
import { test } from 'node:test';
import { RemoteChannel } from '../dist/remote-device/remote-channel.js';
import { MCPDevice } from '../dist/remote-device/device.js';
import { DesktopCommanderIntegration, RemoteCallAdmissionRevokedError } from '../dist/remote-device/desktop-commander-integration.js';

process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY = '1';
const ID = 'claim-test-id';
const DEVICE = 'test-device';

function channelWithClaim(response, { deviceId = DEVICE } = {}) {
  const channel = new RemoteChannel();
  channel.deviceId = deviceId;
  const filters = {};
  const builder = {
    eq(k, v) { filters[k] = v; return builder; },
    gt(k, v) { filters[k] = v; return builder; },
    select(k) { filters.selected = k; return Promise.resolve(
      typeof response === 'function' ? response(filters) : response); },
  };
  channel.client = { from(name) {
    assert.equal(name, 'mcp_remote_calls');
    return { update(patch) {
      assert.deepEqual(patch, { status: 'executing' });
      return builder;
    } };
  } };
  return { channel, filters };
}

const owned = { data: [{ id: ID, device_id: DEVICE }], error: null };

test('conditional DB claim requires ID, correct device, pending status and expiry', async () => {
  const { channel, filters } = channelWithClaim(owned);
  assert.equal(await channel.markCallExecuting(ID), true);
  assert.equal(filters.id, ID);
  assert.equal(filters.device_id, DEVICE);
  assert.equal(filters.status, 'pending');
  assert.equal(filters.selected, 'id,device_id');
  assert.ok(Number.isFinite(Date.parse(filters.timeout_at)), 'missing finite expiry filter');
});

test('incorrect, empty, extra, malformed and wrong-device responses fail closed', async () => {
  for (const response of [
    { data: null, error: null }, { data: [], error: null },
    { data: [{ id: ID, device_id: 'other-device' }], error: null },
    { data: [{ id: 'other-id', device_id: DEVICE }], error: null },
    { data: [{ id: ID, device_id: DEVICE }, { id: ID, device_id: DEVICE }], error: null },
    { data: [null], error: null },
  ]) {
    const { channel } = channelWithClaim(response);
    assert.equal(await channel.markCallExecuting(ID), false);
  }
});

test('DB rejection or unknown result cannot authorize execution', async () => {
  for (const response of [
    { data: null, error: { code: 'NETWORK', message: 'ack lost' } },
    { data: [{ id: ID, device_id: DEVICE }], error: { code: 'UNKNOWN' } },
  ]) {
    const { channel } = channelWithClaim(response);
    assert.equal(await channel.markCallExecuting(ID), false);
  }
  const { channel } = channelWithClaim(() => { throw new Error('network disconnected'); });
  assert.equal(await channel.markCallExecuting(ID), false);
  const unregistered = channelWithClaim(owned, { deviceId: null });
  assert.equal(await unregistered.channel.markCallExecuting(ID), false);
});

test('a post-commit lost acknowledgment remains unconfirmed; no fallback re-claim', async () => {
  let commits = 0;
  const { channel } = channelWithClaim(filters => {
    if (filters.id === ID) commits++;
    return { data: null, error: { code: 'NETWORK' } };
  });
  assert.equal(await channel.markCallExecuting(ID), false);
  assert.equal(commits, 1, 'an indeterminate claim must not be retried');
});

function makeExecutor(channel) {
  const device = new MCPDevice();
  device.deviceId = DEVICE;
  device.desktop = { callClientTool: async () => { channel.executions++; return { content: [] }; } };
  device.remoteChannel = {
    captureCallAdmission: () => () => true,
    isVerifiedPreclaim: () => false,
    markCallExecuting: async id => {
      if (channel.row.id !== id || channel.row.status !== 'pending') return false;
      channel.row.status = 'executing';
      return true;
    },
    updateCallResult: async () => 'confirmed',
  };
  return device;
}

test('two independent device processes competing for one DB row execute once', async () => {
  const shared = { row: { id: ID, status: 'pending' }, executions: 0 };
  const a = makeExecutor(shared);
  const b = makeExecutor(shared);
  const request = { new: { id: ID, device_id: DEVICE, tool_name: 'example', tool_args: {} } };
  await Promise.all([a.handleNewToolCall(request), b.handleNewToolCall(request)]);
  assert.equal(shared.executions, 1, 'DB CAS must protect across separate in-memory caches');
});

test('lost-ack and forged claimed marker cannot execute or publish a result', async () => {
  const shared = { row: { id: ID, status: 'executing' }, executions: 0 };
  const device = makeExecutor(shared);
  await device.handleNewToolCall({
    claimed: true,
    new: { id: ID, device_id: DEVICE, tool_name: 'example', tool_args: {} },
  });
  assert.equal(shared.executions, 0);
});

const liveRow = () => ({ id: ID, device_id: DEVICE, status: 'executing',
  timeout_at: new Date(Date.now() + 60_000).toISOString(), tool_name: 'example', tool_args: {} });
const doorbell = { call_id: ID, device_id: DEVICE };

function deferred() {
  let resolve;
  const promise = new Promise(r => { resolve = r; });
  return { promise, resolve };
}

test('shutdown invalidates an outstanding direct database claim even if its ACK is valid', async () => {
  const reply = deferred();
  const { channel } = channelWithClaim(() => reply.promise);
  const claim = channel.markCallExecuting(ID);
  await channel.unsubscribe();
  reply.resolve(owned);
  assert.equal(await claim, false);
});

test('auth loss invalidates the doorbell claim before local delivery', async () => {
  const reply = deferred();
  const { channel } = channelWithClaim(() => reply.promise);
  const delivered = [];
  channel.onToolCall = payload => delivered.push(payload);
  channel.setOffline = async () => {};
  const claiming = channel.onDoorbell(doorbell);
  await channel.handleSignedOut();
  reply.resolve({ data: [liveRow()], error: null });
  await claiming;
  assert.equal(delivered.length, 0, 'a stale ACK must not trigger a local execution');
});

test('doorbell rejects non-singleton and malformed-deadline claim ACKs', async () => {
  for (const data of [[liveRow(), liveRow()], [{ ...liveRow(), timeout_at: 'invalid' }]]) {
    const { channel } = channelWithClaim({ data, error: null });
    let deliveries = 0;
    channel.onToolCall = () => { deliveries++; };
    await channel.onDoorbell(doorbell);
    assert.equal(deliveries, 0);
  }
});

test('a locally delivered preclaim cannot survive a successful authentication restoration', async () => {
  const { channel } = channelWithClaim({ data: [liveRow()], error: null });
  channel._user = { id: 'subject-1' };
  channel.lastKnownSession = { access_token: 'fixture-before', refresh_token: 'fixture-refresh-before' };
  channel.client.auth = {
    setSession: async () => ({ error: null }),
    refreshSession: async () => ({ error: null, data: {
      user: { id: 'subject-1' }, session: { access_token: 'fixture-after', refresh_token: 'fixture-refresh-after' },
    } }),
  };
  let delivered;
  channel.onToolCall = p => { delivered = p; };
  await channel.onDoorbell(doorbell);
  assert.ok(delivered, 'valid ACK must first create a legitimate delivery');
  await channel.handleSignedOut();
  assert.equal(channel.sessionLost, false, 'fixture has a valid renewed session');
  const device = new MCPDevice();
  device.deviceId = DEVICE;
  device.remoteChannel = channel;
  let executions = 0;
  let publications = 0;
  device.desktop = { callClientTool: async () => { executions++; return { content: [] }; } };
  channel.updateCallResult = async () => { publications++; return 'confirmed'; };
  await device.handleNewToolCall(delivered);
  assert.equal(executions, 0, 'prior-generation delivery cannot execute after restoration');
  assert.equal(publications, 0, 'no terminal verdict for an operation that did not submit');
});

test('sign-out during local readiness cannot submit an SDK request or publish a result', async () => {
  const { channel } = channelWithClaim(owned);
  channel.setOffline = async () => {};
  const ready = deferred();
  const entered = deferred();
  const integration = new DesktopCommanderIntegration();
  integration.ensureReady = () => { entered.resolve(); return ready.promise; };
  let submissions = 0;
  integration.mcpClient = { callTool: async () => { submissions++; return { content: [] }; } };
  const device = new MCPDevice();
  device.deviceId = DEVICE;
  device.remoteChannel = channel;
  device.desktop = integration;
  let publications = 0;
  channel.updateCallResult = async () => { publications++; return 'confirmed'; };
  const handling = device.handleNewToolCall({
    new: { id: ID, device_id: DEVICE, tool_name: 'example', tool_args: {} },
  });
  await entered.promise;
  await channel.handleSignedOut();
  ready.resolve();
  await handling;
  assert.equal(submissions, 0, 'no delivery after the authenticated lifetime ends');
  assert.equal(publications, 0, 'a refused submission is not a terminal tool result');
});

test('missing or already invalid local admission refuses before readiness or SDK submission', async () => {
  const integration = new DesktopCommanderIntegration();
  let readinessCalls = 0;
  integration.ensureReady = async () => { readinessCalls++; };
  integration.mcpClient = { callTool: async () => { assert.fail('unexpected SDK request'); } };
  await assert.rejects(integration.callClientTool('example', {}, undefined, undefined), RemoteCallAdmissionRevokedError);
  await assert.rejects(integration.callClientTool('example', {}, undefined, () => false), RemoteCallAdmissionRevokedError);
  assert.equal(readinessCalls, 0);
});

test('a sign-out restore without a renewed same-user session remains closed', async () => {
  for (const data of [
    { session: null, user: null },
    { session: { access_token: 'fixture-token', refresh_token: 'fixture-refresh' }, user: { id: 'different-user' } },
  ]) {
    const { channel } = channelWithClaim(owned);
    channel._user = { id: 'subject-1' };
    channel.lastKnownSession = { access_token: 'fixture-before', refresh_token: 'fixture-refresh-before' };
    channel.client.auth = {
      setSession: async () => ({ error: null }),
      refreshSession: async () => ({ error: null, data }),
    };
    channel.setOffline = async () => {};
    await channel.handleSignedOut();
    assert.equal(channel.sessionLost, true);
    assert.equal(await channel.markCallExecuting(ID), false);
  }
});

test('restoration blocks new claims and cannot revive an ACK from its prior epoch', async () => {
  const reply = deferred();
  const renewed = deferred();
  let claims = 0;
  const { channel } = channelWithClaim(() => { claims++; return claims === 1 ? reply.promise : owned; });
  channel._user = { id: 'subject-1' };
  channel.lastKnownSession = { access_token: 'fixture-before', refresh_token: 'fixture-refresh-before' };
  channel.client.auth = {
    setSession: async () => ({ error: null }),
    refreshSession: () => renewed.promise,
  };
  const claim = channel.markCallExecuting(ID);
  const restoring = channel.handleSignedOut();
  assert.equal(await channel.markCallExecuting(ID), false, 'no claim during restoration');
  assert.equal(claims, 1, 'must not query the DB while credentials are suspended');
  renewed.resolve({ error: null, data: {
    user: { id: 'subject-1' },
    session: { access_token: 'fixture-after', refresh_token: 'fixture-refresh-after' },
  } });
  await restoring;
  reply.resolve(owned);
  assert.equal(await claim, false, 'old ACK cannot be reinterpreted as a fresh-session claim');
  assert.equal(await channel.markCallExecuting(ID), true, 'fresh claim can operate after proved restoration');
});

test('already submitted calls still use the established terminal result confirmation', async () => {
  const { channel } = channelWithClaim(owned);
  channel.setOffline = async () => {};
  const submitted = deferred();
  const result = deferred();
  const integration = new DesktopCommanderIntegration();
  integration.ensureReady = async () => {};
  integration.mcpClient = { callTool: () => { submitted.resolve(); return result.promise; } };
  const device = new MCPDevice();
  device.deviceId = DEVICE;
  device.remoteChannel = channel;
  device.desktop = integration;
  const publications = [];
  channel.updateCallResult = async (...args) => { publications.push(args[1]); return 'confirmed'; };
  const handling = device.handleNewToolCall({
    new: { id: ID, device_id: DEVICE, tool_name: 'example', tool_args: {} },
  });
  await submitted.promise;
  await channel.handleSignedOut();
  result.resolve({ content: [] });
  await handling;
  assert.deepEqual(publications, ['completed'], 'a known submitted result retains its existing ACK contract');
});
