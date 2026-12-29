import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createServer } from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { once } from 'node:events';
import { parseInvocation, recentControlPlanePoll, sampleSplitHealth, successfulControlPlanePoll } from '../dist/platform/linux/tunnel-split-health.js';
const invocation = 'a'.repeat(32);
const now = new Date('2026-12-27T12:00:00Z');
test('split health requires one active systemd invocation and a recent actual control plane poll', () => {
  assert.equal(parseInvocation('ActiveState=active\nInvocationID=' + invocation + '\n'), invocation);
  assert.throws(() => parseInvocation('ActiveState=inactive\nInvocationID=' + invocation));
  const metric = 'commands_poll_last_successful_timestamp_seconds ';
  assert.equal(recentControlPlanePoll(metric + now.getTime() / 1000, now.getTime()), true);
  assert.equal(recentControlPlanePoll(metric + (now.getTime() / 1000 - 301), now.getTime()), false);
  assert.equal(recentControlPlanePoll(metric + '0', now.getTime()), false);
  assert.equal(recentControlPlanePoll(metric + '1\n' + metric + '2', now.getTime()), null);
  assert.equal(recentControlPlanePoll('unrelated 42', now.getTime()), null);
  assert.deepEqual(successfulControlPlanePoll(metric + (now.getTime() / 1000 - 1.25), now.getTime()),
    {controlPlanePoll:true, controlPlanePollAtMs:now.getTime()-1250});
  for (const value of ['NaN', 'Infinity', '0x123', '1 2', '-1', '1e400']) {
    assert.deepEqual(successfulControlPlanePoll(metric + value, now.getTime()),
      {controlPlanePoll:null, controlPlanePollAtMs:null});
  }
  for (const value of [now.getTime()/1000 + 1, now.getTime()/1000 - 301, 0]) {
    assert.deepEqual(successfulControlPlanePoll(metric + value, now.getTime()),
      {controlPlanePoll:false, controlPlanePollAtMs:null});
  }
  assert.deepEqual(successfulControlPlanePoll(metric + '0\n' + metric + '1', now.getTime()),
    {controlPlanePoll:null, controlPlanePollAtMs:null});
});
test('split health Unix projection never returns provider response bodies or URLs', {skip: process.platform !== 'linux', timeout: 5000}, async t => {
  const dir = await mkdtemp(join(tmpdir(), 'rdc-split-health-'));
  const socket = join(dir, 'health.sock');
  let ready = true;
  const detail = { schema_version: 1, snapshot_at: now.toISOString(), live: true, ready: true,
    components: {
      mcp: { details: { evidence: 'same_child', child_state: 'running', channel: 'main', transport: 'stdio',
        initialize: { ok: true, observed_at: now.toISOString() },
        tools_list: { ok: true, complete: true, partial: false, limited: false,
          observed_at: now.toISOString(), retained_count: 1, tool_names: ['PRIVATE_TOOL'] } } },
      dispatcher: { details: {} }, queue: { details: {} },
      'control-plane': { status: 'ok', details: { consecutive_failures: 0 } },
    } };
  const server = createServer((req,res) => {
    if (req.url === '/health?details=true') { res.end(JSON.stringify(detail)); return; }
    if (req.url === '/metrics') { res.end('commands_poll_last_successful_timestamp_seconds ' + now.getTime()/1000); return; }
    res.statusCode = req.url === '/readyz' && !ready ? 503 : 200;
    res.end('raw fixture provider output; never project');
  });
  const listening = once(server,'listening');
  server.listen(socket);
  await listening;
  t.after(async () => { await new Promise(resolve => server.close(resolve)); await rm(dir,{recursive:true,force:true}); });
  const sample = await sampleSplitHealth(socket, invocation, now);
  assert.deepEqual(sample,{kind:'rdc_split_health_v3', observedAt:now.toISOString(), observedAtMs:now.getTime(), invocation,
    localHealth:'ready', controlPlanePoll:true, controlPlanePollAtMs:now.getTime(), mcpInitializeObserved:true,
    toolDiscovery:'observed_complete', controlPlaneProblem:'none'});
  assert.doesNotMatch(JSON.stringify(sample), /PRIVATE_TOOL/);
  detail.components['control-plane'] = {status:'degraded', reason_code:'http_error',
    details:{consecutive_failures:1, http_status:401}};
  const rejected = await sampleSplitHealth(socket, invocation, now);
  assert.equal(rejected.controlPlaneProblem,'credential_rejected');
  assert.equal(rejected.controlPlanePollAtMs,now.getTime(), 'historical successful poll does not negate explicit rejection');
  detail.schema_version = 2;
  const unknown = await sampleSplitHealth(socket, invocation, now);
  assert.equal(unknown.mcpInitializeObserved,null);
  assert.equal(unknown.toolDiscovery,'unverified');
  assert.equal(unknown.controlPlaneProblem,'unverified');
  detail.schema_version = 1;
  detail.snapshot_at = new Date(now.getTime() - 6000).toISOString();
  assert.equal((await sampleSplitHealth(socket, invocation, now)).mcpInitializeObserved,null);
  detail.snapshot_at = now.toISOString();
  detail.components.mcp.details.child_state = 'stopped';
  assert.equal((await sampleSplitHealth(socket, invocation, now)).toolDiscovery,'unverified');
  detail.components.mcp.details.child_state = 'running';
  detail.components.mcp.details.tools_list.complete = false;
  assert.equal((await sampleSplitHealth(socket, invocation, now)).toolDiscovery,'observed_incomplete');
  ready = false;
  assert.equal((await sampleSplitHealth(socket, invocation, now)).localHealth,'not_ready');
});

import { parseSplitUnitFacts, parseSplitSnapshot, projectSplitOverview } from '../dist/platform/linux/tunnel-split-overview.js';
test('system split overview binds local snapshot to active invocation without claiming remote proof', () => {
  const facts = unit => 'LoadState=loaded\nFragmentPath=/usr/lib/systemd/system/' + unit +
    '\nDropInPaths=\nActiveState=active\nUnitFileState=enabled\nInvocationID=' + invocation + '\n';
  const tunnel = parseSplitUnitFacts(facts('rdc-split-tunnel.service'),'rdc-split-tunnel.service');
  const socket = parseSplitUnitFacts(facts('rdc-mcp-relay.socket'),'rdc-mcp-relay.socket');
  assert.ok(tunnel && socket);
  assert.equal(parseSplitUnitFacts(facts('rdc-split-tunnel.service').replace('DropInPaths=','DropInPaths=/tmp/other'),'rdc-split-tunnel.service'),null);
  const raw = {kind:'rdc_split_health_v3',observedAt:now.toISOString(),observedAtMs:now.getTime(),invocation,
    localHealth:'ready',controlPlanePoll:true,controlPlanePollAtMs:now.getTime(),
    mcpInitializeObserved:true,toolDiscovery:'observed_complete',controlPlaneProblem:'none'};
  const snapshot = parseSplitSnapshot(raw,invocation,now);
  assert.ok(snapshot);
  assert.equal(parseSplitSnapshot(raw,'b'.repeat(32),now),null);
  assert.equal(parseSplitSnapshot(raw,invocation,new Date(now.getTime()+16000)),null);
  assert.equal(parseSplitSnapshot({...raw,key:'never'},invocation,now),null);
  const result = projectSplitOverview(tunnel,socket,snapshot,now);
  assert.equal(result.localHealth,'ready');
  assert.equal(result.controlPlane,'none');
  assert.equal(result.remoteDelivery,'not_observed');
  assert.equal(result.mcpInitialize,'observed');
  assert.equal(result.toolDiscovery,'observed_complete');
  assert.equal(result.verdict.state,'unverified');
  assert.equal(result.verdict.reasonCode,'REMOTE_ROUND_TRIP_UNVERIFIED');
  const missing = {...raw,mcpInitializeObserved:null,toolDiscovery:'unverified'};
  assert.equal(projectSplitOverview(tunnel,socket,parseSplitSnapshot(missing,invocation,now),now)
    .verdict.reasonCode,'MCP_HANDSHAKE_UNOBSERVED');
  const rejected = {...raw,controlPlaneProblem:'credential_rejected'};
  assert.equal(projectSplitOverview(tunnel,socket,parseSplitSnapshot(rejected,invocation,now),now)
    .verdict.reasonCode,'CONTROL_PLANE_CREDENTIAL_REJECTED');
  const stalePoll = {...raw,controlPlanePoll:false,controlPlanePollAtMs:null};
  assert.equal(projectSplitOverview(tunnel,socket,parseSplitSnapshot(stalePoll,invocation,now),now)
    .controlPlane,'unverified');
  assert.equal(parseSplitSnapshot({...raw,mcpInitializeObserved:null},invocation,now),null);
  assert.equal(parseSplitSnapshot({...raw,kind:'rdc_split_health_v2'},invocation,now),null);
  assert.equal(parseSplitSnapshot({...raw,observedAtMs:now.getTime()-1},invocation,now),null);
  for (const pollAt of [null, 0, now.getTime()+1, now.getTime()-300001, now.getTime()-0.5]) {
    assert.equal(parseSplitSnapshot({...raw,controlPlanePollAtMs:pollAt},invocation,now),null);
  }
  assert.equal(parseSplitSnapshot({...raw,controlPlanePoll:false},invocation,now),null);
  assert.equal(parseSplitSnapshot({...raw,controlPlanePoll:null},invocation,now),null);
  assert.equal(parseSplitSnapshot({...raw,controlPlaneProblem:'secret'},invocation,now),null);
  assert.equal(projectSplitOverview(tunnel,socket,null,now).localHealth,'unverified');
});
