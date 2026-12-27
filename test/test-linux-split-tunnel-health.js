import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createServer } from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { once } from 'node:events';
import { parseInvocation, recentControlPlanePoll, sampleSplitHealth } from '../dist/platform/linux/tunnel-split-health.js';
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
});
test('split health Unix projection never returns provider response bodies or URLs', {skip: process.platform !== 'linux', timeout: 5000}, async t => {
  const dir = await mkdtemp(join(tmpdir(), 'rdc-split-health-'));
  const socket = join(dir, 'health.sock');
  let ready = true;
  const server = createServer((req,res) => {
    if (req.url === '/metrics') { res.end('commands_poll_last_successful_timestamp_seconds ' + now.getTime()/1000); return; }
    res.statusCode = req.url === '/readyz' && !ready ? 503 : 200;
    res.end('raw fixture provider output; never project');
  });
  const listening = once(server,'listening');
  server.listen(socket);
  await listening;
  t.after(async () => { await new Promise(resolve => server.close(resolve)); await rm(dir,{recursive:true,force:true}); });
  const sample = await sampleSplitHealth(socket, invocation, now);
  assert.deepEqual(sample,{kind:'rdc_split_health_v1', observedAt:now.toISOString(), invocation, localHealth:'ready', controlPlanePoll:true});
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
  const raw = {kind:'rdc_split_health_v1',observedAt:now.toISOString(),invocation,localHealth:'ready',controlPlanePoll:true};
  const snapshot = parseSplitSnapshot(raw,invocation,now);
  assert.ok(snapshot);
  assert.equal(parseSplitSnapshot(raw,'b'.repeat(32),now),null);
  assert.equal(parseSplitSnapshot(raw,invocation,new Date(now.getTime()+16000)),null);
  assert.equal(parseSplitSnapshot({...raw,key:'never'},invocation,now),null);
  const result = projectSplitOverview(tunnel,socket,snapshot,now);
  assert.equal(result.localHealth,'ready');
  assert.equal(result.controlPlane,'none');
  assert.equal(result.remoteDelivery,'not_observed');
  assert.equal(result.verdict.state,'unverified');
  assert.equal(projectSplitOverview(tunnel,socket,null,now).localHealth,'unverified');
});
