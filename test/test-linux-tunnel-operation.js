import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildOperation, decodeOperationFailure, verifyOperationOwner } from '../dist/platform/linux/tunnel-operation.js';

test('every mutating command uses one manager-owned operation with a bounded lifetime', () => {
  for (const action of ['start', 'stop', 'restart', 'uninstall', 'install', 'install-start']) {
    const request = (action === 'install' || action === 'install-start')
      ? [action, '--profile', 'ci', '--profile-dir', '/home/test/with spaces', '--tunnel-client-bin', '/opt/client']
      : [action];
    const argv = buildOperation(request);
    assert.ok(argv.includes('--unit=r-desktop-commander-operation.service'));
    for (const option of ['--user', '--wait', '--collect', '--service-type=exec',
      '--property=ExitType=cgroup', '--property=KillMode=control-group',
      '--property=RuntimeMaxSec=60s', '--expand-environment=no']) assert.ok(argv.includes(option));
    assert.ok(!argv.includes('--pipe') && !argv.includes('--scope'));
    const command = argv.slice(argv.indexOf('--') + 1);
    assert.equal(command[0], process.execPath);
    assert.match(command[1], /tunnel-operation-worker\.js$/);
    assert.deepEqual(command.slice(2), request);
  }
});

test('operator rejects injected commands and invalid install arguments before dispatch', () => {
  for (const request of [[], ['status'], ['start', '--force'], ['stop', 'other.service'],
    ['install', '--key', 'secret'], ['install', '--profile', 'x', '--profile-dir', '/tmp',
      '--tunnel-client-bin', 'relative'], ['install', '--profile', 'x', '--profile-dir', '/tmp',
      '--tunnel-client-bin', '/opt/bin', '--profile', 'other']]) {
    assert.throws(() => buildOperation(request));
  }
});

test('worker rejects direct invocation, stale service identity and duplicate manager fields', () => {
  const id = 'a'.repeat(32);
  const metadata = 'MainPID=123\nInvocationID=' + id + '\n';
  assert.doesNotThrow(() => verifyOperationOwner(metadata, 123, id));
  for (const args of [[metadata, 124, id], [metadata, 123, undefined], [metadata, 123, 'b'.repeat(32)],
    [metadata + 'MainPID=123\n', 123, id], ['', 123, id], ['MainPID=123\nInvocationID=\n', 123, '']]) {
    assert.throws(() => verifyOperationOwner(...args));
  }
});

test('missing completion, timeout, collision and killed client remain uncertain', () => {
  for (const code of [1, 255, 'ETIMEDOUT', undefined, null, 'provider-secret']) {
    const error = decodeOperationFailure(code);
    assert.equal(error.code, 'E_TUNNEL_OUTCOME_UNVERIFIED');
    assert.doesNotMatch(error.message, /provider-secret/);
  }
  assert.equal(decodeOperationFailure(81).code, 'E_TUNNEL_RESTART_NOT_ACTIVE');
});
