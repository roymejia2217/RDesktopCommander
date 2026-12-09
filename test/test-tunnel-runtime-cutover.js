import test from 'node:test';
import assert from 'node:assert/strict';
import {
  validateRuntimeCutoverPlan,
  stageRuntimeCutover,
  applyRuntimeCutover,
  recoverRuntimeCutover,
  commitRuntimeCutover,
  buildRuntimeCutoverTaskXml,
} from '../dist/platform/windows/tunnel-runtime-cutover.js';

const old = Object.freeze({
  executable: 'C:\\RDC\\official\\tunnel-client.exe',
  profileDir: 'C:\\RDC\\profiles-old',
  profileName: 'desktop-commander-poc',
});
const next = Object.freeze({ ...old, profileDir: 'C:\\RDC\\profiles-new' });
const plan = Object.freeze({
  version: 1,
  transactionId: 'a'.repeat(32),
  sourceSha: 'b'.repeat(40),
  targetSha: 'c'.repeat(40),
  officialClientSha256: 'd'.repeat(64),
  oldRuntimeRoot: 'C:\\RDC\\runtime-old',
  newRuntimeRoot: 'C:\\RDC\\runtime-new',
  rollbackEntrypoint: 'C:\\RDC\\private\\rollback.mjs',
  rollbackHelperSha256: 'e'.repeat(64),
  originalTaskXmlPath: 'C:\\RDC\\private\\original-task.xml',
  originalTaskXmlSha256: 'f'.repeat(64),
  old,
  next,
  rollbackAt: '2026-12-08T21:00:00',
  owner: 'COMPUTER\\operator',
  taskName: 'Desktop Commander Windows Tunnel',
  receiptPath: 'C:\\RDC\\private\\cutover.json',
  nodeExecutable: 'C:\\RDC\\runtime-new\\node.exe',
  cliEntrypoint: 'C:\\RDC\\runtime-new\\dist\\index.js',
});

function fixture(status = old, enabled = true) {
  const trace = [];
  const deps = {
    readRegistration: async () => status,
    isTaskEnabled: async () => enabled,
    verifyImmutableSource: async () => { trace.push('verify-source'); },
    doctorCandidate: async () => { trace.push('doctor'); },
    createReceipt: async () => { trace.push('receipt'); },
    scheduleRollback: async () => { trace.push('rollback-task'); },
    scheduleCutover: async () => { trace.push('cutover-task'); },
    startCutover: async () => { trace.push('start-task'); },
    stopCurrent: async () => { trace.push('stop'); },
    installNew: async () => { trace.push('install-new'); status = next; enabled = true; },
    installOld: async () => { trace.push('install-old'); status = old; enabled = true; },
    startCurrent: async () => { trace.push('start'); },
    disableRecovery: async () => { trace.push('disable-recovery'); },
    removeRecovery: async () => { trace.push('remove-recovery'); },
    removeCutover: async () => { trace.push('remove-cutover'); },
    deleteReceipt: async () => { trace.push('delete-receipt'); },
  };
  return { deps, trace, state: () => ({ status, enabled }) };
}

test('cutover contract is canonical and cannot contain caller-created process or modified source identity', () => {
  assert.deepEqual(validateRuntimeCutoverPlan(plan).next, next);
  for (const patch of [
    { transactionId: 'b'.repeat(32).toUpperCase() },
    { sourceSha: '0'.repeat(40) },
    { officialClientSha256: '0'.repeat(64) },
    { rollbackEntrypoint: 'relative' },
    { rollbackHelperSha256: '0'.repeat(64) },
    { originalTaskXmlPath: 'relative' },
    { originalTaskXmlSha256: '0'.repeat(64) },
    { newRuntimeRoot: 'C:\\RDC\\runtime-old' },
    { oldRuntimeRoot: 'relative' },
    { targetSha: plan.sourceSha },
    { taskName: 'foreign service' },
    { nodeExecutable: 'node.exe' },
    { rollbackAt: 'tomorrow' },
    { old: { ...old, executable: 'powershell.exe' } },
    { next: { ...next, profileName: 'other-profile' } },
    { extra: true },
  ]) assert.throws(() => validateRuntimeCutoverPlan({ ...plan, ...patch }), /E_TUNNEL_CUTOVER_PLAN/);
});

test('recovery task is installed before any remote change and a failed admission leaves current tunnel untouched', async () => {
  const { deps, trace } = fixture();
  assert.equal((await stageRuntimeCutover(plan, deps)).state, 'armed');
  assert.deepEqual(trace, [
    'verify-source', 'doctor', 'receipt', 'rollback-task', 'cutover-task', 'start-task',
  ]);
  const unready = fixture();
  unready.deps.scheduleRollback = async () => { throw Error('task refused'); };
  await assert.rejects(stageRuntimeCutover(plan, unready.deps));
  assert.deepEqual(unready.trace, ['verify-source', 'doctor', 'receipt']);
  const foreign = fixture({ ...old, profileDir: 'C:\\foreign' });
  await assert.rejects(stageRuntimeCutover(plan, foreign.deps), /E_TUNNEL_FOREIGN_REGISTRATION/);
  assert.deepEqual(foreign.trace, []);
});

test('independent cutover owner always stops old task before binding and starting the new candidate', async () => {
  const { deps, trace } = fixture();
  assert.equal((await applyRuntimeCutover(plan, deps)).state, 'pending_remote_ack');
  assert.deepEqual(trace, ['stop', 'install-new', 'start']);
  const already = fixture(next);
  await assert.rejects(applyRuntimeCutover(plan, already.deps), /E_TUNNEL_FOREIGN_REGISTRATION/);
  assert.deepEqual(already.trace, []);
});

test('independent recovery accepts only exact old/new registrations and preserves operator STOP', async () => {
  const updated = fixture(next);
  assert.equal((await recoverRuntimeCutover(plan, updated.deps)).state, 'rollback_requested');
  assert.deepEqual(updated.trace, ['stop', 'install-old', 'start']);
  const original = fixture(old);
  assert.equal((await recoverRuntimeCutover(plan, original.deps)).state, 'previous_runtime_restarted');
  assert.deepEqual(original.trace, ['start']);
  const stopped = fixture(next, false);
  assert.equal((await recoverRuntimeCutover(plan, stopped.deps)).state, 'operator_stop_retained');
  assert.deepEqual(stopped.trace, []);
  const foreign = fixture({ ...old, profileDir: 'C:\\other' });
  await assert.rejects(recoverRuntimeCutover(plan, foreign.deps), /E_TUNNEL_FOREIGN_REGISTRATION/);
  assert.deepEqual(foreign.trace, []);
});

test('operator commit accepts only remote source-authenticated evidence and disarms recovery before deleting its receipt', async () => {
  const { deps, trace } = fixture(next);
  await assert.rejects(commitRuntimeCutover(plan, { ...deps, verifyRemoteRuntime: async () => false }),
    /E_TUNNEL_REMOTE_ACK_UNVERIFIED/);
  assert.deepEqual(trace, []);
  assert.equal((await commitRuntimeCutover(plan, {
    ...deps, verifyRemoteRuntime: async () => true,
  })).state, 'committed');
  assert.deepEqual(trace, ['remove-cutover', 'disable-recovery', 'remove-recovery', 'delete-receipt']);
  const wrong = fixture(old);
  await assert.rejects(commitRuntimeCutover(plan, wrong.deps), /E_TUNNEL_FOREIGN_REGISTRATION/);
});

test('separate rollback scheduler action references only fixed exact CLI and no shell', () => {
  const xml = buildRuntimeCutoverTaskXml(plan, 'rollback');
  assert.match(xml, /<TimeTrigger>/);
  assert.match(xml, /<Command>C:\\RDC\\runtime-old\\runtime\\node.exe<\/Command>/);
  assert.match(xml, /C:\\RDC\\private\\rollback.mjs/);
  assert.ok(!xml.includes('runtime-new'));
  assert.ok(!xml.includes('cmd.exe'));
  assert.ok(!xml.includes('powershell.exe'));
  const apply = buildRuntimeCutoverTaskXml(plan, 'apply');
  assert.match(apply, /<LogonType>S4U<\/LogonType>/);
  assert.ok(!apply.includes('<TimeTrigger>'));
  assert.ok(!apply.includes('<RestartOnFailure>'));
});

test('failed apply-task retirement cannot disarm the independent recovery during commit',async()=>{
  const {deps,trace}=fixture(next);
  deps.verifyRemoteRuntime=async()=>true;
  deps.removeCutover=async()=>{trace.push('remove-cutover');throw Error('foreign apply task')};
  await assert.rejects(commitRuntimeCutover(plan,deps),/foreign apply task/);
  assert.deepEqual(trace,['remove-cutover']);
});
