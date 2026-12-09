import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, readFile, rm, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import {
  validateRuntimeCutoverPlan, abortRuntimeCutover,
} from '../dist/platform/windows/tunnel-runtime-cutover.js';
import {
  cleanupVerifiedCutoverArtifacts,
} from '../dist/platform/windows/tunnel-runtime-cutover-operations.js';
const sha = data => createHash('sha256').update(data).digest('hex');

function setupPlan(base, nonce, bytes, xml) {
  const home=join(base,'RDesktopCommander');
  const transaction=join(home,'recovery-'+nonce);
  const old={executable:join(home,'official','tunnel-client.exe'),profileDir:join(home,'profiles-old'),
    profileName:'desktop-commander-poc'};
  return {
    version:1,transactionId:nonce,sourceSha:'a'.repeat(40),targetSha:'b'.repeat(40),
    officialClientSha256:'c'.repeat(64),
    oldRuntimeRoot:join(home,'runtime-old'),newRuntimeRoot:join(home,'runtime-new'),
    rollbackEntrypoint:join(transaction,'rollback.mjs'),rollbackHelperSha256:sha(bytes),
    originalTaskXmlPath:join(transaction,'original-task.xml'),originalTaskXmlSha256:sha(xml),
    old,next:{...old,profileDir:join(home,'profiles-new')},
    rollbackAt:'2026-12-08T21:00:00',owner:'COMPUTER\\operator',
    taskName:'Desktop Commander Windows Tunnel',receiptPath:join(transaction,'cutover.json'),
    nodeExecutable:join(home,'runtime-new','runtime','node.exe'),
    cliEntrypoint:join(home,'runtime-new','dist','index.js'),
  };
}

test('abort cancels pending cutover before retiring fallback; refuses target or foreign registration',async()=>{
  const root='C:\\RDC';
  const old={executable:root+'\\official\\tunnel-client.exe',profileDir:root+'\\old',
    profileName:'desktop-commander-poc'};
  const plan=validateRuntimeCutoverPlan({
    version:1,transactionId:'a'.repeat(32),sourceSha:'b'.repeat(40),targetSha:'c'.repeat(40),
    officialClientSha256:'d'.repeat(64),rollbackHelperSha256:'e'.repeat(64),
    originalTaskXmlSha256:'f'.repeat(64),
    oldRuntimeRoot:root+'\\runtime-old',newRuntimeRoot:root+'\\runtime-new',
    rollbackEntrypoint:root+'\\rollback.mjs',originalTaskXmlPath:root+'\\original-task.xml',
    old,next:{...old,profileDir:root+'\\new'},
    rollbackAt:'2026-12-08T21:00:00',owner:'COMPUTER\\operator',
    taskName:'Desktop Commander Windows Tunnel',receiptPath:root+'\\receipt.json',
    nodeExecutable:root+'\\runtime-new\\runtime\\node.exe',
    cliEntrypoint:root+'\\runtime-new\\dist\\index.js',
  });
  const trace=[];
  const deps={readRegistration:async()=>old,
    removeCutover:async()=>trace.push('remove-cutover'),
    disableRecovery:async()=>trace.push('disable-recovery'),
    removeRecovery:async()=>trace.push('remove-recovery'),
    deleteReceipt:async()=>trace.push('cleanup'),
  };
  assert.equal((await abortRuntimeCutover(plan,deps)).state,'aborted');
  assert.deepEqual(trace,['remove-cutover','disable-recovery','remove-recovery','cleanup']);
  await assert.rejects(abortRuntimeCutover(plan,{...deps,readRegistration:async()=>plan.next}),
    /E_TUNNEL_FOREIGN_REGISTRATION/);
  assert.deepEqual(trace,['remove-cutover','disable-recovery','remove-recovery','cleanup']);
});

test('rollback image cleanup deletes only exact three locally-owned files and rejects mutation or foreign entries', {skip:process.platform!=='win32'},async()=>{
  const prior=process.env.LOCALAPPDATA;
  const base=await mkdtemp(join(tmpdir(),'rdc-cutover-cleanup-'));
  const bytes=Buffer.from('export default "recovery-helper";'.repeat(90));
  const xml='<?xml version="1.0"?>\r\n<Task>original</Task>\r\n';
  try {
    process.env.LOCALAPPDATA=base;
    const plan=setupPlan(base,'f'.repeat(32),bytes,xml);
    const dir=join(base,'RDesktopCommander','recovery-'+'f'.repeat(32));
    await mkdir(dir,{recursive:true});
    await writeFile(plan.rollbackEntrypoint,bytes);
    await writeFile(plan.originalTaskXmlPath,xml);
    await writeFile(plan.receiptPath,JSON.stringify(plan));
    await writeFile(join(dir,'unknown.dat'),'untrusted');
    await assert.rejects(cleanupVerifiedCutoverArtifacts(plan),/E_TUNNEL_RECOVERY_CLEANUP_REFUSED/);
    assert.equal((await readdir(dir)).length,4);
    await rm(join(dir,'unknown.dat'));
    await writeFile(plan.rollbackEntrypoint,'tampered');
    await assert.rejects(cleanupVerifiedCutoverArtifacts(plan),/E_TUNNEL_RECOVERY_CLEANUP_REFUSED/);
    assert.equal((await readdir(dir)).length,3);
    await writeFile(plan.rollbackEntrypoint,bytes);
    await cleanupVerifiedCutoverArtifacts(plan);
    await assert.rejects(readdir(dir), {code:'ENOENT'});
  }finally{
    if(prior===undefined) delete process.env.LOCALAPPDATA;else process.env.LOCALAPPDATA=prior;
    await rm(base,{recursive:true,force:true});
  }
});
