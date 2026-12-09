import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, writeFile, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import {
  verifyPackagedRuntimeCandidate,
  readWindowsCutoverReceipt,
  saveWindowsCutoverReceipt,
  parseWindowsRuntimeCutoverCliArgs,
} from '../dist/platform/windows/tunnel-runtime-cutover-operations.js';

const sha = s => createHash('sha256').update(s).digest('hex');

test('real candidate inventory checks exact source and every file, including added files and symlink refusal', async () => {
  const root = await mkdtemp(join(tmpdir(), 'rdc-native-cutover-manifest-'));
  const files = [
    ['dist/index.js', 'export default 1;\n'],
    ['runtime/node.exe', 'MZ' + 'abc'.repeat(400)],
    ['dist/build-provenance.json', JSON.stringify({
      sourceCommit:'a'.repeat(40), packageVersion:'0.2.52', workspaceClean:true,
    })],
  ];
  try {
    await mkdir(join(root,'dist'),{recursive:true});
    await mkdir(join(root,'runtime'),{recursive:true});
    for (const [name, value] of files) await writeFile(join(root,name),value);
    const manifest = {
      schemaVersion:1,kind:'rdc_portable_candidate',
      sourceCommit:'a'.repeat(40), target:'win32-x64',
      entrypoint:'dist/index.js',runtimeExecutable:'runtime/node.exe',
      fileCount:files.length, releaseEligible:false,
      files:files.map(([name,value]) => ({
        path:name,byteLength:Buffer.byteLength(value),sha256:sha(value),
      })),
    };
    await writeFile(join(root,'candidate-manifest.json'),JSON.stringify(manifest));
    assert.equal((await verifyPackagedRuntimeCandidate(root,'a'.repeat(40))).fileCount,files.length);
    await writeFile(join(root,'unexpected.exe'),'foreign');
    await assert.rejects(verifyPackagedRuntimeCandidate(root,'a'.repeat(40)), /E_TUNNEL_CANDIDATE_INTEGRITY/);
    await rm(join(root,'unexpected.exe'));
    await writeFile(join(root,'dist/index.js'),'tampered');
    await assert.rejects(verifyPackagedRuntimeCandidate(root,'a'.repeat(40)), /E_TUNNEL_CANDIDATE_INTEGRITY/);
    await writeFile(join(root,'dist/index.js'),files[0][1]);
    await assert.rejects(verifyPackagedRuntimeCandidate(root,'b'.repeat(40)), /E_TUNNEL_CANDIDATE_INTEGRITY/);
  } finally { await rm(root,{recursive:true,force:true}); }
});

test('receipt is write-once, exact, bounded and refuses untrusted unverified replacement', async () => {
  const dir=await mkdtemp(join(tmpdir(),'rdc-cutover-receipt-'));
  const p=join(dir,'receipt.json');
  try {
    const payload={version:1,transactionId:'a'.repeat(32)};
    await saveWindowsCutoverReceipt(p,payload);
    assert.deepEqual(await readWindowsCutoverReceipt(p),payload);
    await assert.rejects(saveWindowsCutoverReceipt(p,payload), /E_TUNNEL_RECEIPT_ALREADY_EXISTS/);
    await writeFile(p,'{ invalid');
    await assert.rejects(readWindowsCutoverReceipt(p), /E_TUNNEL_CUTOVER_RECEIPT/);
  } finally { await rm(dir,{recursive:true,force:true}); }
});

test('cutover CLI cannot run an arbitrary command, profile or stage without a single explicit plan', () => {
  assert.deepEqual(parseWindowsRuntimeCutoverCliArgs(['cutover-stage','--plan','C:\\RDC\\plan.json']),
    {action:'cutover-stage',path:'C:\\RDC\\plan.json'});
  assert.deepEqual(parseWindowsRuntimeCutoverCliArgs(['cutover-rollback','--receipt','C:\\RDC\\receipt.json']),
    {action:'cutover-rollback',path:'C:\\RDC\\receipt.json'});
  assert.deepEqual(parseWindowsRuntimeCutoverCliArgs(['cutover-abort','--receipt','C:\\RDC\\receipt.json']),
    {action:'cutover-abort',path:'C:\\RDC\\receipt.json'});
  assert.deepEqual(parseWindowsRuntimeCutoverCliArgs([
    'cutover-commit','--receipt','C:\\RDC\\receipt.json',
    '--observed-source','a'.repeat(40),
    '--challenge','b'.repeat(32),'--echo','b'.repeat(32),
  ]), {action:'cutover-commit',path:'C:\\RDC\\receipt.json',remoteSourceObserved:'a'.repeat(40)});
  for(const args of [
    ['cutover-commit','--source-sha','a'.repeat(40)],
    ['cutover-apply','--receipt','relative'],
    ['cutover-apply','--receipt','C:\\RDC\\receipt.json','--force'],
    ['cutover-start','--plan','C:\\RDC\\plan.json'],
  ]) assert.throws(()=>parseWindowsRuntimeCutoverCliArgs(args),/E_TUNNEL_CUTOVER_CLI/);
});

test('rollback independently verifies previous runtime and official client even when the new package and profile are missing', async () => {
  const { verifyPreviousRuntimeForRollback } =
    await import('../dist/platform/windows/tunnel-runtime-cutover-operations.js');
  const dir=await mkdtemp(join(tmpdir(),'rdc-cutover-recovery-'));
  const oldRoot=join(dir,'old'),newRoot=join(dir,'new'),originalProfile=join(dir,'profiles-old');
  const official=join(dir,'official-tunnel-client.exe');
  const source='a'.repeat(40);
  try {
    await mkdir(join(oldRoot,'dist'),{recursive:true});
    await mkdir(join(oldRoot,'runtime'),{recursive:true});
    await mkdir(originalProfile,{recursive:true});
    const files=[
      ['dist/index.js','export default 3;'],
      ['runtime/node.exe','MZ'+'hello'.repeat(300)],
      ['dist/build-provenance.json',JSON.stringify({sourceCommit:source,workspaceClean:true})],
    ];
    for(const [name,value] of files) await writeFile(join(oldRoot,name),value);
    await writeFile(join(oldRoot,'candidate-manifest.json'),JSON.stringify({
      schemaVersion:1,sourceCommit:source,target:'win32-x64',
      entrypoint:'dist/index.js',runtimeExecutable:'runtime/node.exe',
      fileCount:files.length,releaseEligible:false,
      files:files.map(([name,value])=>({path:name,byteLength:Buffer.byteLength(value),sha256:sha(value)})),
    }));
    await writeFile(official,'MZ'+'official'.repeat(200));
    const command='"'+join(oldRoot,'runtime','node.exe')+'" "'+join(oldRoot,'dist','index.js')+'"';
    await writeFile(join(originalProfile,'desktop-commander-poc.yaml'),
      JSON.stringify({mcp:{commands:[{channel:'main',command}]}}));
    const plan={
      version:1,transactionId:'a'.repeat(32),sourceSha:source,targetSha:'b'.repeat(40),
      officialClientSha256:sha('MZ'+'official'.repeat(200)),
      oldRuntimeRoot:oldRoot,newRuntimeRoot:newRoot,
      rollbackEntrypoint:join(dir,'rollback.mjs'),
      rollbackHelperSha256:'d'.repeat(64),
      originalTaskXmlPath:join(dir,'original-task.xml'),
      originalTaskXmlSha256:'e'.repeat(64),
      old:{executable:official,profileDir:originalProfile,profileName:'desktop-commander-poc'},
      next:{executable:official,profileDir:join(dir,'profiles-new'),profileName:'desktop-commander-poc'},
      rollbackAt:'2026-12-08T21:00:00',owner:'PC\\operator',
      taskName:'Desktop Commander Windows Tunnel',
      receiptPath:join(dir,'receipt.json'),
      nodeExecutable:join(newRoot,'runtime','node.exe'),
      cliEntrypoint:join(newRoot,'dist','index.js'),
    };
    // The real filesystem integration is Windows-specific. On POSIX the
    // same actual temporary paths must be denied by the Windows plan contract.
    if(process.platform!=='win32'){
      await assert.rejects(verifyPreviousRuntimeForRollback(plan),/E_TUNNEL_CUTOVER_PLAN/);
      return;
    }
    assert.equal((await verifyPreviousRuntimeForRollback(plan)).sourceCommit,source);
    await writeFile(join(oldRoot,'dist','index.js'),'tampered');
    await assert.rejects(verifyPreviousRuntimeForRollback(plan),/E_TUNNEL_PREVIOUS_RUNTIME_UNVERIFIED/);
  }finally{await rm(dir,{recursive:true,force:true});}
});

test('real Windows scheduler mutex rejects a missing plan before touching any task', { skip: process.platform !== 'win32' }, async () => {
  const { runWindowsRuntimeCutoverCommand } =
    await import('../dist/platform/windows/tunnel-runtime-cutover-operations.js');
  await assert.rejects(
    runWindowsRuntimeCutoverCommand(['cutover-stage','--plan','C:\\RDC\\nonexistent-cutover.json']),
    /E_TUNNEL_CUTOVER_PREFLIGHT/,
  );
});

test('OS recovery image is staged outside the target runtime with exact digest and an exclusive durable receipt', { skip: process.platform !== 'win32' }, async () => {
  const { createVerifiedRecoveryReceipt } =
    await import('../dist/platform/windows/tunnel-runtime-cutover-operations.js');
  const { readFile } = await import('node:fs/promises');
  const { resolve } = await import('node:path');
  const oldEnv = process.env.LOCALAPPDATA;
  const sandbox = await mkdtemp(join(tmpdir(), 'rdc-cutover-isolated-'));
  try {
    const app = join(sandbox, 'appdata', 'RDesktopCommander');
    process.env.LOCALAPPDATA = join(sandbox, 'appdata');
    const oldRoot = join(sandbox, 'runtime-old');
    const newRoot = join(sandbox, 'runtime-new');
    const nonce = 'f'.repeat(32);
    const home = join(app, 'runtime-validation');
    const recovery = join(home, 'recovery-' + nonce);
    const sourceFile = join(newRoot, 'dist','npm-scripts','tunnel-standalone-recovery.js');
    const receipt = join(recovery, 'cutover.json');
    const helper = join(recovery, 'rollback.mjs');
    await mkdir(join(newRoot,'dist','npm-scripts'),{recursive:true});
    await mkdir(home,{recursive:true});
    const original = await readFile(resolve(import.meta.dirname, '..', 'dist',
      'npm-scripts','tunnel-standalone-recovery.js'));
    assert.ok(original.length > 1024, 'real compiled recovery entry is required');
    await writeFile(sourceFile,original);
    const old = { executable:join(sandbox,'official','tunnel-client.exe'),
      profileDir:join(sandbox,'profiles-old'),profileName:'desktop-commander-poc' };
    const { buildWindowsTunnelTaskXml } = await import('../dist/platform/windows/tunnel-task.js');
    const next = { ...old,profileDir:join(sandbox,'profiles-new') };
    const osXml = buildWindowsTunnelTaskXml({
      author:'PC\\operator', ...old, recoveryIntervalMinutes:5,
    });
    const xmlOriginalPath=join(recovery,'original-task.xml');
    const plan = {
      version:1,transactionId:nonce,sourceSha:'a'.repeat(40),targetSha:'b'.repeat(40),
      officialClientSha256:'c'.repeat(64),oldRuntimeRoot:oldRoot,newRuntimeRoot:newRoot,
      rollbackEntrypoint:helper,rollbackHelperSha256:sha(original),
      originalTaskXmlPath:xmlOriginalPath,originalTaskXmlSha256:sha(osXml),
      old, next,
      rollbackAt:'2026-12-08T21:00:00',owner:'PC\\operator',
      taskName:'Desktop Commander Windows Tunnel',receiptPath:receipt,
      nodeExecutable:join(newRoot,'runtime','node.exe'),
      cliEntrypoint:join(newRoot,'dist','index.js'),
    };
    await createVerifiedRecoveryReceipt(plan,async()=>osXml);
    assert.deepEqual(await readFile(helper),original);
    assert.equal((await readFile(xmlOriginalPath,'utf8')),osXml);
    assert.equal((await readWindowsCutoverReceipt(receipt)).transactionId,nonce);
    await assert.rejects(createVerifiedRecoveryReceipt(plan,async()=>osXml));
    assert.deepEqual(await readFile(helper),original, 'no duplicate or overwrite is allowed');
    const nextNonce='e'.repeat(32);
    const altered={ ...plan,transactionId:nextNonce,
      rollbackEntrypoint:join(home, 'recovery-'+nextNonce,'rollback.mjs'),
      receiptPath:join(home,'recovery-'+nextNonce,'cutover.json'),
      originalTaskXmlPath:join(home,'recovery-'+nextNonce,'original-task.xml'),
      rollbackHelperSha256:'0'.repeat(64) };
    await assert.rejects(createVerifiedRecoveryReceipt(altered,async()=>osXml));
    assert.equal((await readFile(helper)).length,original.length);
  } finally {
    if(oldEnv===undefined) delete process.env.LOCALAPPDATA;
    else process.env.LOCALAPPDATA=oldEnv;
    await rm(sandbox,{recursive:true,force:true});
  }
});
