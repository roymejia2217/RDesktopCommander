import test from 'node:test';
import assert from 'node:assert/strict';
import { XMLParser } from 'fast-xml-parser';
import { buildWindowsTunnelTaskXml } from '../dist/platform/windows/tunnel-task.js';
import { parseWindowsTunnelTaskRegistration } from '../dist/platform/windows/tunnel-status.js';
import { buildRuntimeTunnelXmlPair } from '../dist/platform/windows/tunnel-runtime-xml.js';
import { buildRecoveryTargetXml, sameRecoveryPolicy } from '../dist/npm-scripts/tunnel-standalone-recovery.js';

const owner='S-1-5-21-1000-1000-1000-1001';
const old={executable:'C:\\RDC\\official\\tunnel-client.exe',
  profileDir:"C:\\RDC\\old & user's profile",profileName:'desktop-commander-poc'};
const next={...old,profileDir:"C:\\RDC\\new & user's profile"};
const source=buildWindowsTunnelTaskXml({author:owner,...old,recoveryIntervalMinutes:5});
const parser=new XMLParser({ignoreAttributes:true,removeNSPrefix:true,processEntities:true});
const parse=xml=>parser.parse(xml).Task;

test('standalone recovery restores the exact XML even when profile paths contain XML entities',()=>{
  const target=buildRecoveryTargetXml(source,old.profileDir,next.profileDir);
  assert.equal(target,buildRuntimeTunnelXmlPair(source,old,next,owner).nextXml);
  assert.deepEqual(parseWindowsTunnelTaskRegistration(target),next);
});

test('standalone recovery recognizes deliberate STOP with explicit false or omitted true',()=>{
  const original=source;
  const disabled=original.replace('<Enabled>true</Enabled>\r\n    <Hidden>','<Enabled>false</Enabled>\r\n    <Hidden>');
  const omitted=original.replace('    <Enabled>true</Enabled>\r\n    <Hidden>','    <Hidden>');
  assert.equal(sameRecoveryPolicy(parse(disabled),parse(original)),true);
  assert.equal(sameRecoveryPolicy(parse(disabled),parse(omitted)),true);
  assert.equal(sameRecoveryPolicy(parse(omitted),parse(original)),true);
  assert.equal(sameRecoveryPolicy(parse(disabled.replace('IgnoreNew','Parallel')),parse(original)),false);
  assert.equal(sameRecoveryPolicy(parse(disabled.replace('S4U','Password')),parse(original)),false);
  assert.equal(sameRecoveryPolicy(parse(disabled.replace('<Enabled>false</Enabled>','<Enabled>maybe</Enabled>')),parse(original)),false);
});

test('rollback transformation refuses ambiguous encodings and is reversible with dollar signs',()=>{
  const literal=source.replaceAll('&apos;', "'");
  const target=buildRecoveryTargetXml(literal,old.profileDir,next.profileDir);
  assert.deepEqual(parseWindowsTunnelTaskRegistration(target),next);
  assert.equal(buildRecoveryTargetXml(target,next.profileDir,old.profileDir),literal);
  assert.throws(()=>buildRecoveryTargetXml(source+literal,old.profileDir,next.profileDir));
  const dollar={...old,profileDir:'C:\\RDC\\old $& profile'};
  const other={...dollar,profileDir:'C:\\RDC\\new $$ profile'};
  const xml=buildWindowsTunnelTaskXml({author:owner,...dollar,recoveryIntervalMinutes:5});
  assert.equal(buildRecoveryTargetXml(buildRecoveryTargetXml(xml,dollar.profileDir,other.profileDir),
    other.profileDir,dollar.profileDir),xml);
});

test('copied recovery image is independently executable and denies missing receipt',async()=>{
  const {mkdtemp,copyFile,rm}=await import('node:fs/promises');
  const {tmpdir}=await import('node:os');
  const {join}=await import('node:path');
  const {spawnSync}=await import('node:child_process');
  const dir=await mkdtemp(join(tmpdir(),'rdc-recovery-entry-'));
  try{
    const entry=join(dir,'rollback.mjs');
    await copyFile(new URL('../dist/npm-scripts/tunnel-standalone-recovery.js',import.meta.url),entry);
    const result=spawnSync(process.execPath,[entry],{encoding:'utf8',windowsHide:true,timeout:10000});
    assert.equal(result.error,undefined);
    assert.equal(result.status,1);
    assert.equal(result.stderr.trim(),'E_TUNNEL_RECOVERY_DENIED');
    assert.equal(result.stdout,'');
  }finally{await rm(dir,{recursive:true,force:true})}
});
