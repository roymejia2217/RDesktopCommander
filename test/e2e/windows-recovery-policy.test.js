import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { XMLParser } from 'fast-xml-parser';
import { buildWindowsTunnelTaskXml } from '../../dist/platform/windows/tunnel-task.js';
import { parseWindowsTunnelTaskEnabled, parseWindowsTunnelTaskRegistration } from '../../dist/platform/windows/tunnel-status.js';
import { installWindowsScheduledTask, resolveSchtasksExecutable, resolveWindowsSystemTool,
  runWindowsScheduledTaskAction } from '../../dist/platform/windows/scheduled-task.js';
import { buildRecoveryTargetXml, sameRecoveryPolicy } from '../../dist/npm-scripts/tunnel-standalone-recovery.js';

const run=promisify(execFile);
const options={shell:false,windowsHide:true,encoding:'utf8',timeout:15000,maxBuffer:1024*1024};
const scheduler={runExecutable:(exe,args)=>run(exe,[...args],options)};

test('native S4U task export preserves exact rollback policy and intentional STOP', {
  skip:process.platform!=='win32',timeout:60000,
},async()=>{
  const {stdout}=await run(resolveWindowsSystemTool('powershell'),[
    '-NoProfile','-NonInteractive','-Command',
    '[Security.Principal.WindowsIdentity]::GetCurrent().User.Value',
  ],options);
  const owner=stdout.trim();
  assert.match(owner,/^S-1-5-/);
  const taskName='RDC-Recovery-Policy-Fixture-'+randomUUID();
  const old={executable:process.execPath,profileDir:"C:\\RDC-Fixture\\old & user's profile",
    profileName:'disposable-recovery-fixture'};
  const next={...old,profileDir:"C:\\RDC-Fixture\\new & user's profile"};

  // Use a disabled future trigger. The test never runs the action.
  const source=buildWindowsTunnelTaskXml({author:owner,...old})
    .replace(/<BootTrigger>[\s\S]*?<\/BootTrigger>/,
      '<TimeTrigger><StartBoundary>2099-01-01T00:00:00</StartBoundary><Enabled>false</Enabled></TimeTrigger>');
  const observe=async()=> (await run(resolveSchtasksExecutable(),
    ['/Query','/TN',taskName,'/XML'],options)).stdout;
  const parse=xml=>new XMLParser({ignoreAttributes:false,removeNSPrefix:true,
    processEntities:true}).parse(xml).Task;
  let registered=false;
  try {
    await installWindowsScheduledTask({taskName,taskXml:source,
      tempPrefix:'rdc-recovery-policy-fixture-',replaceExisting:false},scheduler);
    registered=true;
    const original=await observe();
    assert.deepEqual(parseWindowsTunnelTaskRegistration(original),old);
    assert.equal(parseWindowsTunnelTaskEnabled(original),true);
    await runWindowsScheduledTaskAction('disable',taskName,scheduler);
    const disabled=await observe();
    assert.equal(parseWindowsTunnelTaskEnabled(disabled),false);
    assert.equal(sameRecoveryPolicy(parse(disabled),parse(original)),true);
    const target=buildRecoveryTargetXml(original,old.profileDir,next.profileDir);
    assert.deepEqual(parseWindowsTunnelTaskRegistration(target),next);
    assert.equal(sameRecoveryPolicy(parse(target),parse(original)),false);
    const disabledTarget=buildRecoveryTargetXml(disabled,old.profileDir,next.profileDir);
    await installWindowsScheduledTask({taskName,taskXml:disabledTarget,
      tempPrefix:'rdc-recovery-policy-fixture-',replaceExisting:true},scheduler);
    const applied=await observe();
    assert.deepEqual(parseWindowsTunnelTaskRegistration(applied),next);
    assert.equal(parseWindowsTunnelTaskEnabled(applied),false);
    assert.equal(sameRecoveryPolicy(parse(applied),parse(disabledTarget)),true);
    await installWindowsScheduledTask({taskName,taskXml:disabled,
      tempPrefix:'rdc-recovery-policy-fixture-',replaceExisting:true},scheduler);
    const restored=await observe();
    assert.deepEqual(parseWindowsTunnelTaskRegistration(restored),old);
    assert.equal(parseWindowsTunnelTaskEnabled(restored),false);
    assert.equal(sameRecoveryPolicy(parse(restored),parse(disabled)),true);
  } finally {
    if(registered) await runWindowsScheduledTaskAction('uninstall',taskName,scheduler);
  }
});
