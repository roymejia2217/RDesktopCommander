import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildRuntimeCutoverTaskXml, validateRuntimeCutoverPlan,
  CUTOVER_TASK_NAME, ROLLBACK_TASK_NAME,
} from '../dist/platform/windows/tunnel-runtime-cutover.js';
import {
  createMaintenanceTaskCustody, verifyMaintenanceTaskXml,
} from '../dist/platform/windows/tunnel-maintenance-custody.js';

const root='C:\\RDC';
const old={executable:root+'\\official\\tunnel-client.exe',
  profileDir:root+'\\old',profileName:'desktop-commander-poc'};
const plan=validateRuntimeCutoverPlan({
  version:1,transactionId:'a'.repeat(32),sourceSha:'b'.repeat(40),
  targetSha:'c'.repeat(40),officialClientSha256:'d'.repeat(64),
  rollbackHelperSha256:'e'.repeat(64),originalTaskXmlSha256:'f'.repeat(64),
  oldRuntimeRoot:root+'\\runtime-old',newRuntimeRoot:root+'\\runtime-new',
  rollbackEntrypoint:root+'\\recovery\\rollback.mjs',
  originalTaskXmlPath:root+'\\recovery\\original-task.xml',
  old,next:{...old,profileDir:root+'\\new'},
  rollbackAt:'2099-12-08T21:00:00',owner:'S-1-5-21-1000-1000-1000-1001',
  taskName:'Desktop Commander Windows Tunnel',receiptPath:root+'\\recovery\\cutover.json',
  nodeExecutable:root+'\\runtime-new\\runtime\\node.exe',
  cliEntrypoint:root+'\\runtime-new\\dist\\index.js',
});
const xml=role=>buildRuntimeCutoverTaskXml(plan,role);
const disabled=s=>s.replace('<Enabled>true</Enabled>\r\n    <AllowHardTerminate>', '<Enabled>false</Enabled>\r\n    <AllowHardTerminate>');
test('maintenance custody binds exact transaction action, S4U principal, role, deadline and settings',()=>{
  for(const role of ['apply','rollback']) {
    assert.equal(verifyMaintenanceTaskXml(plan,role,xml(role)),true);
    assert.equal(verifyMaintenanceTaskXml(plan,role,disabled(xml(role))),false);
    const altered=[
      xml(role).replace('cutover.json','other.json'),
      xml(role).replace('S4U','Password'),
      xml(role).replace('LeastPrivilege','HighestAvailable'),
      xml(role).replace('IgnoreNew','Parallel'),
      xml(role).replace('<Exec>','<Exec><Command>foreign.exe</Command>'),
      xml(role).replace('<Actions Context="Author">','<Actions Context="Author"><Exec><Command>foreign.exe</Command></Exec>'),
      xml(role).replace('</Settings>','<RestartOnFailure><Interval>PT1M</Interval><Count>2</Count></RestartOnFailure></Settings>'),
    ];
    if(role==='rollback') altered.push(xml(role).replace(plan.rollbackAt,'2099-12-09T21:00:00'));
    for(const value of altered) assert.throws(
      ()=>verifyMaintenanceTaskXml(plan,role,value),/E_TUNNEL_MAINTENANCE_TASK_FOREIGN/);
    assert.throws(()=>verifyMaintenanceTaskXml(plan,role,xml(role==='apply'?'rollback':'apply')),
      /E_TUNNEL_MAINTENANCE_TASK_FOREIGN/);
  }
});
function fixture() {
  const entries=new Map([
    [CUTOVER_TASK_NAME,{xml:xml('apply'),enabled:true,instances:0}],
    [ROLLBACK_TASK_NAME,{xml:xml('rollback'),enabled:true,instances:0}],
  ]);
  const actions=[];
  const custody=createMaintenanceTaskCustody(plan,{
    observe:async name=>entries.get(name)??null,
    act:async (action,name)=>{
      actions.push([action,name]);
      const entry=entries.get(name);
      if(action==='disable') entries.set(name,{...entry,enabled:false,xml:disabled(entry.xml)});
      if(action==='stop') entries.set(name,{...entry,instances:0});
      if(action==='uninstall') entries.delete(name);
    },
  });
  return {entries,actions,custody};
}

test('start requires both exact owned tasks and an armed, enabled rollback',async()=>{
  const {entries,actions,custody}=fixture();
  entries.delete(ROLLBACK_TASK_NAME);
  await assert.rejects(custody.startApply(),/E_TUNNEL_MAINTENANCE_TASK_/);
  assert.deepEqual(actions,[]);
  entries.set(ROLLBACK_TASK_NAME,{xml:xml('rollback'),enabled:true,instances:0});
  await custody.startApply();
  assert.deepEqual(actions,[['start',CUTOVER_TASK_NAME]]);
});
test('cleanup refuses either foreign registration before disarming the only rollback',async()=>{
  for(const foreign of [CUTOVER_TASK_NAME,ROLLBACK_TASK_NAME]){
    const {entries,actions,custody}=fixture();
    const current=entries.get(foreign);
    entries.set(foreign,{...current,xml:current.xml.replace('cutover.json','foreign.json')});
    await assert.rejects(custody.disableRollback(),/E_TUNNEL_MAINTENANCE_TASK_FOREIGN/);
    await assert.rejects(custody.retireApply(),/E_TUNNEL_MAINTENANCE_TASK_FOREIGN/);
    assert.deepEqual(actions,[]);
  }
});

test('retirement disables, ends real instances, verifies zero, and removes only owned tasks',async()=>{
  const {entries,actions,custody}=fixture();
  entries.get(CUTOVER_TASK_NAME).instances=1;
  await custody.retireApply();
  assert.deepEqual(actions,[['disable',CUTOVER_TASK_NAME],['stop',CUTOVER_TASK_NAME],
    ['uninstall',CUTOVER_TASK_NAME]]);
  await custody.disableRollback();
  await custody.retireRollback();
  await custody.retireApply();
  await custody.retireRollback();
  assert.deepEqual(actions.slice(3),[['disable',ROLLBACK_TASK_NAME],['uninstall',ROLLBACK_TASK_NAME]]);
  assert.equal(entries.size,0);
});
test('uncertain observation or surviving instances prevents deletion and preserves evidence',async()=>{
  const entries=new Map([[CUTOVER_TASK_NAME,{xml:xml('apply'),enabled:true,instances:1}]]);
  const actions=[];
  const custody=createMaintenanceTaskCustody(plan,{
    observe:async name=>entries.get(name)??null,
    act:async (action,name)=>{
      actions.push(action);
      if(action==='disable') entries.set(name,{...entries.get(name),enabled:false,xml:disabled(xml('apply'))});
    },
  });
  await assert.rejects(custody.retireApply(),/E_TUNNEL_MAINTENANCE_TASK_/);
  assert.deepEqual(actions,['disable','stop']);
  assert.ok(entries.has(CUTOVER_TASK_NAME));
  const uncertain=createMaintenanceTaskCustody(plan,{
    observe:async()=>{throw Error('access denied')},
    act:async()=>assert.fail('must not mutate an uncertain task'),
  });
  await assert.rejects(uncertain.retireApply());
});

test('real Windows 10 Task Scheduler export of recovery task preserves exact custody',()=>{
  const native=xml('rollback')
    .replace('<RunLevel>LeastPrivilege</RunLevel>','')
    .replaceAll('<Enabled>true</Enabled>','')
    .replace('<AllowHardTerminate>true</AllowHardTerminate>','')
    .replace('</RegistrationInfo>','<URI>\\RDesktopCommander Tunnel Runtime Rollback</URI></RegistrationInfo>')
    .replace('</Settings>','<IdleSettings><StopOnIdleEnd>true</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings><UseUnifiedSchedulingEngine>true</UseUnifiedSchedulingEngine></Settings>');
  assert.equal(verifyMaintenanceTaskXml(plan,'rollback',native),true);
  for(const forged of [
    native.replace('<UseUnifiedSchedulingEngine>true','<UseUnifiedSchedulingEngine>invalid'),
    native.replace('<StopOnIdleEnd>true','<StopOnIdleEnd>false'),
    native.replace(plan.rollbackAt,'2099-12-09T21:00:00'),
    native.replace('<LogonType>S4U</LogonType>','<LogonType>Password</LogonType>'),
  ]) if(forged!==native) assert.throws(()=>verifyMaintenanceTaskXml(plan,'rollback',forged),
    /E_TUNNEL_MAINTENANCE_TASK_FOREIGN/);
});

// Native Task Scheduler exports omit default least-privilege, enabled and
// hard-termination fields and add its default idle-policy and task URI.
test('native canonical S4U XML export is accepted without relaxing nondefault policy',()=>{
  const canonical=xml('apply')
    .replace('<Task version="1.4"','<Task version="1.2"')
    .replace('<RunLevel>LeastPrivilege</RunLevel>','')
    .replace('<Enabled>true</Enabled>','')
    .replace('<AllowHardTerminate>true</AllowHardTerminate>','')
    .replace('</RegistrationInfo>','<URI>\\RDC-Custody-Fixture</URI></RegistrationInfo>')
    .replace('</Settings>','<IdleSettings><Duration>PT10M</Duration><WaitTimeout>PT1H</WaitTimeout><StopOnIdleEnd>true</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings></Settings>')
    .replace(/<Triggers>\s*<\/Triggers>/,'<Triggers />');
  assert.equal(verifyMaintenanceTaskXml(plan,'apply',canonical),true);
  assert.throws(()=>verifyMaintenanceTaskXml(plan,'apply',
    canonical.replace('<StopOnIdleEnd>true','<StopOnIdleEnd>false')),
    /E_TUNNEL_MAINTENANCE_TASK_FOREIGN/);
});
