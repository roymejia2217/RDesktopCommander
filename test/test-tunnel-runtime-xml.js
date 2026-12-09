import test from 'node:test';
import assert from 'node:assert/strict';
import { buildWindowsTunnelTaskXml } from '../dist/platform/windows/tunnel-task.js';
import { parseWindowsTunnelTaskRegistration } from '../dist/platform/windows/tunnel-status.js';
import { buildRuntimeTunnelXmlPair } from '../dist/platform/windows/tunnel-runtime-xml.js';

const old = Object.freeze({
  executable:'C:\\RDC\\official\\tunnel-client.exe',
  profileDir:'C:\\RDC\\profile-current',
  profileName:'desktop-commander-poc',
});
const next = Object.freeze({...old,profileDir:'C:\\RDC\\profile-new'});
const sourceXml=buildWindowsTunnelTaskXml({
  author:'COMPUTER\\user',...old,recoveryIntervalMinutes:5,
});

test('Windows Task Scheduler plan swaps exactly one original profile path and retains identity, triggers and restart policy', () => {
  const pair=buildRuntimeTunnelXmlPair(sourceXml,old,next,'COMPUTER\\user');
  assert.equal(pair.originalXml,sourceXml);
  assert.ok(pair.nextXml.includes('C:\\RDC\\profile-new'));
  assert.ok(pair.nextXml.includes('<Interval>PT5M</Interval>'));
  assert.equal((pair.nextXml.match(/<LogonType>S4U<\/LogonType>/g)||[]).length,1);
  assert.equal((pair.nextXml.match(/<RunLevel>LeastPrivilege<\/RunLevel>/g)||[]).length,1);
  assert.equal((pair.nextXml.match(/<RestartOnFailure>/g)||[]).length,1);
  assert.deepEqual(parseWindowsTunnelTaskRegistration(pair.nextXml),next);
  assert.equal(pair.nextXml.replace('C:\\RDC\\profile-new','C:\\RDC\\profile-current'),sourceXml);
  assert.match(pair.originalSha256,/^[a-f0-9]{64}$/);
});

test('Windows Task Scheduler preservation rejects altered owner, multiple substitutions, foreign task or elevated credentials', () => {
  for(const xml of [
    sourceXml.replace('<LogonType>S4U</LogonType>','<LogonType>Password</LogonType>'),
    sourceXml.replace('<RunLevel>LeastPrivilege</RunLevel>','<RunLevel>HighestAvailable</RunLevel>'),
    sourceXml.replace('<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>','<MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>'),
    sourceXml.replace('<Description>','<Description>C:\\RDC\\profile-current '),
    sourceXml.replace('<Exec>','<Exec><Command>powershell.exe</Command>'),
    sourceXml.replace('<UserId>COMPUTER\\user</UserId>','<UserId>COMPUTER\\other</UserId>'),
  ]) assert.throws(()=>buildRuntimeTunnelXmlPair(xml,old,next,'COMPUTER\\user'),/E_TUNNEL_TASK_XML_/);
  assert.throws(()=>buildRuntimeTunnelXmlPair(sourceXml,{...old,profileDir:'C:\\other'},next,'COMPUTER\\user'),
    /E_TUNNEL_TASK_XML_/);
});

test('real Task Scheduler export can omit default least-privileged RunLevel and use the OS principal SID', () => {
  const ownerSid='S-1-5-21-1000-1000-1000-1001';
  const liveXml=buildWindowsTunnelTaskXml({
    author:ownerSid,...old,recoveryIntervalMinutes:5,
  }).replace('      <RunLevel>LeastPrivilege</RunLevel>\r\n','');
  assert.ok(!liveXml.includes('<RunLevel>'));
  const pair=buildRuntimeTunnelXmlPair(liveXml,old,next,ownerSid);
  assert.deepEqual(parseWindowsTunnelTaskRegistration(pair.nextXml),next);
  assert.equal(pair.nextXml.replace('C:\\RDC\\profile-new','C:\\RDC\\profile-current'),liveXml);
  assert.throws(()=>buildRuntimeTunnelXmlPair(liveXml,old,next,'S-1-5-21-2'),
    /E_TUNNEL_TASK_XML_/);
});
