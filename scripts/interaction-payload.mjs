/** Fixed unpublished native interaction installer overlay. No provisioning,
 * credentials, proof fixtures, or service registration belong in this payload. */
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { lstat, readFile, readdir, writeFile } from 'node:fs/promises';
import { isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const manifestName = 'interaction-payload-manifest.json';
const sha = /^[a-f0-9]{40}$/;
const digest = /^[a-f0-9]{64}$/;
export const INTERACTION_PAYLOAD_FILES = Object.freeze([
  'RDesktopCommander.InteractionLauncher.exe',
  'interaction-host/RDesktopCommander.InteractionHost.exe',
  'interaction-host/dist/interaction-host.bundle.mjs',
  'interaction-operator/RDesktopCommander.InteractionOperator.exe',
  'interaction-worker/RDesktopCommander.InteractionWorker.exe',
  'interaction-commission/RDesktopCommander.InteractionCommission.exe',
  'interaction-operator/RDesktopCommander.IssuedInteractionOperator.exe',
]);
const directories = Object.freeze(['interaction-host', 'interaction-host/dist', 'interaction-operator', 'interaction-worker', 'interaction-commission']);
const hash = bytes => createHash('sha256').update(bytes).digest('hex');

async function rootPath(root, sourceCommit) {
  assert.ok(typeof root === 'string' && isAbsolute(root) && !root.split(/[\\/]/).includes('..'));
  assert.match(sourceCommit, sha);
  root = resolve(root);
  const info = await lstat(root);
  assert.ok(info.isDirectory() && !info.isSymbolicLink(), 'Invalid interaction payload root');
  return root;
}
async function regular(root, path, maximum) {
  const parts = path.split('/');
  let current = root;
  for (const [index, part] of parts.entries()) {
    assert.ok(part && part !== '.' && part !== '..');
    current = join(current, part);
    const info = await lstat(current);
    assert.ok(!info.isSymbolicLink(), 'Interaction payload link denied');
    if (index < parts.length - 1) assert.ok(info.isDirectory());
    else {
      assert.ok(info.isFile() && info.nlink === 1 && info.size > 0 && info.size <= maximum,
        'Interaction payload file custody denied');
      const bytes = await readFile(current);
      assert.equal(bytes.length, info.size);
      return bytes;
    }
  }
  assert.fail('Empty interaction payload path');
}
function pe64(bytes, subsystem) {
  assert.ok(bytes.length >= 64 && bytes.readUInt16LE(0) === 0x5a4d, 'Expected Windows PE');
  const offset = bytes.readUInt32LE(60);
  assert.ok(offset >= 64 && offset <= bytes.length - 26 && bytes.readUInt32LE(offset) === 0x4550 &&
    bytes.readUInt16LE(offset + 4) === 0x8664 && bytes.readUInt16LE(offset + 24) === 0x20b,
    'Expected AMD64 PE32+ executable');
  if (subsystem !== undefined) {
    const optionalHeaderBytes = bytes.readUInt16LE(offset + 20);
    assert.ok(optionalHeaderBytes >= 70 && offset + 24 + optionalHeaderBytes <= bytes.length,
      'Invalid PE subsystem header');
    assert.equal(bytes.readUInt16LE(offset + 24 + 68), subsystem, 'Unexpected operator PE subsystem');
  }
}
async function record(root, path) {
  const bytes = await regular(root, path, 180 * 1024 * 1024);
  if (path.endsWith('.exe')) {
    const subsystem = path === 'interaction-operator/RDesktopCommander.IssuedInteractionOperator.exe' ? 2 :
      path === 'interaction-operator/RDesktopCommander.InteractionOperator.exe' ? 3 : undefined;
    pe64(bytes, subsystem);
  }
  return {path, byteLength:bytes.length, sha256:hash(bytes)};
}
async function inventory(root, {installed = false, hasManifest = false} = {}) {
  const seen = [];
  const expected = [...INTERACTION_PAYLOAD_FILES, ...directories, ...(hasManifest ? [manifestName] : [])];
  if (installed) expected.push('interaction-host/runtime', 'interaction-host/runtime/node.exe');
  const walk = async (directory, prefix) => {
    for (const entry of await readdir(directory, {withFileTypes:true})) {
      const path = prefix ? prefix + '/' + entry.name : entry.name;
      if (installed && !prefix && !expected.includes(path)) {
        assert.ok(path !== 'interaction-policy.json' && path !== 'interaction-services.receipt' && !/^jdc-interaction-scm-proof/i.test(path),
          'Uncommissioned installer must not contain policy or proof executable');
        continue;
      }
      assert.ok(expected.includes(path) && !entry.isSymbolicLink(), 'Unexpected interaction payload entry: ' + path);
      seen.push(path);
      if (entry.isDirectory()) await walk(join(directory, entry.name), path);
      else assert.ok(entry.isFile(), 'Unexpected interaction payload type');
    }
  };
  await walk(root, '');
  assert.deepEqual(seen.sort(), expected.sort(), 'Interaction payload inventory mismatch');
}
export async function createInteractionPayloadManifest({root, sourceCommit}) {
  root = await rootPath(root, sourceCommit);
  await inventory(root);
  const files = [];
  for (const path of INTERACTION_PAYLOAD_FILES) files.push(await record(root, path));
  const manifest = {schemaVersion:1, kind:'rdc-native-interaction-payload-v1', target:'win32-x64',
    releaseEligible:false, sourceCommit, files};
  await writeFile(join(root, manifestName), JSON.stringify(manifest, null, 2) + '\n', {flag:'wx'});
  return manifest;
}
export async function verifyInteractionPayload({root, sourceCommit, installed = false, expectedManifestSha256}) {
  root = await rootPath(root, sourceCommit);
  const bytes = await regular(root, manifestName, 64 * 1024);
  if (installed || expectedManifestSha256 !== undefined) {
    assert.match(expectedManifestSha256 ?? '', digest, 'Independent payload manifest digest required');
    assert.equal(hash(bytes), expectedManifestSha256);
  }
  const manifest = JSON.parse(bytes);
  assert.deepEqual(Object.keys(manifest).sort(), ['schemaVersion','kind','target','releaseEligible','sourceCommit','files'].sort());
  assert.equal(manifest.schemaVersion, 1);
  assert.equal(manifest.kind, 'rdc-native-interaction-payload-v1');
  assert.equal(manifest.target, 'win32-x64');
  assert.equal(manifest.releaseEligible, false);
  assert.equal(manifest.sourceCommit, sourceCommit);
  assert.deepEqual(manifest.files.map(file => file.path), INTERACTION_PAYLOAD_FILES);
  await inventory(root, {installed, hasManifest:true});
  const records = [];
  for (const path of INTERACTION_PAYLOAD_FILES) records.push(await record(root, path));
  assert.deepEqual(records, manifest.files, 'Interaction payload byte inventory mismatch');
  if (installed) {
    const node = await regular(root, 'runtime/node.exe', 180 * 1024 * 1024);
    const hostNode = await regular(root, 'interaction-host/runtime/node.exe', 180 * 1024 * 1024);
    pe64(node); pe64(hostNode);
    assert.equal(hash(hostNode), hash(node), 'Host Node differs from verified portable runtime');
  }
  return manifest;
}
async function main() {
  const [action, root, sourceCommit, expectedManifestSha256, ...extra] = process.argv.slice(2);
  assert.equal(extra.length, 0);
  assert.ok(['create','verify','verify-installed'].includes(action));
  const manifest = action === 'create' ? await createInteractionPayloadManifest({root,sourceCommit}) :
    await verifyInteractionPayload({root,sourceCommit,expectedManifestSha256,installed:action === 'verify-installed'});
  console.log(JSON.stringify({result:'PASS',kind:manifest.kind,sourceCommit:manifest.sourceCommit,files:manifest.files.length,releaseEligible:false}));
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(error => {console.error('Native interaction payload gate FAIL: ' + String(error.message).slice(0,200));process.exitCode=1;});
}
