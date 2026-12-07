import assert from 'node:assert/strict';
import { test } from 'node:test';
import { link, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { createHash } from 'node:crypto';
import { createInteractionPayloadManifest, verifyInteractionPayload, INTERACTION_PAYLOAD_FILES } from '../scripts/interaction-payload.mjs';

const sourceCommit = 'a'.repeat(40);
const paths = [
  'RDesktopCommander.InteractionLauncher.exe',
  'interaction-host/RDesktopCommander.InteractionHost.exe',
  'interaction-host/dist/interaction-host.bundle.mjs',
  'interaction-operator/RDesktopCommander.InteractionOperator.exe',
  'interaction-worker/RDesktopCommander.InteractionWorker.exe',
  'interaction-commission/RDesktopCommander.InteractionCommission.exe',
  'interaction-operator/RDesktopCommander.IssuedInteractionOperator.exe',
];
async function fixture(run) {
  const root = await mkdtemp(join(tmpdir(), 'rdc-interaction-payload-'));
  try {
    for (const name of paths) {
      const file = join(root, name);
      await mkdir(dirname(file), { recursive: true });
      const bytes = Buffer.alloc(512);
      if (name.endsWith('.exe')) {
        bytes.write('MZ'); bytes.writeUInt32LE(128, 60); bytes.write('PE\0\0', 128);
        bytes.writeUInt16LE(0x8664, 132); bytes.writeUInt16LE(0x20b, 152);
        bytes.writeUInt16LE(240, 148); // complete PE32+ optional header
        bytes.writeUInt16LE(name.endsWith('IssuedInteractionOperator.exe') ? 2 : 3, 220);
      } else bytes.write('export {};');
      await writeFile(file, bytes);
    }
    await run({root, sourceCommit});
  } finally { await rm(root, {recursive:true, force:true}); }
}

test('the complete native interaction payload has a fixed nonrelease byte inventory', async () => {
  await fixture(async options => {
    assert.deepEqual(INTERACTION_PAYLOAD_FILES, paths);
    const created = await createInteractionPayloadManifest(options);
    assert.equal(created.releaseEligible, false);
    assert.deepEqual(created.files.map(f => f.path), paths);
    assert.deepEqual(await verifyInteractionPayload(options), created);
    await assert.rejects(createInteractionPayloadManifest(options));
    await assert.rejects(verifyInteractionPayload({...options, sourceCommit:'b'.repeat(40)}));
  });
});

test('payload rejects proof fixtures, extra credentials, missing modules and non-x64 executables', async () => {
  await fixture(async options => {
    const proof = join(options.root, 'jdc-interaction-scm-proof.exe');
    await writeFile(proof, 'proof');
    await assert.rejects(createInteractionPayloadManifest(options));
    await rm(proof);
    const secret = join(options.root, 'interaction-host', 'server.key');
    await writeFile(secret, 'fixture');
    await assert.rejects(createInteractionPayloadManifest(options));
    await rm(secret);
    const worker = join(options.root, paths[4]);
    const bytes = await readFile(worker); await rm(worker);
    await assert.rejects(createInteractionPayloadManifest(options));
    bytes.writeUInt16LE(0x14c, 132); await writeFile(worker,bytes);
    await assert.rejects(createInteractionPayloadManifest(options));
  });
});

test('protected operator command and issued client must use distinct PE subsystems', async () => {
  await fixture(async options => {
    const issued = join(options.root, paths.at(-1));
    const bytes = await readFile(issued);
    bytes.writeUInt16LE(3, 220);
    await writeFile(issued, bytes);
    await assert.rejects(createInteractionPayloadManifest(options), /subsystem/i);
  });
  await fixture(async options => {
    const console = join(options.root, paths[3]);
    const bytes = await readFile(console);
    bytes.writeUInt16LE(2, 220);
    await writeFile(console, bytes);
    await assert.rejects(createInteractionPayloadManifest(options), /subsystem/i);
  });
});

test('payload rejects changed bytes or unauthorized additional files after manifest creation', async () => {
  await fixture(async options => {
    await createInteractionPayloadManifest(options);
    const path = join(options.root, paths[2]);
    const bytes = await readFile(path); bytes[0] = 0x41; await writeFile(path,bytes);
    await assert.rejects(verifyInteractionPayload(options));
  });
  await fixture(async options => {
    await createInteractionPayloadManifest(options);
    await writeFile(join(options.root, 'interaction-policy.json'), '{}');
    await assert.rejects(verifyInteractionPayload(options));
    await rm(join(options.root,'interaction-policy.json'));
    await writeFile(join(options.root, 'interaction-services.receipt'), 'fixture');
    await assert.rejects(verifyInteractionPayload(options));
  });
});

test('installed overlay verifies independently pinned manifest and both runtime copies', async () => {
  await fixture(async options => {
    await createInteractionPayloadManifest(options);
    const manifest = await readFile(join(options.root, 'interaction-payload-manifest.json'));
    const expectedManifestSha256 = createHash('sha256').update(manifest).digest('hex');
    const bytes = await readFile(join(options.root, paths[0]));
    for (const path of ['runtime/node.exe', 'interaction-host/runtime/node.exe']) {
      await mkdir(dirname(join(options.root,path)),{recursive:true});
      await writeFile(join(options.root,path),bytes);
    }
    await writeFile(join(options.root,'ordinary-application-file.txt'),'fixture');
    const installed = {...options,installed:true,expectedManifestSha256};
    assert.equal((await verifyInteractionPayload(installed)).files.length,7);
    await assert.rejects(verifyInteractionPayload({...installed,expectedManifestSha256:undefined}));
    await assert.rejects(verifyInteractionPayload({...installed,expectedManifestSha256:'0'.repeat(64)}));
    const changed = Buffer.from(bytes); changed[200] = 1;
    await writeFile(join(options.root,'interaction-host/runtime/node.exe'),changed);
    await assert.rejects(verifyInteractionPayload(installed), /Host Node differs/);
    await writeFile(join(options.root,'interaction-host/runtime/node.exe'),bytes);
    await mkdir(join(options.root,'interaction-host/pki'));
    await assert.rejects(verifyInteractionPayload(installed));
  });
});

test('payload rejects hardlinked executable even when all its bytes are unchanged', async () => {
  await fixture(async options => {
    const file = join(options.root, paths[0]);
    const alias = join(options.root, 'alias.exe');
    await link(file, alias);
    await assert.rejects(createInteractionPayloadManifest(options));
    await rm(alias);
    await createInteractionPayloadManifest(options);
    const external = options.root + '-alias.exe';
    try {
      await link(file, external);
      await assert.rejects(verifyInteractionPayload(options), /file custody denied/);
    } finally { await rm(external, {force:true}); }
  });
});
