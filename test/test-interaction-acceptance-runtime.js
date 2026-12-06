import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { resolveInteractionAcceptanceRuntime } from './security/support/interaction-acceptance-runtime.mjs';

const source = 'a'.repeat(40);
const target = process.platform + '-' + process.arch;
const runtimeExecutable = process.platform === 'win32' ? 'runtime/node.exe' : 'runtime/node';
const modules = ['dist/server.js', 'dist/security/owned-browser-session.js', 'dist/handlers/scoped-computer.js', 'dist/security/scoped-computer-host.js'];

async function fixture(run) {
  const root = await mkdtemp(join(tmpdir(), 'rdc-packaged-interaction-'));
  try {
    const executable = join(root, runtimeExecutable);
    await mkdir(dirname(executable), { recursive: true });
    await writeFile(executable, 'fixture runtime');
    const files = [];
    for (const path of modules) {
      const bytes = Buffer.from('fixture ' + path);
      await mkdir(dirname(join(root, path)), { recursive: true });
      await writeFile(join(root, path), bytes);
      files.push({ path, byteLength: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex') });
    }
    const manifest = { schemaVersion: 1, kind: 'unpublished-portable-node-candidate', releaseEligible: false,
      sourceCommit: source, target, nodeVersion: process.version, runtimeExecutable, entrypoint: 'dist/index.js', files };
    const save = () => writeFile(join(root, 'candidate-manifest.json'), JSON.stringify(manifest));
    await save();
    await run({ root, executable, manifest, save, options: { candidateRoot: root, expectedSource: source, executable } });
  } finally { await rm(root, { recursive: true, force: true }); }
}

test('portable enrollment acceptance never imports protected host-only staging', async () => {
  const portable = await readFile(new URL('./security/t011-interaction-enrollment.test.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(portable, /(?:^|\n)\s*import\s+['"]\.\/t011-staged-enrollment\.test\.mjs['"]/u);
  const host = await readFile(new URL('../.github/workflows/windows-interaction-payload.yml', import.meta.url), 'utf8');
  assert.match(host, /node --test test\/security\/t011-staged-enrollment\.test\.mjs/);
});

test('interaction acceptance selects only exact verified candidate modules', async () => {
  await fixture(async ({ root, options }) => {
    const runtime = await resolveInteractionAcceptanceRuntime(options);
    for (const path of modules) assert.ok(runtime.module(path).href.endsWith('/' + path));
    assert.equal(runtime.root.toLowerCase(), root.toLowerCase());
    assert.throws(() => runtime.module('../outside.js'));
    assert.throws(() => runtime.module('dist/interaction-host.bundle.mjs'), /not a portable candidate module/);
  });
});

test('interaction acceptance rejects wrong source, ambient Node, wrong target and changed bytes', async () => {
  await fixture(async ({ root, options, manifest, save }) => {
    await assert.rejects(resolveInteractionAcceptanceRuntime({ ...options, expectedSource: 'b'.repeat(40) }));
    await assert.rejects(resolveInteractionAcceptanceRuntime({ ...options, executable: process.execPath }));
    manifest.target = 'wrong-target'; await save();
    await assert.rejects(resolveInteractionAcceptanceRuntime(options));
    manifest.target = target; await save();
    await writeFile(join(root, modules[1]), 'changed');
    await assert.rejects(resolveInteractionAcceptanceRuntime(options));
  });
});

test('ordinary source tests retain source module selection without accepting arbitrary modules', async () => {
  const runtime = await resolveInteractionAcceptanceRuntime({ candidateRoot: undefined });
  assert.ok(runtime.module('dist/server.js').href.endsWith('/dist/server.js'));
  assert.ok(runtime.module('dist/interaction-host.bundle.mjs').href.endsWith('/dist/interaction-host.bundle.mjs'));
  assert.throws(() => runtime.module('dist/index.js'));
});
