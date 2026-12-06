import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, rm, mkdir, copyFile, writeFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { makeFixturePki } from './support/t011-pinned-mcp-https.mjs';
import { resolveInteractionAcceptanceRuntime } from './support/interaction-acceptance-runtime.mjs';

const runtime = await resolveInteractionAcceptanceRuntime();
async function fixture(run) {
  const dir = await mkdtemp(join(tmpdir(), 'rdc-staged-enroll-'));
  try {
    await run(await makeFixturePki(dir), dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test('fixed staged enrollment validates genuine PKI without starting an endpoint', async () => {
  await fixture(async (pki, dir) => {
    const root = join(dir, 'protected-host');
    await mkdir(join(root, 'dist'), { recursive: true });
    const stage = join(root, 'pki.pending');
    await mkdir(stage);
    const bundle = join(root, 'dist', 'interaction-host.bundle.mjs');
    await copyFile(runtime.module('dist/interaction-host.bundle.mjs'), bundle);
    const inputs = {
      'ca.pem': pki.ca, 'server.pem': pki.server.cert,
      'server.key': pki.server.key, 'host.pem': pki.host.cert,
      'port.txt': '44321',
    };
    for (const [name, value] of Object.entries(inputs)) await writeFile(join(stage, name), value);
    const validate = (...args) => spawnSync(process.execPath, [bundle, ...args], {
      encoding: 'utf8', timeout: 10000, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
    });
    const good = validate('--validate-enrollment');
    assert.equal(good.error, undefined);
    assert.equal(good.status, 0, good.stderr);
    assert.equal(good.stdout, '');
    assert.equal(good.stderr, '');
    for (const [name, bad] of [
      ['server.key', pki.host.key], ['host.pem', pki.server.cert],
      ['port.txt', '04432'], ['port.txt', '65536'], ['ca.pem', pki.host.cert],
    ]) {
      await writeFile(join(stage, name), bad);
      const rejected = validate('--validate-enrollment');
      assert.equal(rejected.error, undefined);
      assert.equal(rejected.status, 1);
      assert.equal(rejected.stdout, '');
      assert.match(rejected.stderr, /^E_INTERACTION_HOST_STARTUP_OR_SHUTDOWN\r?\n$/);
      await writeFile(join(stage, name), inputs[name]);
    }
    assert.equal(validate('--validate-enrollment', 'other').status, 1);
  });
});


test('installed TLS preflight verifies exact active PKI without listener or inherited host channel', async () => {
  await fixture(async (pki, dir) => {
    const root = join(dir, 'installed-preflight');
    await mkdir(join(root, 'dist'), { recursive: true });
    await mkdir(join(root, 'pki'));
    const bundle = join(root, 'dist', 'interaction-host.bundle.mjs');
    await copyFile(runtime.module('dist/interaction-host.bundle.mjs'), bundle);
    const inputs = { 'ca.pem': pki.ca, 'server.pem': pki.server.cert,
      'server.key': pki.server.key, 'host.pem': pki.host.cert, 'port.txt': '44321' };
    for (const [name, value] of Object.entries(inputs)) await writeFile(join(root, 'pki', name), value);
    const verify = (...args) => spawnSync(process.execPath, [bundle, ...args], {
      encoding: 'utf8', timeout: 10000, windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'], env: { SystemRoot: process.env.SystemRoot ?? '' },
    });
    const good = verify('--verify-installed');
    assert.equal(good.error, undefined);
    assert.equal(good.status, 0, good.stderr);
    assert.equal(good.stdout, '');
    assert.equal(good.stderr, '');
    for (const [name, bad] of [
      ['server.key', pki.host.key], ['host.pem', pki.server.cert],
      ['ca.pem', pki.host.cert], ['port.txt', '04432'], ['port.txt', '65536'],
    ]) {
      await writeFile(join(root, 'pki', name), bad);
      const rejected = verify('--verify-installed');
      assert.equal(rejected.error, undefined);
      assert.equal(rejected.status, 1, name);
      assert.equal(rejected.stdout, '');
      assert.match(rejected.stderr, /^E_INTERACTION_HOST_STARTUP_OR_SHUTDOWN\r?\n$/);
      await writeFile(join(root, 'pki', name), inputs[name]);
    }
    assert.equal(verify('--verify-installed', 'extra').status, 1);
    assert.equal(verify('--validate-enrollment').status, 1);
  });
});

test('real clean-installed host and identities import and retire independently issued TLS credentials', {
  skip: process.platform !== 'win32' || process.env.RDC_NATIVE_ENROLLMENT_ACCEPTANCE !== '1',
}, async () => {
  await fixture(async (_pki, dir) => {
    await writeFile(join(dir, 'port.txt'), '44321');
    const result = spawnSync('cargo', [
      '+1.91.1', 'test', '--locked', '--manifest-path', 'native/authority-service/Cargo.toml',
      '--lib', 'windows_interaction_service_registration::identity::tests::real_clean_install_to_independent_crypto_enrollment_and_retirement',
      '--', '--ignored', '--exact', '--nocapture',
    ], {
      cwd: runtime.root,
      env: { ...process.env, RDC_TEST_ENROLLMENT_FIXTURE: dir,
        RDC_TEST_ENROLLMENT_NODE: process.execPath,
        RDC_TEST_ENROLLMENT_BUNDLE: fileURLToPath(runtime.module('dist/interaction-host.bundle.mjs')) },
      encoding: 'utf8', timeout: 180000, windowsHide: true,
    });
    assert.equal(result.error, undefined);
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.match(result.stdout, /^WINDOWS_INTERACTION_CLEAN_INSTALL_CRYPTO_RETIREMENT_PASS_NONRELEASE\r?$/m);
  });
});

test('native registrar publishes only genuine independently issued enrollment', {
  skip: process.platform !== 'win32' || process.env.RDC_NATIVE_ENROLLMENT_ACCEPTANCE !== '1',
}, async () => {
  await fixture(async (_pki, dir) => {
    await writeFile(join(dir, 'port.txt'), '44321');
    const result = spawnSync('cargo', [
      '+1.91.1', 'test', '--locked', '--manifest-path', 'native/authority-service/Cargo.toml',
      '--lib', 'windows_interaction_service_registration::enrollment::tests::real_enrollment_import_validates_before_atomic_publish',
      '--', '--ignored', '--exact', '--nocapture',
    ], {
      cwd: runtime.root,
      env: { ...process.env, RDC_TEST_ENROLLMENT_FIXTURE: dir,
        RDC_TEST_ENROLLMENT_NODE: process.execPath,
        RDC_TEST_ENROLLMENT_BUNDLE: fileURLToPath(runtime.module('dist/interaction-host.bundle.mjs')) },
      encoding: 'utf8', timeout: 180000, windowsHide: true,
    });
    assert.equal(result.error, undefined);
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.match(result.stdout, /^WINDOWS_INTERACTION_ENROLLMENT_CRYPTO_IMPORT_PASS_NONRELEASE\r?$/m);
  });
});

