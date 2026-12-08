import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import { glob, globSync, hasMagic } from 'glob';

const lock = JSON.parse(readFileSync(
  new URL('../package-lock.json', import.meta.url), 'utf8',
));
const versions = Object.entries(lock.packages)
  .filter(([key]) => /(?:^|\/)node_modules\/minimatch$/.test(key))
  .map(([key, info]) => ({ path: key, version: info.version }));

test('GHSA-g3hv-75wg-m249: no vulnerable minimatch 7.x-10.x remains', () => {
  const affected = versions.filter(({ version }) => {
    const match = /^(\d+)\.(\d+)\.(\d+)$/.exec(version);
    assert.ok(match, 'minimatch lockfile must use fixed semver');
    const major = Number(match[1]);
    return major >= 7 && (major < 11 ||
      (major === 11 && Number(match[2]) === 0 && Number(match[3]) < 1));
  });
  assert.deepEqual(affected, [], 'Dev toolchain must not pin vulnerable minimatch');
});
test('GHSA-3924-r96c-gp9w: vulnerable minimatch cache versions are absent', () => {
  const affected = versions.filter(({ version }) => /^11\.0\.[6-9]$/.test(version));
  assert.deepEqual(affected, [], 'minimatch 11.0.6 through 11.0.9 must not be locked');
});
test('GHSA-c6wh-w8c3-cv3g: current glob toolchain uses patched absolute ignore handling', () => {
  const current = Object.entries(lock.packages)
    .filter(([key, info]) => /(?:^|\/)node_modules\/glob$/.test(key) && /^14\./.test(info.version));
  assert.ok(current.length > 0);
  assert.ok(current.every(([, info]) => {
    const [, minor, patch] = info.version.split('.').map(Number);
    return minor > 0 || patch >= 6;
  }));
});
test('ExcelJS keeps streaming-compatible Archiver5 and patches transitive glob7', () => {
  // Preserve the proven ExcelJS CJS stream protocol; upgrade the vulnerable
  // glob dependencies of both exact Archiver5 utility generations instead.
  const readPkg = key => lock.packages[`node_modules/${key}`]?.version;
  assert.equal(lock.packages['node_modules/exceljs/node_modules/archiver']?.version, '5.3.2');
  assert.equal(lock.packages['node_modules/exceljs/node_modules/archiver-utils']?.version, '2.1.0');
  assert.equal(lock.packages['node_modules/exceljs/node_modules/zip-stream/node_modules/archiver-utils']?.version, '3.0.4');
  assert.equal(readPkg('unzipper'), '0.12.5');
  assert.equal(readPkg('readdir-glob'), '1.1.3');
  assert.equal(readPkg('glob'), '14.0.6');
  assert.ok(versions.some(({ version }) => version === '11.0.10'));
  assert.equal(lock.packages['node_modules/readdir-glob/node_modules/minimatch']?.version,
    '5.1.9', 'Legacy readdir-glob requires its own compatible minimatch5');
  const legacyGlob = Object.entries(lock.packages)
    .filter(([key, info]) => /(?:^|\/)node_modules\/glob$/.test(key)
      && /^7\./.test(info.version));
  assert.deepEqual(legacyGlob, [], 'Do not retain vulnerable glob7');
});
test('GHSA-3g3m-2fjr-6pw4: no vulnerable glob 9.x-14.0.1 remains', () => {
  const entries = Object.entries(lock.packages)
    .filter(([key]) => /(?:^|\/)node_modules\/glob$/.test(key))
    .map(([key, info]) => ({ path: key, version: info.version }));
  const affected = entries.filter(({ version }) => {
    const [major, minor, patch] = version.split('.').map(Number);
    return major >= 9 && (major < 14 ||
      (major === 14 && (minor === 0 && patch < 2)));
  });
  assert.deepEqual(affected, [], 'Dev glob must use patched >=14.0.2');
  assert.ok(entries.some(({ version }) => /^14\./.test(version)));
  assert.ok(entries.every(({ version }) => !/^7\./.test(version)),
    'Known vulnerable glob7 must not return via the ExcelJS archive chain');
});
test('scoped glob upgrade preserves sync and async Markdown file discovery', async () => {
  assert.equal(hasMagic('test/test*.js'), true);
  const normalize = value => value.replaceAll('\\', '/');
  const sync = globSync('test/test*.js').map(normalize).sort();
  const asyncMatches = (await glob('test/test*.js')).map(normalize).sort();
  assert.deepEqual(sync, asyncMatches, 'Both public glob APIs must return same paths');
  assert.ok(sync.includes('test/test-glob-toolchain-advisories.js'));
});

test('upgraded ExcelJS archive stack discovers real files under a brace-containing root', async () => {
  const fromExcel = createRequire(createRequire(import.meta.url).resolve('exceljs'));
  const archiver = fromExcel('archiver');
  const unzipper = fromExcel('unzipper');
  const root = await mkdtemp(join(tmpdir(), 'rdc-glob-{compat}-'));
  const output = new PassThrough();
  try {
    await mkdir(join(root, 'nested'));
    await writeFile(join(root, 'nested', 'inventory.txt'), 'verified-native-archive');
    await writeFile(join(root, 'root.txt'), 'root-payload');
    const archive = archiver('zip', { zlib: { level: 1 } });
    archive.on('error', error => output.destroy(error));
    archive.pipe(output);
    const captured = (async () => {
      const chunks = [];
      for await (const chunk of output) chunks.push(chunk);
      return Buffer.concat(chunks);
    })();
    archive.directory(root, false);
    await archive.finalize();
    const parsed = await unzipper.Open.buffer(await captured);
    const files = parsed.files.filter(item => item.type === 'File');
    assert.deepEqual(files.map(file => file.path).sort(), ['nested/inventory.txt', 'root.txt']);
    const nested = files.find(file => file.path === 'nested/inventory.txt');
    assert.equal((await nested.buffer()).toString('utf8'), 'verified-native-archive');
  } finally {
    output.destroy();
    await rm(root, { recursive: true, force: true });
  }
});
