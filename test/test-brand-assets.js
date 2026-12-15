import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile, readdir } from 'node:fs/promises';
import { test } from 'node:test';

const root = new URL('../branding/', import.meta.url);
const manifest = JSON.parse(await readFile(new URL('manifest.json', root), 'utf8'));
const iconSizes = [16, 24, 32, 48, 64, 128, 256, 512];
const marks = ['rdc-app-icon', 'rdc-mark-dark', 'rdc-mark-light', 'rdc-mark-mono'];
const expected = [
  ...iconSizes.map(size => 'exports/png/rdc-app-icon-' + size + '.png'),
  ...marks.map(mark => 'exports/svg/' + mark + '.svg'),
  ...marks.map(mark => 'source/' + mark + '.vectorcraft'),
  'exports/windows/rdc-app-icon.ico',
].sort();

test('brand manifest inventories the exact native sources and exports', async () => {
  const version = (await readFile(new URL('VERSION', root), 'utf8')).trim();
  assert.match(version, /^\d+\.\d+\.\d+$/);
  assert.equal(manifest.brandVersion, version);
  assert.equal(manifest.hashAlgorithm, 'SHA-256');
  assert.deepEqual(manifest.assets.map(asset => asset.path).sort(), expected);
  for (const asset of manifest.assets) {
    assert.ok(Number.isSafeInteger(asset.bytes) && asset.bytes > 0, asset.path);
    assert.match(asset.sha256, /^[a-f0-9]{64}$/, asset.path);
    assert.match(asset.gitBlob, /^[a-f0-9]{40}$/, asset.path);
  }
  const actual = [];
  for (const directory of ['source', 'exports/svg', 'exports/png', 'exports/windows']) {
    for (const entry of await readdir(new URL(directory + '/', root), { withFileTypes: true })) {
      assert.ok(entry.isFile(), 'Unexpected non-file: ' + directory + '/' + entry.name);
      actual.push(directory + '/' + entry.name);
    }
  }
  assert.deepEqual(actual.sort(), expected);
});

for (const path of expected) {
  test('brand custody: ' + path, async () => {
    const asset = manifest.assets.find(entry => entry.path === path);
    assert.ok(asset, 'Missing manifest entry: ' + path);
    const bytes = await readFile(new URL(path, root));
    assert.equal(bytes.length, asset.bytes, path);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), asset.sha256, path);
    assert.equal(
      createHash('sha1').update('blob ' + bytes.length + '\0').update(bytes).digest('hex'),
      asset.gitBlob,
      path,
    );
  });
}
