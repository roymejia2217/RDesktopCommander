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

test('installers and native viewport reference the governed brand assets', async () => {
  const windows = await readFile(new URL('../packaging/windows/RDesktopCommander.iss', root), 'utf8');
  const linux = await readFile(new URL('../packaging/linux/nfpm.yaml', root), 'utf8');
  const desktop = await readFile(new URL('../packaging/linux/jdc-tunnel-operator.desktop', root), 'utf8');
  const native = await readFile(new URL('../native/tunnel-operator-ui/src/main.rs', root), 'utf8');
  assert.ok(windows.includes('SetupIconFile={#SourcePath}..\\..\\branding\\exports\\windows\\rdc-app-icon.ico'));
  assert.ok(windows.includes('UninstallDisplayIcon={app}\\rdc-app-icon.ico'));
  assert.ok(windows.includes('Source: "{#SourcePath}..\\..\\branding\\exports\\windows\\rdc-app-icon.ico"; DestDir: "{app}"'));
  const shortcuts = windows.split(/\r?\n/).filter(line => line.startsWith('Name: "{') && line.includes('Filename:'));
  assert.equal(shortcuts.length, 3);
  for (const shortcut of shortcuts) {
    assert.ok(shortcut.includes('IconFilename: "{app}\\rdc-app-icon.ico"'));
  }
  assert.match(linux, /src: \.\/branding\/exports\/svg\/rdc-app-icon\.svg\s+dst: \/usr\/share\/icons\/hicolor\/scalable\/apps\/jdc-tunnel-operator\.svg/);
  assert.match(desktop, /^Icon=jdc-tunnel-operator\r?$/m);
  assert.ok(native.includes('../../../branding/exports/png/rdc-app-icon-64.png'));
  assert.ok(native.includes('.with_icon(application_icon())'));
});
