import assert from 'node:assert/strict';
import { test } from 'node:test';
import YAML from 'yaml';
import { mkdtemp, mkdir, readFile, lstat, symlink, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { firstRunProfilePaths, renderFirstRunProfile, validFirstRunTunnelId, publishFirstRunProfile } from '../dist/platform/linux/tunnel-first-run-profile.js';

const id = 'tunnel_00000000000000000000000000000000';

test('first-run profile fixes the provider, local health and packaged runtime', () => {
  const home = '/home/fixture user';
  const paths = firstRunProfilePaths(home);
  const profile = YAML.parse(renderFirstRunProfile(home, id));
  assert.deepEqual(profile.control_plane, {
    base_url: 'https://api.openai.com', tunnel_id: id, api_key: 'file:' + paths.key,
  });
  assert.deepEqual(profile.health, { listen_addr: '127.0.0.1:0', url_file: paths.healthUrl });
  assert.deepEqual(profile.mcp.commands, [{
    channel: 'main', command: '/opt/r-desktop-commander/runtime/node /opt/r-desktop-commander/dist/index.js --no-onboarding',
  }]);
  assert.equal(profile.admin_ui.open_browser, false);
  assert.ok(!('key' in profile));
});

test('first-run profile rejects invalid or ambiguous paths and IDs', () => {
  for (const home of ['/', 'relative', '/home/../etc', '/home/x\n', '/home/%i', '/home/$X']) {
    assert.throws(() => firstRunProfilePaths(home));
  }
  for (const value of ['', 'tunnel_', 'tunnel_bad\nvalue', 'tunnel_x;echo', 'tunnel_' + 'x'.repeat(122)]) {
    assert.equal(validFirstRunTunnelId(value), false);
    assert.throws(() => renderFirstRunProfile('/home/fixture', value));
  }
});

const canPublish = process.platform === 'linux' && process.getuid?.() > 0;
test('publishes a private new non-secret profile and never overwrites it', { skip: !canPublish }, async (t) => {
  const home = await mkdtemp(path.join(tmpdir(), 'rdc-profile-'));
  t.after(() => rm(home, { recursive: true, force: true }));
  const paths = await publishFirstRunProfile(home, id);
  assert.equal(await readFile(paths.profile, 'utf8'), renderFirstRunProfile(home, id));
  for (const directory of [paths.root, paths.directory]) {
    assert.equal((await lstat(directory)).mode & 0o777, 0o700);
  }
  assert.equal((await lstat(paths.profile)).mode & 0o777, 0o600);
  await assert.rejects(lstat(paths.key), { code: 'ENOENT' });
  await assert.rejects(publishFirstRunProfile(home, 'tunnel_another'), { code: 'EEXIST' });
  assert.equal(await readFile(paths.profile, 'utf8'), renderFirstRunProfile(home, id));
});

test('rejects symlink and writable configuration ancestors without writing through them', { skip: !canPublish }, async (t) => {
  const home = await mkdtemp(path.join(tmpdir(), 'rdc-profile-'));
  t.after(() => rm(home, { recursive: true, force: true }));
  const external = path.join(home, 'external');
  await mkdir(external, { mode: 0o700 });
  const config = path.join(home, '.config');
  await symlink(external, config);
  await assert.rejects(publishFirstRunProfile(home, id));
  await assert.rejects(lstat(path.join(external, 'r-desktop-commander')), { code: 'ENOENT' });
  await rm(config);
  await mkdir(config, { mode: 0o777 });
  const { chmod } = await import('node:fs/promises');
  await chmod(config, 0o777);
  await assert.rejects(publishFirstRunProfile(home, id));
  await assert.rejects(lstat(path.join(config, 'r-desktop-commander')), { code: 'ENOENT' });
});
