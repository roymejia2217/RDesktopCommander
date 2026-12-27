import assert from 'node:assert/strict';
import { test } from 'node:test';
import YAML from 'yaml';
import { firstRunProfilePaths, renderFirstRunProfile, validFirstRunTunnelId } from '../dist/platform/linux/tunnel-first-run-profile.js';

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
