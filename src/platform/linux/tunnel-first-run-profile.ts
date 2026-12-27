import path from 'node:path';
import YAML from 'yaml';

// Fixed package layout and dedicated first-run profile. This module only
// constructs data; it cannot write a credential, invoke a client or grant access.
const installationRoot = '/opt/r-desktop-commander';
export const FIRST_RUN_PROFILE = 'rdc-local';

export function validFirstRunTunnelId(id: string): boolean {
  return /^tunnel_[A-Za-z0-9_-]{1,121}$/.test(id);
}

export function firstRunProfilePaths(home: string) {
  // The command in the generated profile is fixed. The other paths are
  // serialized as YAML strings, but must also be safe for the lifecycle reader.
  if (!path.posix.isAbsolute(home) || /[%$"\\\u0000-\u001f\u007f]/.test(home) ||
      path.posix.normalize(home) !== home || home === '/') {
    throw new Error('Invalid first-run home directory.');
  }
  const root = path.posix.join(home, '.config', 'r-desktop-commander', 'tunnel');
  return {
    root,
    key: path.posix.join(root, 'runtime.key'),
    directory: path.posix.join(root, 'profiles'),
    profile: path.posix.join(root, 'profiles', FIRST_RUN_PROFILE + '.yaml'),
    healthUrl: path.posix.join(root, 'health.url'),
  };
}

export function renderFirstRunProfile(home: string, tunnelId: string): string {
  if (!validFirstRunTunnelId(tunnelId)) throw new Error('Invalid tunnel identifier.');
  const paths = firstRunProfilePaths(home);
  return YAML.stringify({
    config_version: 1,
    control_plane: {
      base_url: 'https://api.openai.com',
      tunnel_id: tunnelId,
      api_key: 'file:' + paths.key,
    },
    // An ephemeral loopback listener avoids collisions with existing tunnels.
    health: { listen_addr: '127.0.0.1:0', url_file: paths.healthUrl },
    admin_ui: { open_browser: false },
    log: { level: 'info', format: 'json' },
    mcp: {
      commands: [{
        channel: 'main',
        command: installationRoot + '/runtime/node ' + installationRoot + '/dist/index.js --no-onboarding',
      }],
    },
  });
}
