import path from 'node:path';
import { lstat, mkdir, open } from 'node:fs/promises';
import { assertTrustedHomeAncestors } from './tunnel-lifecycle.js';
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

// Only publishes non-secret profile data into a new, private directory.
// The caller must separately authorize credential publication and activation.
// Existing configuration is never adopted, overwritten, or recursively removed.
// Same-UID malicious code is outside this filesystem ownership guarantee.
export async function publishFirstRunProfile(home: string, tunnelId: string) {
  const content = renderFirstRunProfile(home, tunnelId);
  const paths = firstRunProfilePaths(home);
  const uid = process.getuid?.();
  if (uid === undefined || uid === 0 || process.platform !== 'linux') {
    throw new Error('First-run profile requires an unprivileged Linux identity.');
  }
  await assertTrustedHomeAncestors(home);
  const assertOwned = async (directory: string, requirePrivate = false) => {
    const metadata = await lstat(directory);
    if (!metadata.isDirectory() || metadata.isSymbolicLink() || metadata.uid !== uid ||
        (metadata.mode & (requirePrivate ? 0o077 : 0o022)) !== 0) {
      throw new Error('First-run directory ownership or permissions are unsafe.');
    }
  };
  await assertOwned(home);
  for (const parent of [path.dirname(path.dirname(paths.root)), path.dirname(paths.root)]) {
    await mkdir(parent, { mode: 0o700 }).catch((error: NodeJS.ErrnoException) => {
      if (error.code !== 'EEXIST') throw error;
    });
    await assertOwned(parent);
  }
  // An interrupted configuration is deliberately preserved for explicit recovery.
  // Do not assume an existing directory is ours, even if it is empty.
  await mkdir(paths.root, { mode: 0o700 });
  await assertOwned(paths.root, true);
  await mkdir(paths.directory, { mode: 0o700 });
  await assertOwned(paths.directory, true);
  const file = await open(paths.profile, 'wx', 0o600);
  try {
    await file.writeFile(content, 'utf8');
    await file.sync();
  } finally {
    await file.close();
  }
  for (const directory of [paths.directory, paths.root, path.dirname(paths.root)]) {
    const handle = await open(directory, 'r');
    try {
      await handle.sync();
    } finally {
      await handle.close();
    }
  }
  return paths;
}
