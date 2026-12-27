import { execFile } from 'node:child_process';
import { userInfo } from 'node:os';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { observeInstalledSplitTunnel } from './tunnel-split-overview.js';
import { SPLIT_TUNNEL_UNIT } from './tunnel-split-health.js';
import { LINUX_TUNNEL_UNIT, parseLinuxTunnelOptions, runLinuxTunnelCommand } from './tunnel-lifecycle.js';

const execute = promisify(execFile);
const operation = 'r-desktop-commander-operation.service';
const mutations = new Set(['install', 'install-start', 'start', 'restart', 'stop', 'uninstall']);
const worker = fileURLToPath(new URL('./tunnel-operation-worker.js', import.meta.url));
const outcomes = new Map<number, string>([
  [80, 'E_TUNNEL_EFFECTIVE_UNIT_UNVERIFIED'],
  [81, 'E_TUNNEL_RESTART_NOT_ACTIVE'],
  [82, 'E_TUNNEL_UNIT_TEMPLATE_MISMATCH'],
  [83, 'E_TUNNEL_JOB_UNVERIFIED'],
  [84, 'E_TUNNEL_OUTCOME_UNVERIFIED'],
  [85, 'E_TUNNEL_CLIENT_NONZERO'],
  [86, 'E_TUNNEL_USER_MANAGER_NONZERO'],
  [87, 'EACCES'],
  [88, 'ENOENT'],
  [89, 'EPERM'],
]);

function validateRequest(args: readonly string[]): void {
  if (!mutations.has(args[0])) throw new Error('Invalid tunnel operation.');
  if (args[0] === 'install' || args[0] === 'install-start') parseLinuxTunnelOptions(args.slice(1));
  else if (args.length !== 1) throw new Error('Unexpected tunnel operation arguments.');
}

// A fixed service (not a scope) keeps the same per-user operation occupied
// after the caller exits. ExitType=cgroup also covers surviving child processes.
// The manager rejects name collisions. Never fall back to uncoordinated execution.
export function buildOperation(args: readonly string[]): string[] {
  validateRequest(args);
  return [
    '--user', '--wait', '--collect', '--quiet', '--no-ask-password',
    '--unit=' + operation, '--service-type=exec', '--expand-environment=no',
    '--property=ExitType=cgroup', '--property=KillMode=control-group',
    '--property=RuntimeMaxSec=60s', '--property=TimeoutStopSec=5s',
    '--property=Restart=no', '--property=NoNewPrivileges=yes', '--property=UMask=0077',
    '--property=StandardOutput=null', '--property=StandardError=null',
    '--property=UnsetEnvironment=NODE_OPTIONS NODE_PATH LD_PRELOAD LD_LIBRARY_PATH',
    '--', process.execPath, worker, ...args,
  ];
}

function operatorEnvironment() {
  const { uid, homedir } = userInfo();
  if (process.platform !== 'linux' || uid <= 0 || process.getuid?.() !== uid ||
      process.env.HOME !== homedir) throw new Error('Expected the current unprivileged Linux user.');
  const runtime = '/run/user/' + uid;
  return {
    HOME: homedir, PATH: '/usr/bin:/bin', XDG_RUNTIME_DIR: runtime,
    DBUS_SESSION_BUS_ADDRESS: 'unix:path=' + runtime + '/bus',
  };
}

export function decodeOperationFailure(code: unknown) {
  const known = typeof code === 'number' ? outcomes.get(code) : undefined;
  return Object.assign(new Error('Linux tunnel operation did not confirm completion.'),
    { code: known ?? 'E_TUNNEL_OUTCOME_UNVERIFIED' });
}

export function verifyOperationOwner(metadata: string, pid: number, invocation?: string) {
  const lines = metadata.replace(/\n$/, '').split('\n');
  if (!invocation || !/^[0-9a-f]{32}$/.test(invocation) || lines.length !== 2 ||
      !lines.includes('MainPID=' + pid) || !lines.includes('InvocationID=' + invocation)) {
    throw new Error('Unverified tunnel operation owner.');
  }
}

export async function executeOperationWorker(args: readonly string[]): Promise<number> {
  try {
    validateRequest(args);
    const env = operatorEnvironment();
    const { stdout } = await execute('/usr/bin/systemctl', [
      '--user', 'show', operation, '--property=MainPID', '--property=InvocationID', '--no-pager',
    ], { env, timeout: 5000, maxBuffer: 4096, encoding: 'utf8' });
    verifyOperationOwner(stdout, process.pid, process.env.INVOCATION_ID);
    Object.assign(process.env, env);
    await runLinuxTunnelCommand(args, { home: env.HOME });
    return 0;
  } catch (error) {
    if (error instanceof Error && 'code' in error) {
      for (const [status, code] of outcomes) if (code === error.code) return status;
    }
    return 84;
  }
}

export async function runLinuxTunnelCli(args: readonly string[]): ReturnType<typeof runLinuxTunnelCommand> {
  if (args[0] === 'overview' && args.length === 1) {
    const overview = await observeInstalledSplitTunnel();
    if (overview) return {action:'overview',unit:SPLIT_TUNNEL_UNIT,overview};
  }
  if (!mutations.has(args[0])) return runLinuxTunnelCommand(args);
  const command = buildOperation(args);
  const env = operatorEnvironment();
  try {
    await execute('/usr/bin/systemd-run', command, { env, timeout: 70000, maxBuffer: 65536 });
  } catch (error) {
    throw decodeOperationFailure(error instanceof Error && 'code' in error ? error.code : undefined);
  }
  return { action: args[0], unit: LINUX_TUNNEL_UNIT };
}
