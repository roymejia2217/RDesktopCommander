// Real, disposable GitHub-hosted Ubuntu user-manager acceptance for the
// independently restored portable candidate. Uses a deterministic synthetic
// tunnel client: does NOT authenticate to the production control plane.
import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { on, once } from 'node:events';
import { watch } from 'node:fs';
import { createServer } from 'node:net';
import { chmod, lstat, mkdir, mkdtemp, readFile, rm, rmdir, stat, writeFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { setTimeout as delay } from 'node:timers/promises';
import { dirname, isAbsolute, join } from 'node:path';
import { pathToFileURL } from 'node:url';

if (process.platform !== 'linux' || process.getuid?.() === 0) {
  throw new Error('Real user-manager acceptance requires an unprivileged Linux host.');
}
const candidate = process.argv[2];
if (!candidate || !isAbsolute(candidate)) throw new Error('Expected an absolute restored candidate path.');
const { LINUX_TUNNEL_UNIT, buildLinuxTunnelUnit } = await import(
  pathToFileURL(join(candidate, 'dist/platform/linux/tunnel-lifecycle.js')).href
);
const manifest = JSON.parse(await readFile(join(candidate, 'candidate-manifest.json'), 'utf8'));
const runtime = join(candidate, manifest.runtimeExecutable);
assert.equal((await stat(runtime)).isFile(), true);
assert.doesNotMatch(runtime, /[\r\n ]/, 'Packaged Node runtime path must support an absolute shebang');
const entrypoint = join(candidate, manifest.entrypoint);
assert.equal((await stat(entrypoint)).isFile(), true);
const executeCli = (args, expectedStatus = 0) => {
  const result = spawnSync(runtime, [entrypoint, 'tunnel', ...args], {
    encoding: 'utf8', timeout: 20000, maxBuffer: 65536,
    env: { ...process.env, NODE_OPTIONS: '' },
  });
  assert.equal(result.error, undefined, 'Packaged Node CLI failed to launch');
  assert.equal(result.status, expectedStatus,
    'Unexpected packaged CLI exit status for action ' + args[0]);
  if (expectedStatus !== 0) return { error: result.stderr, stdout: result.stdout };
  return JSON.parse(result.stdout);
};

const userHome = homedir();
const unitFile = join(userHome, '.config/systemd/user', LINUX_TUNNEL_UNIT);
const dropInDir = unitFile + '.d';
const dropInFile = join(dropInDir, '99-jdc-ci-adversarial.conf');
let dropInCreated = false;
await assert.rejects(lstat(unitFile), { code: 'ENOENT' },
  'Never operate on an existing, potentially user-owned tunnel unit');

const workspace = await mkdtemp(join(userHome, '.jdc-ci-user-unit-'));
const profile = join(workspace, 'profile.yaml');
const bin = join(workspace, 'synthetic-tunnel-client');
const doctorSocket = join(workspace, 'doctor.sock');
const operation = 'r-desktop-commander-operation.service';
const runUnit = (args) => execFileSync('systemctl', ['--user', ...args], {
  encoding: 'utf8', timeout: 10000, maxBuffer: 65536,
}).trim();
const fake = [
  '#!' + runtime,
  "import { join } from 'node:path';",
  "import { existsSync } from 'node:fs';",
  "import { createConnection } from 'node:net';",
  'const args = process.argv.slice(2);',
  "if (args[0] === 'doctor') {",
  "  const gate = join(args[args.indexOf('--profile-dir') + 1], 'doctor.sock');",
  "  if (!existsSync(gate)) process.exit(0);",
  "  const socket = createConnection(gate);",
  "  socket.once('data', data => process.exit(data.toString() === '1' ? 0 : 2));",
  "  socket.once('end', () => process.exit(2));",
  "} else if (args[0] === 'profiles' && args[1] === 'list') {",
  "  const i = args.indexOf('--profile-dir');",
  "  if (i < 0 || !args[i + 1]) process.exit(2);",
  "  process.stdout.write(JSON.stringify([{ name: 'ci', path: join(args[i + 1], 'profile.yaml') }]));",
  '  process.exit(0);',
  '}',
  "else if (args[0] === 'health') {",
  "  process.stdout.write(JSON.stringify({result:'ok',healthz:{ok:true},readyz:{ok:true},control_plane_poll:{ok:true}}));",
  '  process.exit(0);',
  '}',
  "else if (args[0] === 'run') { setInterval(() => {}, 1000); }",
  'else process.exit(2);',
  '',
].join('\n');

const pid = () => {
  const output = runUnit(['show', LINUX_TUNNEL_UNIT, '--property=MainPID', '--no-pager']);
  const match = /^MainPID=(\d+)$/m.exec(output);
  assert.ok(match, 'Missing systemd MainPID observation');
  const n = Number(match[1]);
  assert.ok(Number.isSafeInteger(n) && n > 0, 'The user manager did not launch a real process');
  process.kill(n, 0);
  return n;
};

let installed = false;

// The real manager must keep the operation exclusive after its caller dies.
// The doctor gate is confined to the disposable synthetic client's directory.
async function installAcrossCallerDeath(options) {
  const server = createServer();
  server.maxConnections = 1;
  const listening = once(server, 'listening');
  server.listen(doctorSocket);
  await listening;
  const caller = spawn(runtime, [entrypoint, 'tunnel', ...options], {
    stdio: 'ignore', env: { ...process.env, NODE_OPTIONS: '' },
  });
  const exited = once(caller, 'exit');
  let gate;
  let watcher;
  try {
    [gate] = await Promise.race([
      once(server, 'connection', { signal: AbortSignal.timeout(8000) }),
      exited.then(() => assert.fail('Install exited before reaching the doctor gate')),
    ]);
    const property = key => runUnit(['show', operation, '--property=' + key, '--value']);
    const invocation = property('InvocationID');
    const worker = Number(property('MainPID'));
    assert.match(invocation, /^[a-f0-9]{32}$/);
    assert.ok(Number.isSafeInteger(worker) && worker > 0 && worker !== caller.pid);
    const fragment = property('FragmentPath');
    assert.equal(fragment, join('/run/user', String(process.getuid()), 'systemd/transient', operation));
    watcher = watch(dirname(fragment));
    const changes = on(watcher, 'change', { signal: AbortSignal.timeout(20000) });
    try {
      assert.ok(caller.kill('SIGKILL'));
      assert.deepEqual(await exited, [null, 'SIGKILL']);
      assert.match(executeCli(['start'], 1).error, /E_TUNNEL_OUTCOME_UNVERIFIED/);
      assert.equal(property('InvocationID'), invocation, 'Competing action displaced the owner');
      assert.equal(Number(property('MainPID')), worker);
      await assert.rejects(lstat(unitFile), { code: 'ENOENT' });
    } finally {
      // --collect unlinks the transient fragment when the manager releases
      // the operation. Observe that event instead of sampling its status.
      gate.end('1');
      for await (const [event, name] of changes) {
        if (event === 'rename' && name === operation) break;
      }
      installed = (await lstat(unitFile)).isFile();
      assert.equal(installed, true);
      await assert.rejects(lstat(fragment), { code: 'ENOENT' });
      assert.throws(() => process.kill(worker, 0), { code: 'ESRCH' });
    }
    const state = runUnit(['show', LINUX_TUNNEL_UNIT, '--property=Job',
      '--property=ActiveState', '--property=UnitFileState', '--all', '--no-pager']);
    assert.deepEqual(state.split('\n').sort(), ['ActiveState=inactive', 'Job=', 'UnitFileState=disabled']);
  } finally {
    watcher?.close();
    gate?.destroy();
    await new Promise(resolve => server.close(resolve));
    if (caller.exitCode === null && caller.signalCode === null) caller.kill('SIGKILL');
  }
}

try {
  runUnit(['show-environment']);
  await writeFile(bin, fake, { mode: 0o700, flag: 'wx' });
  await chmod(bin, 0o700);
  await writeFile(profile, 'health:\n  url_file: "' + join(workspace, 'health.url') + '"\n',
    { mode: 0o600, flag: 'wx' });

  const options = ['install', '--tunnel-client-bin', bin,
    '--profile-dir', workspace, '--profile', 'ci'];
  assert.deepEqual(executeCli(['doctor', ...options.slice(1)]),
    { action: 'doctor', unit: LINUX_TUNNEL_UNIT });
  await assert.rejects(lstat(unitFile), { code: 'ENOENT' },
    'Pre-install doctor must not create the unit');
  await installAcrossCallerDeath(options);
  assert.deepEqual(executeCli(['uninstall']), { action: 'uninstall', unit: LINUX_TUNNEL_UNIT });
  installed = false;
  await assert.rejects(lstat(unitFile), { code: 'ENOENT' });
  try {
    assert.deepEqual(executeCli(['install-start', ...options.slice(1)]),
      { action: 'install-start', unit: LINUX_TUNNEL_UNIT });
  } finally {
    // Activation may be unverified after successful exclusive registration.
    // Preserve cleanup ownership even when the first-run CLI reports failure.
    installed = await readFile(unitFile, 'utf8').then(content => {
      assert.equal(content, buildLinuxTunnelUnit(bin, workspace, 'ci'),
        'Never remove an unexpected unit after uncertain installation');
      return true;
    }, error => {
      if (error.code === 'ENOENT') return false;
      throw error;
    });
  }
  assert.equal((await lstat(unitFile)).mode & 0o077, 0, 'Unit permissions must be private');
  execFileSync('systemd-analyze', ['--user', 'verify', unitFile],
    { encoding: 'utf8', timeout: 10000, maxBuffer: 65536 });

  const first = pid();
  // Test against the actual manager-loaded unit, not a path-only inspection.
  // A harmless injected environment directive proves that drop-ins are
  // loaded even while the managed .service file remains untouched.
  await mkdir(dropInDir, { mode: 0o700 });
  dropInCreated = true;
  await writeFile(dropInFile, '[Service]\nEnvironment=JDC_UNTRUSTED_OVERRIDE=1\n',
    { flag: 'wx', mode: 0o600 });
  runUnit(['daemon-reload']);
  assert.match(executeCli(['status'], 1).error, /effective systemd unit/i);
  assert.match(executeCli(['restart'], 1).error, /effective systemd unit/i);
  assert.equal(pid(), first, 'Rejected drop-in must not restart the service');
  await rm(dropInFile);
  await rmdir(dropInDir);
  dropInCreated = false;
  runUnit(['daemon-reload']);
  assert.equal(executeCli(['status']).status?.active, true);
  assert.equal(executeCli(['status']).status?.enabled, true);
  // The synthetic health response verifies CLI parsing only. It is NOT a
  // network probe or evidence of authentication to an external service.
  assert.deepEqual(executeCli(['restart']), { action: 'restart', unit: LINUX_TUNNEL_UNIT });
  const second = pid();
  assert.notEqual(second, first, 'A real systemd restart must create a fresh process');

  // Exercise native systemd Restart=on-failure with a synthetic CI process.
  // No JDC CLI start/restart is invoked during automatic recovery.
  const restartCount = () => {
    const output = runUnit(['show', LINUX_TUNNEL_UNIT, '--property=NRestarts', '--no-pager']);
    const match = /^NRestarts=(\d+)$/.exec(output);
    assert.ok(match, 'Missing systemd restart counter');
    return Number(match[1]);
  };
  const beforeRecovery = restartCount();
  runUnit(['kill', '--kill-whom=main', '--signal=SIGKILL', LINUX_TUNNEL_UNIT]);
  let recoveredPid = 0;
  const deadline = Date.now() + 40000;
  while (Date.now() < deadline) {
    const output = runUnit(['show', LINUX_TUNNEL_UNIT, '--property=MainPID', '--no-pager']);
    const match = /^MainPID=(\d+)$/.exec(output);
    if (match && Number(match[1]) > 0 && Number(match[1]) !== second &&
        restartCount() > beforeRecovery) {
      recoveredPid = Number(match[1]);
      break;
    }
    await delay(500);
  }
  assert.ok(recoveredPid > 0, 'systemd did not autonomously recover the failed CI tunnel');
  assert.equal(pid(), recoveredPid, 'Recovered synthetic process must remain active');
  assert.equal(executeCli(['status']).status?.healthy, true,
    'Packaged CLI must observe recovery through the user manager');

  assert.deepEqual(executeCli(['stop']), { action: 'stop', unit: LINUX_TUNNEL_UNIT });
  assert.equal(JSON.parse(executeCli(['status'], 1).stdout).status?.active, false);
  assert.match(executeCli(['restart'], 1).error, /enabled, active/);
  runUnit(['try-restart', LINUX_TUNNEL_UNIT]);
  assert.equal(JSON.parse(executeCli(['status'], 1).stdout).status?.active, false,
    'Native try-restart must not revive a stopped service');
  // Recovery must remain operable even when the owned JDC unit's execution
  // contract is corrupted. Never start that altered service.
  const cleanUnitBytes = await readFile(unitFile, 'utf8');
  await writeFile(unitFile, cleanUnitBytes + 'ExecStartPre=/usr/bin/true\n',
    { mode: 0o600 });
  assert.match(executeCli(['status'], 1).error, /differs from the managed template/);
  assert.deepEqual(executeCli(['stop']), { action: 'stop', unit: LINUX_TUNNEL_UNIT });
  console.log('Real Linux systemd user-service lifecycle: PASS (synthetic client; no remote authentication)');
} finally {
  try {
    if (dropInCreated) {
      await rm(dropInDir, { recursive: true, force: true });
      runUnit(['daemon-reload']);
    }
  } finally {
    try {
      if (installed) assert.deepEqual(executeCli(['uninstall']),
        { action: 'uninstall', unit: LINUX_TUNNEL_UNIT });
    } finally {
      await rm(workspace, { recursive: true, force: true });
    }
  }
}
