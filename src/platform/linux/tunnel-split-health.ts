// Read-only health projection produced under the dedicated provider UID.
// Never expose raw admin HTTP bodies, metrics, credentials, or endpoints.
import { request } from 'node:http';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { lstat, open, rename, unlink } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { parseTunnelFunctionalHealth, type TunnelFunctionalDiagnostics } from '../tunnel-functional-diagnostics.js';

export const SPLIT_TUNNEL_UNIT = 'rdc-split-tunnel.service';
export const SPLIT_SOCKET_UNIT = 'rdc-mcp-relay.socket';
export const SPLIT_STATUS_DIRECTORY = '/run/rdc-split-health';
export const SPLIT_STATUS_FILE = SPLIT_STATUS_DIRECTORY + '/status.json';
const healthSocket = '/run/rdc-split-tunnel/health.sock';
const execute = promisify(execFile);

export interface SplitHealthSnapshot {
  kind: 'rdc_split_health_v3';
  observedAt: string;
  observedAtMs: number;
  invocation: string;
  localHealth: 'ready' | 'not_ready' | 'unverified';
  controlPlanePoll: boolean | null;
  // Exact timestamp of the last successful official control-plane poll, only
  // when recent and not in the future. Never substitute our observation time.
  controlPlanePollAtMs: number | null;
  mcpInitializeObserved: boolean | null;
  toolDiscovery: TunnelFunctionalDiagnostics['toolDiscovery'];
  controlPlaneProblem: TunnelFunctionalDiagnostics['controlPlaneProblem'];
}

export function parseInvocation(value: string): string {
  const lines = value.trimEnd().split('\n');
  const invocation = lines.find(line => /^InvocationID=[a-f0-9]{32}$/.test(line));
  if (lines.length !== 2 || !lines.includes('ActiveState=active') || !invocation ||
      invocation === 'InvocationID=' + '0'.repeat(32)) {
    throw new Error('Split tunnel invocation unverified.');
  }
  return invocation.slice('InvocationID='.length);
}

export async function readInvocation(): Promise<string> {
  const { stdout } = await execute('/usr/bin/systemctl', ['show', SPLIT_TUNNEL_UNIT,
    '--property=InvocationID', '--property=ActiveState', '--all', '--no-pager'], {
    timeout: 4000, maxBuffer: 4096, encoding: 'utf8',
  });
  return parseInvocation(stdout);
}

type PollEvidence = Pick<SplitHealthSnapshot, 'controlPlanePoll' | 'controlPlanePollAtMs'>;

export function successfulControlPlanePoll(body: string, now: number): PollEvidence {
  const unknownPoll: PollEvidence = { controlPlanePoll: null, controlPlanePollAtMs: null };
  const unsuccessfulPoll: PollEvidence = { controlPlanePoll: false, controlPlanePollAtMs: null };
  const metric = 'commands_poll_last_successful_timestamp_seconds';
  const sample = /^commands_poll_last_successful_timestamp_seconds(?:\{[^{}]*\})?[ \t]+([+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)[ \t\r]*$/;
  let found: number | null = null;
  if (!Number.isSafeInteger(now) || now <= 0) return unknownPoll;
  for (const line of body.split('\n')) {
    if (!line.startsWith(metric + ' ') && !line.startsWith(metric + '\t') &&
        !line.startsWith(metric + '{') && line !== metric) continue;
    // Exactly one official sample, no optional Prometheus scrape timestamp.
    // A duplicate or malformed sample must not supply successful evidence.
    if (found !== null) return unknownPoll;
    const value = sample.exec(line);
    if (!value) return unknownPoll;
    const seconds = Number(value[1]);
    const milliseconds = Math.floor(seconds * 1000);
    if (!Number.isFinite(seconds) || seconds < 0 ||
        !Number.isSafeInteger(milliseconds)) return unknownPoll;
    found = milliseconds;
  }
  if (found === null) return unknownPoll;
  if (found <= 0 || found > now || now - found > 300000) return unsuccessfulPoll;
  return { controlPlanePoll: true, controlPlanePollAtMs: found };
}

export function recentControlPlanePoll(body: string, now: number): boolean | null {
  return successfulControlPlanePoll(body, now).controlPlanePoll;
}

function probe(socketPath: string, endpoint: '/healthz' | '/readyz' | '/metrics' | '/health?details=true', limit: number):
Promise<{ status: number; body: string } | null> {
  return new Promise(resolve => {
    let finished = false;
    const done = (value: { status: number; body: string } | null) => {
      if (finished) return;
      finished = true;
      clearTimeout(deadline);
      resolve(value);
    };
    const req = request({ socketPath, path: endpoint, method: 'GET', agent: false }, res => {
      const chunks: Buffer[] = [];
      let length = 0;
      res.on('data', (chunk: Buffer) => {
        length += chunk.length;
        if (length > limit) { done(null); res.destroy(); return; }
        chunks.push(chunk);
      });
      res.once('error', () => done(null));
      res.once('aborted', () => done(null));
      res.once('end', () => done({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') }));
    });
    const deadline = setTimeout(() => { done(null); req.destroy(); }, 2500);
    req.once('error', () => done(null));
    req.end();
  });
}

// Use the pinned client's documented passive component schema, not admin UI
// endpoints or an additional MCP session. Return only the closed vocabulary.
function parseDetailedEvidence(body: string, now: Date): Pick<SplitHealthSnapshot,
  'mcpInitializeObserved' | 'toolDiscovery' | 'controlPlaneProblem'> {
  const unknown = { mcpInitializeObserved: null, toolDiscovery: 'unverified',
    controlPlaneProblem: 'unverified' } as const;
  try {
    const raw = JSON.parse(body);
    const timestamp = typeof raw?.snapshot_at === 'string' ? Date.parse(raw.snapshot_at) : NaN;
    if (raw?.schema_version !== 1 || !Number.isFinite(timestamp) ||
        Math.abs(timestamp - now.getTime()) > 5000) return unknown;
    const diagnostic = parseTunnelFunctionalHealth(raw);
    const mcp = raw.components?.mcp?.details;
    const sameChild = mcp?.channel === 'main' && mcp.transport === 'stdio' &&
      mcp.child_state === 'running' && mcp.evidence === 'same_child';
    const initialize = sameChild ? diagnostic.mcpInitializeObserved : null;
    return {
      mcpInitializeObserved: initialize,
      toolDiscovery: initialize === true ? diagnostic.toolDiscovery : 'unverified',
      controlPlaneProblem: diagnostic.controlPlaneProblem,
    };
  } catch { return unknown; }
}

export async function sampleSplitHealth(socketPath: string, invocation: string, now?: Date): Promise<SplitHealthSnapshot> {
  if (!/^[a-f0-9]{32}$/.test(invocation) || invocation === '0'.repeat(32)) throw new Error('Invalid invocation.');
  const [live, ready, metrics, detail] = await Promise.all([
    probe(socketPath, '/healthz', 65536), probe(socketPath, '/readyz', 65536), probe(socketPath, '/metrics', 1048576),
    probe(socketPath, '/health?details=true', 256 * 1024),
  ]);
  // Observe after metric collection so a poll during the request is not
  // classified as future evidence. Tests may inject a deterministic clock.
  const observedAt = now ?? new Date();
  const observedAtMs = observedAt.getTime();
  const localHealth = !live || !ready ? 'unverified' :
    live.status === 200 && ready.status === 200 ? 'ready' : 'not_ready';
  return {
    kind: 'rdc_split_health_v3', observedAt: observedAt.toISOString(), observedAtMs, invocation, localHealth,
    ...successfulControlPlanePoll(metrics?.status === 200 ? metrics.body : '', observedAtMs),
    ...parseDetailedEvidence(detail?.status === 200 ? detail.body : '', observedAt),
  };
}

async function main() {
  if (process.argv.length !== 2 || process.getuid?.() === 0) throw new Error('Unexpected health observer identity.');
  const dir = await lstat(SPLIT_STATUS_DIRECTORY);
  if (!dir.isDirectory() || dir.isSymbolicLink() || dir.uid !== process.getuid?.() || (dir.mode & 0o777) !== 0o755) {
    throw new Error('Invalid health observer directory.');
  }
  const invocation = await readInvocation();
  const snapshot = await sampleSplitHealth(healthSocket, invocation);
  if (await readInvocation() !== invocation) throw new Error('Changed invocation.');
  const temp = SPLIT_STATUS_DIRECTORY + '/.status-' + randomUUID();
  const file = await open(temp, 'wx', 0o600);
  try {
    await file.writeFile(JSON.stringify(snapshot) + '\n', 'utf8');
    await file.chmod(0o644);
    await file.sync();
    await file.close();
    await rename(temp, SPLIT_STATUS_FILE);
  } finally {
    await file.close().catch(() => {});
    await unlink(temp).catch(() => {});
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main().catch(() => { process.exitCode = 1; });
}
