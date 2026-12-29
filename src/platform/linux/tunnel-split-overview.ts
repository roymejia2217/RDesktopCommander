import { execFile } from 'node:child_process';
import { constants } from 'node:fs';
import { lstat, open, realpath } from 'node:fs/promises';
import { promisify } from 'node:util';
import path from 'node:path';
import { assessLocalTunnelOperability } from '../tunnel-local-operability.js';
import type { LinuxTunnelOperatorOverviewV1 } from './tunnel-operator-overview.js';
import { SPLIT_TUNNEL_UNIT, SPLIT_SOCKET_UNIT, SPLIT_STATUS_DIRECTORY, SPLIT_STATUS_FILE, type SplitHealthSnapshot } from './tunnel-split-health.js';

const execute = promisify(execFile);
const helper = '/opt/r-desktop-commander/rdc-linux-enrollment';
const units = '/usr/lib/systemd/system/';
interface UnitFacts { active: string; enabled: string; invocation: string; }

export function parseSplitUnitFacts(value: string, unit: string): UnitFacts | null {
  const entries = value.trimEnd().split('\n');
  const fields = new Map<string,string>();
  for (const entry of entries) {
    const separator = entry.indexOf('=');
    if (separator < 1 || fields.has(entry.slice(0,separator))) return null;
    fields.set(entry.slice(0,separator), entry.slice(separator+1));
  }
  if (fields.size !== 6 || fields.get('LoadState') !== 'loaded' ||
      fields.get('FragmentPath') !== units + unit || fields.get('DropInPaths') !== '' ||
      !['active','inactive','failed','activating','deactivating','reloading'].includes(fields.get('ActiveState') ?? '') ||
      !['enabled','disabled','static'].includes(fields.get('UnitFileState') ?? '')) return null;
  const invocation = fields.get('InvocationID') ?? '';
  if (invocation !== '' && !/^[a-f0-9]{32}$/.test(invocation)) return null;
  if (fields.get('ActiveState') === 'active' && (!invocation || invocation === '0'.repeat(32))) return null;
  return { active: fields.get('ActiveState')!, enabled: fields.get('UnitFileState')!, invocation };
}

export function parseSplitSnapshot(value: unknown, invocation: string, now: Date): SplitHealthSnapshot | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const row = value as Record<string,unknown>;
  if (Object.keys(row).length !== 10 || row.kind !== 'rdc_split_health_v3' || row.invocation !== invocation ||
      (typeof row.localHealth !== 'string' || !['ready','not_ready','unverified'].includes(row.localHealth)) ||
      (row.controlPlanePoll !== null && typeof row.controlPlanePoll !== 'boolean') ||
      ![true,false,null].includes(row.mcpInitializeObserved as boolean | null) ||
      !['observed_complete','observed_incomplete','unverified'].includes(row.toolDiscovery as string) ||
      !['none','credential_rejected','permission_denied','rate_limited','server_error','other_http_error','unverified']
        .includes(row.controlPlaneProblem as string) ||
      (row.toolDiscovery !== 'unverified' && row.mcpInitializeObserved !== true) ||
      typeof row.observedAt !== 'string') return null;
  const timestamp = Date.parse(row.observedAt);
  if (!Number.isSafeInteger(timestamp) || timestamp <= 0 || row.observedAtMs !== timestamp ||
      new Date(timestamp).toISOString() !== row.observedAt ||
      timestamp > now.getTime() + 1000 || now.getTime() - timestamp > 15000) return null;
  const pollAtMs = row.controlPlanePollAtMs;
  if (row.controlPlanePoll === true) {
    if (typeof pollAtMs !== 'number' || !Number.isSafeInteger(pollAtMs) ||
        pollAtMs <= 0 || pollAtMs > timestamp || timestamp - pollAtMs > 300000) return null;
  } else if (pollAtMs !== null) return null;
  return row as unknown as SplitHealthSnapshot;
}

export function projectSplitOverview(tunnel: UnitFacts | null, socket: UnitFacts | null,
  sample: SplitHealthSnapshot | null, now = new Date()): LinuxTunnelOperatorOverviewV1 {
  const basic: LinuxTunnelOperatorOverviewV1 = {
    kind:'tunnel_operator_linux_overview_v1', platform:'linux', capabilities:'read_only',
    observedAt:now.toISOString(), serviceRegistration:'unverified', localHealth:'unverified',
    mcpInitialize:'unverified', toolDiscovery:'unverified', controlPlane:'unverified', remoteDelivery:'not_observed',
    verdict:{state:'unverified',reasonCode:'SERVICE_STATUS_UNAVAILABLE'},
  };
  if (!tunnel || !socket) return basic;
  basic.serviceRegistration = 'observed';
  if (tunnel.active === 'inactive' || tunnel.active === 'failed') {
    basic.localHealth = 'not_ready';
    basic.verdict = {state:'degraded',reasonCode:'SERVICE_INACTIVE'};
    return basic;
  }
  if (tunnel.enabled !== 'enabled') {
    basic.verdict.reasonCode = 'SERVICE_NOT_ENABLED';
    return basic;
  }
  if (tunnel.active !== 'active' || socket.active !== 'active' || !sample ||
      sample.invocation !== tunnel.invocation) {
    basic.verdict.reasonCode = 'LOCAL_DIAGNOSTICS_UNAVAILABLE';
    return basic;
  }
  basic.localHealth = sample.localHealth;
  basic.mcpInitialize = sample.mcpInitializeObserved === true ? 'observed' :
    sample.mcpInitializeObserved === false ? 'not_observed' : 'unverified';
  basic.toolDiscovery = sample.toolDiscovery;
  // A recent successful poll must not mask a subsequent explicit provider error.
  basic.controlPlane = sample.controlPlaneProblem === 'none' &&
    (sample.localHealth !== 'ready' || sample.controlPlanePoll !== true)
    ? 'unverified' : sample.controlPlaneProblem;
  const verdict = assessLocalTunnelOperability({localHealth: basic.localHealth,
    mcpInitializeObserved:sample.mcpInitializeObserved,
    toolDiscovery:sample.toolDiscovery,controlPlaneProblem:basic.controlPlane});
  basic.verdict = {state:verdict.state,reasonCode:verdict.reasonCode};
  return basic;
}

async function trustedPackageFile(file: string): Promise<boolean> {
  try {
    if (await realpath(file) !== file) return false;
    for (let current = file;; current = path.dirname(current)) {
      const info = await lstat(current);
      if (info.uid !== 0 || info.isSymbolicLink() || (info.mode & 0o022) !== 0 ||
          (current === file ? !info.isFile() : !info.isDirectory())) return false;
      if (current === '/') break;
    }
    return true;
  } catch { return false; }
}

async function facts(unit: string): Promise<UnitFacts | null> {
  if (!await trustedPackageFile(units + unit)) return null;
  const { stdout } = await execute('/usr/bin/systemctl', ['show',unit,
    '--property=LoadState','--property=FragmentPath','--property=DropInPaths','--property=ActiveState',
    '--property=UnitFileState','--property=InvocationID','--all','--no-pager'],
    {timeout:4000,maxBuffer:4096,encoding:'utf8'});
  return parseSplitUnitFacts(stdout,unit);
}

async function readSnapshot(invocation: string, now: Date): Promise<SplitHealthSnapshot | null> {
  const { stdout } = await execute('/usr/bin/getent',['passwd','rdc-tunnel-provider'],
    {timeout:4000,maxBuffer:4096,encoding:'utf8'});
  const fields = stdout.trimEnd().split(':');
  const uid = Number(fields[2]);
  if (fields.length !== 7 || fields[0] !== 'rdc-tunnel-provider' ||
      !Number.isSafeInteger(uid) || uid <= 0 || uid === process.getuid?.()) return null;
  const parent = await lstat('/run');
  const directory = await lstat(SPLIT_STATUS_DIRECTORY);
  if (parent.uid !== 0 || !parent.isDirectory() || (parent.mode & 0o022) !== 0 ||
      directory.uid !== uid || !directory.isDirectory() || directory.isSymbolicLink() ||
      (directory.mode & 0o777) !== 0o755) return null;
  const file = await open(SPLIT_STATUS_FILE, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = await file.stat();
    if (!info.isFile() || info.uid !== uid || info.nlink !== 1 || (info.mode & 0o777) !== 0o644 ||
        info.size <= 0 || info.size > 1024) return null;
    const buffer = Buffer.alloc(1025);
    const {bytesRead} = await file.read(buffer,0,1025,0);
    if (bytesRead !== info.size || bytesRead > 1024) return null;
    return parseSplitSnapshot(JSON.parse(buffer.subarray(0,bytesRead).toString('utf8')),invocation,now);
  } finally { await file.close(); }
}

/** Null only for an absent package helper (legacy user-managed mode). An
 * installed but incomplete or inconsistent split service stays unverified. */
export async function observeInstalledSplitTunnel(): Promise<LinuxTunnelOperatorOverviewV1 | null> {
  try { await lstat(helper); } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null;
    return projectSplitOverview(null,null,null);
  }
  try {
    if (!await trustedPackageFile(helper)) return projectSplitOverview(null,null,null);
    const [tunnel,socket] = await Promise.all([facts(SPLIT_TUNNEL_UNIT),facts(SPLIT_SOCKET_UNIT)]);
    const now = new Date();
    let snapshot: SplitHealthSnapshot | null = null;
    if (tunnel?.active === 'active' && socket?.active === 'active') {
      snapshot = await readSnapshot(tunnel.invocation,now).catch(() => null);
      const [again, socketAgain] = await Promise.all([facts(SPLIT_TUNNEL_UNIT),facts(SPLIT_SOCKET_UNIT)]);
      if (JSON.stringify(again) !== JSON.stringify(tunnel) || JSON.stringify(socketAgain) !== JSON.stringify(socket)) {
        return projectSplitOverview(null,null,null);
      }
    }
    return projectSplitOverview(tunnel,socket,snapshot,now);
  } catch { return projectSplitOverview(null,null,null); }
}
