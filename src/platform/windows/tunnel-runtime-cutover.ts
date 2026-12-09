import path from 'node:path';
import { escapeWindowsTaskXml } from './scheduled-task.js';
import type { WindowsTunnelTaskRegistration } from './tunnel-status.js';

export const MAIN_TUNNEL_TASK_NAME = 'Desktop Commander Windows Tunnel';
export const CUTOVER_TASK_NAME = 'RDesktopCommander Tunnel Runtime Cutover';
export const ROLLBACK_TASK_NAME = 'RDesktopCommander Tunnel Runtime Rollback';

export type RuntimeCutoverPlan = Readonly<{
    version: 1;
    transactionId: string;
    sourceSha: string;
    targetSha: string;
    officialClientSha256: string;
    oldRuntimeRoot: string;
    newRuntimeRoot: string;
    rollbackEntrypoint: string;
    rollbackHelperSha256: string;
    originalTaskXmlPath: string;
    originalTaskXmlSha256: string;
    old: WindowsTunnelTaskRegistration;
    next: WindowsTunnelTaskRegistration;
    rollbackAt: string;
    owner: string;
    taskName: typeof MAIN_TUNNEL_TASK_NAME;
    receiptPath: string;
    nodeExecutable: string;
    cliEntrypoint: string;
}>;

export interface RuntimeCutoverDependencies {
    readRegistration: () => Promise<WindowsTunnelTaskRegistration>;
    isTaskEnabled: () => Promise<boolean>;
    verifyImmutableSource: (plan: RuntimeCutoverPlan) => Promise<void>;
    doctorCandidate: (plan: RuntimeCutoverPlan) => Promise<void>;
    createReceipt: (plan: RuntimeCutoverPlan) => Promise<void>;
    scheduleRollback: (plan: RuntimeCutoverPlan) => Promise<void>;
    scheduleCutover: (plan: RuntimeCutoverPlan) => Promise<void>;
    startCutover: (plan: RuntimeCutoverPlan) => Promise<void>;
    stopCurrent: () => Promise<void>;
    installNew: (plan: RuntimeCutoverPlan) => Promise<void>;
    installOld: (plan: RuntimeCutoverPlan) => Promise<void>;
    startCurrent: () => Promise<void>;
    verifyRemoteRuntime?: (plan: RuntimeCutoverPlan) => Promise<boolean>;
    disableRecovery: () => Promise<void>;
    removeRecovery: () => Promise<void>;
    removeCutover: () => Promise<void>;
    deleteReceipt: (plan: RuntimeCutoverPlan) => Promise<void>;
}

const SHA = /^[0-9a-f]{40}$/;
const SHA256 = /^[0-9a-f]{64}$/;
const ID = /^[0-9a-f]{32}$/;
const LOCAL_BOUNDARY = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$/;
const PROFILE = /^[A-Za-z0-9._-]{1,128}$/;
const ALLOWED_KEYS = [
    'version', 'transactionId', 'sourceSha', 'targetSha', 'officialClientSha256',
    'oldRuntimeRoot', 'newRuntimeRoot', 'rollbackEntrypoint', 'rollbackHelperSha256',
    'originalTaskXmlPath', 'originalTaskXmlSha256', 'old', 'next',
    'rollbackAt', 'owner', 'taskName', 'receiptPath', 'nodeExecutable', 'cliEntrypoint',
] as const;
const TASK_KEYS = ['executable', 'profileDir', 'profileName'] as const;

function keysExactly(value: unknown, names: readonly string[]): value is Record<string, unknown> {
    return value !== null && typeof value === 'object' && !Array.isArray(value) &&
        Object.keys(value).length === names.length &&
        names.every(name => Object.prototype.hasOwnProperty.call(value, name));
}
function canonicalWindowsFile(value: unknown): value is string {
    return typeof value === 'string' && value.length <= 2048 &&
        /^[a-zA-Z]:\\[^"<>|?*\x00-\x1f]+$/.test(value) &&
        path.win32.normalize(value) === value &&
        !value.split('\\').includes('..') &&
        !value.split('\\').includes('.');
}
function sameWindowsPath(a: string, b: string): boolean {
    return path.win32.normalize(a).toLowerCase() === path.win32.normalize(b).toLowerCase();
}
function matchingTask(a: WindowsTunnelTaskRegistration, b: WindowsTunnelTaskRegistration): boolean {
    return sameWindowsPath(a.executable, b.executable) &&
        sameWindowsPath(a.profileDir, b.profileDir) &&
        a.profileName === b.profileName;
}

/** A receipt is observation, never a local authorizing token or elevated grant. */
export function validateRuntimeCutoverPlan(raw: unknown): RuntimeCutoverPlan {
    if (!keysExactly(raw, ALLOWED_KEYS) ||
        raw.version !== 1 ||
        typeof raw.transactionId !== 'string' || !ID.test(raw.transactionId) ||
        /^0+$/.test(raw.transactionId) ||
        typeof raw.sourceSha !== 'string' || !SHA.test(raw.sourceSha) || /^0+$/.test(raw.sourceSha) ||
        typeof raw.targetSha !== 'string' || !SHA.test(raw.targetSha) || /^0+$/.test(raw.targetSha) ||
        raw.sourceSha === raw.targetSha ||
        typeof raw.officialClientSha256 !== 'string' || !SHA256.test(raw.officialClientSha256) ||
        /^0+$/.test(raw.officialClientSha256) ||
        !canonicalWindowsFile(raw.oldRuntimeRoot) || !canonicalWindowsFile(raw.newRuntimeRoot) ||
        sameWindowsPath(raw.oldRuntimeRoot, raw.newRuntimeRoot) ||
        !canonicalWindowsFile(raw.rollbackEntrypoint) ||
        typeof raw.rollbackHelperSha256 !== 'string' || !SHA256.test(raw.rollbackHelperSha256) ||
        /^0+$/.test(raw.rollbackHelperSha256) ||
        !canonicalWindowsFile(raw.originalTaskXmlPath) ||
        typeof raw.originalTaskXmlSha256 !== 'string' || !SHA256.test(raw.originalTaskXmlSha256) ||
        /^0+$/.test(raw.originalTaskXmlSha256) ||
        raw.taskName !== MAIN_TUNNEL_TASK_NAME ||
        typeof raw.owner !== 'string' || !/^[\w .\\-]{1,128}$/.test(raw.owner) ||
        typeof raw.rollbackAt !== 'string' || !LOCAL_BOUNDARY.test(raw.rollbackAt) ||
        !canonicalWindowsFile(raw.receiptPath) ||
        !canonicalWindowsFile(raw.nodeExecutable) ||
        !canonicalWindowsFile(raw.cliEntrypoint) ||
        !keysExactly(raw.old, TASK_KEYS) ||
        !keysExactly(raw.next, TASK_KEYS)) {
        throw Error('E_TUNNEL_CUTOVER_PLAN');
    }
    const old = raw.old, next = raw.next;
    if (!canonicalWindowsFile(old.executable) ||
        !canonicalWindowsFile(old.profileDir) ||
        !canonicalWindowsFile(next.executable) ||
        !canonicalWindowsFile(next.profileDir) ||
        typeof old.profileName !== 'string' || !PROFILE.test(old.profileName) ||
        next.profileName !== old.profileName ||
        !sameWindowsPath(old.executable, next.executable) ||
        sameWindowsPath(old.profileDir, next.profileDir)) {
        throw Error('E_TUNNEL_CUTOVER_PLAN');
    }
    return Object.freeze({
        version: 1 as const,
        transactionId: raw.transactionId,
        sourceSha: raw.sourceSha,
        targetSha: raw.targetSha,
        officialClientSha256: raw.officialClientSha256,
        oldRuntimeRoot: raw.oldRuntimeRoot,
        newRuntimeRoot: raw.newRuntimeRoot,
        rollbackEntrypoint: raw.rollbackEntrypoint,
        rollbackHelperSha256: raw.rollbackHelperSha256,
        originalTaskXmlPath: raw.originalTaskXmlPath,
        originalTaskXmlSha256: raw.originalTaskXmlSha256,
        old: Object.freeze({ executable: old.executable, profileDir: old.profileDir, profileName: old.profileName }),
        next: Object.freeze({ executable: next.executable, profileDir: next.profileDir, profileName: next.profileName }),
        rollbackAt: raw.rollbackAt,
        owner: raw.owner,
        taskName: MAIN_TUNNEL_TASK_NAME,
        receiptPath: raw.receiptPath,
        nodeExecutable: raw.nodeExecutable,
        cliEntrypoint: raw.cliEntrypoint,
    });
}
function matches(actual: WindowsTunnelTaskRegistration, expected: WindowsTunnelTaskRegistration) {
    if (!matchingTask(actual, expected)) throw Error('E_TUNNEL_FOREIGN_REGISTRATION');
}
export async function stageRuntimeCutover(planInput: RuntimeCutoverPlan, deps: RuntimeCutoverDependencies) {
    const plan = validateRuntimeCutoverPlan(planInput);
    matches(await deps.readRegistration(), plan.old);
    if (!await deps.isTaskEnabled()) throw Error('E_TUNNEL_OPERATOR_STOP');
    await deps.verifyImmutableSource(plan);
    await deps.doctorCandidate(plan);
    await deps.createReceipt(plan);
    // Recovery is armed before any operation can stop the old tunnel.
    await deps.scheduleRollback(plan);
    await deps.scheduleCutover(plan);
    await deps.startCutover(plan);
    return Object.freeze({ state: 'armed' as const });
}
export async function applyRuntimeCutover(planInput: RuntimeCutoverPlan, deps: RuntimeCutoverDependencies) {
    const plan = validateRuntimeCutoverPlan(planInput);
    matches(await deps.readRegistration(), plan.old);
    if (!await deps.isTaskEnabled()) throw Error('E_TUNNEL_OPERATOR_STOP');
    // Scheduler-owned process, never the remote MCP child being stopped.
    await deps.stopCurrent();
    await deps.installNew(plan);
    await deps.startCurrent();
    return Object.freeze({ state: 'pending_remote_ack' as const });
}
export async function recoverRuntimeCutover(planInput: RuntimeCutoverPlan, deps: RuntimeCutoverDependencies) {
    const plan = validateRuntimeCutoverPlan(planInput);
    const current = await deps.readRegistration();
    // Explicit user STOP is never converted to START by a recovery timer.
    if (!await deps.isTaskEnabled()) {
        if (matchingTask(current, plan.old) || matchingTask(current, plan.next)) {
            return Object.freeze({ state: 'operator_stop_retained' as const });
        }
        throw Error('E_TUNNEL_FOREIGN_REGISTRATION');
    }
    if (matchingTask(current, plan.old)) {
        // Cutover may have stopped the previous task *before* publishing the
        // next registration. Restore its operation rather than claiming that
        // an existing Task Scheduler registration means a live connection.
        await deps.startCurrent();
        return Object.freeze({ state: 'previous_runtime_restarted' as const });
    }
    matches(current, plan.next);
    await deps.stopCurrent();
    await deps.installOld(plan);
    await deps.startCurrent();
    return Object.freeze({ state: 'rollback_requested' as const });
}
export async function commitRuntimeCutover(planInput: RuntimeCutoverPlan, deps: RuntimeCutoverDependencies) {
    const plan = validateRuntimeCutoverPlan(planInput);
    matches(await deps.readRegistration(), plan.next);
    if (!await deps.isTaskEnabled()) throw Error('E_TUNNEL_OPERATOR_STOP');
    // Remote source-authenticated nonce evidence must be independently checked.
    if (!deps.verifyRemoteRuntime || !await deps.verifyRemoteRuntime(plan)) {
        throw Error('E_TUNNEL_REMOTE_ACK_UNVERIFIED');
    }
    // Fence the apply task before disarming the independently armed fallback.
    await deps.removeCutover();
    await deps.disableRecovery();
    await deps.removeRecovery();
    await deps.deleteReceipt(plan);
    return Object.freeze({ state: 'committed' as const });
}

/** Explicit operator abort after an independently observed previous-runtime
 * registration (including when rollback already restored it). Fence the
 * pending apply task BEFORE disarming fallback, preserving user STOP.
 */
export async function abortRuntimeCutover(
    planInput: RuntimeCutoverPlan,
    deps: Pick<RuntimeCutoverDependencies,
        'readRegistration' | 'removeCutover' | 'disableRecovery' |
        'removeRecovery' | 'deleteReceipt'>,
) {
    const plan = validateRuntimeCutoverPlan(planInput);
    matches(await deps.readRegistration(), plan.old);
    await deps.removeCutover();
    await deps.disableRecovery();
    await deps.removeRecovery();
    await deps.deleteReceipt(plan);
    return Object.freeze({ state: 'aborted' as const });
}

export function buildRuntimeCutoverTaskXml(planInput: RuntimeCutoverPlan, role: 'apply' | 'rollback'): string {
    const plan = validateRuntimeCutoverPlan(planInput);
    if (role !== 'apply' && role !== 'rollback') throw Error('E_TUNNEL_CUTOVER_PLAN');
    const command = role === 'rollback'
        ? path.win32.join(plan.oldRuntimeRoot, 'runtime', 'node.exe') : plan.nodeExecutable;
    const entry = role === 'rollback' ? plan.rollbackEntrypoint : plan.cliEntrypoint;
    const args = '"' + entry + '" ' +
        (role === 'rollback' ? '' : 'tunnel cutover-apply ') +
        '--receipt "' + plan.receiptPath + '"';
    return [
        '<?xml version="1.0" encoding="UTF-16"?>',
        '<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">',
        '  <RegistrationInfo>',
        '    <Author>' + escapeWindowsTaskXml(plan.owner) + '</Author>',
        '    <Description>Single-owner RDesktopCommander runtime maintenance. Requires an exact rollback receipt.</Description>',
        '  </RegistrationInfo>',
        '  <Triggers>',
        ...(role === 'rollback' ? [
            '    <TimeTrigger>',
            '      <StartBoundary>' + plan.rollbackAt + '</StartBoundary>',
            '      <Enabled>true</Enabled>',
            '    </TimeTrigger>',
        ] : []),
        '  </Triggers>',
        '  <Principals><Principal id="Author">',
        '    <UserId>' + escapeWindowsTaskXml(plan.owner) + '</UserId>',
        '    <LogonType>S4U</LogonType>',
        '    <RunLevel>LeastPrivilege</RunLevel>',
        '  </Principal></Principals>',
        '  <Settings>',
        '    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>',
        '    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>',
        '    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>',
        '    <StartWhenAvailable>true</StartWhenAvailable>',
        '    <Enabled>true</Enabled>',
        '    <AllowHardTerminate>true</AllowHardTerminate>',
        '    <ExecutionTimeLimit>' + (role === 'rollback' ? 'PT10M' : 'PT5M') + '</ExecutionTimeLimit>',
        '  </Settings>',
        '  <Actions Context="Author">',
        '    <Exec>',
        '      <Command>' + escapeWindowsTaskXml(command) + '</Command>',
        '      <Arguments>' + escapeWindowsTaskXml(args) + '</Arguments>',
        '      <WorkingDirectory>' + escapeWindowsTaskXml(path.win32.dirname(entry)) + '</WorkingDirectory>',
        '    </Exec>',
        '  </Actions>',
        '</Task>',
        '',
    ].join('\r\n');
}
