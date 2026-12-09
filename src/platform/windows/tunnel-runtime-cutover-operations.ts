import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import {
    lstat, readdir, readFile, open, rm, mkdir, unlink, rmdir,
} from 'node:fs/promises';
import path from 'node:path';
import type { RuntimeCutoverPlan } from './tunnel-runtime-cutover.js';

const SHA1 = /^[0-9a-f]{40}$/;
const SHA256 = /^[0-9a-f]{64}$/;
const LIMIT = 8 * 1024 * 1024;
const ROOT_ENTRY = 'candidate-manifest.json';
const CANDIDATE_ERROR = 'E_TUNNEL_CANDIDATE_INTEGRITY';

type InventoryEntry = Readonly<{ path: string; byteLength: number; sha256: string }>;
export type CandidateInventory = Readonly<{ sourceCommit: string; fileCount: number; releaseEligible: boolean }>;

async function exactFile(p: string, max: number): Promise<Buffer> {
    const st = await lstat(p);
    if (!st.isFile() || st.isSymbolicLink() || st.size < 1 || st.size > max) throw Error(CANDIDATE_ERROR);
    const bytes = await readFile(p);
    if (bytes.length !== st.size) throw Error(CANDIDATE_ERROR);
    return bytes;
}
function safeRelative(value: unknown): value is string {
    return typeof value === 'string' && value.length <= 2048 &&
        !value.includes('\\') && !value.includes('\0') &&
        value !== ROOT_ENTRY && !path.posix.isAbsolute(value) &&
        path.posix.normalize(value) === value &&
        !value.split('/').some(part => part === '..' || part === '.' || part === '');
}
async function scanCandidate(root: string): Promise<string[]> {
    const found: string[] = [];
    async function visit(dir: string, prefix: string): Promise<void> {
        const entries = await readdir(dir, { withFileTypes: true });
        for (const entry of entries) {
            if (entry.isSymbolicLink() || !(entry.isFile() || entry.isDirectory())) throw Error(CANDIDATE_ERROR);
            const rel = prefix ? prefix + '/' + entry.name : entry.name;
            if (!safeRelative(rel) && rel !== ROOT_ENTRY) throw Error(CANDIDATE_ERROR);
            const absolute = path.join(dir, entry.name);
            if (entry.isDirectory()) {
                const st = await lstat(absolute);
                if (!st.isDirectory() || st.isSymbolicLink()) throw Error(CANDIDATE_ERROR);
                await visit(absolute, rel);
            } else if (rel !== ROOT_ENTRY) {
                found.push(rel);
            }
        }
    }
    const rootSt = await lstat(root);
    if (!rootSt.isDirectory() || rootSt.isSymbolicLink()) throw Error(CANDIDATE_ERROR);
    await visit(root, '');
    return found.sort();
}
async function fileHash(p: string): Promise<string> {
    const h = createHash('sha256');
    for await (const chunk of createReadStream(p)) h.update(chunk);
    return h.digest('hex');
}

/** Independent, read-only SHA-256 inventory acceptance before touching the
 * running Windows task. Unlike a manifest-only check, rejects additional
 * payload objects, reparse links, altered bytes and unexpected source build. */
export async function verifyPackagedRuntimeCandidate(
    root: string, sourceSha: string,
): Promise<CandidateInventory> {
    try {
        if (typeof root !== 'string' || typeof sourceSha !== 'string' ||
            !SHA1.test(sourceSha) || /^0+$/.test(sourceSha)) throw Error(CANDIDATE_ERROR);
        const manifest = JSON.parse((await exactFile(path.join(root, ROOT_ENTRY), LIMIT)).toString('utf8'));
        if (manifest?.schemaVersion !== 1 ||
            manifest.sourceCommit !== sourceSha ||
            manifest.target !== 'win32-x64' ||
            manifest.entrypoint !== 'dist/index.js' ||
            manifest.runtimeExecutable !== 'runtime/node.exe' ||
            typeof manifest.releaseEligible !== 'boolean' ||
            !Number.isInteger(manifest.fileCount) ||
            !(manifest.fileCount >= 2 && manifest.fileCount <= 50_000) ||
            !Array.isArray(manifest.files) || manifest.files.length !== manifest.fileCount) {
            throw Error(CANDIDATE_ERROR);
        }
        const expected = new Map<string, InventoryEntry>();
        for (const raw of manifest.files) {
            const name = raw?.path;
            if (!safeRelative(name) ||
                !Number.isSafeInteger(raw.byteLength) || raw.byteLength < 0 ||
                typeof raw.sha256 !== 'string' || !SHA256.test(raw.sha256) ||
                expected.has(name.toLowerCase())) throw Error(CANDIDATE_ERROR);
            expected.set(name.toLowerCase(), raw);
        }
        const disk = await scanCandidate(root);
        if (disk.length !== expected.size ||
            disk.some(name => !expected.has(name.toLowerCase()))) throw Error(CANDIDATE_ERROR);
        // Bounded concurrent hashing; retain no private file bytes or contents.
        for (let i = 0; i < disk.length; i += 16) {
            await Promise.all(disk.slice(i, i + 16).map(async name => {
                const absolute = path.join(root, ...name.split('/'));
                const info = await lstat(absolute);
                const record = expected.get(name.toLowerCase());
                if (!record || record.path !== name ||
                    !info.isFile() || info.isSymbolicLink() ||
                    info.size !== record.byteLength ||
                    await fileHash(absolute) !== record.sha256) throw Error(CANDIDATE_ERROR);
            }));
        }
        const secondScan = await scanCandidate(root);
        if (JSON.stringify(secondScan) !== JSON.stringify(disk)) throw Error(CANDIDATE_ERROR);
        const identity = JSON.parse((await readFile(path.join(root, 'dist', 'build-provenance.json'))).toString('utf8'));
        if (identity.sourceCommit !== sourceSha || identity.workspaceClean !== true) throw Error(CANDIDATE_ERROR);
        return Object.freeze({
            sourceCommit: manifest.sourceCommit, fileCount: manifest.fileCount,
            releaseEligible: manifest.releaseEligible,
        });
    } catch {
        throw Error(CANDIDATE_ERROR);
    }
}

/** Never overwrite an existing recovery receipt or follow an alias.
 * Receipt bytes are local observations, not a cryptographic OS grant. */
export async function saveWindowsCutoverReceipt(p: string, payload: unknown): Promise<void> {
    let file: Awaited<ReturnType<typeof open>> | undefined;
    try {
        file = await open(p, 'wx', 0o600);
        const bytes = Buffer.from(JSON.stringify(payload), 'utf8');
        if (bytes.length < 2 || bytes.length > 16_384) throw Error('E_TUNNEL_CUTOVER_RECEIPT');
        await file.writeFile(bytes);
        await file.sync();
    } catch (error) {
        if ((error as NodeJS.ErrnoException)?.code === 'EEXIST') throw Error('E_TUNNEL_RECEIPT_ALREADY_EXISTS');
        throw Error('E_TUNNEL_CUTOVER_RECEIPT');
    } finally {
        await file?.close();
    }
}
export async function readWindowsCutoverReceipt(p: string): Promise<unknown> {
    try {
        const bytes = await exactFile(p, 16_384);
        return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    } catch {
        throw Error('E_TUNNEL_CUTOVER_RECEIPT');
    }
}
export type RuntimeCutoverCli =
    Readonly<{ action: 'cutover-stage' | 'cutover-apply' | 'cutover-rollback' | 'cutover-commit' | 'cutover-abort';
        path: string; remoteSourceObserved?: string }>;
export function parseWindowsRuntimeCutoverCliArgs(args: readonly string[]): RuntimeCutoverCli {
    const [action, flag, p, ...rest] = args;
    if (!p || !/^[a-zA-Z]:\\[^"\x00-\x1f]+$/.test(p) ||
        path.win32.normalize(p) !== p ||
        !['cutover-stage', 'cutover-apply', 'cutover-rollback', 'cutover-commit', 'cutover-abort'].includes(action) ||
        flag !== (action === 'cutover-stage' ? '--plan' : '--receipt')) {
        throw Error('E_TUNNEL_CUTOVER_CLI');
    }
    if (action === 'cutover-commit') {
        const [sourceFlag, source, challengeFlag, challenge, echoFlag, echo] = rest;
        if (rest.length !== 6 ||
            sourceFlag !== '--observed-source' || typeof source !== 'string' ||
            !SHA1.test(source) || /^0+$/.test(source) ||
            challengeFlag !== '--challenge' || typeof challenge !== 'string' ||
            !/^[0-9a-f]{32}$/.test(challenge) || /^0+$/.test(challenge) ||
            echoFlag !== '--echo' || echo !== challenge) throw Error('E_TUNNEL_CUTOVER_CLI');
        return Object.freeze({
            action, path: p, remoteSourceObserved: source,
        });
    }
    if (rest.length) throw Error('E_TUNNEL_CUTOVER_CLI');
    return Object.freeze({ action: action as RuntimeCutoverCli['action'], path: p });
}


import YAML from 'yaml';
import { promisify } from 'node:util';
import { execFile } from 'node:child_process';
import koffi from 'koffi';
import {
    MAIN_TUNNEL_TASK_NAME, CUTOVER_TASK_NAME, ROLLBACK_TASK_NAME,
    validateRuntimeCutoverPlan, buildRuntimeCutoverTaskXml, stageRuntimeCutover,
    applyRuntimeCutover, recoverRuntimeCutover, commitRuntimeCutover,
    abortRuntimeCutover,
    type RuntimeCutoverDependencies,
} from './tunnel-runtime-cutover.js';
import {
    observeWindowsTunnelTaskRegistration, getWindowsTunnelTaskEnabled,
} from './tunnel-status.js';
import {
    installWindowsScheduledTask, runWindowsScheduledTaskAction,
    resolveWindowsSystemTool,
} from './scheduled-task.js';
import { buildRuntimeTunnelXmlPair } from './tunnel-runtime-xml.js';
import { createMaintenanceTaskCustody, observeWindowsMaintenanceTask } from './tunnel-maintenance-custody.js';
import {
    requestWindowsTunnelStopForRestart, requestWindowsTunnelStartForRestart,
} from './tunnel-lifecycle.js';

const execSafe = promisify(execFile);
const schedulerIO = {
    runExecutable: async (executable: string, args: readonly string[]) => {
        const { stdout, stderr } = await execSafe(executable, [...args], {
            shell: false, windowsHide: true, encoding: 'utf8', timeout: 15000, maxBuffer: 1024 * 1024,
        });
        return { stdout, stderr };
    },
};
const ALLOWED_ROOT_FOLDER = 'RDesktopCommander';
const MUTEX_NAME = 'Global\\RDesktopCommander-Tunnel-Cutover-v1';

async function withWindowsCutoverMutex<T>(work: () => Promise<T>): Promise<T> {
    if (process.platform !== 'win32') throw Error('E_TUNNEL_WINDOWS_ONLY');
    const dll = koffi.load('kernel32.dll');
    const create = dll.func('__stdcall', 'CreateMutexW', 'void *', ['void *', 'int', 'str16']);
    const wait = dll.func('__stdcall', 'WaitForSingleObject', 'uint32_t', ['void *', 'uint32_t']);
    const release = dll.func('__stdcall', 'ReleaseMutex', 'int', ['void *']);
    const close = dll.func('__stdcall', 'CloseHandle', 'int', ['void *']);
    const mutex = create(null, 0, MUTEX_NAME);
    if (!mutex) throw Error('E_TUNNEL_CUTOVER_MUTEX');
    let held = false;
    try {
        const result = wait(mutex, 120_000);
        if (result !== 0) throw Error(result === 0x80 ?
            'E_TUNNEL_CUTOVER_ABANDONED' : 'E_TUNNEL_CUTOVER_MUTEX');
        held = true;
        return await work();
    } finally {
        if (held && !release(mutex)) throw Error('E_TUNNEL_CUTOVER_MUTEX_RELEASE');
        close(mutex);
    }
}

/** Native Task Scheduler export is read-only. No shell or task-selected
 * executable is invoked; the system32 schtasks path is kernel-resolved. */
export async function readCurrentTunnelTaskXml(): Promise<string> {
    try {
        const { stdout } = await execSafe(resolveWindowsSystemTool('schtasks'),
            ['/Query', '/TN', MAIN_TUNNEL_TASK_NAME, '/XML'],
            { shell: false, windowsHide: true, timeout: 15000, maxBuffer: 1024 * 1024 });
        if (typeof stdout !== 'string' || stdout.length < 100 ||
            stdout.length > 512 * 1024 || !stdout.startsWith('<?xml ')) throw Error();
        return stdout;
    } catch {
        throw Error('E_TUNNEL_ORIGINAL_TASK_XML_UNAVAILABLE');
    }
}
async function executeOfficial(executable: string, args: readonly string[]): Promise<void> {
    try {
        await execSafe(executable, [...args], {
            shell: false, windowsHide: true, timeout: 25_000,
            maxBuffer: 256 * 1024,
        });
    } catch {
        // An OS, provider or credential error may contain private content.
        throw Error('E_TUNNEL_OFFICIAL_CLIENT');
    }
}
/** Rollback cannot rely on the new package or profile being readable: a
 * corrupted replacement is one of the reasons this independent recovery
 * task exists. Only the pinned old source and official tunnel client are
 * required to restore service. */
export async function verifyPreviousRuntimeForRollback(planInput: RuntimeCutoverPlan): Promise<CandidateInventory> {
    const plan = validateRuntimeCutoverPlan(planInput);
    try {
        const oldConfig = YAML.parse(
            (await exactFile(path.win32.join(plan.old.profileDir, plan.old.profileName + '.yaml'), 256 * 1024))
                .toString('utf8'), { uniqueKeys: true },
        );
        if (!oldConfig || !Array.isArray(oldConfig.mcp?.commands) ||
            oldConfig.mcp.commands.length !== 1 ||
            oldConfig.mcp.commands[0].channel !== 'main' ||
            typeof oldConfig.mcp.commands[0].command !== 'string') throw Error();
        const command: string = oldConfig.mcp.commands[0].command;
        if (command.split(plan.oldRuntimeRoot).length !== 3 ||
            !command.includes(path.win32.join(plan.oldRuntimeRoot, 'runtime', 'node.exe')) ||
            !command.includes(path.win32.join(plan.oldRuntimeRoot, 'dist', 'index.js'))) throw Error();
        const [old, actualHash] = await Promise.all([
            verifyPackagedRuntimeCandidate(plan.oldRuntimeRoot, plan.sourceSha),
            fileHash(plan.old.executable),
        ]);
        if (actualHash !== plan.officialClientSha256) throw Error();
        return old;
    } catch {
        throw Error('E_TUNNEL_PREVIOUS_RUNTIME_UNVERIFIED');
    }
}

async function verifyRuntimeProfileBindings(plan: RuntimeCutoverPlan): Promise<void> {
    try {
        const expectedHome = path.win32.join(process.env.LOCALAPPDATA || '', ALLOWED_ROOT_FOLDER);
        if (!path.win32.isAbsolute(expectedHome) ||
            !plan.oldRuntimeRoot.toLowerCase().startsWith((expectedHome + '\\').toLowerCase()) ||
            !plan.newRuntimeRoot.toLowerCase().startsWith((expectedHome + '\\').toLowerCase()) ||
            !plan.receiptPath.toLowerCase().startsWith((expectedHome + '\\').toLowerCase()) ||
            !plan.rollbackEntrypoint.toLowerCase().startsWith((expectedHome + '\\').toLowerCase()) ||
            !plan.rollbackEntrypoint.toLowerCase().endsWith('\\rollback.mjs') ||
            !plan.receiptPath.toLowerCase().endsWith('\\cutover.json') ||
            !path.win32.dirname(plan.receiptPath).toLowerCase().endsWith(
                ('\\recovery-' + plan.transactionId).toLowerCase()) ||
            path.win32.dirname(plan.rollbackEntrypoint).toLowerCase() !==
                path.win32.dirname(plan.receiptPath).toLowerCase() ||
            path.win32.normalize(path.win32.join(plan.newRuntimeRoot, 'runtime', 'node.exe'))
                .toLowerCase() !== plan.nodeExecutable.toLowerCase() ||
            path.win32.normalize(path.win32.join(plan.newRuntimeRoot, 'dist', 'index.js'))
                .toLowerCase() !== plan.cliEntrypoint.toLowerCase()) throw Error();

        const profiles = [plan.old, plan.next];
        const configs = await Promise.all(profiles.map(async item => {
            const p = path.win32.join(item.profileDir, item.profileName + '.yaml');
            const bytes = await exactFile(p, 256 * 1024);
            return YAML.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes),
                { uniqueKeys: true });
        }));
        const old = configs[0], next = configs[1];
        if (!old || !next || !Array.isArray(old.mcp?.commands) ||
            old.mcp.commands.length !== 1 ||
            old.mcp.commands[0].channel !== 'main' ||
            !Array.isArray(next.mcp?.commands) || next.mcp.commands.length !== 1 ||
            next.mcp.commands[0].channel !== 'main' ||
            typeof old.mcp.commands[0].command !== 'string') throw Error();

        const command = old.mcp.commands[0].command;
        const replacements = command.split(plan.oldRuntimeRoot);
        if (replacements.length !== 3) throw Error();
        const expectedCommand = replacements.join(plan.newRuntimeRoot);
        const cloned = structuredClone(old);
        cloned.mcp.commands[0].command = expectedCommand;
        if (JSON.stringify(cloned) !== JSON.stringify(next)) throw Error();
        await Promise.all([
            verifyPackagedRuntimeCandidate(plan.oldRuntimeRoot, plan.sourceSha),
            verifyPackagedRuntimeCandidate(plan.newRuntimeRoot, plan.targetSha),
        ]);
        if (await fileHash(plan.old.executable) !== plan.officialClientSha256) throw Error();
        const osXml = await readCurrentTunnelTaskXml();
        const task = buildRuntimeTunnelXmlPair(osXml, plan.old, plan.next, plan.owner);
        if (task.originalSha256 !== plan.originalTaskXmlSha256) throw Error();
        const helper = path.win32.join(plan.newRuntimeRoot, 'dist', 'npm-scripts',
            'tunnel-standalone-recovery.js');
        if (await fileHash(helper) !== plan.rollbackHelperSha256) throw Error();
        const helperBytes = await exactFile(helper, 256 * 1024);
        if (helperBytes.length < 1024) throw Error();
    } catch {
        throw Error('E_TUNNEL_CUTOVER_PREFLIGHT');
    }
}
/** Publish one exact, independently executable recovery image before its
 * receipt exists. A missing, foreign, or incomplete recovery directory is
 * never treated as an existing owned installation. */
export async function createVerifiedRecoveryReceipt(
    planInput: RuntimeCutoverPlan,
    readTaskXml: () => Promise<string> = readCurrentTunnelTaskXml,
): Promise<void> {
    const plan = validateRuntimeCutoverPlan(planInput);
    const osXml = await readTaskXml();
    const pair = buildRuntimeTunnelXmlPair(osXml, plan.old, plan.next, plan.owner);
    if (pair.originalSha256 !== plan.originalTaskXmlSha256) {
        throw Error('E_TUNNEL_ORIGINAL_TASK_XML_MODIFIED');
    }
    const source = path.win32.join(plan.newRuntimeRoot, 'dist',
        'npm-scripts', 'tunnel-standalone-recovery.js');
    const bytes = await exactFile(source, 256 * 1024);
    if (bytes.length < 1024 ||
        createHash('sha256').update(bytes).digest('hex') !== plan.rollbackHelperSha256) {
        throw Error('E_TUNNEL_RECOVERY_HELPER_UNVERIFIED');
    }
    const home = path.win32.join(process.env.LOCALAPPDATA || '', ALLOWED_ROOT_FOLDER);
    const parent = path.dirname(plan.rollbackEntrypoint);
    if (!path.win32.isAbsolute(home) ||
        parent.toLowerCase() !== path.dirname(plan.receiptPath).toLowerCase() ||
        !parent.toLowerCase().startsWith((home + '\\').toLowerCase()) ||
        !parent.toLowerCase().endsWith(('\\recovery-' + plan.transactionId).toLowerCase()) ||
        path.basename(plan.rollbackEntrypoint).toLowerCase() !== 'rollback.mjs' ||
        path.basename(plan.originalTaskXmlPath).toLowerCase() !== 'original-task.xml' ||
        path.dirname(plan.originalTaskXmlPath).toLowerCase() !== parent.toLowerCase() ||
        path.basename(plan.receiptPath).toLowerCase() !== 'cutover.json') {
        throw Error('E_TUNNEL_RECOVERY_HELPER_UNVERIFIED');
    }
    await mkdir(parent, { recursive: false });
    const st = await lstat(parent);
    if (!st.isDirectory() || st.isSymbolicLink()) throw Error('E_TUNNEL_RECOVERY_HELPER_UNVERIFIED');
    const file = await open(plan.rollbackEntrypoint, 'wx', 0o600);
    try {
        await file.writeFile(bytes);
        await file.sync();
    } finally {
        await file.close();
    }
    if (await fileHash(plan.rollbackEntrypoint) !== plan.rollbackHelperSha256) {
        throw Error('E_TUNNEL_RECOVERY_HELPER_UNVERIFIED');
    }
    const fileXml = await open(plan.originalTaskXmlPath, 'wx', 0o600);
    try {
        await fileXml.writeFile(Buffer.from(pair.originalXml, 'utf8'));
        await fileXml.sync();
    } finally {
        await fileXml.close();
    }
    if (await fileHash(plan.originalTaskXmlPath) !== plan.originalTaskXmlSha256) {
        throw Error('E_TUNNEL_ORIGINAL_TASK_XML_MODIFIED');
    }
    await saveWindowsCutoverReceipt(plan.receiptPath, plan);
}
async function taskBinding() {
    const observed = await observeWindowsTunnelTaskRegistration(MAIN_TUNNEL_TASK_NAME);
    return observed.registration;
}
async function restoreExactTaskXml(plan: RuntimeCutoverPlan, which: 'old' | 'next'): Promise<void> {
    const xmlBytes = await exactFile(plan.originalTaskXmlPath, 512 * 1024);
    const originalXml = new TextDecoder('utf-8', { fatal: true }).decode(xmlBytes);
    const pair = buildRuntimeTunnelXmlPair(originalXml, plan.old, plan.next, plan.owner);
    if (pair.originalSha256 !== plan.originalTaskXmlSha256) {
        throw Error('E_TUNNEL_ORIGINAL_TASK_XML_MODIFIED');
    }
    // Re-import the exact Scheduler definition via native OS APIs, without
    // calling the provider or replacing the independent restart supervisor.
    await installWindowsScheduledTask({
        taskName: MAIN_TUNNEL_TASK_NAME,
        taskXml: which === 'old' ? pair.originalXml : pair.nextXml,
        tempPrefix: 'rdc-tunnel-exact-task-',
        replaceExisting: true,
    }, schedulerIO);
    const observed = await taskBinding();
    const expected = which === 'old' ? plan.old : plan.next;
    if (observed.executable.toLowerCase() !== expected.executable.toLowerCase() ||
        observed.profileDir.toLowerCase() !== expected.profileDir.toLowerCase() ||
        observed.profileName !== expected.profileName) {
        throw Error('E_TUNNEL_FOREIGN_REGISTRATION');
    }
}
/** Remove a completed or aborted maintenance receipt without following
 * foreign names, links, mismatched bytes, or an unknown transaction owner.
 * Prior failed cleanup may have removed one of the two auxiliary files;
 * the immutable receipt must still exist to authorize a retry.
 */
export async function cleanupVerifiedCutoverArtifacts(planInput: RuntimeCutoverPlan): Promise<void> {
    const plan = validateRuntimeCutoverPlan(planInput);
    try {
        const home = path.win32.join(process.env.LOCALAPPDATA || '', ALLOWED_ROOT_FOLDER);
        const folder = path.win32.dirname(plan.receiptPath);
        if (!path.win32.isAbsolute(home) ||
            !folder.toLowerCase().startsWith((home + '\\').toLowerCase()) ||
            !folder.toLowerCase().endsWith(('\\recovery-' + plan.transactionId).toLowerCase()) ||
            path.win32.dirname(plan.rollbackEntrypoint).toLowerCase() !== folder.toLowerCase() ||
            path.win32.dirname(plan.originalTaskXmlPath).toLowerCase() !== folder.toLowerCase() ||
            path.win32.basename(plan.receiptPath).toLowerCase() !== 'cutover.json' ||
            path.win32.basename(plan.rollbackEntrypoint).toLowerCase() !== 'rollback.mjs' ||
            path.win32.basename(plan.originalTaskXmlPath).toLowerCase() !== 'original-task.xml') {
            throw Error();
        }
        const st = await lstat(folder);
        if (!st.isDirectory() || st.isSymbolicLink()) throw Error();
        const entries = await readdir(folder, { withFileTypes: true });
        const allowed = new Set(['cutover.json', 'rollback.mjs', 'original-task.xml']);
        if (entries.some(entry => !allowed.has(entry.name) ||
            !entry.isFile() || entry.isSymbolicLink()) ||
            !entries.some(entry => entry.name === 'cutover.json')) throw Error();

        const saved = validateRuntimeCutoverPlan(
            await readWindowsCutoverReceipt(plan.receiptPath),
        );
        if (JSON.stringify(saved) !== JSON.stringify(plan)) throw Error();
        const helperPresent = entries.some(entry => entry.name === 'rollback.mjs');
        const originalPresent = entries.some(entry => entry.name === 'original-task.xml');
        if (helperPresent &&
            await fileHash(plan.rollbackEntrypoint) !== plan.rollbackHelperSha256) throw Error();
        if (originalPresent &&
            await fileHash(plan.originalTaskXmlPath) !== plan.originalTaskXmlSha256) throw Error();

        if (helperPresent) await unlink(plan.rollbackEntrypoint);
        if (originalPresent) await unlink(plan.originalTaskXmlPath);
        await unlink(plan.receiptPath);
        await rmdir(folder);
    } catch {
        throw Error('E_TUNNEL_RECOVERY_CLEANUP_REFUSED');
    }
}

function runtimeDependencies(plan: RuntimeCutoverPlan): RuntimeCutoverDependencies & { requireApplyArmed: () => Promise<void> } {
    const custody = createMaintenanceTaskCustody(plan, {
        observe: observeWindowsMaintenanceTask,
        act: (action, name) => runWindowsScheduledTaskAction(action, name, schedulerIO),
    });
    return {
        requireApplyArmed: custody.requireApplyArmed,
        readRegistration: taskBinding,
        isTaskEnabled: () => getWindowsTunnelTaskEnabled(MAIN_TUNNEL_TASK_NAME),
        verifyImmutableSource: verifyRuntimeProfileBindings,
        doctorCandidate: plan => executeOfficial(plan.next.executable, [
            'doctor', '--profile-dir', plan.next.profileDir,
            '--profile', plan.next.profileName, '--explain',
        ]),
        createReceipt: createVerifiedRecoveryReceipt,
        scheduleRollback: async plan => {
            // The full manifest preflight may consume substantial time.
            // Do not arm a fallback whose time boundary already passed.
            const remaining = Date.parse(plan.rollbackAt) - Date.now();
            if (!Number.isFinite(remaining) || remaining < 60_000) {
                throw Error('E_TUNNEL_CUTOVER_DEADLINE');
            }
            await installWindowsScheduledTask({
                taskName: ROLLBACK_TASK_NAME,
                taskXml: buildRuntimeCutoverTaskXml(plan, 'rollback'),
                tempPrefix: 'rdc-tunnel-cutover-recovery-',
                replaceExisting: false,
            }, schedulerIO);
            await custody.requireArmedRollback();
        },
        scheduleCutover: async plan => {
            await custody.requireArmedRollback();
            await installWindowsScheduledTask({
                taskName: CUTOVER_TASK_NAME,
                taskXml: buildRuntimeCutoverTaskXml(plan, 'apply'),
                tempPrefix: 'rdc-tunnel-cutover-apply-',
                replaceExisting: false,
            }, schedulerIO);
        },
        startCutover: custody.startApply,
        stopCurrent: async () => {
            // Preserve enabled task state; a later real operator STOP disables it.
            await requestWindowsTunnelStopForRestart(MAIN_TUNNEL_TASK_NAME, schedulerIO);
        },
        installNew: async plan => { await restoreExactTaskXml(plan, 'next'); },
        installOld: async plan => { await restoreExactTaskXml(plan, 'old'); },
        startCurrent: async () => {
            await requestWindowsTunnelStartForRestart(MAIN_TUNNEL_TASK_NAME, schedulerIO);
        },
        disableRecovery: custody.disableRollback,
        removeRecovery: custody.retireRollback,
        removeCutover: custody.retireApply,
        deleteReceipt: cleanupVerifiedCutoverArtifacts,
    };
}
async function verifiedReceipt(file: string): Promise<RuntimeCutoverPlan> {
    const plan = validateRuntimeCutoverPlan(await readWindowsCutoverReceipt(file));
    if (path.win32.normalize(file).toLowerCase() !== plan.receiptPath.toLowerCase()) {
        throw Error('E_TUNNEL_CUTOVER_RECEIPT');
    }
    return plan;
}
async function stagePlan(file: string): Promise<RuntimeCutoverPlan> {
    try {
        const bytes = await exactFile(file, 16_384);
        const plan = validateRuntimeCutoverPlan(JSON.parse(bytes.toString('utf8')));
        // Task Scheduler uses a local wall-clock StartBoundary, not a local
        // Date.now()-relative process timer. Require a bounded future trigger.
        const delta = Date.parse(plan.rollbackAt) - Date.now();
        if (!Number.isFinite(delta) || delta < 120_000 || delta > 30 * 60_000) {
            throw Error('E_TUNNEL_CUTOVER_DEADLINE');
        }
        return plan;
    } catch {
        throw Error('E_TUNNEL_CUTOVER_PREFLIGHT');
    }
}

/** This is a private/local dev runtime maintenance transaction. Does not
 * issue native Computer Use authority or declare a signed stable release. */
export async function runWindowsRuntimeCutoverCommand(
    args: readonly string[],
): Promise<string> {
    const parsed = parseWindowsRuntimeCutoverCliArgs(args);
    return withWindowsCutoverMutex(async () => {
        const plan = parsed.action === 'cutover-stage'
            ? await stagePlan(parsed.path) : await verifiedReceipt(parsed.path);
        const deps = runtimeDependencies(plan);
        if (parsed.action === 'cutover-stage') {
            const result = await stageRuntimeCutover(plan, deps);
            return result.state;
        }
        if (parsed.action === 'cutover-apply') {
            await verifyRuntimeProfileBindings(plan);
            await deps.requireApplyArmed();
            // Hashing both full packages may consume the rollback window.
            // Never stop the primary task if the independent fallback is late.
            if (Date.now() >= Date.parse(plan.rollbackAt) - 60_000) {
                throw Error('E_TUNNEL_CUTOVER_DEADLINE');
            }
            return (await applyRuntimeCutover(plan, deps)).state;
        }
        if (parsed.action === 'cutover-rollback') {
            await verifyPreviousRuntimeForRollback(plan);
            return (await recoverRuntimeCutover(plan, deps)).state;
        }
        if (parsed.action === 'cutover-abort') {
            // Never retire the only independent fallback for an unverified
            // previous runtime, even when its Task Scheduler entry looks old.
            await verifyPreviousRuntimeForRollback(plan);
            return (await abortRuntimeCutover(plan, deps)).state;
        }
        if (parsed.action === 'cutover-commit') {
            // Source is an operator assertion after a separate, real,
            // nonce-correlated ChatGPT MCP probe. It is NOT a cryptographic
            // OS identity witness or native Computer Use authorization.
            const source = parsed.remoteSourceObserved;
            // A valid remote echo cannot waive local immutable-code custody.
            // Recheck after switching before disarming the fallback timer.
            if (Date.now() >= Date.parse(plan.rollbackAt) - 60_000) {
                throw Error('E_TUNNEL_REMOTE_ACK_UNVERIFIED');
            }
            await verifyPackagedRuntimeCandidate(plan.newRuntimeRoot, plan.targetSha);
            deps.verifyRemoteRuntime = async () =>
                source === plan.targetSha &&
                Date.now() < Date.parse(plan.rollbackAt) - 60_000;
            return (await commitRuntimeCutover(plan, deps)).state;
        }
        throw Error('E_TUNNEL_CUTOVER_CLI');
    });
}
