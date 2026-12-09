#!/usr/bin/env node
// Independent, single-purpose recovery owner for a private Windows tunnel
// runtime upgrade. Installed as a separate immutable .mjs beside the recovery
// receipt; executed by the PREVIOUS verified Node runtime, never the candidate.
// It does not provision privileged services, issue GUI grants or read credentials.
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { lstat, readFile, readdir } from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const HEX32 = /^[0-9a-f]{32}$/;
const HEX40 = /^[0-9a-f]{40}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const MAIN = 'Desktop Commander Windows Tunnel';
const MUTEX = 'Global\\RDesktopCommander-Tunnel-Cutover-v1';
type Registration = Readonly<{ executable: string; profileDir: string; profileName: string }>;
type Receipt = Readonly<{
    version: 1; transactionId: string; sourceSha: string; targetSha: string;
    officialClientSha256: string; oldRuntimeRoot: string; newRuntimeRoot: string;
    rollbackEntrypoint: string; rollbackHelperSha256: string;
    originalTaskXmlPath: string; originalTaskXmlSha256: string;
    old: Registration; next: Registration; taskName: typeof MAIN;
    receiptPath: string;
}>;

function windowsFile(value: unknown): value is string {
    return typeof value === 'string' && /^[A-Za-z]:\\[^"\x00-\x1f]+$/.test(value) &&
        path.win32.normalize(value) === value && !value.split('\\').includes('..');
}
function equal(a: Registration, b: Registration) {
    return path.win32.normalize(a.executable).toLowerCase() ===
        path.win32.normalize(b.executable).toLowerCase() &&
        path.win32.normalize(a.profileDir).toLowerCase() ===
        path.win32.normalize(b.profileDir).toLowerCase() &&
        a.profileName === b.profileName;
}
async function exactFile(file: string, max: number): Promise<Buffer> {
    const stat = await lstat(file);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size < 1 || stat.size > max) throw Error();
    const bytes = await readFile(file);
    if (bytes.length !== stat.size) throw Error();
    return bytes;
}
async function digest(file: string): Promise<string> {
    const hash = createHash('sha256');
    for await (const part of createReadStream(file)) hash.update(part);
    return hash.digest('hex');
}
async function loadReceipt(p: string): Promise<Receipt> {
    const raw = JSON.parse((await exactFile(p, 16_384)).toString('utf8'));
    if (!raw || raw.version !== 1 || !HEX32.test(raw.transactionId) ||
        !HEX40.test(raw.sourceSha) || !HEX40.test(raw.targetSha) ||
        !HEX64.test(raw.officialClientSha256) || !HEX64.test(raw.rollbackHelperSha256) ||
        !HEX64.test(raw.originalTaskXmlSha256) || !windowsFile(raw.originalTaskXmlPath) ||
        raw.sourceSha === raw.targetSha ||
        raw.taskName !== MAIN ||
        !windowsFile(raw.oldRuntimeRoot) || !windowsFile(raw.newRuntimeRoot) ||
        !windowsFile(raw.rollbackEntrypoint) || !windowsFile(raw.receiptPath) ||
        !raw.old || !raw.next ||
        !windowsFile(raw.old.executable) || !windowsFile(raw.next.executable) ||
        !windowsFile(raw.old.profileDir) || !windowsFile(raw.next.profileDir) ||
        raw.old.profileName !== raw.next.profileName ||
        !/^[A-Za-z0-9._-]+$/.test(raw.old.profileName) ||
        raw.receiptPath.toLowerCase() !== p.toLowerCase() ||
        raw.rollbackEntrypoint.toLowerCase() !==
            path.win32.normalize(fileURLToPath(import.meta.url)).toLowerCase()) throw Error();
    return raw as Receipt;
}
async function verifyPrevious(receipt: Receipt) {
    const root = receipt.oldRuntimeRoot;
    const manifest = JSON.parse((await exactFile(path.join(root, 'candidate-manifest.json'), 8 * 1024 * 1024)).toString('utf8'));
    if (manifest?.schemaVersion !== 1 ||
        manifest.sourceCommit !== receipt.sourceSha || !Array.isArray(manifest.files) ||
        manifest.entrypoint !== 'dist/index.js' || manifest.runtimeExecutable !== 'runtime/node.exe') throw Error();
    const lookup = new Map<string, { path: string; byteLength: number; sha256: string }>();
    for (const f of manifest.files) {
        if (typeof f?.path !== 'string' || lookup.has(f.path.toLowerCase())) throw Error();
        lookup.set(f.path.toLowerCase(), f);
    }
    // Verify the COMPLETE previous immutable package, not just entrypoints:
    // arbitrary dependency tampering must not enter the old runtime's trusted
    // restore operation. The official package manifest covers every file.
    if (manifest.fileCount !== lookup.size || lookup.size < 2 ||
        lookup.size > 50000) throw Error();
    const seen = new Set<string>();
    async function inspect(dir: string, prefix: string): Promise<void> {
        for (const entry of await readdir(dir, { withFileTypes: true })) {
            if (!entry.isDirectory() && !entry.isFile()) throw Error();
            const name = prefix ? prefix + '/' + entry.name : entry.name;
            if (!/^[a-zA-Z0-9._@/+-]+$/.test(name) ||
                name.split('/').includes('..') || name.split('/').includes('.')) throw Error();
            const target = path.join(dir, entry.name);
            const info = await lstat(target);
            if (info.isSymbolicLink()) throw Error();
            if (entry.isDirectory()) {
                if (!info.isDirectory()) throw Error();
                await inspect(target, name);
                continue;
            }
            if (!info.isFile()) throw Error();
            if (name === 'candidate-manifest.json') continue;
            const record = lookup.get(name.toLowerCase());
            if (!record || record.path !== name ||
                !HEX64.test(record.sha256) ||
                !Number.isInteger(record.byteLength) ||
                record.byteLength < 0 || info.size !== record.byteLength ||
                seen.has(name.toLowerCase())) throw Error();
            seen.add(name.toLowerCase());
        }
    }
    await inspect(root, '');
    if (seen.size !== lookup.size) throw Error();
    const names = [...seen];
    for (let i = 0; i < names.length; i += 16) {
        await Promise.all(names.slice(i, i + 16).map(async name => {
            const expected = lookup.get(name);
            if (!expected || await digest(path.join(root, ...expected.path.split('/'))) !==
                expected.sha256) throw Error();
        }));
    }
    const origin = JSON.parse((await exactFile(
        path.join(root, 'dist', 'build-provenance.json'), 64 * 1024)).toString('utf8'));
    if (origin.sourceCommit !== receipt.sourceSha || origin.workspaceClean !== true) throw Error();
    if (await digest(receipt.old.executable) !== receipt.officialClientSha256 ||
        await digest(fileURLToPath(import.meta.url)) !== receipt.rollbackHelperSha256) throw Error();
    if (!windowsFile(receipt.originalTaskXmlPath) ||
        path.win32.dirname(receipt.originalTaskXmlPath).toLowerCase() !==
            path.win32.dirname(receipt.receiptPath).toLowerCase() ||
        path.win32.basename(receipt.originalTaskXmlPath).toLowerCase() !== 'original-task.xml' ||
        await digest(receipt.originalTaskXmlPath) !== receipt.originalTaskXmlSha256) throw Error();
}
async function withRecoveryMutex(receipt: Receipt, f: () => Promise<string>): Promise<string> {
    const require = createRequire(path.join(receipt.oldRuntimeRoot, 'package.json'));
    const koffi = require('koffi');
    const api = koffi.load('kernel32.dll');
    const create = api.func('__stdcall', 'CreateMutexW', 'void *', ['void *','int','str16']);
    const wait = api.func('__stdcall', 'WaitForSingleObject','uint32_t',['void *','uint32_t']);
    const release = api.func('__stdcall','ReleaseMutex','int',['void *']);
    const close = api.func('__stdcall','CloseHandle','int',['void *']);
    const mutex = create(null,0,MUTEX);
    if (!mutex) throw Error();
    let acquired = false;
    try {
        const state = wait(mutex,120_000);
        // An abandoned mutex denotes a crashed cutover. Recovery is the ONLY
        // operation allowed to reconcile it after verifying the exact owner.
        if (state !== 0 && state !== 0x80) throw Error();
        acquired = true;
        return await f();
    } finally {
        if (acquired) release(mutex);
        close(mutex);
    }
}
async function restore(receipt: Receipt): Promise<string> {
    await verifyPrevious(receipt);
    const root = receipt.oldRuntimeRoot;
    const schedulerModule = pathToFileURL(path.join(root, 'dist',
        'platform', 'windows', 'scheduled-task.js')).href;
    const statusModule = pathToFileURL(path.join(root, 'dist', 'platform', 'windows', 'tunnel-status.js')).href;
    const nativeModule = pathToFileURL(path.join(root, 'dist', 'platform', 'windows', 'tunnel-lifecycle.js')).href;
    const [{ installWindowsScheduledTask, resolveSchtasksExecutable },
        { observeWindowsTunnelTaskRegistration, getWindowsTunnelTaskEnabled, parseWindowsTunnelTaskRegistration },
        { requestWindowsTunnelStopForRestart, requestWindowsTunnelStartForRestart }] = await Promise.all([
        import(schedulerModule), import(statusModule), import(nativeModule),
    ]);
    const originalXml = (await exactFile(receipt.originalTaskXmlPath, 512 * 1024)).toString('utf8');
    const prevProfile = receipt.old.profileDir;
    const occurrences = originalXml.split(prevProfile);
    if (occurrences.length !== 2 || prevProfile.length < 4) throw Error();
    const targetXml = occurrences.join(receipt.next.profileDir);
    if (!equal(parseWindowsTunnelTaskRegistration(originalXml), receipt.old) ||
        !equal(parseWindowsTunnelTaskRegistration(targetXml), receipt.next)) throw Error();
    const require = createRequire(path.join(root, 'package.json'));
    const { XMLParser } = require('fast-xml-parser');
    const parse = (xml: string) => new XMLParser({
        ignoreAttributes: true, removeNSPrefix: true, processEntities: true,
    }).parse(xml)?.Task;
    const originalTask = parse(originalXml);
    const targetTask = parse(targetXml);
    if (!originalTask || !targetTask ||
        !originalTask.Principals?.Principal ||
        originalTask.Principals.Principal.LogonType !== 'S4U' ||
        originalTask.Principals.Principal.UserId !== targetTask.Principals.Principal.UserId ||
        originalTask.Principals.Principal.RunLevel === 'HighestAvailable') throw Error();
    const executive = promisify(execFile);
    async function readCurrentTaskXml() {
        const out = await executive(resolveSchtasksExecutable(),
            ['/Query', '/TN', MAIN, '/XML'],
            { encoding: 'utf8', windowsHide: true, timeout: 15000, maxBuffer: 512 * 1024 });
        return out.stdout;
    }
    function samePolicy(current: unknown, expected: unknown): boolean {
        const a = current as Record<string, unknown>;
        const b = expected as Record<string, unknown>;
        if (!a || !b) return false;
        return ['Actions', 'Principals', 'Settings', 'Triggers'].every(
            name => JSON.stringify(a[name]) === JSON.stringify(b[name]));
    }
    return withRecoveryMutex(receipt, async () => {
        const observed = await observeWindowsTunnelTaskRegistration(MAIN);
        const current: Registration = observed.registration;
        if (!equal(current, receipt.old) && !equal(current, receipt.next)) throw Error();
        const currentXml = await readCurrentTaskXml();
        const currentDoc = parse(currentXml);
        if (!samePolicy(currentDoc, equal(current, receipt.old) ? originalTask : targetTask)) throw Error();
        const enabled: boolean = await getWindowsTunnelTaskEnabled(MAIN);
        if (!enabled) return 'operator_stop_retained';
        if (!equal(current, receipt.old)) {
            await requestWindowsTunnelStopForRestart(MAIN);
            // Restore the *previous* OS Scheduler definition byte-for-byte.
            // Never call tunnel install: its doctor requires the remote
            // provider and may replace a separate restart supervisor.
            await installWindowsScheduledTask({
                taskName: MAIN,
                taskXml: originalXml,
                tempPrefix: 'rdc-tunnel-offline-rollback-',
                replaceExisting: true,
            });
            const restored = await observeWindowsTunnelTaskRegistration(MAIN);
            if (!equal(restored.registration, receipt.old)) throw Error();
        }
        await requestWindowsTunnelStartForRestart(MAIN);
        return 'previous_runtime_restart_requested';
    });
}
async function main(): Promise<void> {
    if (process.platform !== 'win32' || process.argv.length !== 4 ||
        process.argv[2] !== '--receipt' || !windowsFile(process.argv[3])) throw Error();
    const receipt = await loadReceipt(process.argv[3]);
    const result = await restore(receipt);
    process.stdout.write('RDC_TUNNEL_RECOVERY=' + result + '\n');
}
void main().catch(() => {
    process.stderr.write('E_TUNNEL_RECOVERY_DENIED\n');
    process.exitCode = 1;
});
