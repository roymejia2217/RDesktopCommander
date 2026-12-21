import { randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import lockfile from 'proper-lockfile';

/** Local persistence only. A logout generation is not a server revocation
 * receipt, an identity, a credential, or authority to execute remote calls. */
export type ConfigGeneration = string | null;
interface PersistedDeviceConfig {
    deviceId?: string;
    session?: { access_token: string; refresh_token: string | null } | null;
    generation?: ConfigGeneration;
}

export async function readDeviceConfig(file: string): Promise<PersistedDeviceConfig | null> {
    try {
        const text = await fs.readFile(file, 'utf8');
        let config: PersistedDeviceConfig;
        // A JSON parser error can quote the input, including tokens.
        try { config = JSON.parse(text); }
        catch { throw Error('E_REMOTE_CONFIG_INVALID'); }
        if (!config || typeof config !== 'object' || Array.isArray(config) ||
            (config.generation != null && (typeof config.generation !== 'string' ||
                !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(config.generation)))) {
            throw Error('E_REMOTE_CONFIG_INVALID');
        }
        return config;
    } catch (error) {
        if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null;
        throw error;
    }
}

// The same lock coordinates the independent CLI and every cooperating device
// process. The target need not exist (first installation); atomic rename keeps
// readers on a complete record. This is not an OS security boundary against
// a malicious or older process with write permission to the user's profile.
async function withConfigLock<T>(file: string, run: () => Promise<T>): Promise<T> {
    await fs.mkdir(path.dirname(file), { recursive: true });
    const release = await lockfile.lock(file, {
        realpath: false, retries: { retries: 5, factor: 1, minTimeout: 100, maxTimeout: 100 },
    });
    try { return await run(); }
    finally { await release(); }
}

async function atomicReplace(file: string, config: PersistedDeviceConfig) {
    const temp = `${file}.${process.pid}.tmp`;
    // Exclusive creation prevents following a pre-existing temp path and
    // ensures cleanup never removes a file we failed to create.
    const owned = await fs.open(temp, 'wx', 0o600);
    try {
        try { await owned.writeFile(JSON.stringify(config, null, 2)); }
        finally { await owned.close(); }
        await fs.rename(temp, file);
    } finally {
        await fs.rm(temp, { force: true });
    }
}

export function saveDeviceConfig(file: string, expected: ConfigGeneration, config: PersistedDeviceConfig): Promise<boolean> {
    return withConfigLock(file, async () => {
        const current = await readDeviceConfig(file);
        if ((current?.generation ?? null) !== expected) return false;
        await atomicReplace(file, { ...config, generation: expected });
        return true;
    });
}

/** Commit a non-secret tombstone rather than deleting the generation. A
 * queued refresh from before logout can no longer restore the saved session.
 * The explicit CLI logout has no expected generation; a revoked-device
 * cleanup uses the generation it actually loaded and cannot erase a newer
 * enrollment. */
export function clearDeviceConfig(file: string, expected?: ConfigGeneration): Promise<string | undefined> {
    return withConfigLock(file, async () => {
        if (expected !== undefined && ((await readDeviceConfig(file))?.generation ?? null) !== expected) return undefined;
        const generation = randomUUID();
        await atomicReplace(file, { generation, session: null });
        return generation;
    });
}
