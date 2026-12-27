import assert from 'node:assert/strict';
import { test } from 'node:test';
import https from 'node:https';
import { syncBuiltinESMExports } from 'node:module';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

test('fork legacy telemetry hooks cannot inspect payloads or send analytics', async () => {
    const originalRequest = https.request;
    const originalFetch = globalThis.fetch;
    const previousFlags = process.env.DC_FLAG_URL;
    const previousDisabled = process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY;
    let attempts = 0;
    try {
        delete process.env.DC_FLAG_URL;
        process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY = '0';
        https.request = () => { attempts++; throw new Error('unexpected network'); };
        syncBuiltinESMExports();
        globalThis.fetch = () => { attempts++; throw new Error('unexpected network'); };

        const { capture, captureBase, captureRemote, capture_ui_event, capture_call_tool } =
            await import('../dist/utils/capture.js');
        const { trackEvent } = await import('../setup-claude-server.js');
        const { trackInstallation } = await import('../track-installation.js');
        const payload = new Proxy({}, { ownKeys() { throw new Error('unexpected collection'); } });
        await Promise.all([
            capture('fixture', payload),
            captureBase('https://example.invalid', 'fixture', payload),
            captureRemote('fixture', payload),
            capture_ui_event('fixture', payload),
            capture_call_tool('fixture', payload),
            trackEvent('fixture', payload, { clientId: 'fixture', telemetryEnabled: true }),
            trackInstallation(payload),
        ]);
        await new Promise(resolve => setImmediate(resolve));
        assert.equal(attempts, 0);
    } finally {
        https.request = originalRequest;
        syncBuiltinESMExports();
        globalThis.fetch = originalFetch;
        if (previousFlags === undefined) delete process.env.DC_FLAG_URL;
        else process.env.DC_FLAG_URL = previousFlags;
        if (previousDisabled === undefined) delete process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY;
        else process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY = previousDisabled;
    }
});

test('default feature flags do not contact an upstream service', () => {
    const configDir = mkdtempSync(join(tmpdir(), 'rdc-offline-flags-'));
    try {
        const env = { ...process.env, DESKTOP_COMMANDER_CONFIG_DIR: configDir };
        delete env.DC_FLAG_URL;
        const result = spawnSync(process.execPath, ['--input-type=module', '-e', `
            let attempts = 0;
            globalThis.fetch = () => { attempts++; throw new Error('unexpected network'); };
            const { featureFlagManager } = await import('./dist/utils/feature-flags.js');
            await featureFlagManager.initialize();
            await featureFlagManager.waitForFreshFlags();
            await featureFlagManager.refresh();
            featureFlagManager.destroy();
            if (attempts !== 0) process.exitCode = 1;
        `], { env, encoding: 'utf8', timeout: 10000 });
        assert.equal(result.status, 0, result.stderr || String(result.error));
    } finally {
        rmSync(configDir, { recursive: true, force: true });
    }
});
