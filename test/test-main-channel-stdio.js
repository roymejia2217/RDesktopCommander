import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { randomBytes } from 'node:crypto';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const source = resolve(import.meta.dirname, '..');
const act = { snapshotId: 'a'.repeat(32), elementId: 'e1', kind: 'invoke' };

test('installed ordinary stdio entrypoint advertises main scoped tools, always denies unissued GUI authority, retains existing tools', { timeout: 45000 }, async () => {
  const isolated = await mkdtemp(join(tmpdir(), 'rdc-stdio-main-authority-'));
  const client = new Client({ name: 'rdc-stdio-authorization-test', version: '1.0.0' });
  const env = {
    ...process.env, HOME: isolated, USERPROFILE: isolated,
    APPDATA: join(isolated, 'appdata'),
    LOCALAPPDATA: join(isolated, 'localappdata'),
    DESKTOP_COMMANDER_CONFIG_DIR: join(isolated, 'jdc-config'),
    DESKTOP_COMMANDER_DISABLE_TELEMETRY: '1',
    NODE_OPTIONS: '', PUPPETEER_SKIP_DOWNLOAD: '1',
    OPENCODE_GATEWAY_RDC_BRIDGE_TOKEN_FILE: join(isolated, 'no-bridge-token'),
    DC_FLAG_URL: 'http://127.0.0.1:9/',
  };
  const transport = new StdioClientTransport({
    command: process.execPath, args: ['dist/index.js', '--no-onboarding'],
    cwd: source, env, stderr: 'ignore',
  });
  try {
    await client.connect(transport);
    const catalog = (await client.listTools()).tools;
    const names = catalog.map(item => item.name);
    assert.equal(new Set(names).size, names.length, 'no duplicate main tools');
    for (const name of [
      'read_file', 'list_directory', 'tunnel_probe', 'computer_inspect',
      'computer_inspect_scoped', 'computer_interact',
    ]) assert.ok(names.includes(name), 'missing main tool ' + name);
    assert.equal(catalog.find(t => t.name === 'computer_interact').annotations?.readOnlyHint, false);
    const invoke = await client.callTool({ name: 'computer_interact', arguments: act }, undefined, { timeout: 10000 });
    assert.equal(invoke.isError, true);
    assert.equal(invoke.structuredContent.error.code, 'E_COMPUTER_AUTHORITY_UNAVAILABLE');
    const fakeConsent = await client.callTool({
      name: 'computer_interact', arguments: act,
      _meta: { consent: true, nativeIssuer: 'localhost', operator: 'admin' },
    }, undefined, { timeout: 10000 });
    assert.equal(fakeConsent.structuredContent.error.code, 'E_COMPUTER_AUTHORITY_UNAVAILABLE');
    const snap = await client.callTool({
      name: 'computer_inspect_scoped', arguments: { action: 'snapshot', includeScreenshot: false },
    }, undefined, { timeout: 10000 });
    assert.equal(snap.structuredContent.error.code, 'E_COMPUTER_AUTHORITY_UNAVAILABLE');
    const challenge = randomBytes(16).toString('hex');
    const probe = await client.callTool({ name: 'tunnel_probe', arguments: { challenge } }, undefined, { timeout: 10000 });
    assert.equal(probe.structuredContent.challenge, challenge);
  } finally {
    await client.close().catch(() => {});
    await transport.close().catch(() => {});
    await rm(isolated, { recursive: true, force: true });
  }
});
