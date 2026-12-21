import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, rm, readFile } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { Agent, request } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { makeFixturePki } from './support/t011-pinned-mcp-https.mjs';
import { resolveInteractionAcceptanceRuntime } from './support/interaction-acceptance-runtime.mjs';

const runtime = await resolveInteractionAcceptanceRuntime();
const { startScopedComputerMcpHttpsEndpoint } = await import(runtime.module('dist/security/scoped-computer-host.js'));
const { startScopedInteractionMcpHttpsEndpoint, createPinnedMcpHttpsServer, startManagedMcpListener } =
  await import(runtime.module('dist/server.js'));

async function fixture(run) {
  const dir = await mkdtemp(join(tmpdir(), 'rdc-interaction-enroll-'));
  try {
    await run(await makeFixturePki(dir), dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

function resource() {
  const state = { executions: 0, closes: 0 };
  return { state, computer: {
    signal: new AbortController().signal,
    execute: async () => { state.executions++; return { status: 'denied' }; },
    close: async () => { state.closes++; },
  } };
}
const starters = [
  ['isolated native host', (pki, computer, signal) =>
    startScopedComputerMcpHttpsEndpoint(pki, computer, 0, signal)],
  ['combined interaction host', (pki, computer, signal) =>
    startScopedInteractionMcpHttpsEndpoint(pki, { computer }, 0, signal)],
];

test('interaction enrollment rejects wrong certificate roles, unrelated private key and ambiguous CA before listening', async () => {
  await fixture(async pki => {
    for (const [name, start] of starters) {
      const invalid = [
        { ...pki, host: { cert: pki.server.cert } },
        { ...pki, server: pki.host, host: { cert: pki.wrong.cert } },
        { ...pki, server: { cert: pki.server.cert, key: pki.host.key } },
        { ...pki, ca: pki.host.cert },
        { ...pki, ca: Buffer.concat([pki.ca, pki.ca]) },
        { ...pki, host: { cert: Buffer.concat([pki.host.cert, pki.wrong.cert]) } },
      ];
      for (const value of invalid) {
        const { computer, state } = resource();
        let owner;
        try {
          await assert.rejects(async () => {
            owner = await start(value, computer, new AbortController().signal);
          }, /E_INTERACTION_ENROLLMENT/, name);
          assert.equal(state.executions, 0, name);
          assert.equal(state.closes, 1, name);
        } finally { await owner?.close(); }
      }
    }
  });
});
test('independently issued server and client identities allow scoped endpoint lifecycle', async () => {
  await fixture(async pki => {
    for (const [name, start] of starters) {
      const { computer, state } = resource();
      const grant = new AbortController();
      const owner = await start(pki, computer, grant.signal);
      try { assert.ok(owner.port > 0, name); }
      finally { grant.abort(); await owner.close(); }
      assert.equal(state.executions, 0);
      assert.equal(state.closes, 1);
    }
  });
});

test('distinct certificates that reuse one private key cannot enroll independently', async () => {
  await fixture(async (pki, dir) => {
    const run = (...args) => execFileSync(process.env.JDC_T011_OPENSSL_BIN, args, {
      cwd: dir, stdio: 'ignore', timeout: 10000, windowsHide: true,
    });
    run('req', '-new', '-key', 'host.key', '-subj', '/CN=Shared key server', '-out', 'reuse.csr');
    run('x509', '-req', '-in', 'reuse.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key',
      '-CAcreateserial', '-days', '1', '-sha256', '-extfile', 'server.ext', '-out', 'reuse.pem');
    const invalid = { ...pki, server: { cert: await readFile(join(dir, 'reuse.pem')), key: pki.host.key } };
    for (const [name, start] of starters) {
      const { computer, state } = resource();
      let owner;
      try {
        await assert.rejects(async () => {
          owner = await start(invalid, computer, new AbortController().signal);
        }, /E_INTERACTION_ENROLLMENT/, name);
        assert.equal(state.closes, 1);
        assert.equal(state.executions, 0);
      } finally { await owner?.close(); }
    }
  });
});

for (const [name, clock] of [
  ['expired', cert => Date.parse(cert.validTo)],
  ['not yet valid', cert => Date.parse(cert.validFrom) - 1],
]) {
  test(`an already authenticated keep-alive connection cannot dispatch when the pinned host certificate is ${name}`, async t => {
    await fixture(async pki => {
      let dispatched = 0;
      const server = createPinnedMcpHttpsServer(pki, (_req, res) => {
        dispatched++;
        res.writeHead(200).end();
      });
      const owner = await startManagedMcpListener(server, 0);
      const agent = new Agent({ keepAlive: true, maxSockets: 1, ca: pki.ca, ...pki.host });
      const call = () => new Promise((resolve, reject) => {
        const req = request({ hostname: '127.0.0.1', port: owner.port, path: '/mcp',
          method: 'POST', agent, timeout: 5000 }, res => {
          res.resume();
          res.once('end', () => resolve({ status: res.statusCode, reused: req.reusedSocket }));
          res.once('error', reject);
        });
        req.once('timeout', () => req.destroy(Error('E_FIXTURE_TLS_TIMEOUT')));
        req.once('error', reject);
        req.end();
      });
      try {
        assert.deepEqual(await call(), { status: 200, reused: false });
        assert.equal(dispatched, 1);
        // Advance only the application clock, not the actual TLS handshake.
        // The second request must reuse the real already-authorized socket.
        const invalidTime = clock(new X509Certificate(pki.host.cert));
        const now = t.mock.method(Date, 'now', () => invalidTime);
        try {
          assert.deepEqual(await call(), { status: 403, reused: true });
          assert.equal(dispatched, 1, 'invalid authority must not reach MCP dispatch');
        } finally { now.mock.restore(); }
      } finally {
        agent.destroy();
        await owner.close();
      }
    });
  });
}
