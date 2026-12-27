import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createServer, createConnection } from 'node:net';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Readable, Writable, PassThrough, duplexPair } from 'node:stream';
import { relayMcpBytes } from '../dist/platform/linux/tunnel-mcp-relay.js';

async function fixture(t, handler) {
  const directory = await mkdtemp(path.join(tmpdir(), 'rdc-relay-'));
  const server = createServer({ allowHalfOpen: true }, handler);
  const address = path.join(directory, 'mcp.sock');
  const listening = once(server, 'listening');
  server.listen(address);
  await listening;
  const client = createConnection({ path: address, allowHalfOpen: true });
  await once(client, 'connect');
  t.after(async () => {
    client.destroy();
    await new Promise(resolve => server.close(resolve));
    await rm(directory, { recursive: true, force: true });
  });
  return client;
}

test('MCP relay preserves binary bytes and response after input half-close', { skip: process.platform !== 'linux', timeout: 5000 }, async t => {
  const bytes = Buffer.alloc(256 * 1024);
  for (let i = 0; i < bytes.length; i++) bytes[i] = i % 256;
  const client = await fixture(t, peer => {
    const received = [];
    peer.on('data', chunk => received.push(chunk));
    peer.on('end', () => peer.end(Buffer.concat(received)));
  });
  const chunks = [];
  const output = new Writable({
    write(chunk, _encoding, callback) { chunks.push(Buffer.from(chunk)); setImmediate(callback); },
  });
  await relayMcpBytes(client, Readable.from([bytes]), output);
  assert.deepEqual(Buffer.concat(chunks), bytes);
});

test('MCP relay rejects premature peer EOF without waiting for local stdin', { skip: process.platform !== 'linux', timeout: 5000 }, async t => {
  const client = await fixture(t, peer => { peer.end(); peer.resume(); });
  const input = new PassThrough();
  const output = new Writable({ write(_chunk, _encoding, callback) { callback(); } });
  await assert.rejects(relayMcpBytes(client, input, output), /MCP relay transport failed/);
  assert.equal(input.isPaused(), true);
  input.destroy();
  output.destroy();
});

test('in-memory relay flushes the complete response and rejects early termination', { timeout: 5000 }, async () => {
  const bytes = Buffer.alloc(256 * 1024, 0x97);
  const [client, peer] = duplexPair();
  const received = [];
  peer.on('data', chunk => received.push(chunk));
  peer.on('end', () => peer.end(Buffer.concat(received)));
  const chunks = [];
  const output = new Writable({
    write(chunk, _encoding, callback) { chunks.push(Buffer.from(chunk)); setImmediate(callback); },
  });
  await relayMcpBytes(client, Readable.from([bytes]), output);
  assert.deepEqual(Buffer.concat(chunks), bytes);

  const [otherClient, otherPeer] = duplexPair();
  const input = new PassThrough();
  const sink = new Writable({ write(_chunk, _encoding, callback) { callback(); } });
  const relay = relayMcpBytes(otherClient, input, sink);
  otherPeer.end();
  await assert.rejects(relay, /MCP relay transport failed/);
  assert.equal(input.isPaused(), true);
  input.destroy();
  sink.destroy();
  otherPeer.destroy();
});
