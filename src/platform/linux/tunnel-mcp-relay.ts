// Linux split-principal stdio transport. The tunnel retains its provider key;
// the desktop MCP process receives only the byte stream through a systemd socket.
import { lstat, realpath } from 'node:fs/promises';
import { createConnection } from 'node:net';
import { once } from 'node:events';
import type { Duplex, Readable, Writable } from 'node:stream';
import { fileURLToPath } from 'node:url';

export const MANAGED_MCP_SOCKET = '/run/rdc-mcp-relay/mcp.sock';

export async function assertManagedSocketCustody(): Promise<void> {
  const uid = process.getuid?.();
  const gid = process.getgid?.();
  if (process.platform !== 'linux' || uid === undefined || uid === 0 || gid === undefined || gid === 0) {
    throw new Error('Invalid relay identity.');
  }
  for (const dir of ['/run', '/run/rdc-mcp-relay']) {
    const entry = await lstat(dir);
    if (await realpath(dir) !== dir || !entry.isDirectory() || entry.uid !== 0 || (entry.mode & 0o022) !== 0) {
      throw new Error('Untrusted relay socket directory.');
    }
  }
  const socket = await lstat(MANAGED_MCP_SOCKET);
  if (!socket.isSocket() || socket.uid !== 0 || socket.gid !== gid || (socket.mode & 0o777) !== 0o660) {
    throw new Error('Untrusted relay socket.');
  }
}

// No protocol inspection, secret lookup, exec, or custom framing. Node streams
// provide backpressure. The input half-close must preserve the response stream.
export function relayMcpBytes(socket: Duplex, input: Readable, output: Writable): Promise<void> {
  return new Promise((resolve, reject) => {
    let settled = false;
    let peerClosed = false;
    let outputFinished = false;
    const finish = () => {
      if (settled || !peerClosed || !outputFinished) return;
      settled = true;
      resolve();
    };
    const failure = () => {
      if (settled) return;
      settled = true;
      input.unpipe(socket);
      input.pause();
      socket.unpipe(output);
      socket.destroy();
      reject(new Error('MCP relay transport failed.'));
    };
    input.on('error', failure);
    output.on('error', failure);
    socket.on('error', failure);
    socket.on('end', () => {
      // Unexpected peer termination must not look like a healthy final response.
      if (!input.readableEnded) failure();
    });
    socket.once('close', (hadError?: boolean) => {
      if (hadError || !socket.readableEnded) {
        failure();
        return;
      }
      peerClosed = true;
      finish();
    });
    output.once('finish', () => {
      outputFinished = true;
      finish();
    });
    output.once('close', () => {
      if (!output.writableFinished) failure();
    });
    input.once('close', () => {
      if (!input.readableEnded) failure();
    });
    socket.pipe(output);
    input.pipe(socket);
  });
}

async function main(): Promise<void> {
  if (process.argv.length !== 2) throw new Error('Unexpected relay arguments.');
  await assertManagedSocketCustody();
  const socket = createConnection({ path: MANAGED_MCP_SOCKET, allowHalfOpen: true });
  const timeout = setTimeout(() => socket.destroy(new Error('Relay connection timed out.')), 10000);
  try {
    await once(socket, 'connect');
    clearTimeout(timeout);
    await relayMcpBytes(socket, process.stdin, process.stdout);
  } finally {
    clearTimeout(timeout);
    socket.destroy();
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main().catch(() => {
    // Never serialize paths, protocol bytes, or child/provider errors.
    process.exitCode = 1;
  });
}
