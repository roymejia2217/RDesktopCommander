// Fixed ordinary-user MCP entrypoint, launched under the OS-issued limited
// interactive token. This is NOT the protected SCM entrypoint and cannot
// issue an operator grant, obtain TLS keys or select a native action channel.
import './bootstrap.js';
import { Socket } from 'node:net';
import { once } from 'node:events';

const prefix = '\\\\.\\pipe\\RDesktopCommander.OrdinaryMcp.v1.';
const maxStartup = 30_000;

async function main(): Promise<void> {
    if (process.platform !== 'win32' || process.argv.length !== 3 ||
        !/^[a-f0-9]{32}$/.test(process.argv[2]!) ||
        process.argv[2] === '0'.repeat(32)) throw Error('E_ORDINARY_HOST_STARTUP');

    // The service must create an ACL-protected, first-instance pipe before
    // issuing this fixed entrypoint; the name is only a routing identifier.
    // Only a native-verified creator process/token and retained job may
    // authenticate the connected endpoint. No caller-selectable path.
    const pipe = prefix + process.argv[2]!;
    const socket = new Socket();
    const startup = AbortSignal.timeout(maxStartup);
    try {
        socket.connect(pipe);
        await once(socket, 'connect', { signal: startup });
        startup.throwIfAborted();
        // A separate native issuer creates and owns the first-instance
        // protected pipe, and MUST read these bytes itself, attest the
        // kernel's last writer plus the retained issued-process handle,
        // and only then send the fixed ACK. This proof carries no grant.
        // The first SDK byte must be sent only after acknowledgement so
        // the issuer never consumes or discards an MCP frame.
        const hello = Buffer.alloc(20);
        hello.write('RDO1', 0, 'ascii');
        Buffer.from(process.argv[2]!, 'hex').copy(hello, 4);
        await new Promise<void>((resolve, reject) => {
            socket.write(hello, err => err ? reject(err) : resolve());
        });
        startup.throwIfAborted();
        while (socket.readableLength < 4) {
            await once(socket, 'readable', { signal: startup });
        }
        const ack = socket.read(4);
        if (!Buffer.isBuffer(ack) || ack.toString('ascii') !== 'RDOA' ||
            socket.readableLength !== 0) throw Error('E_ORDINARY_HOST_ISSUER_REJECTED');
        startup.throwIfAborted();
        // Do not load ordinary runtime dependencies before rejecting an
        // untrusted/stale launch shape. Fail closed immediately on bad args.
        const [{ createJdcServer }, { createIssuedLegacyMcpTransport }] =
            await Promise.all([
                import('./server.js'),
                import('./security/issued-legacy-mcp-transport.js'),
            ]);
        const server = createJdcServer();
        await import('./command-manager.js');
        const transport = createIssuedLegacyMcpTransport(socket, socket);
        const terminal = new Promise<void>(resolve => {
            server.onclose = resolve;
            socket.once('end', resolve);
            socket.once('close', resolve);
        });
        try {
            await server.connect(transport);
            startup.throwIfAborted();
            await terminal;
        } finally {
            await server.close().catch(() => {});
            await transport.close().catch(() => {});
        }
    } finally {
        socket.destroy();
    }
}

void main().then(
    () => process.exit(0),
    () => {
        // Never disclose the native pipe, process identity, files or token.
        process.stderr.write('E_ORDINARY_HOST_STARTUP_OR_SHUTDOWN\n');
        process.exit(1);
    },
);
