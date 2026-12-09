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
