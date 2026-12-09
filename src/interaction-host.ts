// Fixed startup entrypoint for the independently issued SCM host child.
// The native service verifies installed payload and key custody before
// launching this process. This is never an ordinary CLI or MCP command.
import { open } from 'node:fs/promises';
import { startInheritedInteractionHost } from './security/inherited-interaction-host.js';
import { startInheritedMainIngress } from './security/inherited-main-ingress.js';
import { validateInteractionTlsEnrollment } from './security/managed-mcp-http.js';

type EnrollmentFolder = 'pki' | 'pki.pending';
async function read(folder: EnrollmentFolder, name: string, limit: number): Promise<Buffer> {
    const file = await open(new URL('../' + folder + '/' + name, import.meta.url), 'r');
    try {
        const info = await file.stat();
        if (!info.isFile() || info.size < 1 || info.size > limit) throw Error('E_INTERACTION_PKI');
        const bytes = await file.readFile();
        if (bytes.length !== info.size) throw Error('E_INTERACTION_PKI');
        return bytes;
    } finally { await file.close(); }
}

async function readEnrollment(folder: EnrollmentFolder) {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(await read(folder, 'port.txt', 5));
    const port = Number(text);
    if (!Number.isInteger(port) || port < 1024 || port > 65535 || String(port) !== text) {
        throw Error('E_INTERACTION_STARTUP');
    }
    const pki = validateInteractionTlsEnrollment({
        ca: await read(folder, 'ca.pem', 65536),
        server: { cert: await read(folder, 'server.pem', 65536), key: await read(folder, 'server.key', 65536) },
        host: { cert: await read(folder, 'host.pem', 65536) },
    });
    return { port, pki };
}

async function main(): Promise<void> {
    // The administrative registrar validates only the fixed staging folder.
    // This branch has no inherited-channel, listener or grant authority.
    if (process.argv.length === 3 && process.argv[2] === '--validate-enrollment') {
        await readEnrollment('pki.pending');
        return;
    }
    // Read-only installed-custody preflight: no inherited channel, listener,
    // action grant or service. A separate native admin owner pins the exact
    // protected host inventory while this validator checks the final files.
    if (process.argv.length === 3 && process.argv[2] === '--verify-installed') {
        await readEnrollment('pki');
        return;
    }
    const issuedMain = process.argv.length === 3 && process.argv[2] === '--issued-main';
    if (process.platform !== 'win32' || !(process.argv.length === 2 || issuedMain)) {
        throw Error('E_INTERACTION_STARTUP');
    }
    // This option selects only a *fixed* installed binary route. It does
    // not authorize a session: SCM launch custody, protected host PKI,
    // two preconnected private OS handles and an actual operator-issued G
    // are all independently required before native tools can execute.
    const { port, pki } = await readEnrollment('pki');
    const grant = new AbortController();
    const owner = issuedMain
        ? await startInheritedMainIngress(pki, port, grant.signal)
        : await startInheritedInteractionHost(pki, port, grant.signal);
    try { await owner.closed; }
    finally { grant.abort(); await owner.close(); }
}

void main().catch(() => {
    // Never disclose certificate/key data, installed paths or request content.
    process.stderr.write('E_INTERACTION_HOST_STARTUP_OR_SHUTDOWN\n');
    process.exitCode = 1;
});
