import { createPrivateKey, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import type { Socket } from 'node:net';
import type { IncomingMessage, RequestListener, ServerResponse } from 'node:http';
import { createServer, type Server as HttpsServer } from 'node:https';
import { TLSSocket } from 'node:tls';
import type { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';

export type ManagedMcpTls = Readonly<{
    ca: Buffer | string;
    server: Readonly<{ cert: Buffer | string; key: Buffer | string }>;
    host: Readonly<{ cert: Buffer | string }>;
}>;

// Commissioning is deliberately narrower than the generic managed TLS API.
const SINGLE_CERT = /^-----BEGIN CERTIFICATE-----\r?\n(?:[A-Za-z0-9+/=]+\r?\n)+-----END CERTIFICATE-----(?:\r?\n)?$/;
const SINGLE_KEY = /^-----BEGIN ((?:RSA |EC )?PRIVATE KEY)-----\r?\n(?:[A-Za-z0-9+/=]+\r?\n)+-----END \1-----(?:\r?\n)?$/;
const SERVER_AUTH = '1.3.6.1.5.5.7.3.1';
const CLIENT_AUTH = '1.3.6.1.5.5.7.3.2';

/** Validate a dedicated direct-issuer PKI before any scoped endpoint is
 * created. Return private copies so an async browser startup cannot change
 * the enrolled identity. OS custody and independent consent are separate. */
export function validateInteractionTlsEnrollment(pki: ManagedMcpTls): ManagedMcpTls {
    try {
        const pem = (value: Buffer | string, pattern: RegExp): Buffer => {
            const bytes = Buffer.from(value);
            if (!bytes.length || bytes.length > 65536 ||
                !pattern.test(new TextDecoder('utf-8', { fatal: true }).decode(bytes))) throw Error();
            return bytes;
        };
        const caBytes = pem(pki.ca, SINGLE_CERT);
        const serverCert = pem(pki.server.cert, SINGLE_CERT);
        const serverKey = pem(pki.server.key, SINGLE_KEY);
        const hostCert = pem(pki.host.cert, SINGLE_CERT);
        const ca = new X509Certificate(caBytes);
        const server = new X509Certificate(serverCert);
        const host = new X509Certificate(hostCert);
        const now = Date.now();
        const valid = (cert: X509Certificate) => {
            const from = Date.parse(cert.validFrom);
            const to = Date.parse(cert.validTo);
            return Number.isFinite(from) && Number.isFinite(to) && from <= now && now < to;
        };
        const role = (cert: X509Certificate, oid: string) =>
            !cert.ca && valid(cert) && cert.checkIssued(ca) && cert.verify(ca.publicKey) &&
            cert.keyUsage?.length === 1 && cert.keyUsage[0] === oid;
        const keys = [ca, server, host].map(cert =>
            cert.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'));
        if (!ca.ca || !valid(ca) || !ca.checkIssued(ca) || !ca.verify(ca.publicKey) ||
            !role(server, SERVER_AUTH) || !role(host, CLIENT_AUTH) ||
            server.checkIP('127.0.0.1') !== '127.0.0.1' ||
            new Set(keys).size !== 3 || !server.checkPrivateKey(createPrivateKey(serverKey))) throw Error();
        return Object.freeze({
            ca: caBytes,
            server: Object.freeze({ cert: serverCert, key: serverKey }),
            host: Object.freeze({ cert: hostCert }),
        });
    } catch {
        throw new Error('E_INTERACTION_ENROLLMENT');
    }
}

/**
 * Authenticates the provisioned host certificate, not the process that holds
 * its private key. The protected OS launcher must establish key custody
 * separately. Never accept a certificate or TLS option from an MCP request.
 */
export function createPinnedMcpHttpsServer(pki: ManagedMcpTls, handler: RequestListener): HttpsServer {
    const host = new X509Certificate(pki.host.cert);
    const pin = host.fingerprint256;
    const notBefore = Date.parse(host.validFrom);
    const notAfter = Date.parse(host.validTo);
    if (!Number.isFinite(notBefore) || !Number.isFinite(notAfter) || notBefore >= notAfter) {
        throw new Error('E_INTERACTION_ENROLLMENT');
    }
    const server = createServer({
        cert: pki.server.cert,
        key: pki.server.key,
        ca: pki.ca,
        requestCert: true,
        rejectUnauthorized: true,
        minVersion: 'TLSv1.2',
        handshakeTimeout: 5000,
        headersTimeout: 10000,
        requestTimeout: 10000,
    }, (req, res) => {
        const peer = req.socket;
        // TLS authenticates the peer at handshake time. A persistent or
        // resumed connection does not extend the pinned identity's validity.
        // Deny before MCP creates a session or dispatches another request.
        const now = Date.now();
        if (!Number.isFinite(now) || now < notBefore || now >= notAfter ||
            !(peer instanceof TLSSocket) || peer.remoteAddress !== '127.0.0.1' ||
            !peer.authorized || peer.getPeerCertificate().fingerprint256 !== pin) {
            res.writeHead(403, { Connection: 'close' }).end();
            return;
        }
        handler(req, res);
    });
    server.maxHeadersCount = 64;
    server.maxConnections = 64;
    return server;
}

export type ManagedMcpListener = Readonly<{
    port: number;
    close: () => Promise<void>;
}>;

const ownedListeners = new WeakSet<HttpsServer>();

/** Start one previously composed managed endpoint. Only a trusted launcher
 * supplies the server and port. No wildcard binding, implicit port fallback,
 * request-driven startup or reuse of a stopped listener is permitted.
 * The optional signal cancels startup; the owner explicitly closes on stop.
 */
export async function startManagedMcpListener(server: HttpsServer, port: number, signal?: AbortSignal): Promise<ManagedMcpListener> {
    if (!Number.isInteger(port) || port < 0 || port > 65535 || server.listening || ownedListeners.has(server)) {
        throw new Error('E_MANAGED_LISTENER_STARTUP');
    }
    signal?.throwIfAborted();
    ownedListeners.add(server);
    const sockets = new Set<Socket>();
    const track = (socket: Socket) => {
        sockets.add(socket);
        socket.once('close', () => sockets.delete(socket));
    };
    server.on('connection', track);
    let closing: Promise<void> | undefined;
    const close = (): Promise<void> => closing ??= new Promise<void>((resolve, reject) => {
        // Stop accepting first. HTTPS closeAllConnections does not cover
        // every pre-handshake TCP connection; destroy those explicitly too.
        server.close(error => {
            server.off('connection', track);
            if (error && (error as NodeJS.ErrnoException).code !== 'ERR_SERVER_NOT_RUNNING') reject(error);
            else resolve();
        });
        server.closeAllConnections();
        for (const socket of sockets) socket.destroy();
    });
    try {
        const listening = once(server, 'listening', { signal });
        server.listen({ host: '127.0.0.1', port, exclusive: true });
        await listening;
        signal?.throwIfAborted();
        const address = server.address();
        if (!address || typeof address === 'string' || address.address !== '127.0.0.1' ||
            (port !== 0 && address.port !== port)) throw new Error('E_MANAGED_LISTENER_STARTUP');
        return Object.freeze({ port: address.port, close });
    } catch (error) {
        await close();
        throw error;
    }
}
/** Transport lifecycle only. Must sit behind authenticated ingress.
 * A new SDK transport must not imply a new native authority or recovery gate.
 */
export function createMcpHttpRequestHandler(createSession: (res: ServerResponse) => Server): RequestListener {
    return (req: IncomingMessage, res: ServerResponse) => {
        if (req.url !== '/mcp') {
            res.writeHead(404).end();
            return;
        }
        void (async () => {
            let mcp: Server | undefined;
            let closing: Promise<void> | undefined;
            const close = () => {
                if (mcp) closing ??= mcp.close().catch(() => {});
                return closing;
            };
            try {
                mcp = createSession(res);
                const transport = new StreamableHTTPServerTransport({
                    sessionIdGenerator: undefined,
                    enableJsonResponse: true,
                });
                res.once('close', () => { void close(); });
                await mcp.connect(transport);
                if (res.destroyed) return;
                await transport.handleRequest(req, res);
            } catch {
                if (!res.headersSent && !res.destroyed) res.writeHead(500).end();
                else if (!res.writableEnded) res.destroy();
            } finally {
                if (res.destroyed || res.writableEnded) await close();
            }
        })();
    };
}
