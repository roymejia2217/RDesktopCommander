import { addAbortListener } from 'node:events';
import { closeSync } from 'node:fs';
import { Socket } from 'node:net';
import type { Readable, Writable } from 'node:stream';
import { createIssuedScopedComputerSession } from '../handlers/scoped-computer.js';
import type { MainChannelComputerLease } from './main-channel-computer-gateway.js';
import { closeOwnedStream, createIssuedLegacyMcpTransport } from './issued-legacy-mcp-transport.js';
import { startProtectedMainIngressEndpoint } from './protected-main-ingress.js';
import type { ManagedMcpTls } from './managed-mcp-http.js';

type AdmissionOwner = Readonly<{ admit: (lease: MainChannelComputerLease) => void }>;
const consumed = new WeakSet<Readable | Writable>();

/**
 * Attach one independently authenticated native owner channel after the
 * protected listener is ready. R announces readiness, G releases exactly
 * one lease after the native owner confirms consent; A acknowledges admission.
 * EOF, malformed bytes,
 * cancellation and unknown outcomes permanently retire this channel.
 *
 * R/G are sequencing, NOT authentication. The caller must obtain the
 * connected streams from the protected native issuer, never an MCP request,
 * environment variable, socket name or an ordinary process. A later grant
 * requires a newly issued channel. No ordinary stream participates here.
 */
export function attachIssuedNativeLease(
    owner: AdmissionOwner, input: Readable, output: Writable, ownerSignal: AbortSignal,
) {
    if (ownerSignal.aborted || consumed.has(input) || consumed.has(output) ||
        input.destroyed || input.readableEnded || output.destroyed || output.writableEnded) {
        throw Error('E_MAIN_NATIVE_CHANNEL');
    }
    consumed.add(input);
    consumed.add(output);
    let phase: 'pending' | 'admitted' | 'closed' = 'pending';
    let ready = false;
    let session: ReturnType<typeof createIssuedScopedComputerSession> | undefined;
    let subscription: ReturnType<typeof addAbortListener> | undefined;
    let closing: Promise<void> | undefined;
    let resolveAdmission!: (status: 'admitted' | 'denied') => void;
    const admission = new Promise<'admitted' | 'denied'>(resolve => { resolveAdmission = resolve; });
    let resolveClosed!: () => void;
    let rejectClosed!: (error: unknown) => void;
    const closed = new Promise<void>((resolve, reject) => { resolveClosed = resolve; rejectClosed = reject; });
    void closed.catch(() => {});
    const close = (): Promise<void> => {
        if (closing) return closing;
        phase = 'closed';
        input.off('readable', receive);
        subscription?.[Symbol.dispose]();
        resolveAdmission('denied');
        closing = Promise.resolve().then(async () => {
            const results = await Promise.allSettled([...new Set<Readable | Writable>([input, output])].map(closeOwnedStream));
            if (results.some(result => result.status === 'rejected')) throw Error('E_MAIN_NATIVE_SHUTDOWN');
        });
        // Fence synchronous dispatch before returning to the event loop.
        // The installed promise makes callbacks from session.close reentrant.
        session?.close();
        void closing.then(resolveClosed, rejectClosed);
        return closing;
    };
    const retire = () => { void close().catch(() => {}); };
    const receive = () => {
        if (phase !== 'pending' || !ready) return;
        let marker: unknown;
        try { marker = input.read(); } catch { retire(); return; }
        if (marker === null) return;
        if (!Buffer.isBuffer(marker) || !marker.equals(Buffer.from('G')) || ownerSignal.aborted) {
            retire();
            return;
        }
        // Handoff the paused stream to the existing bounded native semantic
        // protocol, without consuming bytes through a second async iterator.
        input.off('readable', receive);
        try {
            session = createIssuedScopedComputerSession(input, output, retire);
            if (session.signal.aborted) throw Error();
            const ownedSession = session;
            owner.admit(Object.freeze({
                execute: ownedSession.execute,
                signal: ownedSession.signal,
                close,
            }));
            if (ownedSession.signal.aborted || ownerSignal.aborted) throw Error();
            phase = 'admitted';
            // Queue A before any external action can enter this event loop.
            // The native relay waits for this exact byte before reading frames.
            output.write(Buffer.from('A'), error => {
                if (error || ownedSession.signal.aborted || ownerSignal.aborted) return retire();
                resolveAdmission('admitted');
            });
        } catch { retire(); }
    };
    input.on('error', retire);
    input.on('end', retire);
    input.on('close', retire);
    output.on('error', retire);
    output.on('finish', retire);
    output.on('close', retire);
    input.on('readable', receive);
    subscription = addAbortListener(ownerSignal, retire);
    if (ownerSignal.aborted || input.readableLength !== 0) retire();
    else {
        // Do not accept G until the R write has completed. Any G that
        // arrives while that write drains remains buffered, not dispatched.
        try {
            output.write(Buffer.from('R'), error => {
                if (error || ownerSignal.aborted) return retire();
                ready = true;
                receive();
            });
        } catch { retire(); }
    }
    return Object.freeze({ admission, closed, close });
}

/** Transfer a fixed Windows inherited stdio descriptor to the socket.
 * libuv uv_pipe_open duplicates descriptors 0–2 on Windows specifically
 * to avoid closing the original CRT descriptor when uv_close runs:
 * https://github.com/nodejs/node/blob/v24.18.0/deps/uv/src/win/pipe.c#L2264-L2281
 * This isolated host never uses process.stdin/stdout as Node stdio.
 * Without closing the original, retiring the JS socket leaves a live
 * kernel pipe until the entire protected ingress process terminates.
 */
function takeInheritedWindowsDuplex(fd: 0 | 1): Socket {
    if (process.platform !== 'win32') throw Error('E_MAIN_INGRESS_PLATFORM');
    const socket = new Socket({ fd, readable: true, writable: true });
    try {
        closeSync(fd);
        return socket;
    } catch {
        socket.destroy();
        throw Error('E_MAIN_INGRESS_DESCRIPTOR');
    }
}

/**
 * Fixed inherited descriptors only. stdin is the native admission/semantic
 * channel; stdout is a distinct duplex ordinary MCP channel. stderr remains
 * diagnostics. The OS issuer owns both channels and the child job.
 * This entry is not an ordinary command or a production service registration.
 */
export async function startInheritedMainIngress(pki: ManagedMcpTls, port: number, ownerSignal: AbortSignal) {
    ownerSignal.throwIfAborted();
    const native = takeInheritedWindowsDuplex(0);
    // Attach error observers before asynchronous endpoint startup.
    const lifetime = new AbortController();
    const signal = AbortSignal.any([ownerSignal, lifetime.signal]);
    const earlyNativeFailure = () => { lifetime.abort(); };
    native.on('error', earlyNativeFailure);
    native.on('close', earlyNativeFailure);
    let legacy: Socket | undefined;
    let endpoint: Awaited<ReturnType<typeof startProtectedMainIngressEndpoint>> | undefined;
    let lease: ReturnType<typeof attachIssuedNativeLease> | undefined;
    try {
        legacy = takeInheritedWindowsDuplex(1);
        endpoint = await startProtectedMainIngressEndpoint(pki, createIssuedLegacyMcpTransport(legacy, legacy), port, signal);
        signal.throwIfAborted();
        // The native channel has an independent lifetime from here onward.
        native.off('error', earlyNativeFailure);
        native.off('close', earlyNativeFailure);
        lease = attachIssuedNativeLease(endpoint, native, native, signal);
        const nativeLease = lease;
        const ingress = endpoint;
        const close = async () => {
            lifetime.abort();
            const results = await Promise.allSettled([nativeLease.close(), ingress.close()]);
            if (results.some(result => result.status === 'rejected')) throw Error('E_MAIN_INGRESS_SHUTDOWN');
        };
        const closed = ingress.closed.then(close, async () => {
            await close().catch(() => {});
            throw Error('E_MAIN_INGRESS_SHUTDOWN');
        });
        void closed.catch(() => {});
        return Object.freeze({ port: ingress.port, closed, close });
    } catch {
        lifetime.abort();
        await Promise.allSettled([lease?.close(), endpoint?.close(), closeOwnedStream(native),
            ...(legacy ? [closeOwnedStream(legacy)] : [])]);
        throw Error('E_MAIN_INGRESS_STARTUP');
    }
}
