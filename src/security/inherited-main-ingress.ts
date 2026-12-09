import { addAbortListener, once } from 'node:events';
import { Socket } from 'node:net';
import { timingSafeEqual } from 'node:crypto';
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


type PersistentAdmissionOwner = AdmissionOwner & Readonly<{ revoke: () => Promise<void> }>;
const leasePipePrefix = '\\\\.\\pipe\\RDesktopCommander.MainLease.v1.';
const maxOffers = 1024;
const startupBudget = 15_000;

/** Read a bounded exact field without prefetching from the next protocol
 * stage. The stream must be owned, paused, binary and have no other reader. */
function readField(input: Readable, size: number, signal: AbortSignal): Promise<Buffer> {
    return new Promise((resolve, reject) => {
        let subscription: ReturnType<typeof addAbortListener> | undefined;
        let done = false;
        const finish = (value?: Buffer) => {
            if (done) return;
            done = true;
            subscription?.[Symbol.dispose]();
            input.off('readable', receive);
            input.off('error', fail);
            input.off('end', fail);
            input.off('close', fail);
            if (value) resolve(value); else reject(Error('E_MAIN_CONTROL_FIELD'));
        };
        const fail = () => finish();
        const receive = () => {
            if (signal.aborted) return fail();
            try {
                const bytes: unknown = input.read(size);
                if (bytes !== null) {
                    if (!Buffer.isBuffer(bytes) || bytes.length !== size) return fail();
                    finish(bytes);
                } else if (input.destroyed || input.readableEnded) fail();
            } catch { fail(); }
        };
        input.on('readable', receive);
        input.on('error', fail);
        input.on('end', fail);
        input.on('close', fail);
        subscription = addAbortListener(signal, fail);
        receive();
    });
}

function writeField(output: Writable, bytes: Buffer, signal: AbortSignal): Promise<void> {
    return new Promise((resolve, reject) => {
        let subscription: ReturnType<typeof addAbortListener> | undefined;
        let done = false;
        const finish = (ok: boolean) => {
            if (done) return;
            done = true;
            subscription?.[Symbol.dispose]();
            output.off('error', fail);
            output.off('close', fail);
            output.off('finish', fail);
            if (ok && !signal.aborted) resolve(); else reject(Error('E_MAIN_CONTROL_FIELD'));
        };
        const fail = () => finish(false);
        output.on('error', fail);
        output.on('close', fail);
        output.on('finish', fail);
        subscription = addAbortListener(signal, fail);
        try {
            if (signal.aborted || output.destroyed || output.writableEnded) fail();
            else output.write(bytes, error => finish(!error));
        } catch { fail(); }
    });
}

/**
 * Persistent inherited control: R announces the already bound main ingress.
 * I + 16-byte fresh pipe ID + 32-byte random server proof is an offer from
 * the independently authenticated native owner, never from MCP. The fresh
 * server must attest the exact protected child before disclosing that proof.
 * The pipe is local, one-shot, first-instance, and must be owned by the
 * native issuer. A name is NOT authority: H requests the proof, which is
 * compared against the inherited offer before the existing R/G/A handshake.
 * T + ID acknowledges JS retirement only; the native issuer must separately
 * verify kernel retirement before issuing the next I.
 *
 * A malformed, overlapping or replayed offer, bad proof, or control loss
 * retires the controller. Ordinary MCP survives individual lease retirement.
 * The caller must tie controller death to the persistent owner lifetime.
 */
export function startIssuedMainLeaseControl(
    owner: PersistentAdmissionOwner, input: Readable, output: Writable, ownerSignal: AbortSignal,
) {
    if (process.platform !== 'win32' || ownerSignal.aborted ||
        consumed.has(input) || consumed.has(output) || input.destroyed || input.readableEnded ||
        output.destroyed || output.writableEnded) throw Error('E_MAIN_NATIVE_CHANNEL');
    consumed.add(input);
    consumed.add(output);
    const lifetime = new AbortController();
    const signal = AbortSignal.any([ownerSignal, lifetime.signal]);
    const ids = new Set<string>();
    let socket: Socket | undefined;
    let lease: ReturnType<typeof attachIssuedNativeLease> | undefined;
    let busy = false;
    let requestedClose = false;
    let closing: Promise<void> | undefined;
    const close = (): Promise<void> => {
        if (closing) return closing;
        requestedClose = true;
        closing = Promise.resolve().then(async () => {
            const results = await Promise.allSettled([
                lease?.close(), owner.revoke(),
                ...[...new Set<Readable | Writable>([input, output, ...(socket ? [socket] : [])])].map(closeOwnedStream),
            ]);
            if (results.some(result => result.status === 'rejected')) throw Error('E_MAIN_NATIVE_SHUTDOWN');
        });
        lifetime.abort();
        return closing;
    };
    // Control loss is terminal even while waiting for a native reply or
    // retirement. Do not turn a failed control channel into a fresh grant.
    const lost = () => { lifetime.abort(); };
    const unexpected = () => {
        if (!busy) return;
        if (input.readableLength !== 0) lost();
        // In paused readable mode, EOF may not emit end until read(0).
        // Observe it even when the semantic lease owns the active request.
        else input.read(0);
    };
    input.on('error', lost);
    input.on('end', lost);
    input.on('close', lost);
    output.on('error', lost);
    output.on('finish', lost);
    output.on('close', lost);
    input.on('readable', unexpected);
    const subscription = addAbortListener(ownerSignal, lost);
    const loop = async () => {
        await writeField(output, Buffer.from('R'), signal);
        for (;;) {
            const offer = await readField(input, 49, signal);
            busy = true;
            try {
                const id = offer.subarray(1,17).toString('hex');
                const proof = offer.subarray(17);
                if (offer[0] !== 0x49 || id === '0'.repeat(32) || proof.every(byte => byte === 0) ||
                    ids.has(id) || ids.size >= maxOffers || input.readableLength !== 0) throw Error();
                ids.add(id);
                const startup = AbortSignal.any([signal, AbortSignal.timeout(startupBudget)]);
                // Use only the fixed local pipe namespace, never a caller
                // pathname, server address, environment or reconnect loop.
                const next = new Socket();
                socket = next;
                next.on('error', () => {}); // handled by awaited events/lease
                const stopStartup = addAbortListener(startup, () => next.destroy());
                try {
                    next.connect(leasePipePrefix + id);
                    await once(next, 'connect', { signal: startup });
                    await writeField(next, Buffer.from('H'), startup);
                    const witness = await readField(next, 32, startup);
                    const authentic = timingSafeEqual(witness, proof);
                    witness.fill(0);
                    if (!authentic || next.readableLength !== 0) throw Error();
                    startup.throwIfAborted();
                    lease = attachIssuedNativeLease(owner, next, next, signal);
                    // The startup deadline only governs admission; the live
                    // worker's own independent native lease governs actions.
                    await lease.admission;
                    startup.throwIfAborted();
                } finally { stopStartup[Symbol.dispose](); }
                await lease.closed;
                await owner.revoke();
                signal.throwIfAborted();
                lease = undefined;
                socket = undefined;
                busy = false;
                await writeField(output, Buffer.concat([Buffer.from('T'), offer.subarray(1,17)]), signal);
            } finally { offer.fill(0); }
        }
    };
    const closed = loop().then(close, async () => {
        const intentional = requestedClose || ownerSignal.aborted;
        await close();
        if (!intentional) throw Error('E_MAIN_NATIVE_CONTROL');
    }).finally(() => {
        subscription[Symbol.dispose]();
        input.off('readable', unexpected);
    });
    void closed.catch(() => {});
    return Object.freeze({ close, closed });
}

/** Windows libuv duplicates inherited fd 0–2 for its stream, and its
 * filesystem close intentionally does not close those original CRT fds.
 * The native server-side owner MUST disconnect and destroy the pipe at
 * retirement. A JS socket close alone cannot certify kernel revocation.
 * https://github.com/nodejs/node/blob/v24.18.0/deps/uv/src/win/pipe.c
 * https://github.com/libuv/libuv/blob/v1.x/src/win/fs.c
 */
/**
 * Fixed inherited descriptors only. stdin is the native admission/semantic
 * channel; stdout is a distinct duplex ordinary MCP channel. stderr remains
 * diagnostics. The OS issuer owns both channels and the child job.
 * This entry is not an ordinary command or a production service registration.
 */
export function startInheritedMainIngress(pki: ManagedMcpTls, port: number, ownerSignal: AbortSignal) {
    return startOwnedInheritedIngress(pki, port, ownerSignal, false);
}

export function startPersistentInheritedMainIngress(pki: ManagedMcpTls, port: number, ownerSignal: AbortSignal) {
    return startOwnedInheritedIngress(pki, port, ownerSignal, true);
}

async function startOwnedInheritedIngress(pki: ManagedMcpTls, port: number, ownerSignal: AbortSignal, persistent: boolean) {
    ownerSignal.throwIfAborted();
    if (process.platform !== 'win32') throw Error('E_MAIN_INGRESS_PLATFORM');
    const native = new Socket({ fd: 0, readable: true, writable: true });
    // Attach error observers before asynchronous endpoint startup.
    const lifetime = new AbortController();
    const signal = AbortSignal.any([ownerSignal, lifetime.signal]);
    const earlyNativeFailure = () => { lifetime.abort(); };
    native.on('error', earlyNativeFailure);
    native.on('close', earlyNativeFailure);
    let legacy: Socket | undefined;
    let endpoint: Awaited<ReturnType<typeof startProtectedMainIngressEndpoint>> | undefined;
    let lease: ReturnType<typeof attachIssuedNativeLease> | ReturnType<typeof startIssuedMainLeaseControl> | undefined;
    try {
        legacy = new Socket({ fd: 1, readable: true, writable: true });
        endpoint = await startProtectedMainIngressEndpoint(pki, createIssuedLegacyMcpTransport(legacy, legacy), port, signal);
        signal.throwIfAborted();
        // The native channel has an independent lifetime from here onward.
        native.off('error', earlyNativeFailure);
        native.off('close', earlyNativeFailure);
        lease = persistent
            ? startIssuedMainLeaseControl(endpoint, native, native, signal)
            : attachIssuedNativeLease(endpoint, native, native, signal);
        // The inherited control owner is persistent, unlike each lease.
        // Its loss closes the whole ingress instead of leaving it orphaned.
        if (persistent) void lease.closed.then(() => lifetime.abort(), () => lifetime.abort());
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
