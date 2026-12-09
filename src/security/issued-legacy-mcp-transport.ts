import type { Readable, Writable } from 'node:stream';
import type { JSONRPCMessage } from '@modelcontextprotocol/sdk/types.js';
import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js';
import { ReadBuffer, serializeMessage } from '@modelcontextprotocol/sdk/shared/stdio.js';

const maxFrame = 10 * 1024 * 1024;
const closeDeadlineMs = 5_000;

export function closeOwnedStream(stream: Readable | Writable): Promise<void> {
    if (stream.closed) return Promise.resolve();
    return new Promise<void>((resolve, reject) => {
        const finish = () => {
            clearTimeout(timeout);
            stream.off('close', finish);
            resolve();
        };
        const timeout = setTimeout(() => {
            stream.off('close', finish);
            reject(Error('E_ISSUED_LEGACY_SHUTDOWN'));
        }, closeDeadlineMs);
        stream.once('close', finish);
        stream.destroy();
        if (stream.closed) finish();
    });
}

/**
 * The issuer supplies an already connected pair of owned byte streams.
 * There is no subprocess, path, named-pipe lookup, environment selector,
 * retry or grant creation here. SDK JSON-RPC serialization is reused,
 * including its message schema and bounded stdio framing. The independent
 * OS owner must still establish peer/process custody and retire its job.
 */
export function createIssuedLegacyMcpTransport(input: Readable, output: Writable): Transport {
    const reader = new ReadBuffer({ maxBufferSize: maxFrame });
    let state: 'new' | 'open' | 'closed' = 'new';
    let closing: Promise<void> | undefined;

    const close = (): Promise<void> => {
        if (closing) return closing;
        state = 'closed';
        input.off('data', receive);
        reader.clear();
        closing = Promise.resolve().then(async () => {
            const streams = new Set<Readable | Writable>([input, output]);
            try {
                const results = await Promise.allSettled([...streams].map(closeOwnedStream));
                if (results.some(result => result.status === 'rejected')) throw Error('E_ISSUED_LEGACY_SHUTDOWN');
            } finally {
                transport.onclose?.();
            }
        });
        return closing;
    };
    const retire = () => { void close().catch(() => {}); };
    const fail = () => {
        if (state === 'closed') return;
        // Enter retirement before invoking an SDK error observer, which may
        // synchronously try to close or otherwise access this transport.
        const retiring = close();
        try { transport.onerror?.(Error('E_ISSUED_LEGACY_TRANSPORT')); }
        finally { void retiring.catch(() => {}); }
    };
    const receive = (chunk: unknown) => {
        if (state !== 'open') return;
        try {
            if (!Buffer.isBuffer(chunk)) throw Error();
            reader.append(chunk);
            let message: JSONRPCMessage | null;
            while (state === 'open' && (message = reader.readMessage()) !== null) {
                transport.onmessage?.(message);
            }
        } catch { fail(); }
    };
    // Monitor all terminal events even before SDK attachment. A lost
    // inherited channel is not recoverable by a subsequent start().
    input.on('error', fail);
    input.on('end', retire);
    input.on('close', retire);
    output.on('error', fail);
    output.on('finish', retire);
    output.on('close', retire);

    const transport: Transport = {
        async start() {
            if (state !== 'new' || input.destroyed || input.readableEnded ||
                output.destroyed || output.writableEnded) {
                retire();
                throw Error('E_ISSUED_LEGACY_UNAVAILABLE');
            }
            state = 'open';
            input.on('data', receive);
        },
        async send(message) {
            if (state !== 'open') throw Error('E_ISSUED_LEGACY_UNAVAILABLE');
            try {
                const bytes = Buffer.from(serializeMessage(message), 'utf8');
                if (!bytes.length || bytes.length > maxFrame) throw Error();
                // The write callback follows actual stream completion, even
                // when write() reports backpressure. No implicit retry.
                await new Promise<void>((resolve, reject) => {
                    output.write(bytes, error => error ? reject(error) : resolve());
                });
                if (state !== 'open') throw Error();
            } catch {
                fail();
                throw Error('E_ISSUED_LEGACY_TRANSPORT');
            }
        },
        close,
    };
    return transport;
}
