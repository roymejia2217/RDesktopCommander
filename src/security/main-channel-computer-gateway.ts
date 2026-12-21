import { addAbortListener } from 'node:events';
import { z } from 'zod';
import {
    getScopedComputerDispatcher, type ScopedComputerOperation,
} from '../handlers/scoped-computer.js';
import type { ServerResult } from '../types.js';

/** A native-issued, already authenticated and explicitly consented session.
 * No MCP argument, environment variable or tunnel profile can construct it.
 * Its OS owner must close the channel upon revocation or lost custody. */
export const ComputerSessionStopSchema = z.object({}).strict();

export type MainChannelComputerLease = Readonly<{
    execute: ScopedComputerOperation;
    signal: AbortSignal;
    close: () => void | Promise<void>;
}>;

function denied(code: string): ServerResult {
    const structuredContent = { error: { code } };
    return {
        content: [{ type: 'text', text: JSON.stringify(structuredContent) }],
        structuredContent, isError: true,
    };
}

/** Main-channel-only adapter: preserve the ordinary MCP tools, but forward
 * scoped computer requests exclusively to an explicitly admitted native lease.
 * Owns no credentials, sockets, OS identities or listener. It cannot grant
 * native authority by itself; independent issuance remains a prerequisite. */
export function createMainChannelComputerGateway() {
    let current: MainChannelComputerLease | undefined;
    let notification: ReturnType<typeof addAbortListener> | undefined;
    let stopping: Promise<void> | undefined;
    let shutdownUnverified = false;
    const issuedSignals = new WeakSet<AbortSignal>();

    const revoke = (): Promise<void> => {
        const retiring = current;
        if (!retiring) return stopping ?? Promise.resolve();
        current = undefined; // deny new calls before any async resource cleanup
        notification?.[Symbol.dispose]();
        notification = undefined;
        // Install the retirement fence before entering owner cleanup: close()
        // can synchronously reenter revoke() or attempt a fresh admission.
        let resolveClose!: (value: void | PromiseLike<void>) => void;
        let rejectClose!: (reason?: unknown) => void;
        const completion = new Promise<void>((resolve, reject) => {
            resolveClose = resolve;
            rejectClose = reject;
        });
        // A second session must not start until the previous native owner's
        // close has actually completed. If retirement fails, recovery requires
        // independent OS reconciliation; another MCP request cannot reset it.
        const fence = completion.then(
            () => { if (stopping === fence) stopping = undefined; },
            () => {
                shutdownUnverified = true;
                throw new Error('E_COMPUTER_SHUTDOWN_UNVERIFIED');
            },
        );
        stopping = fence;
        void fence.catch(() => {}); // event-driven revocation may be unobserved
        try { resolveClose(retiring.close()); }
        catch { rejectClose(new Error('E_COMPUTER_SHUTDOWN_UNVERIFIED')); }
        return fence;
    };

    const admit = (lease: MainChannelComputerLease) => {
        if (shutdownUnverified) throw new Error('E_COMPUTER_SHUTDOWN_UNVERIFIED');
        if (stopping) throw new Error('E_COMPUTER_SHUTDOWN_IN_PROGRESS');
        if (current) throw new Error('E_COMPUTER_SESSION_ALREADY_ACTIVE');
        if (!lease || typeof lease.execute !== 'function' ||
            typeof lease.close !== 'function' || !(lease.signal instanceof AbortSignal) ||
            lease.signal.aborted || issuedSignals.has(lease.signal)) {
            throw new Error('E_COMPUTER_SESSION_REVOKED');
        }
        issuedSignals.add(lease.signal);
        current = Object.freeze({ execute: lease.execute, signal: lease.signal, close: lease.close });
        notification = addAbortListener(lease.signal, () => { void revoke().catch(() => {}); });
        if (lease.signal.aborted) revoke();
    };

    const dispatch = async (
        name: 'computer_interact' | 'computer_inspect_scoped',
        args: unknown, signal: AbortSignal,
    ): Promise<ServerResult> => {
        const lease = current;
        if (!lease || lease.signal.aborted || signal.aborted) {
            return denied('E_COMPUTER_AUTHORITY_UNAVAILABLE');
        }
        const method = name === 'computer_inspect_scoped' ? 'computer_inspect' : name;
        const reply = await getScopedComputerDispatcher(lease.execute)(
            method, args, AbortSignal.any([signal, lease.signal]),
        );
        if (current !== lease || lease.signal.aborted) {
            return denied(name === 'computer_interact' ?
                'E_COMPUTER_OUTCOME_UNKNOWN' : 'E_COMPUTER_AUTHORITY_UNAVAILABLE');
        }
        const code = (reply.structuredContent as { error?: { code?: unknown } } | undefined)?.error?.code;
        if (code === 'E_COMPUTER_OUTCOME_UNKNOWN') {
            // The native side may have applied the action. Never retain a
            // channel on which the host cannot establish its final state.
            void revoke().catch(() => {});
        }
        return reply;
    };

    const stop = async (args: unknown): Promise<ServerResult> => {
        // Remote STOP can only retire an existing native owner. It never
        // creates a grant, chooses an OS service, or invokes UIA input.
        if (!ComputerSessionStopSchema.safeParse(args === undefined ? {} : args).success) {
            return denied('E_COMPUTER_INVALID_REQUEST');
        }
        if (shutdownUnverified) return denied('E_COMPUTER_SHUTDOWN_UNVERIFIED');
        const active = current !== undefined || stopping !== undefined;
        let timer: ReturnType<typeof setTimeout> | undefined;
        try {
            // A native owner can stall during shutdown. Never leave the MCP
            // caller waiting without a terminal verdict. Timeout permanently
            // fences fresh native admissions until OS reconciliation.
            const deadline = new Promise<never>((_, reject) => {
                timer = setTimeout(() => {
                    shutdownUnverified = true;
                    reject(new Error('E_COMPUTER_SHUTDOWN_UNVERIFIED'));
                }, 15_000);
                timer.unref();
            });
            await Promise.race([revoke(), deadline]);
        } catch {
            // Neither a failed nor a timed-out native close proves STOP.
            return denied('E_COMPUTER_SHUTDOWN_UNVERIFIED');
        } finally {
            if (timer) clearTimeout(timer);
        }
        const structuredContent = { status: active ? 'stopped' : 'notActive' };
        return {
            content: [{ type: 'text', text: JSON.stringify(structuredContent) }],
            structuredContent,
        };
    };

    return Object.freeze({ admit, revoke, dispatch, stop });
}
export type MainChannelComputerGateway = ReturnType<typeof createMainChannelComputerGateway>;
