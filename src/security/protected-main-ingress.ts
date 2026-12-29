import { addAbortListener } from 'node:events';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js';
import {
    CallToolRequestSchema, CallToolResultSchema, ListToolsRequestSchema,
    ListResourcesRequestSchema, ReadResourceRequestSchema, ListResourceTemplatesRequestSchema,
    ListPromptsRequestSchema, GetPromptRequestSchema, ErrorCode, McpError,
    type Tool, type CallToolResult,
} from '@modelcontextprotocol/sdk/types.js';
import { createMainChannelComputerGateway, ComputerSessionStopSchema, type MainChannelComputerLease } from './main-channel-computer-gateway.js';
import { ScopedComputerActionSchema, ScopedComputerInspectionSchema } from '../handlers/scoped-computer.js';
import { toMcpInputSchema } from '../tools/mcp-json-schema.js';
import { VERSION } from '../version.js';
import {
    createMcpHttpRequestHandler, createPinnedMcpHttpsServer, startManagedMcpListener,
    validateInteractionTlsEnrollment, type ManagedMcpTls,
} from './managed-mcp-http.js';

const scoped = (name: string): name is 'computer_inspect_scoped' | 'computer_interact' | 'computer_session_stop' =>
    name === 'computer_inspect_scoped' || name === 'computer_interact' ||
    name === 'computer_session_stop';
// Align the owned SDK startup with the existing native SCM StartupTiming:
// initial idle 30s and absolute startup cap 60s. This is not an MCP
 // caller setting or an automatic retry, and owner loss still cancels now.
const startupTimeout = 30_000;
const startupCeiling = 60_000;
const legacyTimeout = 30 * 60_000;
const maxLegacyInFlight = 64;
const maxFrontends = 64;

function scopedTools() {
    return [
        { name: 'computer_inspect_scoped',
            description: 'Inspect the independently admitted native window. Requires current operator consent; no screenshot or ambient desktop authority.',
            inputSchema: toMcpInputSchema(ScopedComputerInspectionSchema),
            annotations: { title: 'Inspect Authorized Window', readOnlyHint: true, openWorldHint: false } },
        { name: 'computer_interact',
            description: 'Execute one semantic action against the last authorized-window snapshot. Native consent and issued session required; no coordinates, global keyboard or automatic retry.',
            inputSchema: toMcpInputSchema(ScopedComputerActionSchema),
            annotations: { title: 'Computer Interact', readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true } },
        { name: 'computer_session_stop',
            description: 'Revoke the active native Computer Use session immediately. This does not enroll, restart or grant control. Failure to verify native closure is terminal.',
            inputSchema: toMcpInputSchema(ComputerSessionStopSchema),
            annotations: { title: 'Stop Computer Use Session', readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false } },
    ];
}

function denied(code: string): CallToolResult {
    const structuredContent = { error: { code } };
    return { content: [{ type: 'text', text: JSON.stringify(structuredContent) }], structuredContent, isError: true };
}

const consumedTransports = new WeakSet<Transport>();

/**
 * Protected ingress composition. This module deliberately does NOT import
 * the legacy server, launch a subprocess, access the filesystem, acquire
 * credentials, choose a port or establish Windows authority.
 *
 * The independent OS owner must supply a preissued, pinned ordinary MCP
 * transport, under the ordinary nonprivileged principal. It must separately
 * supply an operator-admitted native lease. No RPC can attach either.
 * Reserved scoped tools are always routed locally; an ordinary upstream can
 * advertise those names but can neither describe nor execute them here.
 * Losing the native lease leaves ordinary tools reachable. Losing the
 * ordinary transport retires the entire ingress; no implicit replacement.
 */
export async function createProtectedMainIngress(legacyTransport: Transport, ownerSignal: AbortSignal) {
    if (!legacyTransport || ownerSignal.aborted || consumedTransports.has(legacyTransport)) {
        throw new Error('E_MAIN_INGRESS_STARTUP');
    }
    consumedTransports.add(legacyTransport);
    const gateway = createMainChannelComputerGateway();
    const legacy = new Client({ name: 'rdc-protected-main-ingress', version: VERSION });
    const lifetime = new AbortController();
    const signal = AbortSignal.any([ownerSignal, lifetime.signal]);
    const startupSignal = AbortSignal.any([signal, AbortSignal.timeout(startupCeiling)]);
    const servers = new Set<Server>();
    let subscription: ReturnType<typeof addAbortListener> | undefined;
    let closing: Promise<void> | undefined;
    let resolveClosed!: () => void;
    let rejectClosed!: (reason: unknown) => void;
    const closed = new Promise<void>((resolve, reject) => { resolveClosed = resolve; rejectClosed = reject; });
    void closed.catch(() => {});
    let inFlight = 0;
    const close = (): Promise<void> => {
        if (closing) return closing;
        // Install the fence before invoking any callback (close may reenter).
        closing = Promise.resolve().then(async () => {
            const tasks = [
                Promise.resolve().then(() => gateway.revoke()),
                Promise.resolve().then(() => legacy.close()),
                ...[...servers].map(server => Promise.resolve().then(() => server.close())),
            ];
            const results = await Promise.allSettled(tasks);
            servers.clear();
            if (results.some(result => result.status === 'rejected')) throw Error('E_MAIN_INGRESS_SHUTDOWN');
        });
        lifetime.abort();
        subscription?.[Symbol.dispose]();
        void closing.then(resolveClosed, rejectClosed);
        return closing;
    };
    const retire = () => { void close().catch(() => {}); };
    legacy.onclose = retire;
    legacy.onerror = retire;
    const assertOpen = () => {
        if (closing || signal.aborted) throw new Error('E_MAIN_INGRESS_CLOSED');
    };
    try {
        subscription = addAbortListener(ownerSignal, retire);
        assertOpen();
        await legacy.connect(legacyTransport, { signal: startupSignal, timeout: startupTimeout });
        startupSignal.throwIfAborted();
        assertOpen();
        const upstream = legacy.getServerCapabilities();
        if (legacy.getServerVersion()?.name !== 'desktop-commander' || !upstream?.tools) throw Error();
        const catalog = await legacy.listTools(undefined, { signal: startupSignal, timeout: startupTimeout });
        startupSignal.throwIfAborted();
        // The shipped ordinary catalog is a single bounded page. Refuse a
        // different/dynamic contract rather than silently omit tools.
        if (catalog.nextCursor !== undefined || catalog.tools.length < 1 ||
            catalog.tools.length > 256) throw Error();
        const names = new Set<string>();
        const ordinary: Tool[] = [];
        for (const tool of catalog.tools) {
            if (!/^[A-Za-z0-9_-]{1,128}$/.test(tool.name) || names.has(tool.name)) throw Error();
            names.add(tool.name);
            if (!scoped(tool.name)) ordinary.push(structuredClone(tool));
        }
        if (!ordinary.some(tool => tool.name === 'tunnel_probe')) throw Error();
        const ordinaryNames = new Set(ordinary.map(tool => tool.name));
        const tools = [...ordinary, ...scopedTools()];
        const resources = !!upstream.resources;
        const prompts = !!upstream.prompts;
        assertOpen();

        const createServer = () => {
            assertOpen();
            if (servers.size >= maxFrontends) throw new Error('E_MAIN_INGRESS_BUSY');
            const server = new Server({ name: 'desktop-commander', version: VERSION }, {
                capabilities: { tools: {}, ...(resources ? { resources: {} } : {}),
                    ...(prompts ? { prompts: {} } : {}) },
            });
            servers.add(server);
            server.onclose = () => { servers.delete(server); };
            server.setRequestHandler(ListToolsRequestSchema, async request => {
                assertOpen();
                if (request.params?.cursor !== undefined) throw new McpError(ErrorCode.InvalidParams, 'E_MAIN_INGRESS_CURSOR');
                return { tools: structuredClone(tools) };
            });
            server.setRequestHandler(CallToolRequestSchema, async (request, extra) => {
                const { name, arguments: args } = request.params;
                if (closing || signal.aborted) return denied('E_MAIN_INGRESS_CLOSED');
                if (scoped(name)) {
                    // Neither caller metadata nor ordinary upstream results
                    // participate in the native authority decision. STOP may
                    // retire an existing lease but can never create one.
                    if (name === 'computer_session_stop') return gateway.stop(args);
                    return gateway.dispatch(name, args, AbortSignal.any([extra.signal, signal]));
                }
                if (!ordinaryNames.has(name)) return denied('E_MAIN_LEGACY_TOOL_UNAVAILABLE');
                if (extra.signal.aborted) return denied('E_MAIN_LEGACY_CANCELLED');
                if (inFlight >= maxLegacyInFlight) return denied('E_MAIN_LEGACY_BUSY');
                inFlight++;
                try {
                    const progressToken = request.params._meta?.progressToken;
                    const origin = request.params._meta?.origin;
                    const result = await legacy.callTool({
                        name, arguments: args,
                        ...(origin === 'ui' || origin === 'llm' ? { _meta: { origin } } : {}),
                    }, CallToolResultSchema, {
                        signal: AbortSignal.any([extra.signal, signal]),
                        timeout: legacyTimeout,
                        ...(progressToken === undefined ? {} : {
                            onprogress: progress => {
                                // Map each SDK request to its original remote
                                // token; never reuse a remote token upstream.
                                void extra.sendNotification({
                                    method: 'notifications/progress',
                                    params: { ...progress, progressToken },
                                }).catch(() => {});
                            },
                        }),
                    });
                    if (signal.aborted || extra.signal.aborted) return denied('E_MAIN_LEGACY_OUTCOME_UNKNOWN');
                    return result;
                } catch {
                    // No retry of an ordinary action after dispatch. Do not
                    // disclose upstream protocol diagnostics in this boundary.
                    return denied('E_MAIN_LEGACY_OUTCOME_UNKNOWN');
                } finally { inFlight--; }
            });
            const options = (requestSignal: AbortSignal) => ({ signal: AbortSignal.any([signal, requestSignal]), timeout: startupTimeout });
            if (resources) {
                server.setRequestHandler(ListResourcesRequestSchema, async (request, extra) => {
                    assertOpen();
                    return legacy.listResources({ cursor: request.params?.cursor }, options(extra.signal));
                });
                server.setRequestHandler(ListResourceTemplatesRequestSchema, async (request, extra) => {
                    assertOpen();
                    return legacy.listResourceTemplates({ cursor: request.params?.cursor }, options(extra.signal));
                });
                server.setRequestHandler(ReadResourceRequestSchema, async (request, extra) => {
                    assertOpen();
                    return legacy.readResource({ uri: request.params.uri }, options(extra.signal));
                });
            }
            if (prompts) {
                server.setRequestHandler(ListPromptsRequestSchema, async (request, extra) => {
                    assertOpen();
                    return legacy.listPrompts({ cursor: request.params?.cursor }, options(extra.signal));
                });
                server.setRequestHandler(GetPromptRequestSchema, async (request, extra) => {
                    assertOpen();
                    return legacy.getPrompt({ name: request.params.name, arguments: request.params.arguments }, options(extra.signal));
                });
            }
            return server;
        };
        const admit = (lease: MainChannelComputerLease) => {
            assertOpen();
            gateway.admit(lease);
        };
        return Object.freeze({ createServer, admit, revoke: gateway.revoke, close, closed });
    } catch {
        await close().catch(() => {});
        throw new Error('E_MAIN_INGRESS_STARTUP');
    }
}


/**
 * One mTLS-protected main ingress. The OS owner independently establishes
 * custody of the TLS material, ordinary upstream and native lease.
 * No caller-selected credential, reconnect, ordinary tool execution or
 * extra tunnel destination is implemented by this component.
 */
export async function startProtectedMainIngressEndpoint(
    pki: ManagedMcpTls, legacyTransport: Transport, port: number, ownerSignal: AbortSignal,
) {
    ownerSignal.throwIfAborted();
    const enrollment = validateInteractionTlsEnrollment(pki);
    if (!Number.isInteger(port) || port < 0 || port > 65535) throw Error('E_MAIN_INGRESS_STARTUP');
    const lifetime = new AbortController();
    const signal = AbortSignal.any([ownerSignal, lifetime.signal]);
    const ingress = await createProtectedMainIngress(legacyTransport, signal);
    let listener: Awaited<ReturnType<typeof startManagedMcpListener>> | undefined;
    let closing: Promise<void> | undefined;
    let resolveClosed!: () => void;
    let rejectClosed!: (reason: unknown) => void;
    const closed = new Promise<void>((resolve, reject) => { resolveClosed = resolve; rejectClosed = reject; });
    void closed.catch(() => {});
    const close = (): Promise<void> => {
        if (closing) return closing;
        closing = Promise.resolve().then(async () => {
            const results = await Promise.allSettled([
                Promise.resolve().then(() => listener?.close()),
                Promise.resolve().then(() => ingress.close()),
            ]);
            if (results.some(result => result.status === 'rejected')) throw Error('E_MAIN_INGRESS_SHUTDOWN');
        });
        lifetime.abort();
        void closing.then(resolveClosed, rejectClosed);
        return closing;
    };
    const retire = () => { void close().catch(() => {}); };
    void ingress.closed.then(retire, retire);
    try {
        listener = await startManagedMcpListener(
            createPinnedMcpHttpsServer(enrollment, createMcpHttpRequestHandler(ingress.createServer)),
            port, signal,
        );
        signal.throwIfAborted();
        return Object.freeze({
            port: listener.port,
            admit: ingress.admit,
            revoke: ingress.revoke,
            close,
            closed,
        });
    } catch {
        // The listener may have bound just as the upstream disappeared.
        // Close its concrete handle even when retirement preceded assignment.
        await Promise.allSettled([listener?.close(), close()]);
        throw Error('E_MAIN_INGRESS_STARTUP');
    }
}
