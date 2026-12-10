import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { XMLParser, XMLValidator } from 'fast-xml-parser';
import {
    buildRuntimeCutoverTaskXml, validateRuntimeCutoverPlan,
    CUTOVER_TASK_NAME, ROLLBACK_TASK_NAME, type RuntimeCutoverPlan,
} from './tunnel-runtime-cutover.js';
import {
    resolveWindowsSystemTool, type WindowsScheduledTaskLifecycleAction,
} from './scheduled-task.js';

type Role = 'apply' | 'rollback';
type TaskName = typeof CUTOVER_TASK_NAME | typeof ROLLBACK_TASK_NAME;
type XmlObject = Record<string, unknown>;
const FOREIGN = 'E_TUNNEL_MAINTENANCE_TASK_FOREIGN';
const UNVERIFIED = 'E_TUNNEL_MAINTENANCE_TASK_UNVERIFIED';
const names = Object.freeze({ apply: CUTOVER_TASK_NAME, rollback: ROLLBACK_TASK_NAME });
const namespace = 'http://schemas.microsoft.com/windows/2004/02/mit/task';

function fields(value: unknown, allowed: readonly string[]): XmlObject {
    if (!value || typeof value !== 'object' || Array.isArray(value) ||
        Object.keys(value).some(key => !allowed.includes(key))) throw Error(FOREIGN);
    return value as XmlObject;
}
function string(value: unknown): string {
    if (typeof value !== 'string' || !value.length) throw Error(FOREIGN);
    return value;
}
function normalTask(xml: string) {
    if (typeof xml !== 'string' || xml.length > 512 * 1024 ||
        /<!\s*(?:DOCTYPE|ENTITY)\b/i.test(xml) ||
        XMLValidator.validate(xml) !== true) throw Error(FOREIGN);
    const parser = new XMLParser({ ignoreAttributes: false, parseTagValue: false });
    const root = fields(parser.parse(xml).Task, [
        '@_version', '@_xmlns', 'RegistrationInfo', 'Principals', 'Settings', 'Triggers', 'Actions',
    ]);
    if (root['@_xmlns'] !== namespace ||
        !['1.2', '1.3', '1.4'].includes(String(root['@_version']))) throw Error(FOREIGN);
    const info = fields(root.RegistrationInfo, ['Author', 'Description', 'URI']);
    if (info.URI !== undefined) string(info.URI);
    const principals = fields(root.Principals, ['Principal']);
    const principal = fields(principals.Principal, ['@_id', 'UserId', 'LogonType', 'RunLevel']);
    const actions = fields(root.Actions, ['@_Context', 'Exec']);
    const exec = fields(actions.Exec, ['Command', 'Arguments', 'WorkingDirectory']);
    const trigger = root.Triggers === undefined || root.Triggers === '' ? null :
        fields(fields(root.Triggers, ['TimeTrigger']).TimeTrigger, ['StartBoundary', 'Enabled']);
    const defaults = {
        AllowHardTerminate: 'true', AllowStartOnDemand: 'true', RunOnlyIfIdle: 'false',
        RunOnlyIfNetworkAvailable: 'false', WakeToRun: 'false', Hidden: 'false',
        Priority: '7', DisallowStartOnRemoteAppSession: 'false',
        Volatile: 'false',
    } as const;
    const settings = fields(root.Settings, [...Object.keys(defaults), 'UseUnifiedSchedulingEngine', 'Enabled',
        'MultipleInstancesPolicy', 'ExecutionTimeLimit', 'DisallowStartIfOnBatteries',
        'StopIfGoingOnBatteries', 'StartWhenAvailable', 'IdleSettings']);
    for (const [key, value] of Object.entries(defaults)) {
        if (settings[key] !== undefined && settings[key] !== value) throw Error(FOREIGN);
    }
    // Windows 10 imports the same scheduler policy with its unified engine
    // explicitly true, even when the generated task XML omits that field.
    if (settings.UseUnifiedSchedulingEngine !== undefined &&
        settings.UseUnifiedSchedulingEngine !== 'true' &&
        settings.UseUnifiedSchedulingEngine !== 'false') throw Error(FOREIGN);
    if (settings.IdleSettings !== undefined) {
        const idleDefaults = { Duration: 'PT10M', WaitTimeout: 'PT1H',
            StopOnIdleEnd: 'true', RestartOnIdle: 'false' };
        const idle = fields(settings.IdleSettings, Object.keys(idleDefaults));
        // The native scheduler omits idle duration fields when their defaults
        // apply; it must still retain the two exact safety booleans.
        if (idle.StopOnIdleEnd !== 'true' || idle.RestartOnIdle !== 'false') throw Error(FOREIGN);
        for (const [key, value] of Object.entries(idleDefaults)) {
            if (idle[key] !== undefined && idle[key] !== value) throw Error(FOREIGN);
        }
    }
    const enabled = settings.Enabled ?? 'true';
    if (enabled !== 'true' && enabled !== 'false') throw Error(FOREIGN);
    return {
        enabled: enabled === 'true',
        binding: {
            author: string(info.Author), description: string(info.Description),
            principalId: string(principal['@_id']), owner: string(principal.UserId),
            logon: string(principal.LogonType), level: string(principal.RunLevel ?? 'LeastPrivilege'),
            context: string(actions['@_Context']), command: string(exec.Command),
            arguments: string(exec.Arguments), directory: string(exec.WorkingDirectory),
            trigger: trigger ? { start: string(trigger.StartBoundary),
                enabled: string(trigger.Enabled ?? 'true') } : null,
            multiple: string(settings.MultipleInstancesPolicy),
            limit: string(settings.ExecutionTimeLimit),
            batteryStart: string(settings.DisallowStartIfOnBatteries),
            batteryStop: string(settings.StopIfGoingOnBatteries),
            startWhenAvailable: string(settings.StartWhenAvailable),
        },
    };
}
/** Compare the receipt-bound definition, allowing only documented Scheduler
 * defaults and the deliberate Enabled transition during retirement. */
export function verifyMaintenanceTaskXml(plan: RuntimeCutoverPlan, role: Role, xml: string): boolean {
    try {
        const expected = normalTask(buildRuntimeCutoverTaskXml(plan, role));
        const actual = normalTask(xml);
        if (JSON.stringify(expected.binding) !== JSON.stringify(actual.binding)) throw Error(FOREIGN);
        return actual.enabled;
    } catch {
        throw Error(FOREIGN);
    }
}

export type MaintenanceTaskObservation = Readonly<{
    xml: string; enabled: boolean; instances: number;
}>;
export type MaintenanceTaskDependencies = Readonly<{
    observe: (name: TaskName) => Promise<MaintenanceTaskObservation | null>;
    act: (action: WindowsScheduledTaskLifecycleAction, name: TaskName) => Promise<unknown>;
}>;

/** No unknown or foreign task may be started, disabled, stopped or removed.
 * The caller owns the existing local cutover mutex, not administrator authority. */
export function createMaintenanceTaskCustody(input: RuntimeCutoverPlan, deps: MaintenanceTaskDependencies) {
    const plan = validateRuntimeCutoverPlan(input);
    async function inspect(role: Role) {
        const current = await deps.observe(names[role]);
        if (current === null) return null;
        if (!current || typeof current.enabled !== 'boolean' ||
            !Number.isSafeInteger(current.instances) || current.instances < 0 ||
            current.instances > 64) throw Error(UNVERIFIED);
        if (verifyMaintenanceTaskXml(plan, role, current.xml) !== current.enabled) throw Error(UNVERIFIED);
        return current;
    }
    async function verifyPair() {
        const apply = await inspect('apply');
        const rollback = await inspect('rollback');
        return { apply, rollback };
    }
    async function requireArmedRollback() {
        const current = await inspect('rollback');
        if (!current?.enabled || current.instances !== 0) throw Error(UNVERIFIED);
    }
    async function requireApplyArmed() {
        const { apply, rollback } = await verifyPair();
        if (!apply?.enabled || !rollback?.enabled || rollback.instances !== 0) throw Error(UNVERIFIED);
    }
    async function startApply() {
        const { apply, rollback } = await verifyPair();
        if (!apply?.enabled || apply.instances !== 0 ||
            !rollback?.enabled || rollback.instances !== 0) throw Error(UNVERIFIED);
        await deps.act('start', names.apply);
    }
    async function disable(role: Role) {
        const current = await inspect(role);
        if (!current?.enabled) return current;
        await deps.act('disable', names[role]);
        const after = await inspect(role);
        if (after?.enabled) throw Error(UNVERIFIED);
        return after;
    }
    async function retire(role: Role) {
        // Validate BOTH registrations before disturbing either recovery task.
        await verifyPair();
        let current = await disable(role);
        if (!current) return; // independently confirmed absent, not an access error
        if (current.instances > 0) {
            await deps.act('stop', names[role]);
            current = await inspect(role);
            if (!current) return;
        }
        if (current.enabled || current.instances !== 0) throw Error(UNVERIFIED);
        await deps.act('uninstall', names[role]);
        if (await inspect(role) !== null) throw Error(UNVERIFIED);
    }
    return Object.freeze({
        requireArmedRollback, requireApplyArmed, startApply,
        disableRollback: async () => { await verifyPair(); await disable('rollback'); },
        retireApply: () => retire('apply'),
        retireRollback: () => retire('rollback'),
    });
}

const run = promisify(execFile);
/** Use Windows' Task Scheduler COM API via its system PowerShell host for a
 * bounded, read-only query. File-not-found HRESULT is the only absent result.
 * No arbitrary task name, script path, shell expansion or provider data. */
export async function observeWindowsMaintenanceTask(name: TaskName): Promise<MaintenanceTaskObservation | null> {
    if (process.platform !== 'win32' || (name !== names.apply && name !== names.rollback)) {
        throw Error(UNVERIFIED);
    }
    const command = [
        "$ErrorActionPreference='Stop'",
        "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false)",
        "$service=New-Object -ComObject Schedule.Service",
        "$service.Connect()",
        "$root=$service.GetFolder('\\')",
        `try {$task=$root.GetTask('${name}')} catch {if($_.Exception.HResult -eq -2147024894){[Console]::WriteLine('{"kind":"absent"}');exit 0};throw}`,
        "[pscustomobject]@{kind='present';xml=[string]$task.Xml;enabled=[bool]$task.Enabled;instances=[int]$task.GetInstances(0).Count}|ConvertTo-Json -Compress",
    ].join(';');
    try {
        const { stdout } = await run(resolveWindowsSystemTool('powershell'),
            ['-NoProfile', '-NonInteractive', '-Command', command],
            { shell: false, windowsHide: true, timeout: 15000, maxBuffer: 1024 * 1024 });
        const result: unknown = JSON.parse(stdout);
        if (!result || typeof result !== 'object' || Array.isArray(result)) throw Error();
        const data = result as XmlObject;
        if (data.kind === 'absent' && Object.keys(data).length === 1) return null;
        if (data.kind !== 'present' || Object.keys(data).length !== 4 ||
            typeof data.xml !== 'string' || typeof data.enabled !== 'boolean' ||
            typeof data.instances !== 'number' || !Number.isSafeInteger(data.instances) ||
            data.instances < 0 || data.instances > 64) throw Error();
        return Object.freeze({ xml: data.xml, enabled: data.enabled, instances: data.instances });
    } catch {
        throw Error(UNVERIFIED);
    }
}
