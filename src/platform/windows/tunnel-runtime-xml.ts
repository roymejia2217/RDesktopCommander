import { createHash } from 'node:crypto';
import { XMLParser } from 'fast-xml-parser';
import path from 'node:path';
import { escapeWindowsTaskXml } from './scheduled-task.js';
import {
    parseWindowsTunnelTaskRegistration,
    type WindowsTunnelTaskRegistration,
} from './tunnel-status.js';

export const TASK_XML_ERROR = 'E_TUNNEL_TASK_XML_FOREIGN_OR_MODIFIED';

function sameRegistration(a: WindowsTunnelTaskRegistration, b: WindowsTunnelTaskRegistration): boolean {
    return path.win32.normalize(a.executable).toLowerCase() ===
        path.win32.normalize(b.executable).toLowerCase() &&
        path.win32.normalize(a.profileDir).toLowerCase() ===
        path.win32.normalize(b.profileDir).toLowerCase() &&
        a.profileName === b.profileName;
}
/** This does not mint ownership of an OS task. It only validates that a
 * previously observed Scheduler definition can be changed and restored
 * losslessly without accidentally modifying a service, principal, command,
 * native identity or restart policy. The OS observer separately pins it. */
export function buildRuntimeTunnelXmlPair(
    originalXml: string,
    old: WindowsTunnelTaskRegistration,
    next: WindowsTunnelTaskRegistration,
    owner: string,
) {
    try {
        if (typeof originalXml !== 'string' || originalXml.length > 512 * 1024 ||
            !originalXml.startsWith('<?xml ') ||
            typeof owner !== 'string' || owner.length < 1 || owner.length > 128 ||
            !sameRegistration({ ...old, profileDir: next.profileDir }, next) ||
            path.win32.normalize(old.profileDir).toLowerCase() ===
                path.win32.normalize(next.profileDir).toLowerCase() ||
            !sameRegistration(parseWindowsTunnelTaskRegistration(originalXml), old)) {
            throw Error();
        }
        const parser = new XMLParser({
            ignoreAttributes: true, removeNSPrefix: true, processEntities: true,
        });
        const doc = parser.parse(originalXml);
        const task = doc?.Task;
        const principal = task?.Principals?.Principal;
        const settings = task?.Settings;
        const triggers = task?.Triggers;
        if (!task || !principal || typeof principal !== 'object' ||
            Array.isArray(principal) || !settings || !triggers ||
            principal.UserId !== owner || principal.LogonType !== 'S4U' ||
            // Task Scheduler omits the RunLevel element when exporting a
            // default least-privileged task. HighestAvailable is NEVER valid.
            (principal.RunLevel !== undefined && principal.RunLevel !== 'LeastPrivilege') ||
            settings.MultipleInstancesPolicy !== 'IgnoreNew' ||
            settings.ExecutionTimeLimit !== 'PT0S' ||
            !triggers.BootTrigger || Object.keys(triggers).length !== 1 ||
            typeof settings.RestartOnFailure !== 'object' ||
            settings.RestartOnFailure.Interval !== 'PT1M' ||
            Number(settings.RestartOnFailure.Count) !== 5) throw Error();
        const originalProfile = escapeWindowsTaskXml(old.profileDir);
        const replacementProfile = escapeWindowsTaskXml(next.profileDir);
        // An exact one-for-one substitution of the task arguments is the
        // only allowed mutation. No serialization of the rest of the XML.
        const fragments = originalXml.split(originalProfile);
        if (fragments.length !== 2 || originalProfile === replacementProfile ||
            originalProfile.length < 4 || replacementProfile.length < 4) throw Error();
        const nextXml = fragments.join(replacementProfile);
        if (!sameRegistration(parseWindowsTunnelTaskRegistration(nextXml), next) ||
            nextXml.replace(replacementProfile, originalProfile) !== originalXml) throw Error();
        const originalSha256 = createHash('sha256').update(originalXml, 'utf8').digest('hex');
        const nextSha256 = createHash('sha256').update(nextXml, 'utf8').digest('hex');
        return Object.freeze({ originalXml, nextXml, originalSha256, nextSha256 });
    } catch {
        throw Error(TASK_XML_ERROR);
    }
}
