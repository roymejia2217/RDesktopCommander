import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { spawnSync } from 'node:child_process';
import { parse } from 'yaml';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, '.github/workflows/t011-composed-interaction-lab.yml');
const load = () => parse(fs.readFileSync(file, 'utf8'), { uniqueKeys: true });

test('composed interaction CI is reusable only, isolated, and never an ordinary public PR job', () => {
    const workflow = load();
    assert.deepEqual(Object.keys(workflow.on), ['workflow_call']);
    assert.deepEqual(workflow.permissions, { contents: 'read' });
    assert.equal(workflow.on.workflow_call.inputs.source_sha.required, true);
    const { admission, acceptance } = workflow.jobs;
    assert.equal(admission['runs-on'], 'ubuntu-24.04');
    assert.equal(admission.if, undefined);
    const gate = admission.steps[0];
    assert.equal(gate.env.CALLER_PRIVATE, '${{ github.event.repository.private }}');
    assert.equal(gate.env.CALLER_EVENT, '${{ github.event_name }}');
    assert.equal(gate.env.CALLER_REPO, '${{ github.repository }}');
    assert.match(gate.run, /test "\$CALLER_PRIVATE" = true/);
    assert.match(gate.run, /test "\$CALLER_EVENT" = workflow_dispatch/);
    assert.match(gate.run, /test "\$CALLER_REPO" != roymejia2217\/RDesktopCommander/);
    assert.equal(acceptance.needs, 'admission');
    assert.deepEqual(acceptance['runs-on'], ['self-hosted','Windows','X64','rdc-disposable-ui-lab']);
    assert.equal(acceptance.environment, 'rdc-interactive-lab');
    assert.equal(acceptance['continue-on-error'], undefined);
    assert.equal(acceptance.if, undefined);
    assert.equal(acceptance.outputs, undefined);
    const checkout = acceptance.steps.find(step => step.uses?.startsWith('actions/checkout@'));
    assert.match(checkout.uses, /^actions\/checkout@[a-f0-9]{40}$/);
    assert.equal(checkout.with.repository, 'roymejia2217/RDesktopCommander');
    assert.equal(checkout.with.ref, '${{ vars.RDC_REVIEWED_SOURCE_SHA }}');
    const reviewed = acceptance.steps.find(step => step.name === 'Require independently approved immutable source');
    assert.ok(reviewed);
    assert.ok(acceptance.steps.indexOf(reviewed) < acceptance.steps.indexOf(checkout));
    assert.equal(reviewed.env.REQUESTED_SHA, '${{ inputs.source_sha }}');
    assert.equal(reviewed.env.REVIEWED_SHA, '${{ vars.RDC_REVIEWED_SOURCE_SHA }}');
    assert.match(reviewed.run, /\$env:REVIEWED_SHA -cnotmatch '\^\[0-9a-f\]\{40\}\$'/);
    assert.match(reviewed.run, /\$env:REQUESTED_SHA -cne \$env:REVIEWED_SHA/);
    assert.equal(checkout.with['persist-credentials'], false);
    assert.ok(acceptance.steps.every(step => !/upload-artifact|publish|deploy/.test(step.uses ?? '')));
    const run = acceptance.steps.find(step => step.name === 'Require real effect and complete cleanup');
    assert.ok(run, 'Composed lab proof must remain mandatory');
    assert.match(run.run, /-DedicatedLabFixture/);
    for (const marker of ['T011_WINDOWS_COMPOSED_INTERACTION_EFFECT_PASS_NONRELEASE',
        'T011_WINDOWS_COMPOSED_INTERACTION_CLEANUP_PASS_NONRELEASE']) {
        assert.ok(run.run.includes(marker));
    }
    assert.match(run.run, /if \(\$code -ne 0\) \{ exit \$code \}/);
    assert.equal(run['continue-on-error'], undefined);
});

test('independently approved source gate rejects absent, malformed and mismatched reviews before checkout', { skip: process.platform !== 'win32' }, () => {
    const gate = load().jobs.acceptance.steps.find(step => step.name === 'Require independently approved immutable source');
    const approved = 'a'.repeat(40);
    for (const [requested, reviewed, allowed] of [
        [approved, approved, true],
        [approved, '', false],
        [approved, 'b'.repeat(40), false],
        [approved.toUpperCase(), approved, false],
        ['main', 'main', false],
    ]) {
        const child = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', gate.run], {
            env: { ...process.env, REQUESTED_SHA: requested, REVIEWED_SHA: reviewed }, encoding: 'utf8', timeout: 10000,
        });
        assert.ifError(child.error);
        assert.equal(child.status === 0, allowed);
        if (!allowed) assert.match(child.stderr, /E_LAB_SOURCE_NOT_INDEPENDENTLY_APPROVED/);
    }
});

// Exercise the actual entrypoint: ordinary hosted and public PR environments
// must fail before creating any fixture account, service, or directory.
test('dedicated lab entrypoint denies non-lab execution before staging', { skip: process.platform !== 'win32' }, () => {
    const script = path.join(root, 'test/security/t011-windows-interaction-host-acceptance.ps1');
    const base = { GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'self-hosted',
        GITHUB_EVENT_NAME: 'workflow_dispatch', GITHUB_REPOSITORY: 'test/private-lab' };
    for (const change of [
        { GITHUB_ACTIONS: 'false' },
        { RUNNER_ENVIRONMENT: 'github-hosted' },
        { GITHUB_EVENT_NAME: 'pull_request' },
        { GITHUB_REPOSITORY: 'roymejia2217/RDesktopCommander' },
        { GITHUB_REPOSITORY: '' },
    ]) {
        const child = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-File', script, '-DedicatedLabFixture'], {
            env: { ...process.env, ...base, ...change }, encoding: 'utf8', timeout: 30000,
        });
        assert.ifError(child.error);
        assert.notEqual(child.status, 0);
        assert.match(child.stderr, /E_COMPOSED_DEDICATED_LAB_REQUIRED/);
        assert.doesNotMatch(child.stdout, /HOST_FIXTURE_PROTECTED_PAYLOAD_READY/);
    }
});

test('independent lab proves actual SCM service effect and terminal cleanup, not only composed host', () => {
    const { acceptance } = load().jobs;
    const final = acceptance.steps.at(-1);
    assert.equal(final.name, 'Require real SCM cross-session effect and complete cleanup');
    assert.equal(final.shell, 'powershell');
    assert.equal(final.env.REVIEWED_SHA, '${{ vars.RDC_REVIEWED_SOURCE_SHA }}');
    assert.match(final.run, /t011-windows-interaction-scm-acceptance\.ps1 -DedicatedLabFixture/);
    assert.match(final.run, /if \(\$code -ne 0\) \{ exit \$code \}/);
    assert.match(final.run, /T011_WINDOWS_SCM_INTERACTION_ACTUAL_EFFECT_PASS_NONRELEASE/);
    assert.match(final.run, /T011_WINDOWS_SCM_INTERACTION_CLEANUP_PASS_NONRELEASE/);
    assert.equal(final['continue-on-error'], undefined);
    assert.ok(!acceptance.steps.some(step => step.if && /always\(\)|failure\(\)/.test(step.if)));
});

test('dedicated SCM proof entrypoint denies public and hosted runners before creating any resources', { skip: process.platform !== 'win32' }, () => {
    const script = path.join(root, 'test/security/t011-windows-interaction-scm-acceptance.ps1');
    const base = { GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'self-hosted',
        GITHUB_EVENT_NAME: 'workflow_dispatch', GITHUB_REPOSITORY: 'private-lab/rdc-proof',
        RDC_REVIEWED_SOURCE_SHA: 'a'.repeat(40) };
    for (const change of [
        { GITHUB_ACTIONS: 'false' },
        { RUNNER_ENVIRONMENT: 'github-hosted' },
        { GITHUB_EVENT_NAME: 'pull_request' },
        { GITHUB_REPOSITORY: 'roymejia2217/RDesktopCommander' },
        { GITHUB_REPOSITORY: '' },
        { RDC_REVIEWED_SOURCE_SHA: '' },
    ]) {
        const child = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-File', script, '-DedicatedLabFixture'], {
            env: { ...process.env, ...base, ...change }, encoding: 'utf8', timeout: 30000,
        });
        assert.ifError(child.error);
        assert.notEqual(child.status, 0);
        assert.match(child.stderr, /E_INTERACTION_DEDICATED_LAB_REQUIRED|E_INTERACTION_LAB_SOURCE_NOT_REVIEWED/);
        assert.doesNotMatch(child.stdout, /LOCAL_FIXED_INTERACTION_FIXTURE_NONRELEASE/);
    }
});

test('hosted-only negative SCM proof cannot be requested from local or private lab contexts', { skip: process.platform !== 'win32' }, () => {
    const script = path.join(root, 'test/security/t011-windows-interaction-scm-acceptance.ps1');
    const candidates = [
        { GITHUB_ACTIONS: 'false', RUNNER_ENVIRONMENT: 'github-hosted' },
        { GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'self-hosted' },
    ];
    for (const change of candidates) {
        const child = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-File', script, '-HostedDenyUnsplitToken'], {
            env: { ...process.env, GITHUB_ACTIONS: 'false', ...change },
            encoding: 'utf8', timeout: 30000,
        });
        assert.ifError(child.error);
        assert.notEqual(child.status, 0);
        assert.match(child.stderr, /E_INTERACTION_HOSTED_DENIAL_ONLY/);
        assert.doesNotMatch(child.stdout, /T011_WINDOWS_SCM_HOSTED_UNSPLIT_DENIED_NONRELEASE/);
    }
});

test('SCM denial cleanup waits for the signalled WinForms process to exit before inventory checks', () => {
    const source = fs.readFileSync(path.join(root, 'test/security/t011-windows-interaction-scm-acceptance.ps1'), 'utf8').replace(/\r\n/g, '\n');
    const anchor = '} finally {\n  try {\n    if ($stop)';
    assert.ok(source.includes(anchor), 'SCM teardown block must be present');
    const finalization = source.slice(source.indexOf(anchor));
    assert.match(finalization, /\$fixtureProcess\.WaitForExit\(15000\)/);
    assert.ok(finalization.indexOf('$fixtureProcess.WaitForExit(15000)') <
      finalization.indexOf('Assert-NoOwnedProcesses'), 'Wait for OS process exit before inspecting protected files');
    assert.match(finalization, /E_INTERACTION_FIXTURE_CLEANUP_TIMEOUT/);
});

test('hosted unsplit-token denial rechecks no effect after disposing of owned SCM fixtures', () => {
    const source = fs.readFileSync(path.join(root, 'test/security/t011-windows-interaction-scm-acceptance.ps1'), 'utf8');
    assert.match(source, /\$HostedDenyUnsplitToken -and \$hostedTokenDenialObserved -and/);
    assert.match(source, /E_INTERACTION_HOSTED_DENIAL_LATE_EFFECT/);
});

test('composed operator proof executable never creates a competing console window', () => {
    const proof = fs.readFileSync(path.join(root, 'native/authority-service/src/windows_interaction_scm_proof.rs'), 'utf8');
    assert.match(proof, /#!\[cfg_attr\(windows, windows_subsystem = "windows"\)\]/);
});

test('composed fixture uses exact root custody and an event-driven owned-window activation', () => {
    const fixture = fs.readFileSync(path.join(root, 'test/security/support/t011-windows-composed-fixture.ps1'), 'utf8');
    assert.match(fixture, /Set-ExactRoot \$stage @\(\$identity\.User\) -Final/);
    assert.doesNotMatch(fixture, /Set-ExactRoot \$stage @\(\$identity\.User,/);
    assert.match(fixture, /\$composed\.Shown\.WaitOne\(/);
    assert.match(fixture, /Read-ComposedWindowWitness 'shown' \$fixtureExe/);
    assert.match(fixture, /AppActivate\(\[int\]\$composed\.Process\.Id\)/);
    assert.match(fixture, /Read-ComposedWindowWitness 'ready' \$fixtureExe/);
});

test('composed foreground confirmation has an explicit one-shot post-activation wakeup', () => {
    const driver = fs.readFileSync(path.join(root, 'test/security/support/t011-windows-composed-fixture.ps1'), 'utf8');
    const fixture = fs.readFileSync(path.join(root, 'companion/windows-ui/RDesktopCommander.InteractionFixture/Program.cs'), 'utf8');
    assert.match(driver, /New-ComposedEvent 'foreground-check'/);
    assert.match(driver, /\$composed\.ForegroundCheck\.Set\(\)/);
    assert.match(fixture, /prefix \+ "-foreground-check"/);
    assert.match(fixture, /RegisterWaitForSingleObject\(foregroundCheck,/);
    assert.match(fixture, /foregroundSettle\.Stop\(\);\s*PublishWhenForeground\(\);/);
});
