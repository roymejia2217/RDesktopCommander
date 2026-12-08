import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { spawnSync } from 'node:child_process';
import { parse } from 'yaml';

const root = path.resolve(import.meta.dirname, '..');
const file = path.join(root, '.github/workflows/t011-composed-interaction-lab.yml');
const load = () => parse(fs.readFileSync(file, 'utf8'), { uniqueKeys: true });

// Git pre-push supplies repository-local GIT_* overrides to child processes.
// A test-created repository must never inherit those pointers.
function isolatedFixtureEnvironment(env) {
    return Object.fromEntries(Object.entries(env).filter(([key]) => !key.toUpperCase().startsWith('GIT_')));
}

test('Git fixture subprocess environment discards inherited repository context', () => {
    const fixture = isolatedFixtureEnvironment({ PATH: 'existing-path', GIT_DIR: 'parent-repo',
        GIT_INDEX_FILE: 'parent-index', GIT_CONFIG_COUNT: '1', git_work_tree: 'parent-tree' });
    assert.deepEqual(fixture, { PATH: 'existing-path' });
});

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
    assert.deepEqual(acceptance.needs, ['admission', 'source']);
    assert.deepEqual(acceptance['runs-on'], ['self-hosted','Windows','X64','rdc-disposable-ui-lab']);
    assert.equal(acceptance.environment, 'rdc-interactive-lab');
    assert.equal(acceptance['continue-on-error'], undefined);
    assert.equal(acceptance.if, undefined);
    assert.equal(acceptance.outputs, undefined);
    const source = workflow.jobs.source;
    assert.ok(source.steps.every(step => !step.uses?.startsWith('actions/checkout@')));
    const acquire = source.steps[1];
    assert.equal(acquire.env.REVIEWED_SHA, '${{ vars.RDC_REVIEWED_SOURCE_SHA }}');
    const reviewed = acceptance.steps.find(step => step.name === 'Require independently approved immutable source');
    assert.ok(reviewed);
    const downloaded = acceptance.steps.find(step => step.uses?.startsWith('actions/download-artifact@'));
    assert.ok(acceptance.steps.indexOf(reviewed) < acceptance.steps.indexOf(downloaded));
    assert.equal(reviewed.env.REQUESTED_SHA, '${{ inputs.source_sha }}');
    assert.equal(reviewed.env.REVIEWED_SHA, '${{ vars.RDC_REVIEWED_SOURCE_SHA }}');
    assert.match(reviewed.run, /\$env:REVIEWED_SHA -cnotmatch '\^\[0-9a-f\]\{40\}\$'/);
    assert.match(reviewed.run, /\$env:REQUESTED_SHA -cne \$env:REVIEWED_SHA/);
    assert.ok(!acquire.uses, 'Only reviewed SHA acquisition may run in hosted source job');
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

test('protected environment approves exact source before hosted checkout', { skip: false }, () => {
    const { source } = load().jobs;
    assert.equal(source.environment, 'rdc-interactive-lab');
    const gate = source.steps[0];
    const acquire = source.steps[1];
    assert.equal(gate.name, 'Require independent source approval before checkout');
    assert.equal(gate.env.REQUESTED_SHA, '${{ inputs.source_sha }}');
    assert.equal(gate.env.REVIEWED_SHA, '${{ vars.RDC_REVIEWED_SOURCE_SHA }}');
    assert.match(gate.run, /test "\$REQUESTED_SHA" = "\$REVIEWED_SHA"/);
    assert.match(gate.run, /\^\[0-9a-f\]\{40\}\$/);
    assert.equal(acquire.env.REVIEWED_SHA, '${{ vars.RDC_REVIEWED_SOURCE_SHA }}');
    assert.equal(acquire.name, 'Acquire protected SHA on ephemeral hosted runner');
});

test('source approval gate independently refuses unapproved commits before checkout', () => {
    const gate = load().jobs.source.steps[0];
    const shell = process.platform === 'win32'
        ? path.join(process.env.ProgramFiles, 'Git', 'bin', 'bash.exe') : 'bash';
    const approved = 'a'.repeat(40);
    for (const [requested, reviewed, allowed] of [
        [approved, approved, true],
        [approved, '', false],
        [approved, 'b'.repeat(40), false],
        [approved.toUpperCase(), approved, false],
        ['main', approved, false],
    ]) {
        const subprocess = spawnSync(shell, ['-e', '-c', gate.run], {
            env: { ...isolatedFixtureEnvironment(process.env), REQUESTED_SHA: requested, REVIEWED_SHA: reviewed },
            encoding: 'utf8', timeout: 12000,
        });
        assert.ifError(subprocess.error);
        assert.equal(subprocess.status === 0, allowed,
            `requested=${requested} reviewed=${reviewed} exit=${subprocess.status} ${subprocess.stderr}`);
    }
});

test('reviewed source acquisition uses exact protected Git fetch after approval, never Actions checkout', () => {
    const source = load().jobs.source;
    assert.ok(!source.steps.some(step => step.uses?.startsWith('actions/checkout@')),
        'No reusable workflow job may call actions/checkout on dynamically selected source');
    const acquisition = source.steps[1];
    assert.equal(acquisition.name, 'Acquire protected SHA on ephemeral hosted runner');
    assert.equal(acquisition.shell, 'bash');
    assert.equal(acquisition.env.REVIEWED_SHA, '${{ vars.RDC_REVIEWED_SOURCE_SHA }}');
    assert.ok(acquisition.run.includes('git init -q "$GITHUB_WORKSPACE"'));
    assert.ok(acquisition.run.includes('fetch --no-tags --depth=1 https://github.com/roymejia2217/RDesktopCommander.git "$REVIEWED_SHA"'));
    assert.ok(acquisition.run.includes('checkout -q --detach FETCH_HEAD'));
    assert.ok(acquisition.run.includes('test "$(git -C "$GITHUB_WORKSPACE" rev-parse HEAD)" = "$REVIEWED_SHA"'));
    assert.ok(!acquisition.run.includes('$REQUESTED_SHA'));
});

test('reviewed source is checked out only on an ephemeral hosted runner and transferred with immutable provenance', () => {
    const { admission, source, acceptance } = load().jobs;
    assert.ok(source, 'Dedicated hosted source producer is required');
    assert.equal(source['runs-on'], 'ubuntu-24.04');
    assert.equal(source.needs, 'admission');
    assert.equal(source.environment, 'rdc-interactive-lab');
    assert.deepEqual(acceptance.needs, ['admission', 'source']);
    const hostedAcquisition = source.steps[1];
    assert.equal(hostedAcquisition.name, 'Acquire protected SHA on ephemeral hosted runner');
    assert.ok(source.steps.every(step => !step.uses?.startsWith('actions/checkout@')));
    assert.ok(!acceptance.steps.some(step => step.uses?.startsWith('actions/checkout@')),
        'Self-hosted runner must never checkout caller-selected source directly');
    const upload = source.steps.find(step => step.uses?.startsWith('actions/upload-artifact@'));
    const download = acceptance.steps.find(step => step.uses?.startsWith('actions/download-artifact@'));
    assert.ok(upload && download, 'Immutable artifact transfer is required');
    assert.match(upload.with.name, /^reviewed-source-/);
    assert.equal(download.with['artifact-ids'], '${{ needs.source.outputs.artifact_id }}');
    const gate = acceptance.steps.find(step => step.name === 'Verify and unpack immutable reviewed source');
    assert.ok(gate);
    assert.match(gate.run, /E_LAB_SOURCE_DIGEST/);
    assert.match(gate.run, /E_LAB_SOURCE_ARCHIVE_UNSAFE/);
    assert.match(gate.run, /git -C \$env:GITHUB_WORKSPACE rev-parse HEAD/);
    assert.ok(acceptance.steps.indexOf(gate) < acceptance.steps.findIndex(step => step.run?.includes('npm ci')));
});

test('approved artifact round-trip verifies Git identity and rejects tampering before extraction', { skip: process.platform !== 'win32' }, () => {
    const cleanEnv = isolatedFixtureEnvironment(process.env);
    assert.deepEqual(Object.keys(cleanEnv).filter(key => key.toUpperCase().startsWith('GIT_')), []);
    const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'rdc-reviewed-lab-'));
    try {
        const source = path.join(scratch, 'source');
        const runner = path.join(scratch, 'runner');
        const download = path.join(runner, 'rdc-reviewed-source');
        const accepted = path.join(scratch, 'accepted');
        const rejected = path.join(scratch, 'rejected');
        const hooked = path.join(scratch, 'hooked');
        for (const dir of [source, download, accepted, rejected, hooked]) fs.mkdirSync(dir, { recursive: true });
        const windowsTar = path.join(process.env.SystemRoot, 'System32', 'tar.exe');
        assert.ok(fs.existsSync(windowsTar), 'Windows system tar must exist');
        const gitTarDir = path.join(process.env.ProgramFiles, 'Git', 'usr', 'bin');
        const hostilePath = fs.existsSync(path.join(gitTarDir, 'tar.exe'))
            ? gitTarDir + path.delimiter + process.env.PATH : process.env.PATH;
        const invoke = (tool, args, options = {}) => spawnSync(tool, args, {
            encoding: 'utf8', timeout: 30000, env: { ...cleanEnv, PATH: hostilePath }, ...options,
        });
        assert.equal(invoke('git', ['init', '-q', source]).status, 0);
        // Simulate an inherited signing policy: the disposable fixture must
        // never invoke a workstation credential or interactive signing UI.
        assert.equal(invoke('git', ['-C', source, 'config', 'commit.gpgsign', 'true']).status, 0);
        fs.writeFileSync(path.join(source, 'README.md'), 'Exact reviewed laboratory source.\n');
        const stage = invoke('git', ['-c', 'core.fsmonitor=false', '-C', source, 'add', '--', 'README.md']);
        assert.ifError(stage.error);
        assert.equal(stage.status, 0, stage.stderr);
        const commit = invoke('git', ['-c', 'core.fsmonitor=false', '-c', 'commit.gpgsign=false',
            '-c', `core.hooksPath=${path.join(scratch, 'nonexistent-hooks')}`, '-C', source,
            '-c', 'user.name=RDC Test', '-c', 'user.email=rdc-test@example.invalid',
            'commit', '-qm', 'Test artifact source']);
        assert.ifError(commit.error);
        assert.equal(commit.status, 0, commit.stderr);
        const sha = invoke('git', ['-C', source, 'rev-parse', 'HEAD']).stdout.trim();
        assert.match(sha, /^[a-f0-9]{40}$/);
        const archive = path.join(download, 'rdc-reviewed-source.tar.gz');
        const initialArchive = invoke(windowsTar, ['-czf', archive, '-C', source, '.']);
        assert.ifError(initialArchive.error);
        assert.equal(initialArchive.status, 0, initialArchive.stderr + initialArchive.stdout);
        let digest = createHash('sha256').update(fs.readFileSync(archive)).digest('hex');
        const gate = load().jobs.acceptance.steps.find(step => step.name === 'Verify and unpack immutable reviewed source');
        const check = workspace => invoke('powershell.exe',
            ['-NoProfile', '-NonInteractive', '-Command', gate.run], { env: {
                ...cleanEnv, PATH: hostilePath, RUNNER_TEMP: runner, GITHUB_WORKSPACE: workspace,
                REQUESTED_SHA: sha, REVIEWED_SHA: sha, SOURCE_ARTIFACT_ID: '123',
                SOURCE_ARCHIVE_SHA256: digest,
            } });
        const positive = check(accepted);
        assert.ifError(positive.error);
        assert.equal(positive.status, 0, positive.stdout + positive.stderr);
        assert.equal(invoke('git', ['-C', accepted, 'rev-parse', 'HEAD']).stdout.trim(), sha);
        fs.appendFileSync(archive, Buffer.from('tampered'));
        const negative = check(rejected);
        assert.ifError(negative.error);
        assert.notEqual(negative.status, 0);
        assert.match(negative.stderr, /E_LAB_SOURCE_DIGEST/);
        assert.deepEqual(fs.readdirSync(rejected), []);
        // Even a digest-matching archive may carry executable Git metadata.
        // Validation must not execute core.fsmonitor from an imported .git/config.
        const marker = path.join(scratch, 'unexpected-git-monitor-executed.txt');
        const hook = path.join(scratch, 'untrusted-monitor.cmd');
        fs.writeFileSync(hook, '@echo off\r\necho RAN>"' + marker + '"\r\n');
        assert.equal(invoke('git', ['-C', source, 'config', 'core.fsmonitor',
            hook.replaceAll('\\', '/')]).status, 0);
        const reArchive = invoke(windowsTar, ['-czf', archive, '-C', source, '.']);
        assert.ifError(reArchive.error);
        assert.equal(reArchive.status, 0, reArchive.stderr + reArchive.stdout);
        digest = createHash('sha256').update(fs.readFileSync(archive)).digest('hex');
        const maliciousMetadata = check(hooked);
        assert.ifError(maliciousMetadata.error);
        assert.equal(maliciousMetadata.status, 0, maliciousMetadata.stdout + maliciousMetadata.stderr);
        assert.equal(fs.existsSync(marker), false, 'Imported Git metadata must never execute external monitors');
    } finally {
        fs.rmSync(scratch, { recursive: true, force: true });
    }
});

test('independently approved source gate rejects absent, malformed and mismatched reviews before privileged archive admission', { skip: process.platform !== 'win32' }, () => {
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
