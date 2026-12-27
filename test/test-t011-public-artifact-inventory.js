import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { parse } from 'yaml';
import { validatePublicArtifactInventory } from './security/support/t011-public-artifact-inventory.js';

const root = path.resolve(import.meta.dirname, '..');
const workflowDir = path.join(root, '.github', 'workflows');
const originals = Object.fromEntries(
  fs.readdirSync(workflowDir)
    .filter((name) => /\.ya?ml$/.test(name))
    .map((name) => [
      name,
      parse(fs.readFileSync(path.join(workflowDir, name), 'utf8'), { uniqueKeys: true }),
    ]),
);
const clone = () => structuredClone(originals);
const findUpload = (job) => job.steps.find((step) =>
  String(step?.uses ?? '').startsWith('actions/upload-artifact@'));
const candidate = (workflows) => workflows['distribution-candidate.yml'].jobs['portable-candidate'];
const acceptance = (workflows) => workflows['distribution-candidate.yml'].jobs['portable-acceptance'];

function mustReject(title, mutate) {
  test(title, () => {
    const docs = clone();
    mutate(docs);
    assert.throws(() => validatePublicArtifactInventory(docs), /E_T011_PUBLIC_ARTIFACT/);
  });
}

test('native acceptance cannot omit the clean-install TLS issuance and retirement fixture', () => {
  const source = fs.readFileSync(path.join(root, 'test/security/t011-staged-enrollment.test.mjs'), 'utf8');
  assert.match(source, /real clean-installed host and identities import and retire independently issued TLS credentials/);
  assert.match(source, /real_clean_install_to_independent_crypto_enrollment_and_retirement/);
  assert.match(source, /WINDOWS_INTERACTION_CLEAN_INSTALL_CRYPTO_RETIREMENT_PASS_NONRELEASE/);
  assert.match(source, /RDC_NATIVE_ENROLLMENT_ACCEPTANCE/);
  const build = originals['windows-interaction-payload.yml'].jobs.payload.steps.find(s => s.id === 'native_interaction_build');
  assert.match(build.run, /node --test test\/security\/t011-staged-enrollment\.test\.mjs/);
  assert.match(build.run, /\$env:RDC_NATIVE_ENROLLMENT_ACCEPTANCE = '1'/);
});

test('only ten reviewed public uploads and one private source-only lab transfer are allowed', () => {
  assert.equal(validatePublicArtifactInventory(originals), true);
  const all = Object.entries(originals).flatMap(([file, data]) =>
    Object.entries(data.jobs).flatMap(([job, config]) =>
      (config.steps ?? []).filter((step) =>
        String(step?.uses ?? '').startsWith('actions/upload-artifact@'))
        .map(() => file + '/' + job)));
  assert.deepEqual(all.sort(), [
    'distribution-candidate.yml/portable-acceptance',
    'distribution-candidate.yml/portable-acceptance',
    'distribution-candidate.yml/portable-candidate',
    'linux-operator-ui-bundle.yml/native-gui',
    'linux-operator-ui-bundle.yml/native-gui',
    'native-operator-ui.yml/operator-ui',
    'native-operator-ui.yml/operator-ui',
    't011-capability-feasibility.yml/native-probe',
    't011-composed-interaction-lab.yml/source',
    'windows-interaction-payload.yml/payload',
    'windows-operator-ui-bundle.yml/native-gui',
  ]);
});
const sourceUiEvidence = docs => docs['native-operator-ui.yml'].jobs['operator-ui']
  .steps.find(step => step.id === 'egui_source_uia3_evidence');
test('source UIAutomation evidence has exactly one one-day reviewed TRX path', () => {
  const item = sourceUiEvidence(originals);
  assert.ok(item, 'source egui UIA3 evidence step must exist');
  assert.equal(item.uses, 'actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02');
  assert.equal(item.if, "always() && matrix.target == 'win32-x64'");
  assert.equal(item.with.name, 'egui-source-uia3-win32-x64');
  assert.equal(item.with.path,
    'companion/windows-ui/RDesktopCommander.Settings.Acceptance.Tests/TestResults/egui-settings-uia3.trx');
  assert.equal(item.with['retention-days'], 1);
  assert.equal(item.with['compression-level'], 0);
  assert.equal(validatePublicArtifactInventory(originals), true);
});
mustReject('source egui evidence cannot export the Windows runtime or native tools', docs => {
  sourceUiEvidence(docs).with.path = 'native/authority-service/target/**';
});
mustReject('source egui evidence cannot retain user and test logs for a week', docs => {
  sourceUiEvidence(docs).with['retention-days'] = 7;
});
mustReject('source egui evidence cannot upload an unapproved report name', docs => {
  sourceUiEvidence(docs).with.name = 'runtime-logs';
});
mustReject('source egui evidence cannot accept unreviewed upload actions', docs => {
  sourceUiEvidence(docs).uses = 'actions/upload-artifact@v4';
});
mustReject('source egui evidence cannot run on Linux or skip failure gates', docs => {
  sourceUiEvidence(docs).if = 'always()';
});
mustReject('source egui evidence cannot change the stable step identity', docs => {
  sourceUiEvidence(docs).id = 'arbitrary_output';
});
const desktopUiEvidence = docs => docs['native-operator-ui.yml'].jobs['operator-ui']
  .steps.find(step => step.id === 'desktop_scope_uia3_evidence');

test('desktop UIA3 evidence is a single one-day reviewed TRX produced after three actual tests', () => {
  const job = originals['native-operator-ui.yml'].jobs['operator-ui'];
  const testStep = job.steps.find(step => step.id === 'desktop_scope_uia3');
  const item = desktopUiEvidence(originals);
  assert.ok(testStep && item, 'real cross-process UIA3 evidence and test step are mandatory');
  assert.ok(job.steps.indexOf(item) > job.steps.indexOf(testStep));
  assert.match(testStep.run, /FullyQualifiedName~DesktopCrossProcessJourneyTests/);
  assert.match(testStep.run, /\$counters\.passed -ne '3'/);
  assert.equal(item.uses, 'actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02');
  assert.equal(item.if, "always() && matrix.target == 'win32-x64'");
  assert.deepEqual(item.with, {
    name: 'desktop-scope-uia3-win32-x64',
    path: 'companion/windows-ui/DesktopCommander.UiBridge.Tests/TestResults/desktop-scope-uia3.trx',
    'if-no-files-found': 'warn',
    'retention-days': 1,
    'compression-level': 0,
  });
  assert.equal(validatePublicArtifactInventory(originals), true);
});

mustReject('desktop UIA3 report cannot export native worker outputs or credentials', docs => {
  desktopUiEvidence(docs).with.path = 'native/authority-service/target/**';
});
mustReject('desktop UIA3 report cannot increase artifact retention', docs => {
  desktopUiEvidence(docs).with['retention-days'] = 7;
});
mustReject('desktop UIA3 report cannot change the pinned upload action', docs => {
  desktopUiEvidence(docs).uses = 'actions/upload-artifact@v4';
});
mustReject('desktop UIA3 report cannot be renamed as a privileged runtime artifact', docs => {
  desktopUiEvidence(docs).with.name = 'native-payload';
});
mustReject('desktop UIA3 report cannot become an unconditional Linux upload', docs => {
  desktopUiEvidence(docs).if = 'always()';
});
mustReject('desktop UIA3 report cannot change its stable identity', docs => {
  desktopUiEvidence(docs).id = 'unreviewed_evidence';
});
mustReject('desktop UIA3 report cannot upload multiple files', docs => {
  desktopUiEvidence(docs).with.path += '\n**/*.log';
});
mustReject('desktop UIA3 report cannot precede its real MSTest run', docs => {
  const job = docs['native-operator-ui.yml'].jobs['operator-ui'];
  const item = desktopUiEvidence(docs);
  job.steps.splice(job.steps.indexOf(item), 1);
  job.steps.unshift(item);
});
mustReject('desktop UIA3 report requires the exact three real cross-process tests', docs => {
  docs['native-operator-ui.yml'].jobs['operator-ui'].steps.find(
    step => step.id === 'desktop_scope_uia3').run =
      'Write-Output fake-CI-test-PASS';
});

const uiEvidence = docs => acceptance(docs).steps.find(
  step => step.id === 'egui_installed_uia3_evidence');

test('installed UIAutomation evidence retains one exact nonrelease source and a one-day lifetime', () => {
  const item = uiEvidence(originals);
  assert.ok(item, 'missing reviewed standard-user Windows UIA3 report');
  assert.equal(item.uses, 'actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02');
  assert.equal(item.with?.name, 'egui-installed-uia3-win32-x64');
  assert.equal(item.with?.path,
    'companion/windows-ui/RDesktopCommander.Settings.Acceptance.Tests/TestResults/egui-installed-uia3.trx\n' +
    'companion/windows-ui/RDesktopCommander.Settings.Acceptance.Tests/TestResults/egui-managed-uia3.trx');
  assert.equal(item.with?.['retention-days'], 1);
  assert.equal(item.with?.['compression-level'], 0);
  assert.equal(item.with?.['if-no-files-found'], 'warn');
  assert.equal(validatePublicArtifactInventory(originals), true);
});
mustReject('installed UIA3 evidence cannot upload an entire working tree', docs => {
  uiEvidence(docs).with.path = 'C:/Windows/**';
});
mustReject('installed UIA3 evidence cannot upload a source or payload tree', docs => {
  uiEvidence(docs).with.path = 'native/authority-service/target/**';
});
mustReject('installed UIA3 evidence cannot change its fixed report name', docs => {
  uiEvidence(docs).with.name = 'privileged-trace';
});
mustReject('installed UIA3 evidence cannot be retained for a week', docs => {
  uiEvidence(docs).with['retention-days'] = 7;
});
mustReject('installed UIA3 evidence cannot change its pinned GitHub action', docs => {
  uiEvidence(docs).uses = 'actions/upload-artifact@v4';
});
mustReject('installed UIA3 evidence cannot run on unreviewed Linux jobs', docs => {
  uiEvidence(docs).if = 'always()';
});
mustReject('installed UIA3 evidence cannot silently change job or step identity', docs => {
  uiEvidence(docs).id = 'different_report';
});
mustReject('installed UIA3 evidence cannot overwrite a previously uploaded report', docs => {
  uiEvidence(docs).with.overwrite = true;
});
const lab = docs => docs['t011-composed-interaction-lab.yml'];
const labUpload = docs => findUpload(lab(docs).jobs.source);
mustReject('private lab source transfer cannot export the Windows protected runtime tree', docs => {
  labUpload(docs).with.path = '${{ runner.temp }}';
});
mustReject('private lab source transfer rejects public or prolonged archive retention', docs => {
  labUpload(docs).with['retention-days'] = 7;
});
mustReject('private lab source transfer must remain pinned to the exact reviewed SHA', docs => {
  lab(docs).jobs.source.steps[1].env.REVIEWED_SHA = 'main';
});
mustReject('private lab must use protected environment before checkout', docs => {
  delete lab(docs).jobs.source.environment;
});
mustReject('private lab must reject an unreviewed input SHA before checkout', docs => {
  lab(docs).jobs.source.steps[0].run = 'echo approved';
});
mustReject('private lab source may not checkout caller nominated commit even after approval', docs => {
  lab(docs).jobs.source.steps[1].run = lab(docs).jobs.source.steps[1].run.replace(
    'fetch --no-tags --depth=1 https://github.com/roymejia2217/RDesktopCommander.git "$REVIEWED_SHA"',
    'fetch --no-tags --depth=1 https://github.com/roymejia2217/RDesktopCommander.git "$REQUESTED_SHA"');
});
mustReject('private lab denies a dynamic actions checkout in the hosted source step', docs => {
  lab(docs).jobs.source.steps[1].uses =
    'actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803';
});
mustReject('private lab must refuse an unbound artifact identity', docs => {
  lab(docs).jobs.acceptance.steps.find(step => step.uses?.startsWith('actions/download-artifact@'))
    .with['artifact-ids'] = '${{ github.run_id }}';
});
mustReject('private lab must not add another artifact upload', docs => {
  lab(docs).jobs.source.steps.push(structuredClone(labUpload(docs)));
});
mustReject('private lab source may not escalate permissions or run on protected Windows', docs => {
  lab(docs).jobs.source['runs-on'] = ['self-hosted','Windows'];
});

mustReject('private lab rejects ambient tar executable shadowing on Windows', docs => {
  const verify = lab(docs).jobs.acceptance.steps.find(step =>
    step.name === 'Verify and unpack immutable reviewed source');
  verify.run = verify.run.replace('& $tar -xzf $archive', '& tar.exe -xzf $archive');
});

test('portable artifact policy uses stable step identities independent of display titles', () => {
  const docs = clone();
  const job = acceptance(docs);
  for (const id of ['acceptance_checkout', 'artifact_identity_preflight',
    'portable_download', 'portable_roundtrip', 'packaged_mcp_acceptance',
    'installer_provenance', 'windows_installer_acceptance',
    'linux_installer_acceptance', 'installer_artifact_upload']) {
    const step = job.steps.find(item => item.id === id);
    assert.ok(step, `Missing expected acceptance control ${id}`);
    step.name = `Display label for ${id}`;
  }
  assert.equal(validatePublicArtifactInventory(docs), true);
});
mustReject('rejects missing stable download identity even with original action and title', docs => {
  const download = acceptance(docs).steps.find(step => step.id === 'portable_download');
  download.id = 'unknown_download';
});
mustReject('rejects new upload in previously nonuploading workflow', (docs) => {
  docs['ci.yml'].jobs['added-proof'] = {
    'runs-on': 'ubuntu-latest',
    steps: [{
      uses: 'actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02',
      with: { name: 'token', path: 'native/authority-service/target' },
    }],
  };
});
mustReject('rejects new workflow that exports a native token artifact', (docs) => {
  docs['native-export.yml'] = {
    permissions: { contents: 'read' },
    jobs: { proof: { steps: [{
      uses: 'actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02',
      with: { name: 'token', path: 'native/authority-service/target' },
    }] } },
  };
});
mustReject('rejects second upload in portable candidate workflow', (docs) => {
  const job = candidate(docs);
  job.steps.push(structuredClone(findUpload(job)));
});
mustReject('rejects broadening the portable candidate path to runner temp root', (docs) => {
  findUpload(candidate(docs)).with.path = '$' + '{{ runner.temp }}';
});
mustReject('rejects arbitrary SCM path as portable candidate source', (docs) => {
  findUpload(candidate(docs)).with.path = 'native/authority-service/target/**';
});
mustReject('rejects modified portable upload-action SHA', (docs) => {
  findUpload(candidate(docs)).uses = 'actions/upload-artifact@v4';
});
mustReject('rejects changing portable upload identity', (docs) => {
  findUpload(candidate(docs)).with.name = 'SCM-evidence';
});
mustReject('rejects portable artifact retention above reviewed seven days', (docs) => {
  findUpload(candidate(docs)).with['retention-days'] = 8;
});
mustReject('rejects silent portable archive absence', (docs) => {
  findUpload(candidate(docs)).with['if-no-files-found'] = 'warn';
});
mustReject('rejects changed portable artifact compression', (docs) => {
  findUpload(candidate(docs)).with['compression-level'] = 9;
});
mustReject('rejects candidate job-level permission escalation', (docs) => {
  candidate(docs).permissions = { contents: 'write' };
});
mustReject('rejects candidate workflow permission escalation', (docs) => {
  docs['distribution-candidate.yml'].permissions = { contents: 'write' };
});
mustReject('rejects acceptance job actions-token escalation', docs => {
  acceptance(docs).permissions = { contents: 'read', actions: 'read' };
});
mustReject('rejects acceptance that does not depend on completed upload jobs', docs => {
  acceptance(docs).needs = ['windows-operator-ui', 'linux-operator-ui'];
});
mustReject('rejects producer that downloads an unfinalized artifact', docs => {
  candidate(docs).steps.push(structuredClone(acceptance(docs).steps.find(
    step => step.id === 'portable_download')));
});
mustReject('reject producer checkout of attacker-nominated PR head SHA', docs => {
  candidate(docs).steps.find(step => step.name === 'Checkout exact candidate source')
    .with.ref = '${{ github.event.pull_request.head.sha }}';
});
mustReject('reject acceptance checkout from a different source identity', docs => {
  acceptance(docs).steps.find(step => step.name === 'Checkout exact candidate acceptance source')
    .with.ref = 'main';
});
mustReject('reject replacing pull_request with privileged pull_request_target', docs => {
  delete docs['distribution-candidate.yml'].on.pull_request;
  docs['distribution-candidate.yml'].on.pull_request_target = { branches: ['main'] };
});
mustReject('rejects cross-platform artifact ID output confusion', docs => {
  candidate(docs).outputs.win_artifact_id =
    candidate(docs).outputs.linux_artifact_id;
});
mustReject('rejects implicit Linux ID fallback when Windows producer output is absent', docs => {
  acceptance(docs).env.JDC_CANDIDATE_ARTIFACT_ID =
    "${{ matrix.target == 'win32-x64' && needs.portable-candidate.outputs.win_artifact_id || needs.portable-candidate.outputs.linux_artifact_id }}";
});
mustReject('rejects implicit Linux TAR digest fallback when Windows producer output is absent', docs => {
  acceptance(docs).env.JDC_CANDIDATE_ORIGINAL_TAR_SHA256 =
    "${{ matrix.target == 'win32-x64' && needs.portable-candidate.outputs.win_tar_sha256 || needs.portable-candidate.outputs.linux_tar_sha256 }}";
});
mustReject('rejects missing original TAR SHA-256 output', docs => {
  delete candidate(docs).outputs.linux_tar_sha256;
});
mustReject('rejects missing original TAR fingerprint step', docs => {
  candidate(docs).steps = candidate(docs).steps.filter(s =>
    s.id !== 'original_tar_sha256');
});
mustReject('rejects download by mutable name instead of immutable ID', docs => {
  const step = acceptance(docs).steps.find(s =>
    s.id === 'portable_download');
  delete step.with['artifact-ids'];
  step.with.name = 'UNPUBLISHED-jdc-portable-${{ matrix.target }}';
});
mustReject('rejects cross-run token-based artifact download', docs => {
  acceptance(docs).steps.find(s =>
    s.id === 'portable_download')
    .with['github-token'] = '${{ github.token }}';
});
mustReject('rejects bypass of pre-download SHA and identity gate', docs => {
  acceptance(docs).steps = acceptance(docs).steps.filter(s =>
    s.id !== 'artifact_identity_preflight');
});
mustReject('rejects publisher that uploads installer before real host acceptance', docs => {
  const steps = acceptance(docs).steps;
  const at = steps.findIndex(s => s.name === 'Retain unpublished installer candidates');
  const [upload] = steps.splice(at, 1);
  steps.splice(steps.findIndex(s =>
    s.id === 'packaged_mcp_acceptance'), 0, upload);
});
mustReject('rejects producer uploading before recording original SHA-256', docs => {
  const steps = candidate(docs).steps;
  const at = steps.findIndex(s => s.id === 'original_tar_sha256');
  const [hash] = steps.splice(at, 1);
  steps.splice(steps.findIndex(s => s.id === 'portable_tar_upload') + 1, 0, hash);
});
mustReject('rejects removed candidate upload', (docs) => {
  candidate(docs).steps = candidate(docs).steps.filter((s) =>
    !String(s.uses ?? '').startsWith('actions/upload-artifact@'));
});
mustReject('rejects silently missing native evidence workflow', (docs) => {
  delete docs['t011-capability-feasibility.yml'];
});
mustReject('rejects extra native-probe upload even when candidate unaffected', (docs) => {
  const native = docs['t011-capability-feasibility.yml'].jobs['native-probe'];
  native.steps.push(structuredClone(findUpload(native)));
});
mustReject('rejects upload step named without a pinned action ref', (docs) => {
  docs['ci.yml'].jobs['required-ci'].steps.push({ uses: 'actions/upload-artifact', with: {
    name: 'untrusted', path: 'native/authority-service',
  } });
});
const findInstallerUpload = (job) => job.steps.find(step =>
  String(step?.with?.name ?? '').startsWith('UNPUBLISHED-jdc-installer-'));
mustReject('reject installer artifact path broadening to runner temp', docs => {
  findInstallerUpload(acceptance(docs)).with.path = '${{ runner.temp }}';
});
mustReject('reject installer upload with generic wildcard export', docs => {
  findInstallerUpload(acceptance(docs)).with.path =
    '${{ runner.temp }}/jdc-installer-output/*';
});
mustReject('reject changed installer upload target identity', docs => {
  findInstallerUpload(acceptance(docs)).with.name = 'UNPUBLISHED-other';
});
mustReject('reject extended installer retention', docs => {
  findInstallerUpload(acceptance(docs)).with['retention-days'] = 90;
});
mustReject('reject unpinned installer artifact upload action', docs => {
  findInstallerUpload(acceptance(docs)).uses = 'actions/upload-artifact@v4';
});

const operatorUi = docs => docs['windows-operator-ui-bundle.yml'].jobs['native-gui'];
const operatorUpload = docs => findUpload(operatorUi(docs));

mustReject('reject extra upload from the restricted GUI overlay job', docs => {
  operatorUi(docs).steps.push(structuredClone(operatorUpload(docs)));
});
mustReject('reject broad GUI overlay path that could export unrelated files', docs => {
  operatorUpload(docs).with.path = '${{ runner.temp }}/';
});
mustReject('reject changed GUI overlay artifact identity', docs => {
  operatorUpload(docs).with.name = 'UNPUBLISHED-jdc-other';
});
mustReject('reject unpinned GUI overlay upload action', docs => {
  operatorUpload(docs).uses = 'actions/upload-artifact@v4';
});
mustReject('reject GUI artifact retention beyond its reviewed one day', docs => {
  operatorUpload(docs).with['retention-days'] = 7;
});
mustReject('reject GUI job permissions escalated to contents write', docs => {
  docs['windows-operator-ui-bundle.yml'].permissions = { contents: 'write' };
});
mustReject('reject Windows GUI input-controlled source commitment', docs => {
  operatorUi(docs).env.JDC_CANDIDATE_SOURCE_SHA = '${{ inputs.source_commit }}';
});
mustReject('reject Windows GUI caller supplying a mutable source input', docs => {
  docs['distribution-candidate.yml'].jobs['windows-operator-ui'].with = {
    source_commit: '${{ github.event.pull_request.head.sha }}',
  };
});
mustReject('reject GUI build sourcing an unreviewed commit', docs => {
  operatorUi(docs).steps.find(s => s.name === 'Checkout exact native operator source')
    .with.ref = 'main';
});
mustReject('reject GUI artifact upload without prior hash inventory verification', docs => {
  operatorUi(docs).steps.find(s => s.name === 'Build pinned Windows operator UI')
    .run = 'cargo +1.95.0 build --release --locked --manifest-path native/tunnel-operator-ui/Cargo.toml';
});
mustReject('reject portable candidate that drops the same-run GUI dependency', docs => {
  delete docs['distribution-candidate.yml'].jobs['portable-candidate'].needs;
});
mustReject('reject downloaded GUI overlay from an unrelated artifact name', docs => {
  const steps = acceptance(docs).steps;
  const download = steps.find(s => s.name === 'Download exact Windows operator UI overlay');
  download.with.name = 'UNPUBLISHED-untrusted-payload';
});

mustReject('reject GUI build steps that mask failures', docs => {
  operatorUi(docs).steps.find(s => s.name === 'Build pinned Windows operator UI')
    ['continue-on-error'] = true;
});

const linuxOperatorUi = docs => docs['linux-operator-ui-bundle.yml'].jobs['native-gui'];
const linuxOperatorUpload = docs => findUpload(linuxOperatorUi(docs));

mustReject('reject unreviewed Linux GUI overlay path', docs => {
  linuxOperatorUpload(docs).with.path = '${{ runner.temp }}/';
});
mustReject('reject Linux GUI artifact whose identity is not source-bound', docs => {
  linuxOperatorUpload(docs).with.name = 'UNPUBLISHED-jdc-unreviewed';
});
mustReject('reject Linux GUI artifact retention beyond one day', docs => {
  linuxOperatorUpload(docs).with['retention-days'] = 7;
});
mustReject('reject Linux GUI artifact with unpinned upload-action', docs => {
  linuxOperatorUpload(docs).uses = 'actions/upload-artifact@v4';
});
mustReject('reject Linux UI job that silently skips a fork PR', docs => {
  linuxOperatorUi(docs).if = "${{ github.event.pull_request.head.repo.full_name == github.repository }}";
});
mustReject('reject Linux UI input-controlled source commitment', docs => {
  linuxOperatorUi(docs).env.JDC_CANDIDATE_SOURCE_SHA = '${{ inputs.source_commit }}';
});
mustReject('reject unreviewed privileged PR target invocation', docs => {
  docs['distribution-candidate.yml'].on.pull_request_target = { branches: ['main'] };
});
mustReject('reject Linux GUI caller supplying a mutable source input', docs => {
  docs['distribution-candidate.yml'].jobs['linux-operator-ui'].with = {
    source_commit: '${{ github.event.pull_request.head.sha }}',
  };
});
mustReject('reject Linux GUI build from unreviewed source commit', docs => {
  linuxOperatorUi(docs).steps.find(s => s.name === 'Checkout exact native operator source')
    .with.ref = 'main';
});
mustReject('reject Linux GUI build bypassing hashed staging inventory', docs => {
  linuxOperatorUi(docs).steps.find(s =>
    s.name === 'Build pinned Linux operator UI with official Rust toolchain')
    .run = 'cargo +1.95.0 build --release --locked';
});
mustReject('reject Linux GUI build allowing job-level privilege escalation', docs => {
  docs['linux-operator-ui-bundle.yml'].permissions = { contents: 'write' };
});
mustReject('reject unrelated external action in Linux GUI build', docs => {
  linuxOperatorUi(docs).steps.push({
    uses: 'actions/upload-artifact@v4',
    with: { name: 'outside', path: 'native/authority-service/target/' },
  });
});
mustReject('reject Linux GUI candidate without same-run build dependency', docs => {
  acceptance(docs).needs = ['windows-operator-ui'];
});
mustReject('reject Linux GUI downloaded under unapproved artifact name', docs => {
  acceptance(docs).steps.find(s => s.name === 'Download exact Linux operator UI overlay')
    .with.name = 'UNPUBLISHED-wrong-source';
});
mustReject('reject Linux candidate that skips installed hash verification', docs => {
  acceptance(docs).steps.find(s => s.name === 'Verify Debian install and remove')
    .run = 'sudo dpkg -i candidate.deb && sudo dpkg -r r-desktop-commander';
});

const interactionJob = docs => docs['windows-interaction-payload.yml'].jobs.payload;
const interactionUpload = docs => findUpload(interactionJob(docs));
const interactionBuild = docs => interactionJob(docs).steps.find(s => s.id === 'native_interaction_build');
const interactionDownload = docs => acceptance(docs).steps.find(s => s.id === 'interaction_payload_download');
const interactionVerify = docs => acceptance(docs).steps.find(s => s.id === 'interaction_payload_verify');

mustReject('rejects native interaction artifact exporting an arbitrary root', docs => {
  interactionUpload(docs).with.path = '${{ runner.temp }}/';
});
mustReject('rejects native interaction upload overwrite or longer retention', docs => {
  interactionUpload(docs).with.overwrite = true;
});
mustReject('rejects native interaction producer importing an uncontrolled source', docs => {
  interactionJob(docs).steps.find(s => s.uses?.startsWith('actions/checkout@')).with.ref = 'main';
});
mustReject('rejects native interaction payload proof feature or staging of keys', docs => {
  interactionBuild(docs).run = interactionBuild(docs).run.replace('--release --locked', '--release --locked --features scm-interaction-proof');
});
mustReject('rejects native interaction payload missing verification before upload', docs => {
  interactionBuild(docs).run = interactionBuild(docs).run.replace('scripts/interaction-payload.mjs verify', 'scripts/interaction-payload.mjs create');
});
mustReject('rejects native interaction payload without the real host custody test', docs => {
  interactionBuild(docs).run = interactionBuild(docs).run.replace('real_host_custody_is_granted_and_retired_for_only_the_registered_service_sid', 'unrelated_test');
});
mustReject('rejects native interaction payload without the mandatory host custody verdict', docs => {
  interactionBuild(docs).run = interactionBuild(docs).run.replace("$custodyResult -notcontains 'WINDOWS_INTERACTION_HOST_CUSTODY_PASS_NONRELEASE'", '$false');
});
mustReject('rejects native interaction payload without real identity policy acceptance', docs => {
  interactionBuild(docs).run = interactionBuild(docs).run.replace('real_identity_policy_is_recoverable_and_uses_minimum_roles', 'unrelated_test');
});
mustReject('rejects native interaction payload without mandatory identity policy verdict', docs => {
  interactionBuild(docs).run = interactionBuild(docs).run.replace("$identityResult -notcontains 'WINDOWS_INTERACTION_IDENTITY_POLICY_PASS_NONRELEASE'", '$false');
});
mustReject('rejects native interaction payload without real installer ACL bootstrap', docs => {
  interactionBuild(docs).run = interactionBuild(docs).run.replace('real_inherited_installer_readonly_custody_is_hardened_without_adopting_writers', 'unrelated_test');
});
mustReject('rejects native interaction payload without real Program Files ACL acceptance', docs => {
  interactionBuild(docs).run = interactionBuild(docs).run.replace('real_programfiles_baseline_is_safe_to_prepare_without_modifying_package_acl', 'unrelated_test');
});
test('native producer must prove and clean up a real password-required local SAM operator', () => {
  const run = interactionBuild(originals).run;
  assert.match(run, /real_local_operator_and_worker_accounts_are_independently_admitted/);
  assert.match(run, /WINDOWS_INTERACTION_LOCAL_IDENTITY_ADMISSION_PASS_NONRELEASE/);
  assert.match(run, /& \$net user \$accountName \/passwordreq:yes/);
  assert.match(run, /Add-LocalGroupMember -SID 'S-1-5-32-545'/);
  assert.match(run, /Get-LocalGroupMember -SID 'S-1-5-32-545'/);
  assert.match(run, /Remove-LocalUser -SID \$operatorSid/);
  assert.match(run, /finally \{/);
});
mustReject('rejects native payload without real local two-SAM-role proof', docs => {
  interactionBuild(docs).run = interactionBuild(docs).run.replace(
    'real_local_operator_and_worker_accounts_are_independently_admitted', 'unrelated_test');
});
mustReject('rejects native payload when real SAM role verdict is bypassed', docs => {
  interactionBuild(docs).run = interactionBuild(docs).run.replace(
    "$roleResult -notcontains 'WINDOWS_INTERACTION_LOCAL_IDENTITY_ADMISSION_PASS_NONRELEASE'", '$false');
});
mustReject('rejects native payload without mandatory password flag', docs => {
  interactionBuild(docs).run = interactionBuild(docs).run.replace(
    '& $net user $accountName /passwordreq:yes', 'Write-Output fake');
});
mustReject('rejects temporary operator assigned to Administrators instead of Users', docs => {
  const build = interactionBuild(docs);
  build.run = build.run.replace("Add-LocalGroupMember -SID 'S-1-5-32-545'",
    "Add-LocalGroupMember -SID 'S-1-5-32-544'");
});
mustReject('rejects omitted exact SID membership attestation for local Users', docs => {
  interactionBuild(docs).run = interactionBuild(docs).run.replace(
    'if ($boundUsers.Count -ne 1)', 'if ($false)');
});
mustReject('rejects missing Users group cleanup verification after account deletion', docs => {
  interactionBuild(docs).run = interactionBuild(docs).run.replace(
    'if ($orphan.Count -ne 0)', 'if ($false)');
});
mustReject('rejects native payload without owned disposable account retirement', docs => {
  interactionBuild(docs).run = interactionBuild(docs).run.replace(
    'Remove-LocalUser -SID $operatorSid', 'Write-Output fake');
});
mustReject('rejects moving disposable account retirement after native artifact publication', docs => {
  const build = interactionBuild(docs);
  const cleanup = 'Remove-LocalUser -SID $operatorSid -ErrorAction Stop';
  build.run = build.run.replace(cleanup, '') + '\n' + cleanup;
});
mustReject('rejects moving real SAM role admission after native artifact creation', docs => {
  const build = interactionBuild(docs);
  const line = '$roleResult = @(cargo +1.91.1 test --locked --manifest-path $manifest --lib windows_interaction_service_registration::identity::accounts::tests::real_local_operator_and_worker_accounts_are_independently_admitted -- --ignored --exact --nocapture)';
  build.run = build.run.replace(line, '') + '\n' + line;
});
mustReject('rejects floating cached Node 24 in native interaction producer', docs => {
  interactionJob(docs).steps.find(s => s.uses?.startsWith('actions/setup-node@')).with['node-version'] = 24;
});
mustReject('rejects floating cached Node 24 in portable producer', docs => {
  candidate(docs).steps.find(s => s.uses?.startsWith('actions/setup-node@')).with['node-version'] = 24;
});
mustReject('rejects native interaction payload without real worker SAM acceptance', docs => {
  interactionBuild(docs).run = interactionBuild(docs).run.replace('real_local_worker_account_sid_is_verified_against_windows_sam', 'unrelated_test');
});
mustReject('rejects native interaction producer without actual clean-install host bootstrap', docs => {
  interactionBuild(docs).run = interactionBuild(docs).run.replace(
    'real_installed_host_bootstrap_hardens_only_exact_safe_files', 'unrelated_test');
});
mustReject('rejects native interaction producer bypassing host bootstrap verdict', docs => {
  interactionBuild(docs).run = interactionBuild(docs).run.replace(
    "$hostBootstrapResult -notcontains 'WINDOWS_INTERACTION_HOST_INSTALL_BOOTSTRAP_PASS_NONRELEASE'", '$false');
});
mustReject('rejects native interaction producer without combined clean-install bootstrap', docs => {
  interactionBuild(docs).run = interactionBuild(docs).run.replace(
    'real_clean_install_prepares_host_and_identities_in_one_transaction', 'unrelated_test');
});
mustReject('rejects native interaction producer bypassing combined bootstrap verdict', docs => {
  interactionBuild(docs).run = interactionBuild(docs).run.replace(
    "$cleanInstallResult -notcontains 'WINDOWS_INTERACTION_CLEAN_INSTALLED_IDENTITY_BOOTSTRAP_PASS_NONRELEASE'", '$false');
});
mustReject('rejects native interaction payload without real issuer inbox custody acceptance', docs => {
  interactionBuild(docs).run = interactionBuild(docs).run.replace(
    'real_installed_issuer_inbox_is_prepared_and_retired_only_with_local_consent', 'unrelated_test');
});
mustReject('rejects native interaction payload bypassing issuer inbox lifecycle verdict', docs => {
  interactionBuild(docs).run = interactionBuild(docs).run.replace(
    "$issuerInboxResult -notcontains 'WINDOWS_INTERACTION_INSTALLED_INBOX_LIFECYCLE_PASS_NONRELEASE'", '$false');
});
mustReject('rejects native interaction payload without real enrollment staging acceptance', docs => {
  interactionBuild(docs).run = interactionBuild(docs).run.replace('real_enrollment_stage_refuses_extra_keys_rolls_back_and_never_overwrites', 'unrelated_test');
});
mustReject('rejects native interaction payload without enrollment staging verdict', docs => {
  interactionBuild(docs).run = interactionBuild(docs).run.replace("$enrollmentResult -notcontains 'WINDOWS_INTERACTION_ENROLLMENT_STAGING_PASS_NONRELEASE'", '$false');
});
mustReject('rejects native interaction producer without mandatory cryptographic enrollment', docs => {
  interactionBuild(docs).run = interactionBuild(docs).run.replace("$env:RDC_NATIVE_ENROLLMENT_ACCEPTANCE = '1'", "$env:RDC_NATIVE_ENROLLMENT_ACCEPTANCE = '0'");
});
mustReject('rejects native interaction producer masking cryptographic enrollment failures', docs => {
  interactionBuild(docs).run = interactionBuild(docs).run.replace("if ($LASTEXITCODE -ne 0) { throw 'Native cryptographic enrollment acceptance failed' }", '');
});
mustReject('rejects native interaction upload when producer masks failure', docs => {
  interactionBuild(docs)['continue-on-error'] = true;
});
mustReject('rejects native interaction artifact cross-run or mutable download', docs => {
  interactionDownload(docs).with['run-id'] = '123456';
});
mustReject('rejects native interaction download with unrelated artifact ID', docs => {
  interactionDownload(docs).with['artifact-ids'] = '${{ needs.portable-candidate.outputs.win_artifact_id }}';
});
mustReject('rejects native interaction manifest substitution', docs => {
  interactionVerify(docs).env.JDC_INTERACTION_PAYLOAD_MANIFEST_SHA256 = '${{ env.UNTRUSTED_DIGEST }}';
});
mustReject('rejects native interaction verification after installer compilation', docs => {
  const steps = acceptance(docs).steps;
  const i = steps.indexOf(interactionVerify(docs));
  const [step] = steps.splice(i,1);
  steps.splice(steps.findIndex(s => s.name === 'Compile Inno Setup installer candidate') + 1,0,step);
});
mustReject('rejects native interaction producer exporting manifest identity from a different step', docs => {
  interactionJob(docs).outputs.manifest_sha256 = '${{ steps.upload.outputs.artifact-id }}';
});
mustReject('rejects native interaction caller receiving inherited secrets', docs => {
  docs['distribution-candidate.yml'].jobs['windows-interaction-payload'].secrets = 'inherit';
});

const enrollmentUpload = docs => linuxOperatorUi(docs).steps.find(step => step.id === 'enrollment_upload');
mustReject('Linux enrollment artifact cannot expose broader source or secret paths', docs => {
  enrollmentUpload(docs).with.path = '${{ runner.temp }}/';
});
mustReject('Linux enrollment artifact cannot outlive its one-day review window', docs => {
  enrollmentUpload(docs).with['retention-days'] = 7;
});
mustReject('Linux enrollment download must use immutable same-run artifact identity', docs => {
  const step = acceptance(docs).steps.find(s => s.name === 'Download exact Linux enrollment authority');
  delete step.with['artifact-ids']; step.with.name = 'UNPUBLISHED-rdc-linux-enrollment';
});
mustReject('Linux enrollment consumer cannot bypass digest verification', docs => {
  const step = acceptance(docs).steps.find(s => s.name === 'Build nFPM Debian installer candidate');
  delete step.env.RDC_ENROLLMENT_SHA256;
});
