// OC-07.2f: repository-wide, test-only inventory of GitHub upload-artifact surfaces.
// This is a narrow policy, not a general secret-exfiltration scanner.
import { validateNativeArtifactPolicy } from './t011-native-artifact-policy.js';

const PINNED_UPLOAD = 'actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02';
const matrixTarget = '$' + '{{ matrix.target }}';
const candidatePath = '$' + '{{ runner.temp }}' +
  '/UNPUBLISHED-jdc-portable-' + matrixTarget + '.tar';
const installerPath = '$' + '{{ runner.temp }}' +
  '/jdc-installer-output/UNPUBLISHED-jdc-installer-' + matrixTarget +
  '.' + '$' + "{{ matrix.target == 'win32-x64' && 'exe' || 'deb' }}";

function reject(reason) {
  throw new Error('E_T011_PUBLIC_ARTIFACT: ' + reason);
}

// The GitHub-owned event commit is the PR test merge commit or main push SHA.
// All same-run producer/GUI/acceptor artifacts must bind to this one identity.
const SOURCE_SHA = '$' + '{{ github.sha }}';
const UI_STAGE = '$' + '{{ runner.temp }}' + '/jdc-operator-ui';
const LINUX_UI_STAGE = '$' + '{{ runner.temp }}' + '/jdc-operator-ui-linux';
const PINNED_DOWNLOAD = 'actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093';
const PINNED_CHECKOUT = 'actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803';
const PINNED_NODE = 'actions/setup-node@249970729cb0ef3589644e2896645e5dc5ba9c38';
const NODE_LTS_VERSION = '24.23.0';
const NODE_COMPATIBILITY_VERSION = '22.19.0';

function validateOperatorUiArtifactPolicy(nativeUi, portable) {
  if (!nativeUi || nativeUi.on !== 'workflow_call' ||
      Object.keys(nativeUi.permissions ?? {}).length !== 1 ||
      nativeUi.permissions?.contents !== 'read') {
    reject('native UI workflow must be an unprivileged reusable source-locked build');
  }
  const job = nativeUi.jobs?.['native-gui'];
  const steps = job?.steps;
  if (!Array.isArray(steps) || job.permissions !== undefined ||
      job.if !== undefined || job.env?.JDC_CANDIDATE_SOURCE_SHA !== SOURCE_SHA ||
      job['runs-on'] !== 'windows-2025' ||
      job['continue-on-error'] !== undefined ||
      steps.some(step => step['continue-on-error'] !== undefined)) {
    reject('reviewed native UI build job identity or permissions changed');
  }
  const checkout = steps.find(step => step.name === 'Checkout exact native operator source');
  if (checkout?.uses !== PINNED_CHECKOUT || checkout.with?.ref !== SOURCE_SHA ||
      checkout.with?.['persist-credentials'] !== false) {
    reject('native UI source checkout must be immutable and credential-free');
  }
  const allowedActions = new Set([PINNED_CHECKOUT, PINNED_NODE, PINNED_UPLOAD]);
  if (steps.some(step => step.uses && !allowedActions.has(step.uses))) {
    reject('native UI workflow may not add unrelated external actions');
  }
  const buildIndex = steps.findIndex(step => step.name === 'Build pinned Windows operator UI');
  const uploadIndex = steps.findIndex(step => step.name ===
    'Retain immutable, unpublished native GUI overlay for candidate installation');
  const build = steps[buildIndex];
  const upload = steps[uploadIndex];
  if (buildIndex < 0 || uploadIndex <= buildIndex ||
      !build.run.includes('cargo +1.95.0 build --release --locked --manifest-path native/tunnel-operator-ui/Cargo.toml') ||
      !build.run.includes('operator-ui-bundle.mjs create') ||
      !build.run.includes('operator-ui-bundle.mjs verify') ||
      /native\/(?:capability-probe|authority-service)|research_impl|receiver-test-fixture/.test(build.run)) {
    reject('native UI build must verify an exact read-only frontend inventory');
  }
  const conf = upload.with;
  if (upload.uses !== PINNED_UPLOAD ||
      conf?.name !== 'UNPUBLISHED-jdc-operator-ui-win32-x64' ||
      conf?.path !== UI_STAGE + '/' ||
      conf?.['if-no-files-found'] !== 'error' ||
      conf?.['retention-days'] !== 1 ||
      conf?.['compression-level'] !== 0) {
    reject('native UI upload is not the narrowly reviewed short-lived overlay');
  }
  const caller = portable.jobs?.['windows-operator-ui'];
  const candidateJob = portable.jobs?.['portable-acceptance'];
  const download = candidateJob?.steps?.find(step =>
    step.name === 'Download exact Windows operator UI overlay');
  const inno = candidateJob?.steps?.find(step =>
    step.name === 'Compile Inno Setup installer candidate');
  if (caller?.uses !== './.github/workflows/windows-operator-ui-bundle.yml' ||
      caller.with !== undefined ||
      JSON.stringify(candidateJob?.needs) !==
        JSON.stringify(['portable-candidate', 'windows-operator-ui', 'linux-operator-ui', 'windows-interaction-payload']) ||
      download?.uses !== PINNED_DOWNLOAD ||
      download.if !== "matrix.target == 'win32-x64'" ||
      download.with?.name !== conf.name ||
      download.with?.path !== UI_STAGE ||
      !inno?.run?.includes('operator-ui-bundle.mjs verify')) {
    reject('native UI download must be same-run, source-bound and verified');
  }
}

function validateLinuxOperatorUiArtifactPolicy(nativeUi, portable) {
  const expression = value => '$' + '{{ ' + value + ' }}';
  const enrollmentOutputs = {
    enrollment_artifact_id: {value: expression('jobs.native-gui.outputs.enrollment_artifact_id')},
    enrollment_sha256: {value: expression('jobs.native-gui.outputs.enrollment_sha256')},
  };
  if (!nativeUi || JSON.stringify(nativeUi.on) !== JSON.stringify({workflow_call:{outputs:enrollmentOutputs}}) ||
      Object.keys(nativeUi.permissions ?? {}).length !== 1 ||
      nativeUi.permissions?.contents !== 'read') {
    reject('Linux native GUI must remain a source-bound unprivileged build');
  }
  const job = nativeUi.jobs?.['native-gui'];
  const steps = job?.steps;
  if (job?.['runs-on'] !== 'ubuntu-24.04' ||
      !Array.isArray(steps) || job.permissions !== undefined ||
      job.if !== undefined || job.env?.JDC_CANDIDATE_SOURCE_SHA !== SOURCE_SHA ||
      job['continue-on-error'] !== undefined ||
      steps.some(step => step['continue-on-error'] !== undefined)) {
    reject('Linux native UI runner or failure handling changed');
  }
  const checkout = steps.find(step => step.name === 'Checkout exact native operator source');
  if (checkout?.uses !== PINNED_CHECKOUT || checkout.with?.ref !== SOURCE_SHA ||
      checkout.with?.['persist-credentials'] !== false ||
      steps.some(step => step.uses && ![PINNED_CHECKOUT, PINNED_NODE, PINNED_UPLOAD].includes(step.uses))) {
    reject('Linux operator source checkout or actions are untrusted');
  }
  const buildIndex = steps.findIndex(step =>
    step.name === 'Build pinned Linux operator UI with official Rust toolchain');
  const uploadIndex = steps.findIndex(step =>
    step.name === 'Retain exact unpublished Linux GUI overlay');
  const build = steps[buildIndex];
  const upload = steps[uploadIndex];
  if (buildIndex < 0 || uploadIndex <= buildIndex ||
      !build.run.includes('test "$(git rev-parse HEAD)" = "$JDC_CANDIDATE_SOURCE_SHA"') ||
      !build.run.includes('cargo +1.95.0 build --release --locked') ||
      !build.run.includes('epaint_default_fonts') ||
      !build.run.includes('foldhash') ||
      !build.run.includes('operator-ui-bundle.mjs create') ||
      !build.run.includes('operator-ui-bundle.mjs verify') ||
      !build.run.includes('linux-x64') ||
      /native\/(?:capability-probe|authority-service)|research_impl|receiver-test-fixture/.test(build.run)) {
    reject('Linux UI must build exact source and verify closed overlay inventory');
  }
  const conf = upload.with;
  if (upload.uses !== PINNED_UPLOAD ||
      conf?.name !== 'UNPUBLISHED-jdc-operator-ui-linux-x64' ||
      conf?.path !== LINUX_UI_STAGE + '/' ||
      conf?.['if-no-files-found'] !== 'error' ||
      conf?.['retention-days'] !== 1 ||
      conf?.['compression-level'] !== 0) {
    reject('Linux UI upload must be a narrowly reviewed one-day artifact');
  }
  const candidate = portable.jobs?.['portable-acceptance'];
  const caller = portable.jobs?.['linux-operator-ui'];
  const download = candidate?.steps?.find(step =>
    step.name === 'Download exact Linux operator UI overlay');
  const nfpm = candidate?.steps?.find(step =>
    step.name === 'Build nFPM Debian installer candidate');
  const install = candidate?.steps?.find(step => step.id === 'linux_installer_acceptance');
  const helperBuild = steps.find(step => step.id === 'enrollment_build');
  const helperUpload = steps.find(step => step.id === 'enrollment_upload');
  const helperStage = expression('runner.temp') + '/rdc-linux-enrollment';
  const id = expression('needs.linux-operator-ui.outputs.enrollment_artifact_id');
  const digest = expression('needs.linux-operator-ui.outputs.enrollment_sha256');
  const preflight = candidate?.steps?.find(step => step.name === 'Require immutable Linux enrollment authority identity');
  const transfer = candidate?.steps?.find(step => step.name === 'Download exact Linux enrollment authority');
  if (JSON.stringify(job.outputs) !== JSON.stringify({
      enrollment_artifact_id: expression('steps.enrollment_upload.outputs.artifact-id'),
      enrollment_sha256: expression('steps.enrollment_build.outputs.sha256'),
    }) || !helperBuild || !helperUpload ||
    steps.indexOf(helperBuild) <= uploadIndex || steps.indexOf(helperUpload) <= steps.indexOf(helperBuild) ||
    helperUpload.uses !== PINNED_UPLOAD || helperUpload.if !== undefined ||
    helperUpload.env !== undefined || helperUpload.run !== undefined ||
    JSON.stringify(helperUpload.with) !== JSON.stringify({
      name:'UNPUBLISHED-rdc-linux-enrollment',path:helperStage + '/rdc-linux-enrollment',
      'if-no-files-found':'error','retention-days':1,'compression-level':0,
    }) ||
    !helperBuild.run?.includes('test "$(git rev-parse HEAD)" = "$JDC_CANDIDATE_SOURCE_SHA"') ||
    !helperBuild.run?.includes('cargo +1.95.0 build --release --locked --manifest-path native/tunnel-local-rotation/Cargo.toml --bin rdc-linux-enrollment') ||
    !helperBuild.run?.includes('sha256sum "$stage/rdc-linux-enrollment"') ||
    !preflight || !transfer || preflight.if !== "matrix.target == 'linux-x64'" ||
    transfer.if !== "matrix.target == 'linux-x64'" ||
    preflight['continue-on-error'] !== undefined || transfer['continue-on-error'] !== undefined ||
    candidate.steps.indexOf(preflight) >= candidate.steps.indexOf(transfer) ||
    candidate.steps.indexOf(transfer) >= candidate.steps.indexOf(nfpm) ||
    preflight.env?.RDC_ENROLLMENT_ARTIFACT_ID !== id || preflight.env?.RDC_ENROLLMENT_SHA256 !== digest ||
    !preflight.run?.includes('^[1-9][0-9]{0,19}$') || !preflight.run?.includes('^[a-f0-9]{64}$') ||
    transfer.uses !== PINNED_DOWNLOAD ||
    JSON.stringify(transfer.with) !== JSON.stringify({'artifact-ids':id,path:helperStage,'merge-multiple':true}) ||
    nfpm?.env?.RDC_ENROLLMENT_SHA256 !== digest ||
    !nfpm?.run?.includes('sha256sum --check --status') ||
    !nfpm?.run?.includes('JDC_ENROLLMENT_HELPER_SOURCE="$(realpath -e "$RUNNER_TEMP/rdc-linux-enrollment/rdc-linux-enrollment")"') ||
    !install?.run?.includes('TestSplitOfficialTunnelDesktopRoundTrip')) {
    reject('Linux enrollment authority must be an exact one-day same-run verified binary with installed acceptance');
  }
  if (caller?.uses !== './.github/workflows/linux-operator-ui-bundle.yml' ||
      caller.with !== undefined ||
      download?.uses !== PINNED_DOWNLOAD ||
      download.if !== "matrix.target == 'linux-x64'" ||
      download.with?.name !== conf.name ||
      download.with?.path !== LINUX_UI_STAGE ||
      nfpm?.env?.JDC_OPERATOR_UI_SOURCE !== LINUX_UI_STAGE ||
      !nfpm?.run?.includes('operator-ui-bundle.mjs verify') ||
      !nfpm?.run?.includes('linux-x64') ||
      !install?.run?.includes('operator-ui-bundle.mjs verify-installed') ||
      !install?.run?.includes('linux-x64') ||
      !install?.run?.includes('--check-installation') ||
      !install?.run?.includes('dpkg -r r-desktop-commander')) {
    reject('Linux overlay must be same-run, installed, checked and uninstalled');
  }
}

// Separate private, approved source transfer. This is NOT a seventh public
// distribution artifact and may never export interaction keys or native payloads.
function validatePrivateLabSourceArtifactPolicy(lab, artifact) {
  const { admission, source, acceptance } = lab?.jobs ?? {};
  if (!lab || JSON.stringify(Object.keys(lab.on ?? {})) !== '["workflow_call"]' ||
      JSON.stringify(lab.permissions) !== '{"contents":"read"}' ||
      lab.on?.workflow_call?.inputs?.source_sha?.required !== true ||
      Object.keys(lab.jobs ?? {}).sort().join(',') !== 'acceptance,admission,source' ||
      admission?.['runs-on'] !== 'ubuntu-24.04' ||
      source?.['runs-on'] !== 'ubuntu-24.04' || source.needs !== 'admission' ||
      source.permissions !== undefined || source.environment !== 'rdc-interactive-lab' ||
      source['continue-on-error'] !== undefined ||
      JSON.stringify(source.outputs) !== JSON.stringify({
        artifact_id: '${{ steps.upload.outputs.artifact-id }}',
        archive_sha256: '${{ steps.fingerprint.outputs.sha256 }}',
      }) || !Array.isArray(source.steps) || source.steps.length !== 4) {
    reject('private lab source producer requires an isolated unprivileged reviewed identity');
  }
  const [sourceApproval, acquisition, fingerprint, upload] = source.steps;
  if (sourceApproval?.name !== 'Require independent source approval before checkout' ||
      sourceApproval.env?.REQUESTED_SHA !== '${{ inputs.source_sha }}' ||
      sourceApproval.env?.REVIEWED_SHA !== '${{ vars.RDC_REVIEWED_SOURCE_SHA }}' ||
      sourceApproval.shell !== 'bash' ||
      !sourceApproval.run?.includes('[[ "$REVIEWED_SHA" =~ ^[0-9a-f]{40}$ ]]') ||
      !sourceApproval.run?.includes('test "$REQUESTED_SHA" = "$REVIEWED_SHA"') ||
      sourceApproval['continue-on-error'] !== undefined ||
      acquisition?.name !== 'Acquire protected SHA on ephemeral hosted runner' ||
      acquisition.shell !== 'bash' ||
      acquisition.uses !== undefined ||
      acquisition.env?.REVIEWED_SHA !== '${{ vars.RDC_REVIEWED_SOURCE_SHA }}' ||
      !acquisition.run?.includes('git init -q "$GITHUB_WORKSPACE"') ||
      !acquisition.run.includes('test -z "$(find "$GITHUB_WORKSPACE" -mindepth 1 -maxdepth 1 -print -quit)"') ||
      !acquisition.run.includes('git -C "$GITHUB_WORKSPACE" -c protocol.allow=never -c protocol.https.allow=always fetch --no-tags --depth=1 https://github.com/roymejia2217/RDesktopCommander.git "$REVIEWED_SHA"') ||
      !acquisition.run.includes('git -C "$GITHUB_WORKSPACE" -c core.fsmonitor=false checkout -q --detach FETCH_HEAD') ||
      !acquisition.run.includes('test "$(git -C "$GITHUB_WORKSPACE" rev-parse HEAD)" = "$REVIEWED_SHA"') ||
      source.steps.some(step => step.uses?.startsWith('actions/checkout@')) ||
      fingerprint.id !== 'fingerprint' || fingerprint.shell !== 'bash' ||
      fingerprint.env?.SOURCE_SHA !== '${{ inputs.source_sha }}' ||
      !fingerprint.run?.includes('test "$(git rev-parse HEAD)" = "$SOURCE_SHA"') ||
      !fingerprint.run.includes('test -z "$(git -c core.fsmonitor=false status --porcelain)"') ||
      !fingerprint.run.includes('tar -czf "$archive" -C "$GITHUB_WORKSPACE" .') ||
      !fingerprint.run.includes('sha256sum "$archive"') ||
      upload !== artifact?.step || upload.id !== 'upload' ||
      upload.uses !== PINNED_UPLOAD ||
      JSON.stringify(upload.with) !== JSON.stringify({
        name: 'reviewed-source-${{ inputs.source_sha }}',
        path: '${{ runner.temp }}/rdc-reviewed-source.tar.gz',
        'if-no-files-found': 'error', 'retention-days': 1, 'compression-level': 0,
      }) || source.steps.some(step => step['continue-on-error'] !== undefined)) {
    reject('private lab upload requires exact immutable source and one-day reviewed archive');
  }
  if (acceptance?.environment !== 'rdc-interactive-lab' ||
      JSON.stringify(acceptance.needs) !== JSON.stringify(['admission', 'source']) ||
      JSON.stringify(acceptance['runs-on']) !==
        JSON.stringify(['self-hosted', 'Windows', 'X64', 'rdc-disposable-ui-lab']) ||
      !Array.isArray(acceptance.steps) ||
      acceptance.steps.some(step => step.uses?.startsWith('actions/checkout@'))) {
    reject('protected lab may not checkout untrusted source or skip independently approved gates');
  }
  const steps = acceptance.steps;
  const approved = steps.find(step => step.name === 'Require independently approved immutable source');
  const download = steps.find(step => step.name === 'Download immutable approved source archive');
  const checked = steps.find(step => step.name === 'Verify and unpack immutable reviewed source');
  const build = steps.find(step => step.name === 'Build locked test and production binaries');
  if (!approved || !download || !checked || !build ||
      !(steps.indexOf(approved) < steps.indexOf(download) &&
        steps.indexOf(download) < steps.indexOf(checked) &&
        steps.indexOf(checked) < steps.indexOf(build)) ||
      approved.env?.REVIEWED_SHA !== '${{ vars.RDC_REVIEWED_SOURCE_SHA }}' ||
      approved.env?.REQUESTED_SHA !== '${{ inputs.source_sha }}' ||
      download.uses !== PINNED_DOWNLOAD ||
      JSON.stringify(download.with) !== JSON.stringify({
        'artifact-ids': '${{ needs.source.outputs.artifact_id }}',
        path: '${{ runner.temp }}/rdc-reviewed-source',
      }) ||
      checked.env?.SOURCE_ARTIFACT_ID !== '${{ needs.source.outputs.artifact_id }}' ||
      checked.env?.SOURCE_ARCHIVE_SHA256 !== '${{ needs.source.outputs.archive_sha256 }}' ||
      !checked.run?.includes('E_LAB_SOURCE_DIGEST') ||
      !checked.run.includes('E_LAB_SOURCE_ARCHIVE_UNSAFE') ||
      !checked.run.includes("$tar = Join-Path $env:SystemRoot 'System32/tar.exe'") ||
      !checked.run.includes('& $tar -tf $archive') ||
      !checked.run.includes('& $tar -tvf $archive') ||
      !checked.run.includes('& $tar -xzf $archive') ||
      checked.run.includes('& tar.exe') ||
      !checked.run.includes('git -C $env:GITHUB_WORKSPACE rev-parse HEAD') ||
      !checked.run.includes('git -c core.fsmonitor=false -C $env:GITHUB_WORKSPACE status --porcelain') ||
      !steps.find(step => step.name === 'Verify exact source and clean interactive lab')?.run?.includes(
        'git -c core.fsmonitor=false status --porcelain')) {
    reject('private lab requires exact artifact digest and prior source approval before execution');
  }
}

// Restrict the native interaction overlay to the reviewed nonrelease producer.
function validateInteractionArtifactPolicy(doc, portable) {
  const stage = '${{ runner.temp }}/rdc-interaction-payload';
  const id = '${{ needs.windows-interaction-payload.outputs.artifact_id }}';
  const digest = '${{ needs.windows-interaction-payload.outputs.manifest_sha256 }}';
  const job = doc.jobs?.payload;
  const steps = job?.steps;
  const call = doc.on?.workflow_call;
  if (JSON.stringify(Object.keys(doc.on ?? {})) !== '["workflow_call"]' ||
      JSON.stringify(doc.permissions) !== '{"contents":"read"}' ||
      Object.keys(doc.jobs ?? {}).length !== 1 || !Array.isArray(steps) ||
      job['runs-on'] !== 'windows-2025' || job.permissions !== undefined ||
      job.if !== undefined || job.environment !== undefined || job['continue-on-error'] !== undefined ||
      job.env?.JDC_CANDIDATE_SOURCE_SHA !== SOURCE_SHA ||
      Object.keys(call ?? {}).some(key => key !== 'outputs') ||
      call?.outputs?.artifact_id?.value !== '${{ jobs.payload.outputs.artifact_id }}' ||
      call?.outputs?.manifest_sha256?.value !== '${{ jobs.payload.outputs.manifest_sha256 }}' ||
      job.outputs?.artifact_id !== '${{ steps.upload.outputs.artifact-id }}' ||
      job.outputs?.manifest_sha256 !== '${{ steps.native_interaction_build.outputs.manifest_sha256 }}') {
    reject('native interaction producer identity or output authority changed');
  }
  const allowed = [PINNED_CHECKOUT, PINNED_NODE, 'actions/setup-dotnet@a98b56852c35b8e3190ac28c8c2271da59106c68', PINNED_UPLOAD];
  if (steps.length !== 5 || steps.some(s => s.if !== undefined || s['continue-on-error'] !== undefined ||
      (s.uses !== undefined && !allowed.includes(s.uses)))) reject('unexpected native interaction producer step');
  const [checkout, node, dotnet, build, upload] = steps;
  if (checkout.uses !== PINNED_CHECKOUT || checkout.with?.ref !== SOURCE_SHA ||
      checkout.with?.['persist-credentials'] !== false || node.uses !== PINNED_NODE ||
      dotnet.uses !== allowed[2] || dotnet.with?.['global-json-file'] !== 'companion/windows-ui/global.json' ||
      build.id !== 'native_interaction_build' || build.shell !== 'pwsh' ||
      !build.run?.includes('cargo +1.91.1 build --release --locked --manifest-path $manifest --bin rdc-interaction-launcher --bin rdc-interaction-host --bin rdc-interaction-operator --bin rdc-interaction-issued-operator --bin rdc-interaction-commission') ||
      !build.run.includes('WINDOWS_INTERACTION_REGISTRATION_ROLLBACK_PASS_NONRELEASE') ||
      !build.run.includes('windows_interaction_service_registration_tests::real_scm_registration_is_on_demand_collision_safe_and_rolls_back_on_failure -- --ignored --exact --nocapture') ||
      !build.run.includes('windows_interaction_service_registration_tests::real_host_custody_is_granted_and_retired_for_only_the_registered_service_sid -- --ignored --exact --nocapture') ||
      !build.run.includes("if ($custodyCode -ne 0 -or $custodyResult -notcontains 'WINDOWS_INTERACTION_HOST_CUSTODY_PASS_NONRELEASE')") ||
      !build.run.includes('windows_interaction_service_registration::identity::tests::real_identity_policy_is_recoverable_and_uses_minimum_roles -- --ignored --exact --nocapture') ||
      !build.run.includes("if ($identityCode -ne 0 -or $identityResult -notcontains 'WINDOWS_INTERACTION_IDENTITY_POLICY_PASS_NONRELEASE')") ||
      !build.run.includes('windows_interaction_service_registration::identity::tests::real_inherited_installer_readonly_custody_is_hardened_without_adopting_writers -- --ignored --exact --nocapture') ||
      !build.run.includes("if ($bootstrapCode -ne 0 -or $bootstrapResult -notcontains 'WINDOWS_INTERACTION_INSTALLER_ACL_HARDENING_PASS_NONRELEASE')") ||
      !build.run.includes('windows_interaction_service_registration::identity::tests::real_programfiles_baseline_is_safe_to_prepare_without_modifying_package_acl -- --ignored --exact --nocapture') ||
      !build.run.includes("if ($programFilesCode -ne 0 -or $programFilesResult -notcontains 'WINDOWS_INTERACTION_REAL_PROGRAMFILES_INHERITANCE_PASS_NONRELEASE')") ||
      !build.run.includes('windows_interaction_service_registration::identity::accounts::tests::real_local_worker_account_sid_is_verified_against_windows_sam -- --ignored --exact --nocapture') ||
      !build.run.includes("if ($workerSidCode -ne 0 -or $workerSidResult -notcontains 'WINDOWS_INTERACTION_LOCAL_WORKER_SAM_PASS_NONRELEASE')") ||
      !build.run.includes('New-LocalUser -Name $accountName -Password $secure -ErrorAction Stop') ||
      !build.run.includes('& $net user $accountName /passwordreq:yes') ||
      !build.run.includes('Add-LocalGroupMember -SID \'S-1-5-32-545\' -Member "$env:COMPUTERNAME\\$accountName" -ErrorAction Stop') ||
      !build.run.includes('Get-LocalGroupMember -SID \'S-1-5-32-545\' -ErrorAction Stop') ||
      !build.run.includes('if ($boundUsers.Count -ne 1) { throw \'Temporary operator Users membership not verified\' }') ||
      !build.run.includes('Get-LocalUser -SID $operatorSid -ErrorAction Stop') ||
      !build.run.includes('$env:RDC_TEST_LOCAL_OPERATOR_SID = $operatorSid.Value') ||
      !build.run.includes('real_local_operator_and_worker_accounts_are_independently_admitted -- --ignored --exact --nocapture') ||
      !build.run.includes("$roleCode -ne 0 -or $roleResult -notcontains 'WINDOWS_INTERACTION_LOCAL_IDENTITY_ADMISSION_PASS_NONRELEASE'") ||
      !build.run.includes('} finally {') ||
      !build.run.includes('Remove-LocalUser -SID $operatorSid -ErrorAction Stop') ||
      !build.run.includes("if ($orphan.Count -ne 0) { throw 'Disposable account local group membership survived removal' }") ||
      !build.run.includes("'WINDOWS_INTERACTION_LOCAL_IDENTITY_DISPOSAL_PASS_NONRELEASE'") ||
      !build.run.includes('windows_interaction_service_registration::identity::tests::real_installed_host_bootstrap_hardens_only_exact_safe_files -- --ignored --exact --nocapture') ||
      !build.run.includes("if ($hostBootstrapCode -ne 0 -or $hostBootstrapResult -notcontains 'WINDOWS_INTERACTION_HOST_INSTALL_BOOTSTRAP_PASS_NONRELEASE')") ||
      !build.run.includes('windows_interaction_service_registration::identity::tests::real_clean_install_prepares_host_and_identities_in_one_transaction -- --ignored --exact --nocapture') ||
      !build.run.includes("if ($cleanInstallCode -ne 0 -or $cleanInstallResult -notcontains 'WINDOWS_INTERACTION_CLEAN_INSTALLED_IDENTITY_BOOTSTRAP_PASS_NONRELEASE')") ||
      !build.run.includes('windows_interaction_service_registration::enrollment::tests::real_installed_issuer_inbox_is_prepared_and_retired_only_with_local_consent -- --ignored --exact --nocapture') ||
      !build.run.includes("if ($issuerInboxCode -ne 0 -or $issuerInboxResult -notcontains 'WINDOWS_INTERACTION_INSTALLED_INBOX_LIFECYCLE_PASS_NONRELEASE')") ||
      !build.run.includes('windows_interaction_service_registration::enrollment::tests::real_enrollment_stage_refuses_extra_keys_rolls_back_and_never_overwrites -- --ignored --exact --nocapture') ||
      !build.run.includes("if ($enrollmentCode -ne 0 -or $enrollmentResult -notcontains 'WINDOWS_INTERACTION_ENROLLMENT_STAGING_PASS_NONRELEASE')") ||
      !build.run.includes("$env:RDC_NATIVE_ENROLLMENT_ACCEPTANCE = '1'") ||
      !build.run.includes('node --test test/security/t011-staged-enrollment.test.mjs') ||
      !build.run.includes("if ($LASTEXITCODE -ne 0) { throw 'Native cryptographic enrollment acceptance failed' }") ||
      !build.run.includes('dotnet restore $project --locked-mode') ||
      !build.run.includes('dotnet publish $project -c Release --no-restore') ||
      !build.run.includes('scripts/interaction-payload.mjs create $stage $env:JDC_CANDIDATE_SOURCE_SHA') ||
      !build.run.includes('scripts/interaction-payload.mjs verify $stage $env:JDC_CANDIDATE_SOURCE_SHA $digest') ||
      !build.run.includes('"manifest_sha256=$digest" >> $env:GITHUB_OUTPUT') ||
      /--features|scm-proof|server\.key|host\.key|interaction-policy\.json/.test(build.run)) {
    reject('native interaction build must use fixed locked production binaries and verified inventory');
  }
  const createAt = build.run.indexOf('New-LocalUser -Name $accountName -Password $secure -ErrorAction Stop');
  const bindAt = build.run.indexOf("Add-LocalGroupMember -SID 'S-1-5-32-545'");
  const verifyBindAt = build.run.indexOf('if ($boundUsers.Count -ne 1)');
  const testAt = build.run.indexOf('$roleResult = @(cargo +1.91.1 test');
  const retireAt = build.run.indexOf('Remove-LocalUser -SID $operatorSid -ErrorAction Stop');
  const verifyRetireAt = build.run.indexOf('if ($orphan.Count -ne 0)');
  const finallyAt = build.run.indexOf('} finally {', testAt);
  const publishAt = build.run.indexOf('node scripts/interaction-payload.mjs create $stage');
  if (!(createAt >= 0 && createAt < bindAt && bindAt < verifyBindAt &&
        verifyBindAt < testAt && testAt < finallyAt && finallyAt < retireAt &&
        retireAt < verifyRetireAt && verifyRetireAt < publishAt)) {
    reject('native payload may not publish before real SAM acceptance and owned account retirement');
  }
  if (upload.id !== 'upload' || upload.uses !== PINNED_UPLOAD ||
      JSON.stringify(upload.with) !== JSON.stringify({name:'UNPUBLISHED-rdc-interaction-payload-win32-x64',
        path:stage+'/', 'if-no-files-found':'error', 'retention-days':1, 'compression-level':0})) {
    reject('native interaction upload is not the exact one-day fixed overlay');
  }
  const caller = portable.jobs?.['windows-interaction-payload'];
  const consumer = portable.jobs?.['portable-acceptance'];
  if (JSON.stringify(caller) !== JSON.stringify({uses:'./.github/workflows/windows-interaction-payload.yml'})) {
    reject('native interaction caller may not supply credentials or mutable inputs');
  }
  const consumerSteps = consumer?.steps ?? [];
  const preflight = consumerSteps.find(s => s.id === 'interaction_payload_preflight');
  const download = consumerSteps.find(s => s.id === 'interaction_payload_download');
  const verify = consumerSteps.find(s => s.id === 'interaction_payload_verify');
  const compile = consumerSteps.find(s => s.name === 'Compile Inno Setup installer candidate');
  const install = consumerSteps.find(s => s.id === 'windows_installer_acceptance');
  if ([preflight,download,verify,compile,install].some(s => !s || s.if !== "matrix.target == 'win32-x64'" ||
      s['continue-on-error'] !== undefined) ||
      ![preflight,download,verify,compile,install].every((s,i,a) => i === 0 || consumerSteps.indexOf(a[i-1]) < consumerSteps.indexOf(s)) ||
      preflight.env?.PAYLOAD_ARTIFACT_ID !== id || preflight.env?.PAYLOAD_MANIFEST_SHA256 !== digest ||
      !preflight.run?.includes("'^[1-9][0-9]{0,19}$'") || !preflight.run?.includes("'^[a-f0-9]{64}$'") ||
      download.uses !== PINNED_DOWNLOAD || JSON.stringify(download.with) !== JSON.stringify({'artifact-ids':id,'merge-multiple':true,path:stage}) ||
      verify.env?.JDC_INTERACTION_PAYLOAD_MANIFEST_SHA256 !== digest ||
      !verify.run?.includes('scripts/interaction-payload.mjs verify $stage $env:JDC_CANDIDATE_SOURCE_SHA $env:JDC_INTERACTION_PAYLOAD_MANIFEST_SHA256') ||
      !verify.run.includes("throw 'Native interaction payload rejected'") ||
      !install.run?.includes('-InteractionPayloadManifestSha256 $env:JDC_INTERACTION_PAYLOAD_MANIFEST_SHA256')) {
    reject('native interaction must use same-run artifact identity, digest and installed acceptance');
  }
}

/** Restrict the known official upload-artifact action throughout all workflows. */
export function validatePublicArtifactInventory(workflows) {
  if (!workflows || typeof workflows !== 'object' || Array.isArray(workflows)) {
    reject('expected parsed workflow mapping');
  }
  const native = workflows['t011-capability-feasibility.yml'];
  const portable = workflows['distribution-candidate.yml'];
  const nativeUi = workflows['windows-operator-ui-bundle.yml'];
  const linuxUi = workflows['linux-operator-ui-bundle.yml'];
  const interaction = workflows['windows-interaction-payload.yml'];
  if (!native || !portable || !nativeUi || !linuxUi || !interaction) {
    reject('mandatory reviewed workflows missing');
  }
  // Reuse the stronger dedicated, separately tested native artifact policy.
  try {
    validateNativeArtifactPolicy(native);
  } catch {
    reject('native upload must pass dedicated boundary');
  }

  const uploads = [];
  for (const [workflowName, doc] of Object.entries(workflows)) {
    if (!doc || typeof doc !== 'object' || !doc.jobs ||
        typeof doc.jobs !== 'object' || Array.isArray(doc.jobs)) {
      reject('invalid workflow jobs: ' + workflowName);
    }
    for (const [jobName, job] of Object.entries(doc.jobs)) {
      // Reusable jobs need not contain steps; they cannot use upload-artifact
      // directly. This does not assert that third-party actions cannot upload.
      if (!job || typeof job !== 'object') {
        reject('invalid job: ' + jobName);
      }
      if (job.steps !== undefined && !Array.isArray(job.steps)) {
        reject('invalid steps: ' + jobName);
      }
      for (const step of job.steps ?? []) {
        if (typeof step?.uses === 'string' && step.uses.startsWith('actions/setup-node@')) {
          if (step.uses !== PINNED_NODE || ![NODE_LTS_VERSION, NODE_COMPATIBILITY_VERSION]
            .includes(step.with?.['node-version'])) {
            reject('Node setup action must be source-pinned and use an exact reviewed LTS patch');
          }
        }
        if (typeof step?.uses === 'string' &&
            step.uses.toLowerCase().startsWith('actions/upload-artifact')) {
          uploads.push({ workflowName, jobName, step });
        }
      }
    }
  }
  const nativeUploads = uploads.filter(entry =>
    entry.workflowName === 't011-capability-feasibility.yml' &&
    entry.jobName === 'native-probe');
  const portableProducerUploads = uploads.filter(entry =>
    entry.workflowName === 'distribution-candidate.yml' &&
    entry.jobName === 'portable-candidate');
  const portableAcceptanceUploads = uploads.filter(entry =>
    entry.workflowName === 'distribution-candidate.yml' &&
    entry.jobName === 'portable-acceptance');
  const operatorUploads = uploads.filter(entry =>
    entry.workflowName === 'windows-operator-ui-bundle.yml' &&
    entry.jobName === 'native-gui');
  const linuxUiUploads = uploads.filter(entry =>
    entry.workflowName === 'linux-operator-ui-bundle.yml' &&
    entry.jobName === 'native-gui');
  const sourceUiUploads = uploads.filter(entry =>
    entry.workflowName === 'native-operator-ui.yml' &&
    entry.jobName === 'operator-ui' &&
    entry.step.id === 'egui_source_uia3_evidence');
  const desktopUiUploads = uploads.filter(entry =>
    entry.workflowName === 'native-operator-ui.yml' &&
    entry.jobName === 'operator-ui' &&
    entry.step.id === 'desktop_scope_uia3_evidence');
  const interactionUploads = uploads.filter(entry =>
    entry.workflowName === 'windows-interaction-payload.yml' && entry.jobName === 'payload');
  const privateLabUploads = uploads.filter(entry =>
    entry.workflowName === 't011-composed-interaction-lab.yml' && entry.jobName === 'source');
  if (uploads.length !== 11 || privateLabUploads.length !== 1 || interactionUploads.length !== 1 || nativeUploads.length !== 1 ||
      portableProducerUploads.length !== 1 ||
      portableAcceptanceUploads.length !== 2 ||
      operatorUploads.length !== 1 || linuxUiUploads.length !== 2 ||
      sourceUiUploads.length !== 1 || desktopUiUploads.length !== 1) {
    reject('unreviewed upload action or wrong workflow/job');
  }
  validatePrivateLabSourceArtifactPolicy(workflows['t011-composed-interaction-lab.yml'], privateLabUploads[0]);
  const sourceUiWorkflow = workflows['native-operator-ui.yml'];
  const sourceUiJob = sourceUiWorkflow?.jobs?.['operator-ui'];
  const sourceUiTest = sourceUiJob?.steps?.find(step => step.id === 'egui_source_navigation');
  const sourceUiReport = sourceUiUploads[0].step;
  const sourceUiFields = [
    'compression-level', 'if-no-files-found', 'name', 'path', 'retention-days',
  ];
  if (!sourceUiJob || sourceUiWorkflow.permissions?.contents !== 'read' ||
      Object.keys(sourceUiWorkflow.permissions ?? {}).length !== 1 ||
      JSON.stringify(Object.keys(sourceUiWorkflow.on ?? {}).sort()) !==
        JSON.stringify(['pull_request', 'push']) ||
      JSON.stringify(sourceUiWorkflow.on.pull_request?.branches) !==
        JSON.stringify(['main']) ||
      JSON.stringify(sourceUiWorkflow.on.push?.branches) !==
        JSON.stringify(['main']) ||
      sourceUiJob.permissions !== undefined || sourceUiJob['continue-on-error'] !== undefined ||
      sourceUiJob.steps.some(step => step['continue-on-error'] !== undefined) ||
      !sourceUiTest || sourceUiTest.if !== "matrix.target == 'win32-x64'" ||
      sourceUiTest.env?.RDC_EGUI_ACCEPTANCE_MODE !== 'source' ||
      !sourceUiTest.run?.includes('TestCategory=SourceNavigation') ||
      sourceUiReport.id !== 'egui_source_uia3_evidence' ||
      sourceUiReport.uses !== PINNED_UPLOAD ||
      sourceUiReport.if !== "always() && matrix.target == 'win32-x64'" ||
      sourceUiReport.env !== undefined || sourceUiReport.run !== undefined ||
      JSON.stringify(Object.keys(sourceUiReport.with ?? {}).sort()) !==
        JSON.stringify(sourceUiFields) ||
      sourceUiReport.with.name !== 'egui-source-uia3-win32-x64' ||
      sourceUiReport.with.path !==
        'companion/windows-ui/RDesktopCommander.Settings.Acceptance.Tests/TestResults/egui-settings-uia3.trx' ||
      sourceUiReport.with['if-no-files-found'] !== 'warn' ||
      sourceUiReport.with['retention-days'] !== 1 ||
      sourceUiReport.with['compression-level'] !== 0 ||
      sourceUiJob.steps.indexOf(sourceUiReport) <= sourceUiJob.steps.indexOf(sourceUiTest)) {
    reject('source egui UIA3 artifact must be an immutable one-day nonrelease report after real MSTest');
  }
  // One narrowly reviewed additional source-only artifact is permitted for
  // real cross-process UI Automation. This is *evidence*, never a runtime,
  // installer, native capability or export of protected Windows credentials.
  // The inventory still rejects any unknown upload surface by exact count.
  const desktopTest = sourceUiJob.steps.find(step => step.id === 'desktop_scope_uia3');
  const desktopReport = desktopUiUploads[0].step;
  const desktopStep = sourceUiJob.steps.indexOf(desktopTest);
  const desktopReportStep = sourceUiJob.steps.indexOf(desktopReport);
  if (!desktopTest || desktopStep < 0 || desktopReportStep <= desktopStep ||
      desktopReportStep >= sourceUiJob.steps.indexOf(sourceUiReport) ||
      desktopTest.if !== "matrix.target == 'win32-x64'" ||
      desktopTest.shell !== 'pwsh' || desktopTest['continue-on-error'] !== undefined ||
      !desktopTest.run?.includes("RDesktopCommander.InteractionFixture/RDesktopCommander.InteractionFixture.csproj") ||
      !desktopTest.run.includes('dotnet publish $fixtureProject -c Release --no-restore') ||
      !desktopTest.run.includes('FullyQualifiedName~DesktopCrossProcessJourneyTests') ||
      !desktopTest.run.includes('FullyQualifiedName~DesktopScopeOwnerTests') ||
      !desktopTest.run.includes("desktop-scope-uia3.trx") ||
      !desktopTest.run.includes("$counters.total -ne '3'") ||
      !desktopTest.run.includes("$counters.executed -ne '3'") ||
      !desktopTest.run.includes("$counters.passed -ne '3'") ||
      !desktopTest.run.includes("$counters.failed -ne '0'") ||
      !desktopTest.run.includes('E_DESKTOP_SCOPE_REAL_UIA3_FAILED') ||
      !desktopTest.run.includes('E_DESKTOP_SCOPE_INCOMPLETE_TEST_RUN') ||
      desktopReport.uses !== PINNED_UPLOAD ||
      desktopReport.if !== "always() && matrix.target == 'win32-x64'" ||
      desktopReport.env !== undefined || desktopReport.run !== undefined ||
      desktopReport['continue-on-error'] !== undefined ||
      JSON.stringify(Object.keys(desktopReport.with ?? {}).sort()) !==
        JSON.stringify(sourceUiFields) ||
      desktopReport.with.name !== 'desktop-scope-uia3-win32-x64' ||
      desktopReport.with.path !==
        'companion/windows-ui/DesktopCommander.UiBridge.Tests/TestResults/desktop-scope-uia3.trx' ||
      desktopReport.with['if-no-files-found'] !== 'warn' ||
      desktopReport.with['retention-days'] !== 1 ||
      desktopReport.with['compression-level'] !== 0) {
    reject('desktop-wide source UIA3 report must be a single exact one-day nonrelease artifact after actual MSTest');
  }

  const candidate = portableProducerUploads[0];
  const installer = portableAcceptanceUploads.find(entry =>
    entry.step.id === 'installer_artifact_upload');
  const installedUiReport = portableAcceptanceUploads.find(entry =>
    entry.step.id === 'egui_installed_uia3_evidence');
  if (!installer || !installedUiReport) {
    reject('reviewed installer and single Windows UIA3 evidence must retain stable step IDs');
  }
  if (candidate.step.with?.name !== 'UNPUBLISHED-jdc-portable-' + matrixTarget ||
      installer.step.with?.name !== 'UNPUBLISHED-jdc-installer-' + matrixTarget ||
      candidate.step.uses !== PINNED_UPLOAD || installer.step.uses !== PINNED_UPLOAD ||
      candidate.step.id !== 'portable_tar_upload' ||
      installer.step.id !== 'installer_artifact_upload') {
    reject('candidate/installer upload source identity and pinned actions must match');
  }
  const producer = portable.jobs?.['portable-candidate'];
  const consumer = portable.jobs?.['portable-acceptance'];
  const uiStep = installedUiReport.step;
  const uiWith = uiStep.with;
  const exactUiFields = [
    'compression-level', 'if-no-files-found', 'name', 'path', 'retention-days',
  ];
  const installTest = consumer?.steps?.find(step => step.id === 'windows_installer_acceptance');
  if (!consumer || !installTest || uiStep.uses !== PINNED_UPLOAD ||
      uiStep.if !== "always() && matrix.target == 'win32-x64'" ||
      uiStep.env !== undefined || uiStep.run !== undefined ||
      uiStep['continue-on-error'] !== undefined ||
      JSON.stringify(Object.keys(uiWith ?? {}).sort()) !== JSON.stringify(exactUiFields) ||
      uiWith.name !== 'egui-installed-uia3-win32-x64' ||
      uiWith.path !==
        'companion/windows-ui/RDesktopCommander.Settings.Acceptance.Tests/TestResults/egui-installed-uia3.trx\n' +
        'companion/windows-ui/RDesktopCommander.Settings.Acceptance.Tests/TestResults/egui-managed-uia3.trx' ||
      uiWith['if-no-files-found'] !== 'warn' ||
      uiWith['retention-days'] !== 1 || uiWith['compression-level'] !== 0 ||
      consumer.steps.indexOf(uiStep) <= consumer.steps.indexOf(installTest) ||
      consumer.steps.indexOf(uiStep) >= consumer.steps.indexOf(installer.step)) {
    reject('Windows UIA3 report must be exact one-day nonrelease evidence after real installer acceptance');
  }
  // Never allow a privileged event to feed this read-only, non-release path.
  // On PRs, GitHub supplies a test merge commit; on main pushes, the push SHA.
  const events = portable.on;
  if (!events ||
      JSON.stringify(Object.keys(events).sort()) !== JSON.stringify(['pull_request', 'push']) ||
      JSON.stringify(events.pull_request?.branches) !== JSON.stringify(['main']) ||
      JSON.stringify(events.pull_request?.types) !==
        JSON.stringify(['opened', 'reopened', 'synchronize']) ||
      JSON.stringify(events.push?.branches) !== JSON.stringify(['main'])) {
    reject('portable candidate must run only on unprivileged PRs and main pushes');
  }
  if (Object.keys(portable.permissions ?? {}).length !== 1 ||
      portable.permissions?.contents !== 'read' ||
      producer?.permissions !== undefined || consumer?.permissions !== undefined) {
    reject('portable workflow must retain least permissions');
  }
  if (JSON.stringify(producer?.needs) !==
        JSON.stringify(['windows-operator-ui', 'linux-operator-ui']) ||
      JSON.stringify(consumer?.needs) !==
        JSON.stringify(['portable-candidate', 'windows-operator-ui', 'linux-operator-ui', 'windows-interaction-payload']) ||
      JSON.stringify(producer?.strategy?.matrix) !==
        JSON.stringify(consumer?.strategy?.matrix) ||
      producer?.env?.JDC_CANDIDATE_SOURCE_SHA !== SOURCE_SHA ||
      consumer?.env?.JDC_CANDIDATE_SOURCE_SHA !== SOURCE_SHA ||
      producer?.env?.JDC_CANDIDATE_TARGET !== matrixTarget ||
      consumer?.env?.JDC_CANDIDATE_TARGET !== matrixTarget) {
    reject('producer and acceptance must bind the same immutable platform/source');
  }
  const producerCheckout = producer.steps?.find(step => step.id === 'producer_checkout');
  const consumerCheckout = consumer.steps?.find(step => step.id === 'acceptance_checkout');
  for (const checkout of [producerCheckout, consumerCheckout]) {
    if (checkout?.uses !== PINNED_CHECKOUT ||
        checkout.with?.ref !== SOURCE_SHA ||
        checkout.with?.['persist-credentials'] !== false) {
      reject('producer and acceptance must checkout the same GitHub event SHA');
    }
  }
  const tarHash = producer.steps?.find(step => step.id === 'original_tar_sha256');
  const downloaded = consumer.steps?.find(step => step.id === 'portable_download');
  const beforeDownload = consumer.steps?.find(step => step.id === 'artifact_identity_preflight');
  const roundTrip = consumer.steps?.find(step => step.id === 'portable_roundtrip');
  if (!tarHash?.run?.includes('Get-FileHash') ||
      producer.steps.some(step =>
        String(step?.uses ?? '').startsWith('actions/download-artifact@')) ||
      producer.steps.indexOf(tarHash) >= producer.steps.indexOf(candidate.step) ||
      downloaded?.uses !== PINNED_DOWNLOAD ||
      downloaded?.with?.['artifact-ids'] !== '${{ env.JDC_CANDIDATE_ARTIFACT_ID }}' ||
      downloaded?.with?.['merge-multiple'] !== true ||
      downloaded?.with?.path !== '${{ runner.temp }}/jdc-roundtrip-download/' ||
      downloaded.with.name !== undefined || downloaded.with['github-token'] !== undefined ||
      !beforeDownload?.run?.includes('JDC_CANDIDATE_ORIGINAL_TAR_SHA256') ||
      !beforeDownload?.run?.includes('JDC_CANDIDATE_ARTIFACT_ID') ||
      !roundTrip?.run?.includes('distribution-candidate.mjs roundtrip') ||
      consumer.steps.indexOf(beforeDownload) >= consumer.steps.indexOf(downloaded) ||
      consumer.steps.indexOf(downloaded) >= consumer.steps.indexOf(roundTrip)) {
    reject('cross-job immutable artifact ID, TAR SHA-256 and ordered verification required');
  }
  for (const platform of ['win', 'linux']) {
    const target = platform === 'win' ? 'win32-x64' : 'linux-x64';
    const expectedId = '$' + `{{ matrix.target == '${target}' && steps.portable_tar_upload.outputs.artifact-id || '' }}`;
    const expectedHash = '$' + `{{ matrix.target == '${target}' && steps.original_tar_sha256.outputs.sha256 || '' }}`;
    if (producer.outputs?.[platform + '_artifact_id'] !== expectedId ||
        producer.outputs?.[platform + '_tar_sha256'] !== expectedHash) {
      reject('platform-specific immutable artifact identity and checksum outputs missing');
    }
  }
  const exactPlatformLookup = (suffix) => '$' +
    "{{ fromJSON(format('{{\"win32-x64\":\"{0}\",\"linux-x64\":\"{1}\"}}', needs.portable-candidate.outputs.win_" +
    suffix + ', needs.portable-candidate.outputs.linux_' + suffix + '))[matrix.target] }}';
  const expectedConsumerId = exactPlatformLookup('artifact_id');
  const expectedConsumerHash = exactPlatformLookup('tar_sha256');
  if (consumer.env?.JDC_CANDIDATE_ARTIFACT_ID !== expectedConsumerId ||
      consumer.env?.JDC_CANDIDATE_ORIGINAL_TAR_SHA256 !== expectedConsumerHash) {
    reject('consumer must bind both platform artifact outputs exactly');
  }
  const conf = candidate.step.with;
  if (!conf || conf.name !== 'UNPUBLISHED-jdc-portable-' + matrixTarget ||
      conf.path !== candidatePath ||
      conf['retention-days'] !== 7 ||
      conf['if-no-files-found'] !== 'error' ||
      conf['compression-level'] !== 0) {
    reject('portable upload path or retention differs from reviewed configuration');
  }
  const acceptanceMustPrecedeInstallerUpload = [
    ['portable_roundtrip', /distribution-candidate\.mjs roundtrip/],
    ['packaged_mcp_acceptance', /portable-mcp-e2e\.mjs/],
    ['installer_provenance', /validate-installer-input\.mjs/],
    ['windows_installer_acceptance', /windows-installer-acceptance-runner\.ps1/],
    ['linux_installer_acceptance', /dpkg-deb/],
  ];
  const installerUploadAt = consumer.steps.indexOf(installer.step);
  if (installerUploadAt < 0 || acceptanceMustPrecedeInstallerUpload.some(([id, command]) => {
    const index = consumer.steps.findIndex(step => step.id === id);
    return index < 0 || index >= installerUploadAt ||
      !command.test(consumer.steps[index].run ?? '');
  })) {
    reject('unpublished installers require intact actual MCP and OS acceptance before export');
  }
  const installerConf = installer.step.with;
  if (!installerConf ||
      installerConf.path !== installerPath ||
      installerConf['retention-days'] !== 7 ||
      installerConf['if-no-files-found'] !== 'error' ||
      installerConf['compression-level'] !== 0) {
    reject('installer upload path or retention differs from reviewed configuration');
  }
  validateOperatorUiArtifactPolicy(nativeUi, portable);
  validateLinuxOperatorUiArtifactPolicy(linuxUi, portable);
  validateInteractionArtifactPolicy(interaction, portable);
  return true;
}
