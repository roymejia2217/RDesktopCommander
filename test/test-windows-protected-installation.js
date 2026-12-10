import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { spawnSync } from 'node:child_process';
import { assertInstallerProbeExit } from './security/support/installer-probe-verdict.mjs';

const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
const installer = read('../packaging/windows/RDesktopCommander.iss');
const workflow = read('../.github/workflows/distribution-candidate.yml');
const runner = read('./security/windows-installer-acceptance-runner.ps1');
const child = read('./security/windows-installer-acceptance.ps1');
const nativePayloadWorkflow = read('../.github/workflows/windows-interaction-payload.yml');

test('Windows interaction artifact requires real LSA secret lifecycle acceptance', () => {
  assert.match(nativePayloadWorkflow, /real_windows_lsa_secret_roundtrip_collision_denial_and_removal/);
  assert.match(nativePayloadWorkflow, /WINDOWS_LOCAL_LSA_SECRET_ROUNDTRIP_COLLISION_AND_REMOVAL_PASS_NONRELEASE/);
  assert.match(nativePayloadWorkflow, /\$vaultCode -ne 0/);
});

test('native Windows account lifecycle must pass real SAM and interrupted-recovery acceptance before artifact publication', () => {
  for (const marker of [
    'real_owned_operator_provision_reentry_and_clean_retirement',
    'real_native_operator_resumes_disabled_precommit_account_and_retires',
    'real_native_operator_resumes_disabled_committed_account_and_retires',
    'real_native_operator_refuses_same_name_foreign_account_without_receipt',
    'WINDOWS_NATIVE_OPERATOR_ACCOUNT_CREATE_REENTER_RETIRE_PASS_NONRELEASE',
    'WINDOWS_NATIVE_OPERATOR_INTERRUPTED_PRECOMMIT_RECOVERY_PASS_NONRELEASE',
    'WINDOWS_NATIVE_OPERATOR_POSTCOMMIT_RECOVERY_PASS_NONRELEASE',
    'WINDOWS_NATIVE_OPERATOR_FOREIGN_ACCOUNT_REFUSAL_PASS_NONRELEASE',
  ]) {
    assert.ok(nativePayloadWorkflow.includes(marker), 'Missing native account lifecycle CI gate: ' + marker);
  }
  assert.match(nativePayloadWorkflow, /\$operatorAccountCode -ne 0/);
  assert.match(nativePayloadWorkflow, /\$operatorRecoveryCode -ne 0/);
  assert.match(nativePayloadWorkflow, /\$operatorPostcommitCode -ne 0/);
  assert.match(nativePayloadWorkflow, /\$operatorForeignCode -ne 0/);
});

test('protected Windows uninstaller refuses the OS ProgramData private receipt namespace', () => {
  assert.match(installer, /CommissioningObjectAbsent\(ExpandConstant\('\{commonappdata\}\\RDesktopCommander\\ComputerUse'\)\)/);
  assert.doesNotMatch(installer, /\{app\}\\interaction-operator-account\./);
  assert.match(installer, /E_PROTECTED_INTERACTION_DECOMMISSION_REQUIRED/);
});

test('protected uninstall accepts missing Windows parent directories but never access errors as absence', () => {
  const start = installer.indexOf('function CommissioningObjectAbsent(Path: String): Boolean;');
  const end = installer.indexOf('\nend;', start);
  assert.ok(start > 0 && end > start, 'protected absence check missing');
  const body = installer.slice(start, end);
  assert.match(body, /Attributes = \$FFFFFFFF/);
  assert.match(body, /\(ErrorCode = 2\) or \(ErrorCode = 3\)/,
    'missing final component and missing parent both mean that no resource exists');
  assert.doesNotMatch(body, /ErrorCode = 5/,
    'access denied must never be treated as an absent private resource');
});

test('protected Inno uninstall performs required native retirement before taking the commissioning mutex', () => {
  const begin = installer.indexOf('function InitializeUninstall: Boolean;');
  const end = installer.indexOf('function PrepareToInstall(', begin);
  assert.ok(begin > 0 && end > begin, 'protected uninstall code missing');
  const body = installer.slice(begin, end);
  const retire = body.indexOf('RunNativeInteractionRetirement');
  const mutex = body.indexOf('AcquireInteractionLock');
  assert.ok(retire > 0 && mutex > retire,
    'native retirement must finish and release the mutex before Inno reacquires it');
  assert.match(installer, /function RunNativeInteractionRetirement: Boolean;/);
  assert.match(installer, /Exec\(ExpandConstant\('\{app\}\\interaction-commission\\RDesktopCommander\.InteractionCommission\.exe'\)/);
  assert.match(installer, /--installer-retire/);
  assert.match(installer, /ResultCode = 0/);
  assert.match(installer, /E_PROTECTED_INTERACTION_NATIVE_RETIREMENT_FAILED/);
  const observation = installer.slice(installer.indexOf('function ProtectedInteractionResourcesAbsent: Boolean;'), begin);
  assert.match(observation, /CommissioningObjectAbsent\(ExpandConstant\('\{commonappdata\}\\RDesktopCommander\\ComputerUse'\)\)/);
  assert.match(observation, /InteractionServicesAbsent/);
});

test('clean protected uninstall skips native retirement only after a complete negative resource observation and rechecks under mutex', () => {
  const helperStart = installer.indexOf('function ProtectedInteractionResourcesAbsent: Boolean;');
  const init = installer.indexOf('function InitializeUninstall: Boolean;');
  const after = installer.indexOf('function PrepareToInstall(', init);
  assert.ok(helperStart > 0 && init > helperStart && after > init,
    'protected resource observation must precede the guarded retirement');
  const observation = installer.slice(helperStart, init);
  for (const artifact of ['interaction-services.receipt', 'interaction-policy.json',
    'interaction-policy.pending', 'interaction-host\\pki', 'interaction-host\\pki.pending',
    'interaction-commission\\enrollment-inbox', 'RDesktopCommander\\ComputerUse']) {
    assert.ok(observation.includes(artifact), `missing protected artifact: ${artifact}`);
  }
  assert.match(observation, /InteractionServicesAbsent/);
  const body = installer.slice(init, after);
  assert.match(body, /if not ProtectedInteractionResourcesAbsent then begin\s+if not RunNativeInteractionRetirement then begin/);
  assert.match(body, /if not AcquireInteractionLock then begin[\s\S]*Result := ProtectedInteractionResourcesAbsent;/);
  assert.match(body, /if not Result then begin[\s\S]*E_PROTECTED_INTERACTION_DECOMMISSION_REQUIRED/);
});

test('native installed coordinator allows silent installer retirement only with actual elevated administrator token', () => {
  const native = read('../native/authority-service/src/windows_interaction_commission_main.rs');
  assert.match(native, /--installer-retire/);
  assert.match(native, /require_installer_administrator/);
  assert.match(native, /decommission_owned_interaction\(\)/);
  assert.match(native, /if installer_retire \{/);
  assert.match(native, /return ExitCode::from\(4\)/);
});

test('installed Computer Use allows later interactive local activation without reinstalling', () => {
  const native = read('../native/authority-service/src/windows_interaction_commission_main.rs');
  assert.match(native, /"activate-local"/);
  assert.match(native, /if activate_local && !require_installer_administrator\(\)/);
  assert.match(native, /if !input\.is_terminal\(\) \|\| !output\.is_terminal\(\)/);
  assert.match(native, /answer != b"CONFIRM\\n"/);
  assert.match(native, /if activate_local \{[\s\S]*registration::activate_installed_local\(\)/);
  assert.match(native, /ProcessIdToSessionId/);
  assert.match(nativePayloadWorkflow, /WINDOWS_NATIVE_LOCAL_ACTIVATION_NONINTERACTIVE_REFUSED_PASS_NONRELEASE/);
  assert.match(nativePayloadWorkflow, /activation_requires_exactly_one_explicit_command/);
  assert.match(nativePayloadWorkflow, /\$LASTEXITCODE -ne 3/);
});

test('protected installer offers explicit local Computer Use provisioning with native opt-in and no silent enrollment', () => {
  const native = read('../native/authority-service/src/windows_interaction_commission_main.rs');
  assert.match(installer, /\[Tasks\][\s\S]*Name: "computeruse";[^\r\n]*Flags: unchecked/);
  assert.match(installer, /WizardIsTaskSelected\('computeruse'\)/);
  assert.match(installer, /WizardSilent/);
  assert.match(installer, /procedure CurStepChanged\(CurStep: TSetupStep\)/);
  assert.match(installer, /--installer-provision/);
  assert.match(installer, /ReleaseInteractionLock[\s\S]*RunNativeInteractionProvisioning/);
  assert.match(installer, /E_PROTECTED_INTERACTION_PROVISIONING_FAILED/);
  assert.match(native, /if installer_provision \{/);
  assert.match(native, /require_installer_administrator\(\)/);
  assert.match(native, /activate_installed_local_detailed\(\)/);
  assert.match(native, /ExitCode::from\(stage\.exit_code\(\)\)/);
  const selector = read('../native/authority-service/src/windows_interaction_installer_activation.rs');
  assert.match(selector, /WTSGetActiveConsoleSessionId/);
  assert.match(selector, /WTSQuerySessionInformationW/);
  assert.match(selector, /validate_worker_sid/);
  assert.match(selector, /require_installer_console_session\(\)/);
});

test('protected Inno logs the native phase exit without exposing identity or TLS details', () => {
  const provision = installer.match(/function RunNativeInteractionProvisioning: Boolean;[\s\S]*?\nend;/)?.[0];
  assert.ok(provision, 'native provision function exists');
  assert.match(provision, /--installer-provision/);
  assert.match(provision, /E_PROTECTED_INTERACTION_NATIVE_EXECUTION_FAILED/);
  assert.match(provision, /E_PROTECTED_INTERACTION_NATIVE_PROVISION_EXIT_/);
  assert.match(provision, /IntToStr\(ResultCode\)/);
  assert.match(provision, /Result := \(ResultCode = 0\)/);
  assert.doesNotMatch(provision, /Log\([^)]*(?:Sid|Password|Key|Certificate)/i);
});

test('protected GUI Computer Use requires a real task interaction rather than preselected CLI or saved task state', () => {
  assert.match(installer, /ComputerUseExplicitlySelected:\s*Boolean;/);
  assert.match(installer, /procedure ComputerUseTaskChanged\(Sender: TObject\);/);
  assert.match(installer, /WizardForm\.TasksList\.OnClickCheck\s*:=\s*@ComputerUseTaskChanged;/);
  assert.match(installer, /if not WizardSilent and \(WizardForm\.CurPageID = wpSelectTasks\) then[\s\S]*?ComputerUseExplicitlySelected := WizardIsTaskSelected\('computeruse'\);/);
  const postinstall = installer.slice(installer.indexOf('procedure CurStepChanged('));
  assert.match(postinstall, /if WizardSilent or not ComputerUseExplicitlySelected or not WizardIsTaskSelected\('computeruse'\) then exit;/);
});

test('hosted protected install verifies that scripted Computer Use task selection cannot create OS authority', () => {
  assert.match(runner, /Invoke-ProtectedInstaller \$protectedSetup \(\$installArgs \+ @\('\/TASKS=computeruse'\)\)/);
  assert.match(runner, /Assert-ProtectedLifecycleUnchanged \$protectedLifecycleBefore SCRIPTED_OPTIN_DENIED/);
  assert.match(runner, /WINDOWS_PROTECTED_SCRIPTED_COMPUTER_USE_OPTIN_DENIED=PASS/);
});

test('protected GUI provisioning rejects a partial SCM pair and retires incomplete owned state', () => {
  assert.match(installer, /function InteractionServicesPresent: Boolean;/);
  assert.match(installer, /ServicePresent\(Manager, 'RDesktopCommanderInteractionLauncher'\) and/);
  assert.match(installer, /ServicePresent\(Manager, 'RDesktopCommanderInteractionHost'\)/);
  const setup = installer.slice(installer.indexOf('procedure CurStepChanged('));
  assert.match(setup, /if not RunNativeInteractionProvisioning then begin[\s\S]*RunNativeInteractionRetirement/);
  assert.match(setup, /or not InteractionServicesPresent then begin/);
  assert.match(setup, /E_PROTECTED_INTERACTION_POSTINSTALL_UNVERIFIED/);
  assert.doesNotMatch(setup, /if CommissioningObjectAbsent\([\s\S]*or InteractionServicesAbsent then begin/);
});

test('protected opt-in provisioning failure exits nonzero instead of claiming installer success', () => {
  assert.match(installer, /var\s+ComputerUsePostInstallFailed:\s*Boolean;/);
  const custom = installer.match(/function GetCustomSetupExitCode: Integer;[\s\S]*?\nend;/)?.[0];
  assert.ok(custom, 'Inno success exit must be overridden after failed protected enrollment');
  assert.match(custom, /if ComputerUsePostInstallFailed then\s+Result := 42/);
  assert.match(custom, /else\s+Result := 0/);
  assert.match(installer.slice(installer.indexOf('procedure CurStepChanged(')),
    /if not IsAdminInstallMode then begin\s+Log\('E_PROTECTED_INTERACTION_ADMIN_REQUIRED'\);\s+ComputerUsePostInstallFailed := True;/,
    'Selecting protected provisioning without admin must never yield installer success');
  for (const failure of [
    'E_PROTECTED_INTERACTION_PROVISIONING_FAILED',
    'E_PROTECTED_INTERACTION_COMMISSIONING_BUSY',
    'E_PROTECTED_INTERACTION_POSTINSTALL_UNVERIFIED',
  ]) {
    const start = installer.indexOf(`Log('${failure}')`, installer.indexOf('procedure CurStepChanged('));
    assert.ok(start > 0, 'Expected real postinstall failure branch: ' + failure);
    assert.match(installer.slice(start, start + 150), /ComputerUsePostInstallFailed := True;/,
      'Every failed protected postinstall operation must signal nonzero setup result: ' + failure);
  }
});

test('Windows native local PKI and private receipts require disposable real OS acceptance before artifact publication', () => {
  for (const marker of [
    'native_programdata_private_receipts_have_fixed_acl_and_no_directory_residue',
    'real_local_issuer_enters_only_the_exact_protected_five_file_inbox_and_retires',
    'real_lsa_client_tls_key_is_independent_reusable_and_exactly_retired',
    'real_local_tls_issuance_and_retirement_are_receipt_bound',
    'real_node_host_validates_native_local_tls_and_exact_retirement',
    'WINDOWS_NATIVE_PROGRAMDATA_PRIVATE_ROOT_LIFECYCLE_PASS_NONRELEASE',
    'WINDOWS_NATIVE_LOCAL_PKI_PROTECTED_INBOX_LIFECYCLE_PASS_NONRELEASE',
    'WINDOWS_LOCAL_LSA_TLS_CLIENT_KEY_LIFECYCLE_PASS_NONRELEASE',
    'WINDOWS_NATIVE_LOCAL_TLS_RECEIPT_ISSUE_RETIRE_PASS_NONRELEASE',
    'WINDOWS_NATIVE_LOCAL_TLS_NODE_HOST_CRYPTO_AND_RETIRE_PASS_NONRELEASE',
  ]) {
    assert.ok(nativePayloadWorkflow.includes(marker), 'Missing Windows native local PKI acceptance: ' + marker);
  }
  for (const gate of [
    'privateProgramDataCode', 'pkiStagingCode', 'clientLsaCode',
    'pkiReceiptCode', 'nodeIssuerCode',
  ]) {
    assert.ok(nativePayloadWorkflow.includes('$' + gate + ' -ne 0'),
      'Missing native local PKI fail-closed gate: ' + gate);
  }
});

test('the protected candidate requires explicit admin installation to a distinct fixed machine root', () => {
  assert.match(installer, /#ifdef JDC_PROTECTED_INSTALL[\s\S]*?PrivilegesRequired=admin/);
  assert.match(installer, /DefaultDirName=\{autopf\}\\RDesktopCommander Managed Candidate/);
  assert.match(installer, /DisableDirPage=yes/);
  assert.match(installer, /UsePreviousAppDir=no/);
  assert.match(installer, /function PrepareToInstall\(/);
  assert.match(installer, /IsAdminInstallMode/);
  assert.match(installer, /CompareText\(ExpandConstant\('\{app\}'\)/);
  assert.match(installer, /E_PROTECTED_INSTALL_TARGET_EXISTS/);
  assert.match(installer, /PrivilegesRequired=lowest/);
  assert.doesNotMatch(installer, /^\[(Run|Registry|Services)\]/mi);
});

test('the existing CI installer acceptance includes an unprivileged custody gate', () => {
  assert.match(workflow, /\/DJDC_PROTECTED_INSTALL/);
  assert.match(workflow, /-ProtectedInstallerPath/);
  assert.match(runner, /\$ProtectedInstallerPath/);
  assert.match(runner, /-ProtectedInstallRoot/);
  assert.match(runner, /WINDOWS_PROTECTED_INSTALL_CUSTODY=PASS/);
  assert.match(child, /ProtectedInstallRoot/);
  assert.match(child, /FileAccess\]::Write/);
  assert.match(child, /FileMode\]::CreateNew/);
  assert.match(child, /Directory\]::Move/);
  assert.match(child, /--check-installation/);
  assert.match(child, /WINDOWS_PROTECTED_INSTALL_CUSTODY=PASS/);
});

test('protected installer requires privileged lifecycle inventory at refusal, installed and uninstalled checkpoints', () => {
  assert.match(runner, /\$protectedLifecycleBefore = Get-ProtectedLifecycleSnapshot/);
  for (const phase of ['REDIRECT_REFUSED', 'INSTALLED', 'ADOPTION_REFUSED', 'UNINSTALLED']) {
    assert.ok(runner.includes('Assert-ProtectedLifecycleUnchanged $protectedLifecycleBefore ' + phase), phase);
  }
  assert.match(runner, /WINDOWS_PROTECTED_INSTALL_LIFECYCLE=PASS/);
});

test('privileged lifecycle observer rejects account, group, profile, service, task and live process drift without disclosing values', {
  skip: process.platform !== 'win32',
}, () => {
  const start = runner.indexOf('function Assert-ProtectedLifecycleUnchanged(');
  const end = runner.indexOf('\n}', start);
  assert.ok(start >= 0 && end > start);
  const guard = runner.slice(start, end + 2);
  for (const kind of ['Accounts', 'Groups', 'Profiles', 'Services', 'Tasks', 'Processes']) {
    const cmd = [
      "$ErrorActionPreference='Stop'",
      "$baseline = [ordered]@{ Accounts='same'; Groups='same'; Profiles='same'; Services='same'; Tasks='same'; Processes='same' }",
      '$current = [ordered]@{}; foreach ($key in $baseline.Keys) { $current[$key] = $baseline[$key] }',
      "$current['" + kind + "'] = 'PRIVATE_CANARY'",
      'function Get-ProtectedLifecycleSnapshot { return $current }',
      guard, 'Assert-ProtectedLifecycleUnchanged $baseline UNINSTALLED',
    ].join('\n');
    const result = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', cmd],
      { encoding: 'utf8', timeout: 12000 });
    assertInstallerProbeExit(result, 1);
    assert.match(result.stderr, /E_PROTECTED_INSTALL_LIFECYCLE_UNINSTALLED/);
    assert.doesNotMatch(result.stderr, /PRIVATE_CANARY/);
  }
});

test('failed custody never authorizes an elevated package uninstaller', () => {
  assert.match(runner, /\$custodyVerified = \$false/);
  assert.match(runner, /\$custodyVerified = \$true/);
  assert.match(runner, /if \(\$custodyVerified -and \$null -ne \$uninstallerHash\)/);
  assert.match(runner, /E_PROTECTED_INSTALL_CUSTODY_CLEANUP_UNSAFE/);
});

test('protected acceptance independently probes delete rights and both uninstall inputs', () => {
  assert.match(child, /CreateFileW/);
  assert.match(child, /Assert-ProtectedAccessDenied \$item.FullName \$deleteAccess/);
  assert.match(child, /Assert-ProtectedAccessDenied \$directory \$deleteChildAccess/);
  assert.match(child, /Assert-ProtectedAccessDenied \(Split-Path -Parent \$expectedRoot\) \$deleteChildAccess/);
  assert.match(child, /'unins000\.dat'/);
  assert.match(child, /E_PROTECTED_DELETE_PROBE_CONTROL_FAILED/);
  assert.match(runner, /\$protectedUninstallData = Join-Path \$protectedRoot 'unins000.dat'/);
  assert.match(runner, /\$uninstallDataHash = \(Get-FileHash -LiteralPath \$protectedUninstallData/);
  assert.match(runner, /\(Get-FileHash -LiteralPath \$protectedUninstallData -Algorithm SHA256\).Hash -cne \$uninstallDataHash/);
  assert.match(runner, /\$dataItem.Attributes -band \[IO.FileAttributes\]::ReparsePoint/);
});

test('protected cleanup preserves the primary acceptance failure', () => {
  assert.match(runner, /\$protectedFailure = \$_/);
  assert.match(runner, /if \(\$null -eq \$protectedFailure\) \{ throw \}/);
  assert.match(runner, /\$primaryFailure = \$_/);
  assert.match(runner, /if \(\$null -eq \$primaryFailure\) \{ throw \$cleanupMessage \}/);
});

test('protected custody independently denies narrow content and metadata mutation rights', () => {
  for (const right of ['WriteData','AppendData','WriteExtendedAttributes','WriteAttributes','ChangePermissions','TakeOwnership']) {
    assert.ok(child.includes('FileSystemRights]::' + right) || child.includes("'" + right + "'"), right);
  }
  assert.ok(child.includes('Assert-ProtectedAccessDenied $item.FullName $right'));
  assert.ok(child.includes('E_PROTECTED_WRITE_PROBE_CONTROL_FAILED'));
  assert.ok(child.includes('E_PROTECTED_MUTATION_ACCESS_UNVERIFIED'));
});

test('cleanup checks and calibration cleanup are guarded against secondary failure', () => {
  // Exercise the same structural guard on both supported checkout formats.
  for (const source of [runner.replace(/\r\n/g, "\n"), runner.replace(/\r?\n/g, "\r\n")]) {
    assert.match(source, /try \{\r?\n      if \(Test-Path -LiteralPath \$path -ErrorAction Stop\)/);
  }
  assert.ok(runner.includes("catch { $cleanupFailures.Add('CHILD_DISPOSE') }"));
  assert.ok(child.includes('$calibrationFailure = $_'));
  assert.ok(child.includes('if ($null -eq $calibrationFailure) { throw }'));
});

test('directory custody probes do not silently add SYNCHRONIZE access', () => {
  assert.ok(child.includes('NtOpenFile'));
  assert.ok(child.includes('E_PROTECTED_EXACT_ACCESS_CALIBRATION_FAILED'));
  assert.ok(child.includes('SetKernelObjectSecurity'));
});

test('mutating custody probes preserve failures and only undo confirmed changes', () => {
  assert.ok(child.includes('function Assert-ProtectedMutationDenied'));
  assert.ok(child.includes('$state.Changed'));
  assert.ok(child.includes('E_PROTECTED_MUTATION_CLEANUP_AFTER_PRIMARY_FAILURE'));
  for (const code of ['E_PROTECTED_MUTATION_CLEANUP_AFTER_PRIMARY_FAILURE',
    'E_PROTECTED_CALIBRATION_CLEANUP_AFTER_PRIMARY_FAILURE']) {
    assert.ok(runner.includes(code), code);
  }
});

test('Windows mutation probe preserves the primary error and skips unneeded cleanup', {
  skip: process.platform !== 'win32',
}, () => {
  const start = child.indexOf('  function Assert-AccessDenied(');
  const end = child.indexOf('  # Request individual native mutation rights', start);
  assert.ok(start >= 0 && end > start);
  const exercise = "$ErrorActionPreference = 'Stop'\nSet-StrictMode -Version Latest\n$observed = @{ Undo = 0 }\nAssert-ProtectedMutationDenied {\n  param($state)\n  throw [UnauthorizedAccessException]::new()\n} { $observed.Undo++ } 'E_UNEXPECTED_SUCCESS'\nif ($observed.Undo -ne 0) { throw 'denied operation attempted cleanup' }\ntry {\n  Assert-ProtectedMutationDenied {\n    param($state)\n    $state.Changed = $true\n  } { $observed.Undo++; throw 'SYNTHETIC_CLEANUP_FAILURE' } 'E_PRIMARY_PROBE_FAILURE'\n  throw 'unexpected successful probe'\n} catch {\n  if ($_.Exception.Message -cne 'E_PRIMARY_PROBE_FAILURE') { throw }\n}\nif ($observed.Undo -ne 1) { throw 'cleanup count mismatch' }\nWrite-Output 'MUTATION_CLEANUP_PRIMARY_PRESERVED'";
  const result = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command',
    child.slice(start, end) + '\n' + exercise], { encoding: 'utf8', timeout: 12000 });
  assertInstallerProbeExit(result, 0);
  assert.match(result.stdout, /MUTATION_CLEANUP_PRIMARY_PRESERVED/);
  assert.match(result.stderr, /E_PROTECTED_MUTATION_CLEANUP_AFTER_PRIMARY_FAILURE/);
  assert.doesNotMatch(result.stderr, /SYNTHETIC_CLEANUP_FAILURE/);
});


test('native interaction payload is installed only in the protected candidate and independently checked', () => {
  const block = installer.match(/#ifdef JDC_PROTECTED_INSTALL\s*Source: "\{#InteractionPayloadDir\}\\RDesktopCommander\.InteractionLauncher\.exe";[\s\S]*?#endif/);
  assert.ok(block);
  for (const name of ['RDesktopCommander.InteractionHost.exe','interaction-host.bundle.mjs','RDesktopCommander.InteractionOperator.exe','RDesktopCommander.IssuedInteractionOperator.exe','RDesktopCommander.InteractionWorker.exe','RDesktopCommander.InteractionCommission.exe','interaction-payload-manifest.json']) assert.ok(block[0].includes(name), name);
  assert.match(block[0], /Source: "\{#InputDir\}\\runtime\\node\.exe"; DestDir: "\{app\}\\interaction-host\\runtime"/);
  assert.doesNotMatch(block[0], /server\.key|interaction-policy\.json|interaction-services\.receipt|scm-proof/);
  assert.match(workflow, /-InteractionWorkerSha256/);
  assert.match(workflow, /-InteractionPayloadManifestSha256/);
  assert.match(runner, /E_PROTECTED_WORKER_DIGEST_MISMATCH/);
  assert.match(runner, /E_PROTECTED_INTERACTION_PAYLOAD_INVALID/);
  assert.match(child, /interaction-worker\\RDesktopCommander\.InteractionWorker\.exe/);
  assert.match(child, /E_PROTECTED_WORKER_UNISSUED_START/);
  assert.match(child, /E_PROTECTED_SERVICE_UNISSUED_START/);
  assert.match(child, /E_PER_USER_WORKER_PRESENT/);
});

test('protected installer refuses SCM collisions and blocks removal until owned commissioning state is retired', () => {
  assert.match(installer, /OpenSCManagerW/);
  assert.match(installer, /OpenServiceW/);
  assert.match(installer, /DLLGetLastError/);
  assert.match(installer, /function InteractionServicesAbsent/);
  assert.match(installer, /CreateMutexW/);
  assert.match(installer, /function AcquireInteractionLock/);
  assert.match(installer, /procedure DeinitializeUninstall/);
  assert.match(runner, /E_PROTECTED_COMMISSIONING_LOCK_IGNORED/);
  assert.match(installer, /function InitializeUninstall/);
  assert.match(installer, /interaction-services\.receipt/);
  assert.match(installer, /interaction-policy\.json/);
  assert.match(installer, /interaction-policy\.pending/);
  assert.match(runner, /E_PROTECTED_ENROLLMENT_UNINSTALL_ACCEPTED/);
  assert.match(installer, /E_PROTECTED_INTERACTION_DECOMMISSION_REQUIRED/);
  assert.match(runner, /E_PROTECTED_COMMISSIONED_UNINSTALL_ACCEPTED/);
});

const registrar = read('../native/authority-service/src/windows_interaction_commission_main.rs');
const identity = read('../native/authority-service/src/windows_interaction_identity.rs');

test('role eligibility preflight validates actual SAM before changing installed ACLs', () => {
  assert.match(registrar, /check-identities/);
  assert.match(registrar, /registration::check_provisioned_identities/);
  const pure = identity.match(/pub fn check_provisioned_identities\([^]*?\n\}/)?.[0];
  assert.ok(pure, 'Read-only identity preflight must have a bounded function body');
  assert.match(pure, /IdentityPair::from_text/);
  assert.match(pure, /validate_selected_identities/);
  assert.doesNotMatch(pure, /CommissionLock|stage_policy_at|set_file_dacl|create_receipt|new_file|prepare_fixed_installed_at/);
  assert.match(child, /check-identities/);
  assert.match(runner, /check-identities/);
  assert.match(registrar, /IDENTITY_ROLES_ELIGIBLE/);
});

test('installed commission executable must reject noninteractive lifecycle commands under both privilege levels', () => {
  assert.match(child, /E_PROTECTED_COMMISSION_NONINTERACTIVE_ACCEPTED/);
  assert.match(child, /E_PROTECTED_COMMISSION_HELP_FAILED/);
  for (const mode of ['quiesce-owned', 'decommission-owned', 'prepare-inbox', 'discard-inbox', 'stage-inbox', 'verify-enrollment']) {
    assert.ok(child.includes(mode), `Child refuses piped ${mode}`);
    assert.ok(runner.includes(mode), `Elevated runner refuses piped ${mode}`);
  }
  assert.match(runner, /E_PROTECTED_ADMIN_COMMISSION_NONINTERACTIVE_ACCEPTED/);
  assert.match(child, /RedirectStandardInput/);
  assert.match(runner, /RedirectStandardInput/);
});

test('managed Windows candidate proves ordinary WTS host is protected, executable and retired', () => {
  assert.ok(installer.includes(String.raw`Source: "{#InputDir}\*"; DestDir: "{app}"`),
    'the protected Inno overlay must copy the fixed ordinary runtime from the verified portable candidate');
  const managed = read('./security/windows-installer-acceptance-runner.ps1');
  const installed = managed.indexOf("E_PROTECTED_ORDINARY_MCP_HOST_MISSING");
  const integrity = managed.indexOf("E_PROTECTED_ORDINARY_MCP_HOST_MUTATED");
  const removed = managed.indexOf("E_PROTECTED_ORDINARY_MCP_HOST_REMAINS");
  assert.ok(installed > managed.indexOf("E_PROTECTED_INSTALL_REGISTRATION_MISSING"),
    'the actual Program Files installation must verify its mandatory ordinary host');
  assert.ok(integrity > installed && removed > integrity,
    'native installer must preserve the installed ordinary entrypoint and retire it');
  assert.match(managed, /node --check/);
  assert.ok(child.includes("'dist\\ordinary-host.js'"),
    'the independent unprivileged-token probe must deny actual mutation of the same host');
});

test('managed Windows setup opens the existing egui settings window, not a privileged CLI', () => {
  const icons = installer.split('[Icons]')[1]?.split('[Code]')[0];
  assert.ok(icons, 'installed Start Menu entries must be present');
  assert.match(icons, /RDesktopCommander Managed Candidate - Settings/);
  assert.match(icons, /RDesktopCommander - Settings/);
  assert.match(icons, /jdc-tunnel-operator-ui\.exe/);
  assert.doesNotMatch(icons, /RDesktopCommander\.(?:InteractionOperator|InteractionCommission)\.exe/,
    'privileged lifecycle and operator clients must never be launch shortcuts');
});