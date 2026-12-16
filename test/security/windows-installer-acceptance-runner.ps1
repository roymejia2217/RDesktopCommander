# Disposable GitHub-hosted Windows installer acceptance with an isolated HKCU.
# Uses supported Windows LocalAccounts and Start-Process -Credential APIs.
# Not a product installer or a script to run on an installed workstation.
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$InstallerPath,
  [Parameter(Mandatory)][string]$SourceCommit,
  [Parameter(Mandatory)][string]$Version,
  [Parameter(Mandatory)][string]$ProtectedInstallerPath,
  [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$InteractionWorkerSha256,
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$InteractionPayloadManifestSha256
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_OS -cne 'Windows' -or
    $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    $env:GITHUB_REPOSITORY -cne 'roymejia2217/RDesktopCommander') {
  throw 'E_INSTALLER_EPHEMERAL_WINDOWS_RUNNER_REQUIRED'
}
if ($SourceCommit -notmatch '^[0-9a-f]{40}$' -or $Version -notmatch '^\d+\.\d+\.\d+$' -or
    !(Test-Path -LiteralPath $InstallerPath -PathType Leaf) -or
    !(Test-Path -LiteralPath $ProtectedInstallerPath -PathType Leaf)) {
  throw 'E_INSTALLER_UNVERIFIED_SOURCE'
}
Import-Module Microsoft.PowerShell.LocalAccounts -ErrorAction Stop
$runnerIdentity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
if (![Security.Principal.WindowsPrincipal]::new($runnerIdentity).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'E_INSTALLER_HOST_FIREWALL_OBSERVER_NOT_ADMINISTRATOR'
}
. (Join-Path $PSScriptRoot 'windows-installer-firewall-snapshot.ps1')
# The protected installer currently has no authorization to register a live
# service or provision a product account. Observe these machine-wide resources
# independently of the restricted child, including refusal and removal paths.
# Keep the inventory in memory: never emit account names, SIDs, task XML or paths.
function Get-ProtectedLifecycleSnapshot {
  $productPattern = 'RDesktopCommander|Desktop.?Commander|RDC-410-|RDCOperator|JDC'
  $accounts = @(Get-LocalUser -ErrorAction Stop | Sort-Object SID |
    ForEach-Object { [ordered]@{ Sid=$_.SID.Value; Name=$_.Name; Enabled=$_.Enabled } })
  $groups = @(Get-LocalGroup -ErrorAction Stop | Sort-Object SID | ForEach-Object {
    $group = $_
    $members = @(Get-LocalGroupMember -SID $group.SID -ErrorAction Stop |
      ForEach-Object { $_.SID.Value } | Sort-Object)
    [ordered]@{ Sid=$group.SID.Value; Name=$group.Name; Members=$members }
  })
  $profiles = @(Get-CimInstance Win32_UserProfile -ErrorAction Stop | Sort-Object SID |
    ForEach-Object { [ordered]@{ Sid=$_.SID; Path=$_.LocalPath } })
  $services = @(Get-CimInstance Win32_Service -ErrorAction Stop |
    Where-Object { $_.Name -match $productPattern -or $_.PathName -match $productPattern } |
    Sort-Object Name | ForEach-Object {
      [ordered]@{ Name=$_.Name; Image=$_.PathName; Account=$_.StartName; Mode=$_.StartMode;
        State=$_.State; Pid=$_.ProcessId }
    })
  $tasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object {
    $_.TaskName -match $productPattern -or $_.TaskPath -match $productPattern -or
      @($_.Actions | Where-Object {
        $execute = $_.PSObject.Properties['Execute']
        $arguments = $_.PSObject.Properties['Arguments']
        ($null -ne $execute -and $execute.Value -match $productPattern) -or
          ($null -ne $arguments -and $arguments.Value -match $productPattern)
      }).Count -gt 0
  } | Sort-Object TaskPath,TaskName | ForEach-Object {
    [ordered]@{ Path=$_.TaskPath; Name=$_.TaskName;
      Definition=(Export-ScheduledTask -TaskName $_.TaskName -TaskPath $_.TaskPath -ErrorAction Stop) }
  })
  $processes = @(Get-CimInstance Win32_Process -ErrorAction Stop |
    Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith(
      $protectedRoot + '\', [StringComparison]::OrdinalIgnoreCase) } |
    Sort-Object ProcessId | ForEach-Object {
      [ordered]@{ Pid=$_.ProcessId; Image=$_.ExecutablePath; Created=[string]$_.CreationDate }
    })
  return [ordered]@{
    Accounts=(ConvertTo-Json -InputObject $accounts -Depth 5 -Compress)
    Groups=(ConvertTo-Json -InputObject $groups -Depth 5 -Compress)
    Profiles=(ConvertTo-Json -InputObject $profiles -Depth 5 -Compress)
    Services=(ConvertTo-Json -InputObject $services -Depth 5 -Compress)
    Tasks=(ConvertTo-Json -InputObject $tasks -Depth 5 -Compress)
    Processes=(ConvertTo-Json -InputObject $processes -Depth 5 -Compress)
  }
}
function Assert-ProtectedLifecycleUnchanged($Before, [string]$Phase) {
  $current = Get-ProtectedLifecycleSnapshot
  foreach ($kind in @('Accounts','Groups','Profiles','Services','Tasks','Processes')) {
    if (!$Before.Contains($kind) -or !$current.Contains($kind) -or
        $Before[$kind] -cne $current[$kind]) {
      throw ('E_PROTECTED_INSTALL_LIFECYCLE_' + $Phase + '_' + $kind.ToUpperInvariant())
    }
  }
}
function Write-SanitizedChildEvidence {
  param([Parameter(Mandatory)][string]$ErrorPath)
  $diagnostics = @(Get-Content -LiteralPath $ErrorPath -ErrorAction SilentlyContinue)
  $phase = @($diagnostics | Where-Object {
    $_ -cmatch '^E_INSTALLER_ACCEPTANCE_PHASE_(PROFILE|MANAGED_EGUI_UIA3|BASELINE|BASELINE_REGISTRY_TESTS|BASELINE_REGISTRY_STARTUP|BASELINE_STARTUP_FILES|BASELINE_ENVIRONMENT|BASELINE_FIREWALL|BASELINE_TASKS|BASELINE_SERVICES|BASELINE_SENTINEL|INSTALL|INSTALLED_ASSERTIONS|UNINSTALL|UNINSTALLED_ASSERTIONS)$'
  } | Select-Object -Last 1)
  if ($phase.Count -eq 1) {
    Write-Output $phase[0]
  } else {
    Write-Output 'E_INSTALLER_ACCEPTANCE_PHASE_UNOBSERVED'
  }
  # The Inno CLI publishes documented numeric exit codes; never print its
  # free-form installer log, which may contain private paths or filenames.
  $innoCode = @($diagnostics | Where-Object {
    $_ -cmatch '^E_INSTALLER_INNO_EXIT_CODE_-?[1-9][0-9]{0,9}$'
  } | Select-Object -Last 1)
  if ($innoCode.Count -eq 1) { Write-Output $innoCode[0] }
  # Fixed child cleanup evidence only; never echo arbitrary exception text.
  foreach ($code in @('E_PROTECTED_MUTATION_CLEANUP_AFTER_PRIMARY_FAILURE',
      'E_PROTECTED_CALIBRATION_CLEANUP_AFTER_PRIMARY_FAILURE')) {
    if ($diagnostics -ccontains $code) { Write-Output $code }
  }
  $privateEvidence = $diagnostics -join [char]10
  if ($privateEvidence.Contains('Windows startup registry drift during installer acceptance')) {
    Write-Output 'E_INSTALLER_STARTUP_REGISTRY_DRIFT'
    foreach ($summary in [regex]::Matches($privateEvidence,
      'presenceChanged=(?:true|false);added=[0-9]+;removed=[0-9]+;typeChanged=[0-9]+;dataChanged=[0-9]+')) {
      Write-Output $summary.Value
    }
  }
}
$node = (Get-Command node.exe -ErrorAction Stop).Source
$pwsh = (Get-Command pwsh.exe -ErrorAction Stop).Source
$sourceRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$runId = [guid]::NewGuid().ToString('N')
$accountName = 'jdcinst-' + $runId.Substring(0,8)
$stage = Join-Path $env:ProgramData ('JDC-Isolated-Installer-' + $runId)
$stdout = Join-Path $env:RUNNER_TEMP ('JDC-' + $runId + '.out')
$stderr = Join-Path $env:RUNNER_TEMP ('JDC-' + $runId + '.err')
$managedStdout = Join-Path $env:RUNNER_TEMP ('JDC-' + $runId + '-managed.out')
$managedStderr = Join-Path $env:RUNNER_TEMP ('JDC-' + $runId + '-managed.err')
$createdAccount = $null
$child = $null
$signalEvent = $null
$resumeEvent = $null
$primaryFailure = $null
$cleanupFailures = [System.Collections.Generic.List[string]]::new()
$installerHash = (Get-FileHash -LiteralPath $InstallerPath -Algorithm SHA256).Hash
try {
  if (Get-LocalUser -Name $accountName -ErrorAction SilentlyContinue) {
    throw 'E_INSTALLER_EXISTING_TEST_ACCOUNT'
  }
  if (Test-Path -LiteralPath $stage) { throw 'E_INSTALLER_TEST_STAGE_EXISTS' }
  $password = 'Aa1!' + [Convert]::ToBase64String(
    [Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
  $securePassword = ConvertTo-SecureString $password -AsPlainText -Force
  $createdAccount = New-LocalUser -Name $accountName -Password $securePassword `
    -PasswordNeverExpires -UserMayNotChangePassword -Description 'Disposable JDC installer CI'
  $credential = [pscredential]::new("$env:COMPUTERNAME\$accountName", $securePassword)
  $sid = $createdAccount.SID
  $adminSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
  if ($sid.Value -eq 'S-1-5-18' -or
      (@(Get-LocalGroupMember -SID $adminSid -ErrorAction Stop).SID.Value) -contains $sid.Value) {
    throw 'E_INSTALLER_TEST_USER_IS_ADMINISTRATOR'
  }
  # Separate ACLs are critical: the child can signal a checkpoint but
  # cannot signal its own authorization to proceed. Only the host can resume.
  $hostRights = [Security.AccessControl.EventWaitHandleRights]::Synchronize -bor
    [Security.AccessControl.EventWaitHandleRights]::Modify
  function New-BoundEvent([string]$name,
                          [Security.AccessControl.EventWaitHandleRights]$childRights) {
    $acl = [Security.AccessControl.EventWaitHandleSecurity]::new()
    $acl.AddAccessRule([Security.AccessControl.EventWaitHandleAccessRule]::new(
      $runnerIdentity.User, $hostRights, [Security.AccessControl.AccessControlType]::Allow))
    $acl.AddAccessRule([Security.AccessControl.EventWaitHandleAccessRule]::new(
      $sid, $childRights, [Security.AccessControl.AccessControlType]::Allow))
    $wasCreated = $false
    $handle = [System.Threading.EventWaitHandleAcl]::Create(
      $false, [System.Threading.EventResetMode]::AutoReset, $name,
      [ref]$wasCreated, $acl)
    if (!$wasCreated) {
      $handle.Dispose()
      throw 'E_INSTALLER_FIREWALL_EVENT_NAME_COLLISION'
    }
    return $handle
  }
  $signalName = 'Local\JDC-Installer-' + $runId + '-Signal'
  $resumeName = 'Local\JDC-Installer-' + $runId + '-Resume'
  $signalEvent = New-BoundEvent $signalName ([Security.AccessControl.EventWaitHandleRights]::Modify)
  $resumeEvent = New-BoundEvent $resumeName ([Security.AccessControl.EventWaitHandleRights]::Synchronize)
  New-Item -Path $stage -ItemType Directory -ErrorAction Stop | Out-Null
  $acl = Get-Acl -LiteralPath $stage
  $acl.SetAccessRuleProtection($true, $false)
  foreach ($trustee in @($acl.Access | ForEach-Object { $_.IdentityReference } |
      Select-Object -Unique)) { $acl.PurgeAccessRules($trustee) }
  $inherit = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
    [Security.AccessControl.InheritanceFlags]::ObjectInherit
  foreach ($grant in @(
    @{Sid=$adminSid; Rights='FullControl'},
    @{Sid=[Security.Principal.SecurityIdentifier]::new('S-1-5-18'); Rights='FullControl'},
    @{Sid=$sid; Rights='ReadAndExecute'}
  )) {
    $rule = [Security.AccessControl.FileSystemAccessRule]::new(
      $grant.Sid, [Enum]::Parse([Security.AccessControl.FileSystemRights], $grant.Rights),
      $inherit, [Security.AccessControl.PropagationFlags]::None,
      [Security.AccessControl.AccessControlType]::Allow)
    $acl.SetAccessRule($rule)
  }
  Set-Acl -LiteralPath $stage -AclObject $acl -ErrorAction Stop
  if (!(Get-Acl -LiteralPath $stage).AreAccessRulesProtected) {
    throw 'E_INSTALLER_TEST_STAGE_ACL_UNPROTECTED'
  }
  # Only this report directory is writable by the independent limited user.
  # Package, native coordinator and source inputs remain read/execute only.
  $eguiEvidenceDirectory = Join-Path $stage 'egui-uia3-evidence'
  if (Test-Path -LiteralPath $eguiEvidenceDirectory) {
    throw 'E_INSTALLER_EGUI_EVIDENCE_COLLISION'
  }
  New-Item -Path $eguiEvidenceDirectory -ItemType Directory -ErrorAction Stop | Out-Null
  $uiAcl = Get-Acl -LiteralPath $eguiEvidenceDirectory
  $uiAcl.SetAccessRuleProtection($true, $false)
  foreach ($trustee in @($uiAcl.Access | ForEach-Object { $_.IdentityReference } |
      Select-Object -Unique)) { $uiAcl.PurgeAccessRules($trustee) }
  foreach ($grant in @(
    @{Sid=$adminSid; Rights='FullControl'},
    @{Sid=[Security.Principal.SecurityIdentifier]::new('S-1-5-18'); Rights='FullControl'},
    @{Sid=$sid; Rights='Modify'}
  )) {
    $rule = [Security.AccessControl.FileSystemAccessRule]::new(
      $grant.Sid, [Enum]::Parse([Security.AccessControl.FileSystemRights], $grant.Rights),
      $inherit, [Security.AccessControl.PropagationFlags]::None,
      [Security.AccessControl.AccessControlType]::Allow)
    $uiAcl.SetAccessRule($rule)
  }
  Set-Acl -LiteralPath $eguiEvidenceDirectory -AclObject $uiAcl -ErrorAction Stop
  $evidenceInfo = Get-Item -LiteralPath $eguiEvidenceDirectory -Force
  if (!$evidenceInfo.PSIsContainer -or
      ($evidenceInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
      !(Get-Acl -LiteralPath $eguiEvidenceDirectory).AreAccessRulesProtected) {
    throw 'E_INSTALLER_EGUI_EVIDENCE_ACL_INVALID'
  }
  foreach ($relative in @(
    'scripts/windows-registry-snapshot.ps1',
    'scripts/operator-ui-bundle.mjs',
    'branding/exports/windows/rdc-app-icon.ico',
    'scripts/interaction-payload.mjs',
    'test/security/windows-installer-acceptance.ps1',
    'test/security/test-windows-installer-registry-snapshot.ps1',
    'test/security/test-windows-installer-registry-drift-evidence.ps1',
    'companion/windows-ui/RDesktopCommander.Settings.Acceptance.Tests/RDesktopCommander.Settings.Acceptance.Tests.csproj',
    'companion/windows-ui/RDesktopCommander.Settings.Acceptance.Tests/SettingsJourneyTests.cs',
    'companion/windows-ui/RDesktopCommander.Settings.Acceptance.Tests/SettingsShortcutJourneyTests.cs',
    'companion/windows-ui/RDesktopCommander.Settings.Acceptance.Tests/NativeUiNavigation.cs',
    'companion/windows-ui/RDesktopCommander.Settings.Acceptance.Tests/packages.lock.json'
  )) {
    $source = Join-Path $sourceRoot $relative
    $destination = Join-Path $stage $relative
    New-Item -Path (Split-Path $destination) -ItemType Directory -Force | Out-Null
    Copy-Item -LiteralPath $source -Destination $destination -ErrorAction Stop
    if ((Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -cne
        (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash) {
      throw 'E_INSTALLER_TEST_STAGED_SOURCE_CHANGED'
    }
  }
  $setup = Join-Path $stage 'UNPUBLISHED-jdc-installer-win32-x64.exe'
  Copy-Item -LiteralPath $InstallerPath -Destination $setup -ErrorAction Stop
  if ((Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash -cne $installerHash) {
    throw 'E_INSTALLER_STAGED_BINARY_HASH_MISMATCH'
  }
  $arguments = @(
    '-NoProfile', '-NonInteractive', '-File',
    (Join-Path $stage 'test/security/windows-installer-acceptance.ps1'),
    '-InstallerPath', $setup,
    '-ExpectedSid', $sid.Value,
    '-ExpectedCommit', $SourceCommit,
    '-ExpectedVersion', $Version,
    '-NodeExecutable', ('"' + $node + '"'),
    '-FirewallSignalEvent', $signalName,
    '-FirewallResumeEvent', $resumeName,
    '-EguiEvidenceDirectory', ('"' + $eguiEvidenceDirectory + '"')
  )
  $child = Start-Process -FilePath $pwsh -Credential $credential -LoadUserProfile `
    -ArgumentList $arguments -WorkingDirectory $stage -PassThru `
    -RedirectStandardOutput $stdout -RedirectStandardError $stderr -ErrorAction Stop
  $firewallBefore = $null
  foreach ($checkpoint in @('BASELINE', 'INSTALLED', 'UNINSTALLED')) {
    if (!$signalEvent.WaitOne(180000)) {
      if ($child.HasExited) {
        Write-SanitizedChildEvidence -ErrorPath $stderr
        throw ("E_INSTALLER_ISOLATED_CHILD_EXIT_BEFORE_" + $checkpoint)
      }
      throw ("E_INSTALLER_FIREWALL_CHECKPOINT_TIMEOUT_" + $checkpoint)
    }
    $snapshot = Get-FirewallSnapshot
    if ($checkpoint -eq 'BASELINE') {
      $firewallBefore = $snapshot
    } else {
      Assert-HostFirewallSnapshotUnchanged -Before $firewallBefore `
        -Current $snapshot -Phase $checkpoint
    }
    if (!$resumeEvent.Set()) { throw 'E_INSTALLER_FIREWALL_HOST_RESUME_FAILED' }
  }
  if (!$child.WaitForExit(180000)) { throw 'E_INSTALLER_ISOLATED_CHILD_EXIT_TIMEOUT' }
  if ($null -eq $child.ExitCode -or $child.ExitCode -ne 0) {
    Write-SanitizedChildEvidence -ErrorPath $stderr
    throw "E_INSTALLER_ISOLATED_CHILD_FAILED_EXIT_$($child.ExitCode)"
  }
  $output = Get-Content -LiteralPath $stdout -Raw -ErrorAction Stop
  if ($output -notmatch 'WINDOWS_ISOLATED_PRINCIPAL_INSTALL_UNINSTALL=PASS') {
    throw 'E_INSTALLER_CHILD_SUCCESS_WITNESS_MISSING'
  }
  if (!(Test-Path -LiteralPath (Join-Path $eguiEvidenceDirectory 'egui-installed-uia3.trx') -PathType Leaf)) {
    throw 'E_INSTALLER_INSTALLED_EGUI_UIA3_REPORT_MISSING'
  }
  Write-Output 'WINDOWS_ISOLATED_PRINCIPAL_ACCEPTANCE=PASS'
  $child.Dispose()
  $child = $null

  # Separate clean-room administrative candidate, never a migration or a
  # privileged launch of the per-user installation. Reuse the isolated user.
  $protectedRoot = Join-Path ([Environment]::GetFolderPath(
    [Environment+SpecialFolder]::ProgramFiles)) 'RDesktopCommander Managed Candidate'
  $protectedKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{B3A49286-DB7B-4BD1-B84D-9DC922260810}_is1'
  $protectedShortcut = Join-Path ([Environment]::GetFolderPath(
    [Environment+SpecialFolder]::CommonPrograms)) 'RDesktopCommander Managed Candidate - Settings.lnk'
  foreach ($path in @($protectedRoot, $protectedKey, $protectedShortcut)) {
    if (Test-Path -LiteralPath $path) { throw 'E_PROTECTED_INSTALL_PREEXISTING_RESOURCE' }
  }
  $protectedLifecycleBefore = Get-ProtectedLifecycleSnapshot
  $protectedSetup = Join-Path $stage 'UNPUBLISHED-jdc-managed-custody-win32-x64.exe'
  Copy-Item -LiteralPath $ProtectedInstallerPath -Destination $protectedSetup -ErrorAction Stop
  if ((Get-FileHash -LiteralPath $protectedSetup -Algorithm SHA256).Hash -cne
      (Get-FileHash -LiteralPath $ProtectedInstallerPath -Algorithm SHA256).Hash) {
    throw 'E_PROTECTED_INSTALL_STAGED_BINARY_HASH_MISMATCH'
  }
  function Invoke-ProtectedInstaller([string]$Executable, [string[]]$Arguments) {
    $process = Start-Process -FilePath $Executable -ArgumentList $Arguments `
      -WorkingDirectory $stage -Wait -PassThru -ErrorAction Stop
    try { return $process.ExitCode } finally { $process.Dispose() }
  }
  $installArgs = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/SP-')
  $protectedUninstaller = Join-Path $protectedRoot 'unins000.exe'
  $protectedUninstallData = Join-Path $protectedRoot 'unins000.dat'
  $uninstallerHash = $null
  $uninstallDataHash = $null
  $protectedFailure = $null
  $ordinaryHost = $null
  $ordinaryHostDigest = $null
  $custodyVerified = $false
  try {
    # /DIR must not redirect an elevated payload away from the fixed root.
    # Inno code 7 specifically witnesses PrepareToInstall refusing the target.
    $wrongTarget = Join-Path $stage 'wrong-install-root'
    if ((Invoke-ProtectedInstaller $protectedSetup ($installArgs + @('/DIR="' + $wrongTarget + '"'))) -ne 7 -or
        (Test-Path -LiteralPath $wrongTarget) -or (Test-Path -LiteralPath $protectedRoot) -or
        (Test-Path -LiteralPath $protectedKey) -or (Test-Path -LiteralPath $protectedShortcut)) {
      throw 'E_PROTECTED_INSTALL_REDIRECT_ACCEPTED'
    }
    Assert-ProtectedLifecycleUnchanged $protectedLifecycleBefore REDIRECT_REFUSED
    # Verify the actual packaged installer rejects a noninteractive CLI task
    # preselection as authority, even when /TASKS selects Computer Use.
    if ((Invoke-ProtectedInstaller $protectedSetup ($installArgs + @('/TASKS=computeruse'))) -ne 0) {
      throw 'E_PROTECTED_INSTALL_FAILED'
    }
    Assert-ProtectedLifecycleUnchanged $protectedLifecycleBefore SCRIPTED_OPTIN_DENIED
    Write-Output 'WINDOWS_PROTECTED_SCRIPTED_COMPUTER_USE_OPTIN_DENIED=PASS'
    if (!(Test-Path -LiteralPath $protectedKey) -or !(Test-Path -LiteralPath $protectedShortcut) -or
        !(Test-Path -LiteralPath $protectedUninstaller -PathType Leaf) -or
        !(Test-Path -LiteralPath $protectedUninstallData -PathType Leaf)) {
      throw 'E_PROTECTED_INSTALL_REGISTRATION_MISSING'
    }
    $registration = Get-ItemProperty -LiteralPath $protectedKey
    if ($registration.DisplayName -cne 'RDesktopCommander Managed Candidate' -or
        $registration.DisplayVersion -cne $Version -or
        [IO.Path]::GetFullPath($registration.InstallLocation).TrimEnd('\') -ine $protectedRoot) {
      throw 'E_PROTECTED_INSTALL_REGISTRATION_MISMATCH'
    }
    foreach ($path in @($protectedRoot, $protectedUninstaller, $protectedUninstallData)) {
      if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'E_PROTECTED_INSTALL_UNINSTALLER_CUSTODY_INVALID'
      }
    }
    $uninstallerHash = (Get-FileHash -LiteralPath $protectedUninstaller -Algorithm SHA256).Hash
    $uninstallDataHash = (Get-FileHash -LiteralPath $protectedUninstallData -Algorithm SHA256).Hash
    & $node (Join-Path $stage 'scripts/operator-ui-bundle.mjs') verify-installed $protectedRoot $SourceCommit
    if ($LASTEXITCODE -ne 0) { throw 'E_PROTECTED_INSTALL_OVERLAY_INVALID' }
    $worker = Join-Path $protectedRoot 'interaction-worker\RDesktopCommander.InteractionWorker.exe'
    function Assert-InstalledWorkerDigest {
      & $node (Join-Path $stage 'scripts/interaction-payload.mjs') verify-installed $protectedRoot $SourceCommit $InteractionPayloadManifestSha256
      if ($LASTEXITCODE -ne 0) { throw 'E_PROTECTED_INTERACTION_PAYLOAD_INVALID' }
      if (!(Test-Path -LiteralPath $worker -PathType Leaf) -or
          (Get-FileHash -LiteralPath $worker -Algorithm SHA256).Hash -ine $InteractionWorkerSha256) {
        throw 'E_PROTECTED_WORKER_DIGEST_MISMATCH'
      }
    }
    Assert-InstalledWorkerDigest
    $ordinaryHost = Join-Path $protectedRoot 'dist\ordinary-host.js'
    if (!(Test-Path -LiteralPath $ordinaryHost -PathType Leaf)) {
      throw 'E_PROTECTED_ORDINARY_MCP_HOST_MISSING'
    }
    $ordinaryHostDigest = (Get-FileHash -LiteralPath $ordinaryHost -Algorithm SHA256).Hash
    # A fixed installed entrypoint is not a useful release candidate if
    # the actual bundled Node runtime cannot parse it. This is read-only.
    & $node --check $ordinaryHost
    if ($LASTEXITCODE -ne 0) { throw 'E_PROTECTED_ORDINARY_MCP_HOST_INVALID' }
    $entrypoint = Join-Path $protectedRoot 'dist\index.js'
    $before = (Get-FileHash -LiteralPath $entrypoint -Algorithm SHA256).Hash
    if ((Invoke-ProtectedInstaller $protectedSetup $installArgs) -ne 7) {
      throw 'E_PROTECTED_INSTALL_ADOPTION_ACCEPTED'
    }
    Assert-ProtectedLifecycleUnchanged $protectedLifecycleBefore ADOPTION_REFUSED
    $child = Start-Process -FilePath $pwsh -Credential $credential -LoadUserProfile `
      -ArgumentList ($arguments + @('-ProtectedInstallRoot', ('"' + $protectedRoot + '"'))) `
      -WorkingDirectory $stage -PassThru -RedirectStandardOutput $stdout `
      -RedirectStandardError $stderr -ErrorAction Stop
    if (!$child.WaitForExit(180000)) { throw 'E_PROTECTED_INSTALL_CHILD_TIMEOUT' }
    if ($child.ExitCode -ne 0) {
      Write-SanitizedChildEvidence -ErrorPath $stderr
      throw 'E_PROTECTED_INSTALL_CHILD_FAILED'
    }
    if ((Get-Content -LiteralPath $stdout -Raw) -notmatch '(?m)^WINDOWS_PROTECTED_INSTALL_CUSTODY=PASS\r?$' -or
        (Get-FileHash -LiteralPath $entrypoint -Algorithm SHA256).Hash -cne $before) {
      throw 'E_PROTECTED_INSTALL_CUSTODY_WITNESS_MISSING'
    }
    Assert-InstalledWorkerDigest
    if ((Get-FileHash -LiteralPath $ordinaryHost -Algorithm SHA256).Hash -cne $ordinaryHostDigest) {
      throw 'E_PROTECTED_ORDINARY_MCP_HOST_MUTATED'
    }
    # Even the elevated runner may not commission through redirected streams.
    $commission = Join-Path $protectedRoot 'interaction-commission\RDesktopCommander.InteractionCommission.exe'
    foreach ($command in @('check','register','remove-stopped','quiesce-owned','decommission-owned','prepare-inbox','discard-inbox','stage-inbox C:\Windows\Temp\MissingIssuer','import-enrollment','verify-enrollment','discard-enrollment','discard-identities',
      'check-identities S-1-5-21-10-20-30-1001 S-1-5-21-10-20-30-1002','prepare-identities S-1-5-21-10-20-30-1001 S-1-5-21-10-20-30-1002')) {
      $info = [Diagnostics.ProcessStartInfo]::new()
      $info.FileName = $commission
      $info.Arguments = $command
      $info.UseShellExecute = $false
      $info.CreateNoWindow = $true
      $info.RedirectStandardInput = $true
      $info.RedirectStandardOutput = $true
      $info.RedirectStandardError = $true
      $probe = [Diagnostics.Process]::Start($info)
      try {
        $probe.StandardInput.Close()
        if (!$probe.WaitForExit(15000)) {
          $probe.Kill(); $probe.WaitForExit()
          throw 'E_PROTECTED_ADMIN_COMMISSION_NONINTERACTIVE_TIMEOUT'
        }
        if ($probe.ExitCode -ne 3) { throw 'E_PROTECTED_ADMIN_COMMISSION_NONINTERACTIVE_ACCEPTED' }
      } finally { $probe.Dispose() }
    }
    Write-Output 'WINDOWS_PROTECTED_ADMIN_COMMISSION_NONINTERACTIVE_REFUSED=PASS'
    $custodyVerified = $true

    # A separate real limited-SID process launches the installed managed
    # Settings shortcut. No administrative session or consent is synthesized.
    $script:AcceptancePhase = 'E_INSTALLER_ACCEPTANCE_PHASE_MANAGED_EGUI_UIA3'
    $managedChild = Start-Process -FilePath $pwsh -Credential $credential -LoadUserProfile -ArgumentList ($arguments + @(
      '-ProtectedInstallRoot', ('"' + $protectedRoot + '"'),
      '-ManagedUiAcceptance'
    )) -WorkingDirectory $stage -PassThru -RedirectStandardOutput $managedStdout -RedirectStandardError $managedStderr -ErrorAction Stop
    $child = $managedChild
    if (!$child.WaitForExit(180000)) { throw 'E_PROTECTED_MANAGED_UIA3_CHILD_TIMEOUT' }
    if ($child.ExitCode -ne 0) {
      Write-SanitizedChildEvidence -ErrorPath $managedStderr
      throw 'E_PROTECTED_MANAGED_UIA3_ACCEPTANCE_FAILED'
    }
    if ((Get-Content -LiteralPath $managedStdout -Raw -ErrorAction Stop) -notmatch
        '(?m)^WINDOWS_PROTECTED_MANAGED_EGUI_UIA3=PASS\r?$') {
      throw 'E_PROTECTED_MANAGED_UIA3_WITNESS_MISSING'
    }
    if (!(Test-Path -LiteralPath (Join-Path $eguiEvidenceDirectory 'egui-managed-uia3.trx') -PathType Leaf)) {
      throw 'E_PROTECTED_MANAGED_UIA3_REPORT_MISSING'
    }
    $child.Dispose()
    $child = $null
    # A commissioning intent is not package-owned. The real uninstaller
    # must refuse before deleting any application file. The fixture creates
    # only this new disposable sentinel, never an actual service or key.
    $receiptProbe = Join-Path $protectedRoot 'interaction-services.receipt'
    $receiptStream = [IO.File]::Open($receiptProbe, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $receiptStream.WriteByte(1); $receiptStream.Flush() } finally { $receiptStream.Dispose() }
    try {
      if ((Invoke-ProtectedInstaller $protectedUninstaller @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART')) -eq 0 -or
          !(Test-Path -LiteralPath $receiptProbe -PathType Leaf) -or
          !(Test-Path -LiteralPath $protectedUninstaller -PathType Leaf) -or
          (Get-FileHash -LiteralPath $entrypoint -Algorithm SHA256).Hash -cne $before) {
        throw 'E_PROTECTED_COMMISSIONED_UNINSTALL_ACCEPTED'
      }
      Write-Output 'WINDOWS_PROTECTED_COMMISSIONED_UNINSTALL_REFUSED=PASS'
    } finally {
      Remove-Item -LiteralPath $receiptProbe -ErrorAction Stop
    }
    foreach ($relative in @('interaction-host\pki','interaction-host\pki.pending','interaction-commission\enrollment-inbox',
        'interaction-policy.json','interaction-policy.pending')) {
      $probeDirectory = Join-Path $protectedRoot $relative
      if (Test-Path -LiteralPath $probeDirectory) { throw 'E_PROTECTED_ENROLLMENT_PROBE_COLLISION' }
      if ($relative -like 'interaction-policy.*') {
        [IO.File]::WriteAllText($probeDirectory,'fixture')
      } else { New-Item -ItemType Directory -Path $probeDirectory | Out-Null }
      try {
        if ((Invoke-ProtectedInstaller $protectedUninstaller @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART')) -eq 0 -or
            !(Test-Path -LiteralPath $probeDirectory) -or
            !(Test-Path -LiteralPath $protectedUninstaller -PathType Leaf) -or
            (Get-FileHash -LiteralPath $entrypoint -Algorithm SHA256).Hash -cne $before) {
          throw 'E_PROTECTED_ENROLLMENT_UNINSTALL_ACCEPTED'
        }
      } finally { Remove-Item -LiteralPath $probeDirectory -ErrorAction Stop }
    }
    Write-Output 'WINDOWS_PROTECTED_ENROLLMENT_UNINSTALL_REFUSED=PASS'
    $createdLock = $false
    $commissionLock = [Threading.Mutex]::new($true, 'Global\RDC-InteractionCommission-v1', [ref]$createdLock)
    try {
      if (!$createdLock) { throw 'E_PROTECTED_COMMISSIONING_LOCK_COLLISION' }
      if ((Invoke-ProtectedInstaller $protectedUninstaller @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART')) -eq 0 -or
          !(Test-Path -LiteralPath $protectedUninstaller -PathType Leaf) -or
          (Get-FileHash -LiteralPath $entrypoint -Algorithm SHA256).Hash -cne $before) {
        throw 'E_PROTECTED_COMMISSIONING_LOCK_IGNORED'
      }
      Write-Output 'WINDOWS_PROTECTED_COMMISSIONING_LOCK_REFUSED=PASS'
    } finally {
      if ($createdLock) { $commissionLock.ReleaseMutex() }
      $commissionLock.Dispose()
    }
    Assert-ProtectedLifecycleUnchanged $protectedLifecycleBefore INSTALLED
    Assert-HostFirewallSnapshotUnchanged -Before $firewallBefore -Current (Get-FirewallSnapshot) -Phase INSTALLED
  } catch {
    $protectedFailure = $_
    throw
  } finally {
    try {
    # Do not race the child or uninstall a pre-existing product.
    if ($null -ne $child) {
      if (!$child.HasExited) {
        $child.Kill()
        if (!$child.WaitForExit(30000)) { throw 'E_PROTECTED_INSTALL_CHILD_CLEANUP_TIMEOUT' }
      }
      $child.Dispose()
      $child = $null
    }
    if ($custodyVerified -and $null -ne $uninstallerHash) {
      if ($null -eq $uninstallDataHash) { throw 'E_PROTECTED_INSTALL_UNINSTALLER_CUSTODY_INVALID' }
      $uninstallItem = Get-Item -LiteralPath $protectedUninstaller -Force
      $dataItem = Get-Item -LiteralPath $protectedUninstallData -Force
      $rootItem = Get-Item -LiteralPath $protectedRoot -Force
      if (!$rootItem.PSIsContainer -or $uninstallItem.PSIsContainer -or $dataItem.PSIsContainer -or
          ($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
          ($uninstallItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
          ($dataItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
          (Get-FileHash -LiteralPath $protectedUninstaller -Algorithm SHA256).Hash -cne $uninstallerHash -or
          (Get-FileHash -LiteralPath $protectedUninstallData -Algorithm SHA256).Hash -cne $uninstallDataHash) {
        throw 'E_PROTECTED_INSTALL_UNINSTALLER_CUSTODY_INVALID'
      }
      if ((Invoke-ProtectedInstaller $protectedUninstaller @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART')) -ne 0) {
        throw 'E_PROTECTED_INSTALL_UNINSTALL_FAILED'
      }
    }
    if (!$custodyVerified -and (Test-Path -LiteralPath $protectedRoot)) {
      # The disposable runner will be destroyed; do not elevate an untrusted uninstaller.
      throw 'E_PROTECTED_INSTALL_CUSTODY_CLEANUP_UNSAFE'
    }
    if ($null -ne $ordinaryHost -and (Test-Path -LiteralPath $ordinaryHost)) {
      throw 'E_PROTECTED_ORDINARY_MCP_HOST_REMAINS'
    }
    foreach ($path in @($protectedRoot, $protectedKey, $protectedShortcut)) {
      if (Test-Path -LiteralPath $path) { throw 'E_PROTECTED_INSTALL_RESOURCE_REMAINS' }
    }
    Assert-ProtectedLifecycleUnchanged $protectedLifecycleBefore UNINSTALLED
    Assert-HostFirewallSnapshotUnchanged -Before $firewallBefore -Current (Get-FirewallSnapshot) -Phase UNINSTALLED
    } catch {
      if ($null -eq $protectedFailure) { throw }
      # Preserve the pending primary exception; disclose only fixed cleanup evidence.
      $cleanupCode = $_.Exception.Message
      if ($cleanupCode -cmatch '^E_PROTECTED_INSTALL_[A-Z_]+$') {
        [Console]::Error.WriteLine($cleanupCode)
      } else {
        [Console]::Error.WriteLine('E_PROTECTED_INSTALL_CLEANUP_AFTER_PRIMARY_FAILURE')
      }
    }
  }
  Write-Output 'WINDOWS_PROTECTED_INSTALL_CUSTODY=PASS'
  Write-Output 'WINDOWS_PROTECTED_INSTALL_LIFECYCLE=PASS'
 } catch {
  $primaryFailure = $_
  throw
 } finally {
  # Reap the child before unloading/deleting its profile even when the host
  # observer fails, times out, or rejects an actual firewall modification.
  if ($null -ne $child) {
    try {
      if (!$child.HasExited) {
        $child.Kill()
        if (!$child.WaitForExit(30000)) { $cleanupFailures.Add('CHILD_PROCESS') }
      }
    } catch { $cleanupFailures.Add('CHILD_PROCESS') }
    try { $child.Dispose() }
    catch { $cleanupFailures.Add('CHILD_DISPOSE') }
  }
  if ($null -ne $signalEvent) {
    try { $signalEvent.Dispose() }
    catch { $cleanupFailures.Add('SIGNAL_EVENT') }
  }
  if ($null -ne $resumeEvent) {
    try { $resumeEvent.Dispose() }
    catch { $cleanupFailures.Add('RESUME_EVENT') }
  }
  # The runner is disposable, but CI still verifies complete owned cleanup.
  if ($null -ne $createdAccount) {
    try {
      $profile = @(Get-CimInstance Win32_UserProfile -ErrorAction Stop |
        Where-Object { $_.SID -ceq $createdAccount.SID.Value })
      foreach ($entry in $profile) {
        Remove-CimInstance -InputObject $entry -ErrorAction Stop
        if (Test-Path -LiteralPath $entry.LocalPath -ErrorAction Stop) { throw 'E_INSTALLER_PROFILE_FILES_REMAIN' }
      }
      if (@(Get-CimInstance Win32_UserProfile -ErrorAction Stop | Where-Object SID -ceq $createdAccount.SID.Value).Count -or
          (Test-Path -LiteralPath ('Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\' + $createdAccount.SID.Value))) {
        throw 'E_INSTALLER_PROFILE_REGISTRATION_REMAINS'
      }
    } catch { $cleanupFailures.Add('USER_PROFILE') }
    try {
      Remove-LocalUser -SID $createdAccount.SID -ErrorAction Stop
      if (@(Get-LocalUser -ErrorAction Stop | Where-Object SID -eq $createdAccount.SID).Count) {
        throw 'E_INSTALLER_LOCAL_USER_REMAINS'
      }
    }
    catch { $cleanupFailures.Add('LOCAL_USER') }
  }
  # Retain the official MSTest report even when the isolated UI fails, so
  # the standard GitHub artifact action can publish its failure evidence.
  try {
    foreach ($name in @('egui-installed-uia3.trx', 'egui-managed-uia3.trx')) {
      $uiReport = Join-Path $eguiEvidenceDirectory $name
      if (Test-Path -LiteralPath $uiReport -PathType Leaf) {
        $info = Get-Item -LiteralPath $uiReport -Force -ErrorAction Stop
        if (($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $info.Length -lt 64 -or $info.Length -gt 2097152) {
          throw 'E_INSTALLER_EGUI_EVIDENCE_UNSAFE'
        }
        $artifactPath = Join-Path $sourceRoot ('companion/windows-ui/RDesktopCommander.Settings.Acceptance.Tests/TestResults/' + $name)
        if (Test-Path -LiteralPath $artifactPath) {
          throw 'E_INSTALLER_EGUI_EVIDENCE_OVERWRITE_REFUSED'
        }
        New-Item -ItemType Directory -Path (Split-Path -Parent $artifactPath) -Force -ErrorAction Stop | Out-Null
        Copy-Item -LiteralPath $uiReport -Destination $artifactPath -ErrorAction Stop
        if ((Get-FileHash -LiteralPath $uiReport -Algorithm SHA256).Hash -cne
            (Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256).Hash) {
          throw 'E_INSTALLER_EGUI_EVIDENCE_DIGEST_MISMATCH'
        }
      }
    }
  } catch {
    $cleanupFailures.Add('EGUI_EVIDENCE')
  }
  foreach ($path in @($stage, $stdout, $stderr, $managedStdout, $managedStderr)) {
    try {
      if (Test-Path -LiteralPath $path -ErrorAction Stop) {
        Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction Stop
      }
    } catch { $cleanupFailures.Add('OWNED_FILES') }
  }
  if ($cleanupFailures.Count -ne 0) {
    $cleanupMessage = 'E_INSTALLER_ISOLATED_TEST_CLEANUP_FAILED_' + ($cleanupFailures -join '_')
    if ($null -eq $primaryFailure) { throw $cleanupMessage }
    [Console]::Error.WriteLine($cleanupMessage)
  }
}
