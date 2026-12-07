# Dot-sourced only by the explicit local composed acceptance driver.
# All objects belong to one disposable test; no existing account is enabled.
function New-ComposedEvent([string]$suffix) {
    $acl = [Security.AccessControl.EventWaitHandleSecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $acl.SetOwner($admin)
    foreach ($sid in @($admin,$system)) {
        $acl.AddAccessRule([Security.AccessControl.EventWaitHandleAccessRule]::new($sid,'FullControl','Allow'))
    }
    $rights = [Security.AccessControl.EventWaitHandleRights]::Synchronize -bor [Security.AccessControl.EventWaitHandleRights]::Modify
    $acl.AddAccessRule([Security.AccessControl.EventWaitHandleAccessRule]::new($identity.User,$rights,'Allow'))
    $created = $false
    $name = 'Global\RDC-410-' + $id + '-' + $suffix
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        $event = [Threading.EventWaitHandle]::new($false,[Threading.EventResetMode]::ManualReset,$name,[ref]$created,$acl)
    } else {
        $event = [System.Threading.EventWaitHandleAcl]::Create($false,[Threading.EventResetMode]::ManualReset,$name,[ref]$created,$acl)
    }
    if (!$created) { $event.Dispose(); throw 'E_COMPOSED_EVENT_COLLISION' }
    $composed.Events.Add($event)
    return $event
}
function Copy-ComposedFile([string]$source,[string]$target,[Security.Principal.SecurityIdentifier[]]$readers) {
    if (!(Test-Path -LiteralPath $source -PathType Leaf)) { throw 'E_COMPOSED_ARTIFACT_MISSING' }
    Copy-Item -LiteralPath $source -Destination $target
    Set-ExactRoot $target $readers
    if ((Get-FileHash -LiteralPath $source).Hash -cne (Get-FileHash -LiteralPath $target).Hash) {
        throw 'E_COMPOSED_ARTIFACT_DIGEST'
    }
}
function Read-ComposedWindowWitness([string]$kind,[string]$fixtureExe) {
    if ($kind -notin @('shown','ready')) { throw 'E_COMPOSED_WITNESS_KIND' }
    $selection = Get-Content -LiteralPath (Join-Path $resultsDir ($kind + '.json')) -Raw | ConvertFrom-Json
    if ([uint32]$selection.session -ne (Get-Process -Id $PID).SessionId -or [uint32]$selection.pid -eq 0 -or
        [uint64]$selection.hwnd -eq 0 -or [int64]$selection.created -le 0) { throw 'E_COMPOSED_SELECTION_INVALID' }
    $process = Get-Process -Id ([int]$selection.pid) -ErrorAction Stop
    try {
        $null = $process.Handle
        if ($process.Path -ine $fixtureExe -or $process.SessionId -ne [int]$selection.session -or
            $process.StartTime.ToFileTimeUtc() -ne [int64]$selection.created -or
            $process.MainWindowHandle.ToInt64() -ne [int64]$selection.hwnd -or
            $process.MainWindowTitle -cne 'RDC SCM acceptance fixture') { throw 'E_COMPOSED_TARGET_IDENTITY' }
        if ($kind -eq 'shown') {
            $composed.Process = $process
            $process = $null
        } elseif ($composed.Process.Id -ne [int]$selection.pid -or $composed.Process.HasExited -or
            $composed.Process.StartTime.ToFileTimeUtc() -ne [int64]$selection.created -or
            $composed.Process.MainWindowHandle.ToInt64() -ne [int64]$selection.hwnd) {
            throw 'E_COMPOSED_TARGET_CHANGED'
        }
        return $selection
    } finally { if ($process) { $process.Dispose() } }
}
function Initialize-ComposedFixture {
    Import-Module Microsoft.PowerShell.LocalAccounts -ErrorAction Stop
    $name = 'rdcop-' + $id.Substring(0,8)
    if (Get-LocalUser -Name $name -ErrorAction SilentlyContinue) { throw 'E_COMPOSED_ACCOUNT_COLLISION' }
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $bytes = [byte[]]::new(32)
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $password = ConvertTo-SecureString ('Aa1!' + [Convert]::ToBase64String($bytes)) -AsPlainText -Force
    [Array]::Clear($bytes,0,$bytes.Length)
    try {
        $account = New-LocalUser -Name $name -Password $password -Description 'Disposable RDC composed acceptance operator'
        $composed.Account = $account
        $composed.Password = $password
    } catch { $password.Dispose(); throw }
    # Require the same SAM eligibility as the installed launcher. Only the
    # account created above is modified; cleanup owns it even if this fails.
    & (Join-Path $env:SystemRoot 'System32/net.exe') user $name /passwordreq:yes | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'E_COMPOSED_OPERATOR_PASSWORD_POLICY' }
    $usersSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
    if (!@(Get-LocalGroupMember -SID $usersSid | Where-Object SID -eq $account.SID).Count) {
        Add-LocalGroupMember -SID $usersSid -Member $account
    }
    if (!@(Get-LocalGroupMember -SID $usersSid | Where-Object SID -eq $account.SID).Count) {
        throw 'E_COMPOSED_OPERATOR_USERS_MEMBERSHIP'
    }
    if ($account.SID -eq $identity.User -or @(Get-LocalGroupMember -SID $admin | Where-Object SID -eq $account.SID).Count) {
        throw 'E_COMPOSED_OPERATOR_NOT_INDEPENDENT'
    }
    $operatorDir = Join-Path $stage 'operator-client'
    $issuedOperatorDir = Join-Path $stage 'interaction-operator'
    $workerDir = Join-Path $stage 'interaction-worker'
    $fixtureDir = Join-Path $stage 'interaction-fixture'
    $resultsDir = Join-Path $stage 'results'
    foreach ($dir in @($operatorDir,$issuedOperatorDir,$workerDir,$fixtureDir,$resultsDir)) {
        New-Item -ItemType Directory -Path $dir | Out-Null
        Set-ExactRoot $dir @()
    }
    $composed.Client = Join-Path $operatorDir 'jdc-interaction-scm-proof.exe'
    Copy-ComposedFile (Join-Path $native 'jdc-interaction-scm-proof.exe') $composed.Client @($account.SID)
    $issuedOperatorExe = Join-Path $issuedOperatorDir 'RDesktopCommander.IssuedInteractionOperator.exe'
    Copy-ComposedFile (Join-Path $native 'rdc-interaction-issued-operator.exe') $issuedOperatorExe @($account.SID)
    Copy-ComposedFile (Join-Path $native 'rdc-interaction-operator.exe') (Join-Path $issuedOperatorDir 'RDesktopCommander.InteractionOperator.exe') @($account.SID)
    Set-ExactRoot $issuedOperatorDir @($account.SID) -Final
    $workerExe = Join-Path $workerDir 'RDesktopCommander.InteractionWorker.exe'
    $fixtureExe = Join-Path $fixtureDir 'RDesktopCommander.InteractionFixture.exe'
    Copy-ComposedFile (Join-Path $repo 'companion/windows-ui/RDesktopCommander.InteractionWorker/obj/scm-worker-publish/RDesktopCommander.InteractionWorker.exe') $workerExe @($identity.User)
    Copy-ComposedFile (Join-Path $repo 'companion/windows-ui/RDesktopCommander.InteractionFixture/obj/scm-fixture-publish/RDesktopCommander.InteractionFixture.exe') $fixtureExe @($identity.User)
    Set-ExactRoot $workerDir @($identity.User) -Final
    Set-ExactRoot $fixtureDir @($identity.User) -Final
    $acl = Get-Acl -LiteralPath $resultsDir
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($identity.User,'Modify','ObjectInherit','None','Allow'))
    Set-Acl -LiteralPath $resultsDir -AclObject $acl
    $policyFile = Join-Path $stage 'interaction-policy.json'
    $policy = @{version=1;operatorSid=$account.SID.Value;workerSid=$identity.User.Value} | ConvertTo-Json -Compress
    [IO.File]::WriteAllText($policyFile,$policy,[Text.UTF8Encoding]::new($false))
    Set-ExactRoot $policyFile @()
    $composed.Shown = New-ComposedEvent 'shown'
    $composed.ForegroundCheck = New-ComposedEvent 'foreground-check'
    $composed.Ready = New-ComposedEvent 'ready'
    $composed.Clicked = New-ComposedEvent 'clicked'
    $composed.Stop = New-ComposedEvent 'stop'
    $task = 'RDC-410-Interaction-' + $id
    if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) { throw 'E_COMPOSED_TASK_COLLISION' }
    $action = New-ScheduledTaskAction -Execute $fixtureExe -Argument ($id + ' 120 composed') -WorkingDirectory $fixtureDir
    $principal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Seconds 215) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Settings $settings | Out-Null
    $composed.Task = $task
    Start-ScheduledTask -TaskName $task
    if (!$composed.Shown.WaitOne([TimeSpan]::FromSeconds(15))) { throw 'E_COMPOSED_FIXTURE_NOT_SHOWN' }
    $null = Read-ComposedWindowWitness 'shown' $fixtureExe
    Write-Output 'COMPOSED_FIXTURE_AWAITING_FOREGROUND'
    if (!$composed.Ready.WaitOne(0)) {
        # Ordinary shell activation of this exact disposable test process.
        # No synthetic keyboard/mouse input, forced focus or production override.
        $shell = New-Object -ComObject WScript.Shell
        try {
            if (!$shell.AppActivate([int]$composed.Process.Id)) { throw 'E_COMPOSED_FIXTURE_ACTIVATION_DENIED' }
        } finally { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($shell) }
    }
    $null = $composed.ForegroundCheck.Set()
    if (!$composed.Ready.WaitOne([TimeSpan]::FromSeconds(125))) {
        $state = Get-ScheduledTask -TaskName $task
        $info = Get-ScheduledTaskInfo -TaskName $task
        Write-Output ('COMPOSED_FIXTURE_STARTUP taskState={0} taskResult={1}' -f $state.State,$info.LastTaskResult)
        throw 'E_COMPOSED_FIXTURE_NOT_READY'
    }
    $selection = Read-ComposedWindowWitness 'ready' $fixtureExe
    $composed.Selection = $selection
    $selectionFile = Join-Path $operatorDir 'selection.json'
    $wire = @{session=[uint32]$selection.session;pid=[uint32]$selection.pid;hwnd=[uint64]$selection.hwnd;created=[int64]$selection.created;channel=$id} | ConvertTo-Json -Compress
    [IO.File]::WriteAllText($selectionFile,$wire,[Text.UTF8Encoding]::new($false))
    Set-ExactRoot $selectionFile @($account.SID)
    Set-ExactRoot $operatorDir @($account.SID) -Final
    # The production launcher admits exactly SYSTEM, Administrators, worker.
    # Host/operator traverse via the OS privilege and own their separate roots.
    Set-ExactRoot $stage @($identity.User) -Final
}
function Invoke-ComposedOperator {
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $composed.Client
    $info.WorkingDirectory = Split-Path -Parent $composed.Client
    $info.UseShellExecute = $false
    $info.UserName = $composed.Account.Name
    $info.Domain = $env:COMPUTERNAME
    $info.Password = $composed.Password
    $info.Arguments = '--composed-operator-client'
    $info.EnvironmentVariables.Clear()
    $info.EnvironmentVariables['SystemRoot'] = $env:SystemRoot
    $info.EnvironmentVariables['WINDIR'] = $env:SystemRoot
    $info.EnvironmentVariables['ProgramFiles'] = $env:ProgramFiles
    Write-Output 'COMPOSED_AWAITING_REAL_WORKER_CONSENT'
    $child = [Diagnostics.Process]::Start($info)
    if (!$child) { throw 'E_COMPOSED_OPERATOR_START' }
    try {
        if (!$child.WaitForExit(85000)) {
            $child.Kill()
            if (!$child.WaitForExit(5000)) { throw 'E_COMPOSED_OPERATOR_REMAINS' }
            throw 'E_COMPOSED_OPERATOR_TIMEOUT'
        }
        if ($child.ExitCode -ne 0) {
            $state = Get-CimInstance Win32_Service -Filter "Name='$launcher'"
            Write-Output ('COMPOSED_OPERATOR_REJECTED clientExit={0} serviceState={1} specificExit={2}' -f $child.ExitCode,$state.State,$state.ServiceSpecificExitCode)
            throw 'E_COMPOSED_OPERATOR_NOT_READY'
        }
    } finally { $child.Dispose() }
    Write-Output 'COMPOSED_OPERATOR_AUTHENTICATED_READY'
}
function Remove-ComposedFixture {
    $errors = [Collections.Generic.List[string]]::new()
    if ($composed.Stop) { $null = $composed.Stop.Set() }
    if ($composed.Task) {
        try {
            Stop-ScheduledTask -TaskName $composed.Task -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName $composed.Task -Confirm:$false -ErrorAction Stop
            if (Get-ScheduledTask -TaskName $composed.Task -ErrorAction SilentlyContinue) { throw 'E_COMPOSED_TASK_REMAINS' }
        } catch { $errors.Add('task') }
    }
    if ($composed.Process) {
        try { if (!$composed.Process.WaitForExit(10000)) { throw 'E_COMPOSED_PROCESS_REMAINS' } }
        catch { $errors.Add('process') }
        finally { $composed.Process.Dispose() }
    }
    foreach ($event in $composed.Events) { $event.Dispose() }
    if ($composed.Account) {
        $sid = $composed.Account.SID
        try {
            foreach ($profile in @(Get-CimInstance Win32_UserProfile | Where-Object SID -ceq $sid.Value)) {
                if ($profile.Loaded) { throw 'E_COMPOSED_PROFILE_LOADED' }
                Remove-CimInstance -InputObject $profile -ErrorAction Stop
                if (Test-Path -LiteralPath $profile.LocalPath) { throw 'E_COMPOSED_PROFILE_REMAINS' }
            }
            if (Test-Path -LiteralPath ('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\' + $sid.Value)) { throw 'E_COMPOSED_PROFILE_KEY_REMAINS' }
        } catch { $errors.Add('profile') }
        try {
            Remove-LocalUser -SID $sid -ErrorAction Stop
            if (@(Get-LocalUser | Where-Object SID -eq $sid).Count) { throw 'E_COMPOSED_ACCOUNT_REMAINS' }
        } catch { $errors.Add('account') }
        finally { $composed.Password.Dispose() }
    }
    if ($errors.Count) { throw ('E_COMPOSED_CLEANUP_' + ($errors -join '_')) }
}
