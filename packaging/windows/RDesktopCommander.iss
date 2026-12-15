#define InputDir GetEnv("JDC_INSTALLER_SOURCE")
#define CandidateVersion GetEnv("JDC_INSTALLER_VERSION")
#define OutputPath GetEnv("JDC_INSTALLER_OUTPUT")
#define TunnelClientSource GetEnv("JDC_TUNNEL_CLIENT_SOURCE")
#define OperatorUiDir GetEnv("JDC_OPERATOR_UI_SOURCE")
#if InputDir == ""
  #error JDC_INSTALLER_SOURCE must identify an independently verified candidate
#endif
#if CandidateVersion == ""
  #error JDC_INSTALLER_VERSION is required
#endif
#if OutputPath == ""
  #error JDC_INSTALLER_OUTPUT is required
#endif
#if TunnelClientSource == ""
  #error JDC_TUNNEL_CLIENT_SOURCE requires verified official files
#endif
#if OperatorUiDir == ""
  #error JDC_OPERATOR_UI_SOURCE requires a validated native UI overlay
#endif
#ifdef JDC_PROTECTED_INSTALL
#define InteractionPayloadDir GetEnv("JDC_INTERACTION_PAYLOAD_SOURCE")
#if InteractionPayloadDir == ""
  #error JDC_INTERACTION_PAYLOAD_SOURCE requires the verified native interaction overlay
#endif
#endif
[Setup]
#ifdef JDC_PROTECTED_INSTALL
AppId={{B3A49286-DB7B-4BD1-B84D-9DC922260810}
AppName=RDesktopCommander Managed Candidate
#else
AppId={{C812A487-AF99-4640-9F77-31DD4A9A7F12}
AppName=RDesktopCommander
#endif
AppVersion={#CandidateVersion}
AppPublisher=RDesktopCommander
AppPublisherURL=https://github.com/roymejia2217/RDesktopCommander
#ifdef JDC_PROTECTED_INSTALL
; Experimental clean-room custody candidate; never migrates the per-user app.
DefaultDirName={autopf}\RDesktopCommander Managed Candidate
DefaultGroupName=RDesktopCommander Managed Candidate
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible
DisableDirPage=yes
UsePreviousAppDir=no
#else
DefaultDirName={localappdata}\Programs\RDesktopCommander
DefaultGroupName=RDesktopCommander
PrivilegesRequired=lowest
#endif
ArchitecturesAllowed=x64compatible
OutputDir={#OutputPath}
#ifdef JDC_PROTECTED_INSTALL
OutputBaseFilename=UNPUBLISHED-jdc-managed-custody-win32-x64
#else
OutputBaseFilename=UNPUBLISHED-jdc-installer-win32-x64
#endif
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupIconFile={#SourcePath}..\..\branding\exports\windows\rdc-app-icon.ico
UninstallDisplayIcon={app}\rdc-app-icon.ico
CloseApplications=no
#ifdef JDC_PROTECTED_INSTALL
UninstallDisplayName=RDesktopCommander Managed Candidate
#else
UninstallDisplayName=RDesktopCommander
#endif
LicenseFile={#InputDir}\LICENSE

[Files]
Source: "{#InputDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#SourcePath}jdc.cmd"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourcePath}..\..\branding\exports\windows\rdc-app-icon.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#TunnelClientSource}\*"; DestDir: "{app}\tools\tunnel-client"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#OperatorUiDir}\jdc-tunnel-operator-ui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#OperatorUiDir}\operator-ui-manifest.json"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#OperatorUiDir}\licenses\*"; DestDir: "{app}\licenses"; Flags: ignoreversion recursesubdirs createallsubdirs

#ifdef JDC_PROTECTED_INSTALL
Source: "{#InteractionPayloadDir}\RDesktopCommander.InteractionLauncher.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#InteractionPayloadDir}\interaction-payload-manifest.json"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#InteractionPayloadDir}\interaction-host\RDesktopCommander.InteractionHost.exe"; DestDir: "{app}\interaction-host"; Flags: ignoreversion
Source: "{#InteractionPayloadDir}\interaction-host\dist\interaction-host.bundle.mjs"; DestDir: "{app}\interaction-host\dist"; Flags: ignoreversion
Source: "{#InputDir}\runtime\node.exe"; DestDir: "{app}\interaction-host\runtime"; Flags: ignoreversion
Source: "{#InteractionPayloadDir}\interaction-operator\RDesktopCommander.InteractionOperator.exe"; DestDir: "{app}\interaction-operator"; Flags: ignoreversion
Source: "{#InteractionPayloadDir}\interaction-operator\RDesktopCommander.IssuedInteractionOperator.exe"; DestDir: "{app}\interaction-operator"; Flags: ignoreversion
Source: "{#InteractionPayloadDir}\interaction-worker\RDesktopCommander.InteractionWorker.exe"; DestDir: "{app}\interaction-worker"; Flags: ignoreversion
Source: "{#InteractionPayloadDir}\interaction-commission\RDesktopCommander.InteractionCommission.exe"; DestDir: "{app}\interaction-commission"; Flags: ignoreversion
#endif

#ifdef JDC_PROTECTED_INSTALL
[Tasks]
Name: "computeruse"; Description: "Preparar Computer Use en este equipo (necesita una sesión local y consentimiento explícito para cada sesión de control)"; Flags: unchecked
#endif

[Icons]
#ifdef JDC_PROTECTED_INSTALL
Name: "{commonprograms}\RDesktopCommander Managed Candidate - Tunnel Operator"; Filename: "{app}\jdc-tunnel-operator-ui.exe"; WorkingDir: "{app}"; IconFilename: "{app}\rdc-app-icon.ico"
#else
Name: "{userprograms}\RDesktopCommander (MCP console)"; Filename: "{app}\jdc.cmd"; WorkingDir: "{app}"; IconFilename: "{app}\rdc-app-icon.ico"
Name: "{userprograms}\RDesktopCommander - Tunnel Operator"; Filename: "{app}\jdc-tunnel-operator-ui.exe"; WorkingDir: "{app}"; IconFilename: "{app}\rdc-app-icon.ico"
#endif

#ifdef JDC_PROTECTED_INSTALL
[Code]
var
  ComputerUsePostInstallFailed: Boolean;
  ComputerUseExplicitlySelected: Boolean;

{ A scripted /TASKS, /MERGETASKS or /LOADINF choice is not a human
  checkbox interaction. Observe explicit changes only on the visible tasks
  page; the native OS consent is separately required for every session. }
procedure ComputerUseTaskChanged(Sender: TObject);
begin
  if not WizardSilent and (WizardForm.CurPageID = wpSelectTasks) then
    ComputerUseExplicitlySelected := WizardIsTaskSelected('computeruse');
end;

procedure InitializeWizard;
begin
  WizardForm.TasksList.OnClickCheck := @ComputerUseTaskChanged;
end;

{ Inno cannot abort an already running ssPostInstall transition. Report any
  failed opt-in enrollment as a nonzero installer process exit instead of a
  misleading success; preserve owner receipts for exact recovery. }
function GetCustomSetupExitCode: Integer;
begin
  if ComputerUsePostInstallFailed then
    Result := 42
  else
    Result := 0;
end;

function GetFileAttributesW(lpFileName: String): LongWord;
  external 'GetFileAttributesW@kernel32.dll stdcall';

function OpenSCManagerW(lpMachineName, lpDatabaseName: String; dwDesiredAccess: LongWord): THandle;
  external 'OpenSCManagerW@advapi32.dll stdcall';
function OpenServiceW(hSCManager: THandle; lpServiceName: String; dwDesiredAccess: LongWord): THandle;
  external 'OpenServiceW@advapi32.dll stdcall';
function CloseServiceHandle(hSCObject: THandle): Boolean;
  external 'CloseServiceHandle@advapi32.dll stdcall';

function CreateMutexW(lpMutexAttributes: LongWord; bInitialOwner: LongWord; lpName: String): THandle;
  external 'CreateMutexW@kernel32.dll stdcall';
function ReleaseMutex(hMutex: THandle): LongWord;
  external 'ReleaseMutex@kernel32.dll stdcall';
function CloseHandle(hObject: THandle): LongWord;
  external 'CloseHandle@kernel32.dll stdcall';

var
  InteractionLock: THandle;

function AcquireInteractionLock: Boolean;
var
  ErrorCode: Integer;
begin
  if InteractionLock <> 0 then begin
    Result := True;
    exit;
  end;
  InteractionLock := CreateMutexW(0, 1, 'Global\RDC-InteractionCommission-v1');
  ErrorCode := DLLGetLastError;
  Result := (InteractionLock <> 0) and (ErrorCode <> 183);
  if not Result then begin
    if InteractionLock <> 0 then CloseHandle(InteractionLock);
    InteractionLock := 0;
  end;
end;

procedure ReleaseInteractionLock;
begin
  if InteractionLock <> 0 then begin
    ReleaseMutex(InteractionLock);
    CloseHandle(InteractionLock);
    InteractionLock := 0;
  end;
end;

procedure DeinitializeUninstall;
begin
  ReleaseInteractionLock;
end;

procedure DeinitializeSetup;
begin
  ReleaseInteractionLock;
end;

function ServiceAbsent(Manager: THandle; Name: String): Boolean;
var
  Service: THandle;
  ErrorCode: Integer;
begin
  { Query status only. Access denied and marked-for-deletion are not absence. }
  Service := OpenServiceW(Manager, Name, 4);
  ErrorCode := DLLGetLastError;
  Result := (Service = 0) and (ErrorCode = 1060);
  if Service <> 0 then CloseServiceHandle(Service);
end;

function InteractionServicesAbsent: Boolean;
var
  Manager: THandle;
begin
  Result := False;
  Manager := OpenSCManagerW('', 'ServicesActive', 1);
  if Manager = 0 then exit;
  try
    Result := ServiceAbsent(Manager, 'RDesktopCommanderInteractionLauncher') and
              ServiceAbsent(Manager, 'RDesktopCommanderInteractionHost');
  finally
    CloseServiceHandle(Manager);
  end;
end;

function ServicePresent(Manager: THandle; Name: String): Boolean;
var
  Service: THandle;
begin
  { A single surviving member or an access-denied lookup is NOT a
    registered pair. The native owner independently verifies service
    identity, ACL, startup type and exact ownership receipt. }
  Service := OpenServiceW(Manager, Name, 4);
  Result := Service <> 0;
  if Service <> 0 then CloseServiceHandle(Service);
end;

function InteractionServicesPresent: Boolean;
var
  Manager: THandle;
begin
  Result := False;
  Manager := OpenSCManagerW('', 'ServicesActive', 1);
  if Manager = 0 then exit;
  try
    Result := ServicePresent(Manager, 'RDesktopCommanderInteractionLauncher') and
              ServicePresent(Manager, 'RDesktopCommanderInteractionHost');
  finally
    CloseServiceHandle(Manager);
  end;
end;

function CommissioningObjectAbsent(Path: String): Boolean;
var
  Attributes: LongWord;
  ErrorCode: Integer;
begin
  Attributes := GetFileAttributesW(Path);
  ErrorCode := DLLGetLastError;
  { Win32 reports ERROR_PATH_NOT_FOUND (3) when a parent directory was
    never created; ERROR_FILE_NOT_FOUND (2) means only the leaf is absent.
    Neither means a protected resource exists. All other failures deny. }
  Result := (Attributes = $FFFFFFFF) and
            ((ErrorCode = 2) or (ErrorCode = 3));
end;

function RunNativeInteractionRetirement: Boolean;
var
  ResultCode: Integer;
begin
  Result := False;
  { Only the fixed protected product may invoke this installed native owner.
    Its own elevated token and OS-pinned receipts prove retirement authority. }
  if CompareText(ExpandConstant('{app}'),
    ExpandConstant('{autopf}\RDesktopCommander Managed Candidate')) <> 0 then exit;
  if not Exec(ExpandConstant('{app}\interaction-commission\RDesktopCommander.InteractionCommission.exe'),
    '--installer-retire', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then exit;
  Result := (ResultCode = 0);
end;

function RunNativeInteractionProvisioning: Boolean;
var
  ResultCode: Integer;
begin
  Result := False;
  if CompareText(ExpandConstant('{app}'),
    ExpandConstant('{autopf}\RDesktopCommander Managed Candidate')) <> 0 then exit;
  if not Exec(ExpandConstant('{app}\interaction-commission\RDesktopCommander.InteractionCommission.exe'),
    '--installer-provision', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then begin
    Log('E_PROTECTED_INTERACTION_NATIVE_EXECUTION_FAILED');
    exit;
  end;
  { Only a fixed numeric exit status crosses the installer/native boundary.
    Status 4 means non-admin; 21..31 identify protected activation stages;
    32..37 narrow only the native local TLS issuance stages.
    No account names, Windows paths or private TLS material are exposed. }
  if ResultCode <> 0 then
    Log('E_PROTECTED_INTERACTION_NATIVE_PROVISION_EXIT_' + IntToStr(ResultCode));
  Result := (ResultCode = 0);
end;

{ A clean protected installation must not need to start a privileged
  native retirement coordinator. Complete absence is proven with the same
  fail-closed filesystem and SCM observations used after real retirement.
  Unknown/error states never count as absence. }
function ProtectedInteractionResourcesAbsent: Boolean;
begin
  Result := CommissioningObjectAbsent(ExpandConstant('{app}\interaction-services.receipt')) and
            { The native ownership ledger and client TLS secrets live under
              the OS machine-private namespace, never Program Files. }
            CommissioningObjectAbsent(ExpandConstant('{commonappdata}\RDesktopCommander\ComputerUse')) and
            CommissioningObjectAbsent(ExpandConstant('{app}\interaction-policy.json')) and
            CommissioningObjectAbsent(ExpandConstant('{app}\interaction-policy.pending')) and
            CommissioningObjectAbsent(ExpandConstant('{app}\interaction-host\pki')) and
            CommissioningObjectAbsent(ExpandConstant('{app}\interaction-host\pki.pending')) and
            CommissioningObjectAbsent(ExpandConstant('{app}\interaction-commission\enrollment-inbox')) and
            InteractionServicesAbsent;
end;

function InitializeUninstall: Boolean;
begin
  Result := False;
  { Native retirement is necessary only when an owned resource remains or
    an absence probe fails. An unrecognized object never authorizes deletion.
    Never hold the Inno mutex while executing the native coordinator, since
    each owner acquires and releases the same kernel mutex independently. }
  if not ProtectedInteractionResourcesAbsent then begin
    if not RunNativeInteractionRetirement then begin
      Log('E_PROTECTED_INTERACTION_NATIVE_RETIREMENT_FAILED');
      SuppressibleMsgBox('The owned Computer Use resources could not be verified and retired. The installation is preserved.', mbError, MB_OK, IDOK);
      exit;
    end;
  end;
  if not AcquireInteractionLock then begin
    Log('E_PROTECTED_INTERACTION_COMMISSIONING_BUSY');
    exit;
  end;
  { Recheck the entire native/private state under the installer mutex.
    A concurrent provisioning attempt cannot make a clean-check authoritative
    once resources have been created: refuse the uninstall if anything remains. }
  Result := ProtectedInteractionResourcesAbsent;
  if not Result then begin
    ReleaseInteractionLock;
    Log('E_PROTECTED_INTERACTION_DECOMMISSION_REQUIRED');
    SuppressibleMsgBox('Retire interaction services and enrollment material before uninstall. Preserve any ownership receipt.', mbError, MB_OK, IDOK);
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ParentAttributes, TargetAttributes: LongWord;
  TargetError: Integer;
begin
  Result := 'E_PROTECTED_INSTALL_TARGET_UNVERIFIED';
  if not IsAdminInstallMode then exit;
  if CompareText(ExpandConstant('{app}'),
    ExpandConstant('{autopf}\RDesktopCommander Managed Candidate')) <> 0 then exit;
  ParentAttributes := GetFileAttributesW(ExpandConstant('{autopf}'));
  if (ParentAttributes = $FFFFFFFF) or
     ((ParentAttributes and $10) = 0) or
     ((ParentAttributes and $400) <> 0) then exit;
  TargetAttributes := GetFileAttributesW(ExpandConstant('{app}'));
  TargetError := DLLGetLastError;
  if TargetAttributes <> $FFFFFFFF then begin
    Result := 'E_PROTECTED_INSTALL_TARGET_EXISTS';
    exit;
  end;
  { Only ERROR_FILE_NOT_FOUND permits clean creation. No upgrade or adoption. }
  if TargetError <> 2 then exit;
  if not AcquireInteractionLock then begin
    Result := 'E_PROTECTED_INTERACTION_COMMISSIONING_BUSY';
    exit;
  end;
  { Revalidate after acquiring the lock; another setup may have finished. }
  TargetAttributes := GetFileAttributesW(ExpandConstant('{app}'));
  TargetError := DLLGetLastError;
  if (TargetAttributes <> $FFFFFFFF) or (TargetError <> 2) then begin
    ReleaseInteractionLock;
    Result := 'E_PROTECTED_INSTALL_TARGET_EXISTS';
    exit;
  end;
  if not InteractionServicesAbsent then begin
    ReleaseInteractionLock;
    Result := 'E_PROTECTED_INTERACTION_SERVICE_COLLISION';
    exit;
  end;
  Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep <> ssPostInstall then exit;
  { Computer Use is strictly opt-in. Never interpret a silent setup,
    CLI-supplied /TASKS, or an automated build as interactive user consent. }
  if WizardSilent or not ComputerUseExplicitlySelected or not WizardIsTaskSelected('computeruse') then exit;
  if not IsAdminInstallMode then begin
    Log('E_PROTECTED_INTERACTION_ADMIN_REQUIRED');
    ComputerUsePostInstallFailed := True;
    exit;
  end;
  { PrepareToInstall owns the native mutex to protect the file install;
    release it before calling the native registrar, which acquires its own
    mutex for each verified SAM/LSA/TLS/SCM transaction. }
  ReleaseInteractionLock;
  if not RunNativeInteractionProvisioning then begin
    Log('E_PROTECTED_INTERACTION_PROVISIONING_FAILED');
    ComputerUsePostInstallFailed := True;
    { On a fresh install, automatically attempt exact-owned retirement.
      A foreign or unverifiable object is preserved for safe recovery. }
    if not RunNativeInteractionRetirement then
      Log('E_PROTECTED_INTERACTION_ROLLBACK_OWNERSHIP_UNVERIFIED')
    else
      Log('COMPUTER_USE_FAILED_PROVISIONING_ROLLED_BACK');
    SuppressibleMsgBox('Computer Use could not be prepared. Owned changes were rolled back where verifiable; an unverified remainder is preserved for safe uninstall. No remote session was authorized.', mbError, MB_OK, IDOK);
    exit;
  end;
  if not AcquireInteractionLock then begin
    Log('E_PROTECTED_INTERACTION_COMMISSIONING_BUSY');
    ComputerUsePostInstallFailed := True;
    SuppressibleMsgBox('Computer Use registration could not be verified because commissioning is busy. The installation is preserved for safe recovery.', mbError, MB_OK, IDOK);
    exit;
  end;
  if CommissioningObjectAbsent(ExpandConstant('{commonappdata}\RDesktopCommander\ComputerUse'))
     or not InteractionServicesPresent then begin
    ReleaseInteractionLock;
    Log('E_PROTECTED_INTERACTION_POSTINSTALL_UNVERIFIED');
    ComputerUsePostInstallFailed := True;
    if not RunNativeInteractionRetirement then
      Log('E_PROTECTED_INTERACTION_ROLLBACK_OWNERSHIP_UNVERIFIED')
    else
      Log('COMPUTER_USE_PARTIAL_REGISTRATION_ROLLED_BACK');
    SuppressibleMsgBox('Computer Use registration is incomplete; exact-owned resources were retired where verifiable. The installation remains available for safe recovery.', mbError, MB_OK, IDOK);
    exit;
  end;
  Log('COMPUTER_USE_NATIVE_SERVICES_REGISTERED_NOT_STARTED');
end;
#endif
