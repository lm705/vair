; Vair installer (Inno Setup 7+). Built by `wails3 task windows:package`, which
; passes the version and the paths in; see build/windows/Taskfile.yml.
;
; What this installs, and why it looks the way it does:
;
;   {app}\Vair.exe             the program, built WITHOUT the portable build tag,
;                              so it carries no engines inside it; {app} is
;                              wherever the user chooses
;   ServiceDir\vair-helper.exe  the Vair helper service (VairHelper): the small
;                              part that runs as SYSTEM and does what needs
;                              administrator rights — the tunnel, the kill
;                              switch's filters, the firewall rules — so the
;                              program itself never does
;   ServiceDir\bin\            sing-box, xray, winws2, the geo data and the
;                              rule-set baselines, as ordinary files
;   ServiceDir\unins000.*       the uninstaller
;
; ServiceDir is Program Files\Vair, always — {app} too unless the user picks
; another folder. The service runs the engines in its bin\ as SYSTEM and lets
; them out of its blocks, so the folder they live in must be one no ordinary
; account can write — the same rule the Linux packages have followed from the
; start. A folder the user picks may not be: C:\Vair, or one under Downloads,
; lets every program the user runs replace an engine and get SYSTEM's rights.
; So only the program goes there; the service, the engines and the uninstaller
; (which runs as administrator) stay in Program Files, and the service refuses
; to run from a folder others can change (vair-helper -install-service). Hence
; the administrator prompt at install and at every update; the program itself
; then runs with the user's ordinary rights. The app finds the engines through
; the service (internal/engines/engines_windows.go). See WINDOWS-SERVICE.md.
;
; Nothing here writes the firewall, the kill switch or the vair:// association.
; Those are runtime state the program owns and turns on and off from its own
; settings (through the service); an installer that pre-creates them leaves
; rubbish behind that nobody knows how to remove. The service itself is
; installed by its own program (vair-helper -install-service), which also
; repairs it later from the program's settings, so there is one way to set it
; up rather than one here and another there. Autostart is offered, because being asked once at install
; time is exactly where that question belongs — but the installer does not write
; the Run key itself either: it asks the program to, so the program's own switch
; keeps telling the truth. And at UNINSTALL time the program is asked to undo all
; of it, and to close itself first — see CurUninstallStepChanged.

; The [Code] section uses Inno Setup 7's support functions; Inno Setup 6 would
; stop on the first of them with "Invalid number of parameters".
#if Ver < EncodeVer(7, 0, 0)
  #error Inno Setup 7 or newer is required to compile this script
#endif

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef SourceExe
  #define SourceExe "..\..\..\bin\packaged\Vair.exe"
#endif
#ifndef HelperExe
  #define HelperExe "..\..\..\bin\packaged\vair-helper.exe"
#endif
#ifndef EngineDir
  #define EngineDir "..\..\..\bin"
#endif
#ifndef OutputDir
  #define OutputDir "..\..\..\bin"
#endif

; Where the service, the engines and the uninstaller go, whatever {app} is.
#define ServiceDir "{commonpf64}\Vair"
; The program this setup carries, by its hash: the uninstaller runs the
; installed copy as administrator only while it is still this file (see
; RunAppCleanup) — in a folder the user picked, anything may have replaced it.
#define AppSHA256 GetSHA256OfFile(AddBackslash(SourcePath) + SourceExe)

#define AppName "Vair"
#define AppPublisher "lm705"
#define AppURL "https://github.com/lm705/vair"

[Setup]
; Never change AppId: it is what makes the next release an upgrade of this one
; rather than a second copy in Programs and Features.
AppId={{8F3C7A21-6B4E-4D2F-9E15-0C7A5B93D4E8}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL={#AppURL}
AppSupportURL={#AppURL}
VersionInfoVersion={#AppVersion}

; For all users only (see the top of this file): the helper service needs a
; folder ordinary accounts cannot write. Releases up to 2.7.0 installed per user
; by default; such a copy is removed once this one is in place (CurStepChanged),
; and its data stays. Updates come from this setup program too: the app knows a
; copy it cannot replace itself (core.installKind) and offers the installer.
PrivilegesRequired=admin
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
; The uninstaller runs as administrator: not from a folder the user picked.
UninstallFilesDir={#ServiceDir}
DisableProgramGroupPage=yes
AllowNoIcons=yes

OutputDir={#OutputDir}
OutputBaseFilename=Vair_{#AppVersion}_setup
SetupIconFile=..\icon.ico
UninstallDisplayIcon={app}\Vair.exe
UninstallDisplayName={#AppName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

; The Restart Manager finds a Vair running from THIS folder (or from the folder
; the program is moving away from) and closes it, which is what makes an upgrade
; over a running copy work. A portable copy running from somewhere else is left
; alone — it is a different installation — unless it runs the engines being
; replaced. The service is stopped before that, by PrepareToInstall, rather than
; left to the Restart Manager: stopping it is how its tunnel comes down cleanly.
; "force": the engines have no window, so the Restart Manager cannot ask them to
; close and, without force, reports a failure even though they end with the
; program that started them — a silent setup then gives up. With force, what
; does not close when asked is ended.
CloseApplications=force
RestartApplications=no
; Held while this setup runs. Vair 3.0.0 and later look for it and do not start
; the helper service while it exists; older ones cannot, which is why the
; service is also disabled for the duration (StopService).
SetupMutex=VairSetupRunning,Global\VairSetupRunning

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"

[CustomMessages]
en.CreateDesktopIcon=Create a desktop shortcut
ru.CreateDesktopIcon=Создать ярлык на рабочем столе
en.Autostart=Start Vair when Windows starts (minimised to the tray)
ru.Autostart=Запускать Vair при входе в Windows (свёрнутым в трей)
en.LaunchApp=Run Vair
ru.LaunchApp=Запустить Vair
en.ServiceDirNote=The Vair service and the engines it runs (sing-box, xray, winws2) are always installed in %1: they run with system rights, and only administrators can change files there. Only the program goes to the folder chosen above.
ru.ServiceDirNote=Служба Vair и запускаемые ею движки (sing-box, xray, winws2) всегда устанавливаются в %1: они работают с правами системы, а менять файлы там могут только администраторы. В выбранную выше папку устанавливается только сама программа.
en.ReadyServiceDir=Service and engines:
ru.ReadyServiceDir=Служба и движки:
en.InstallingService=Installing the Vair helper service...
ru.InstallingService=Устанавливается служба-помощник Vair...
en.ServiceFailed=The Vair helper service could not be installed (%1). Vair works without it in proxy mode; for TUN mode and the kill switch, open Settings → System in Vair and press Repair, or run this setup again.
ru.ServiceFailed=Не удалось установить службу-помощник Vair (%1). Без неё Vair работает в режиме прокси; для режима TUN и kill switch откройте в Vair «Настройки → Система» и нажмите «Восстановить» или запустите установку ещё раз.
en.OldCopyFailed=The previous Vair, installed for this user only in %1, could not be removed (%2). Uninstall it from Settings → Apps, then run this setup again.
ru.OldCopyFailed=Не удалось удалить прежний Vair, установленный только для этого пользователя в %1 (%2). Удалите его через «Параметры → Приложения» и запустите установку снова.
en.StopServiceFailed=The Vair helper service did not stop (%1), so its files cannot be replaced. Restart Windows and run this setup again.
ru.StopServiceFailed=Служба-помощник Vair не остановилась (%1), поэтому её файлы нельзя заменить. Перезагрузите Windows и запустите установку снова.
en.InstallingWebView2=Installing the Microsoft WebView2 runtime, which Vair needs to draw its window...
ru.InstallingWebView2=Устанавливается Microsoft WebView2 — без него Vair не может отрисовать окно...
en.WebView2Failed=The WebView2 runtime could not be installed. Vair will not start without it; install "Microsoft Edge WebView2 Runtime" and try again.
ru.WebView2Failed=Не удалось установить WebView2. Без него Vair не запустится: установите «Microsoft Edge WebView2 Runtime» и попробуйте снова.
en.KeepData=Keep your configurations and settings?%n%nChoose No to delete %1 as well.
ru.KeepData=Сохранить конфигурации и настройки?%n%nОтвет «Нет» удалит также папку %1.
en.CleanupFailed=Vair was not removed: it could not undo everything it changed on this computer, and without the program nothing would be left to undo it.%n%nDetails: %1%n%nQuit Vair from the tray and turn the kill switch off, then uninstall again and allow the administrator prompt.
ru.CleanupFailed=Vair не удалён: программа не смогла отменить все свои изменения в системе, а без неё отменить их было бы нечем.%n%nПодробности: %1%n%nЗакройте Vair через трей и выключите kill switch, затем запустите удаление снова и разрешите запрос прав администратора.
en.ServiceRemoveFailed=Vair was not removed: the Vair helper service could not take down everything it holds (code %1) — the kill switch's filters among them — and without its program nothing would be left to take them down.%n%nRestart Windows and uninstall again.
ru.ServiceRemoveFailed=Vair не удалён: служба-помощник Vair не смогла снять всё, что держит (код %1), в том числе фильтры kill switch, а без её программы снять их было бы нечем.%n%nПерезагрузите Windows и запустите удаление снова.

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; Flags: unchecked
Name: "autostart"; Description: "{cm:Autostart}"; Flags: unchecked

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; DestName: "Vair.exe"; Flags: ignoreversion
Source: "{#HelperExe}"; DestDir: "{#ServiceDir}"; DestName: "vair-helper.exe"; Flags: ignoreversion
; The engines, and everything the engines read. The .dat/.srs/gfw.txt copies here
; are baselines: the program seeds them into %LOCALAPPDATA%\vair\rulesets on
; first run and refreshes THAT copy, because this directory is read-only for the
; user in an all-users install. All of them go to ServiceDir, not {app}: see the
; top of this file.
Source: "{#EngineDir}\sing-box.exe"; DestDir: "{#ServiceDir}\bin"; Flags: ignoreversion
Source: "{#EngineDir}\xray.exe"; DestDir: "{#ServiceDir}\bin"; Flags: ignoreversion
; The DPI engine (winws2) and its runtime — cygwin1.dll and WinDivert (the DLL
; and its driver). The service runs winws2.exe from here, as it runs sing-box.
Source: "{#EngineDir}\winws2.exe"; DestDir: "{#ServiceDir}\bin"; Flags: ignoreversion
Source: "{#EngineDir}\cygwin1.dll"; DestDir: "{#ServiceDir}\bin"; Flags: ignoreversion
;
; WinDivert is a kernel driver, and it stays loaded after winws2 exits — until
; its driver service is stopped or the machine restarts. Replacing the loaded
; .sys fails ("in use"), and with the default flags that failure rolled the whole
; upgrade back: anyone who had used the DPI bypass since the last restart could
; not update. So the driver is let go first (ReleaseWinDivert, after the helper
; service stops), a file of the same version is left alone rather than copied
; over itself, and one that still cannot be replaced is replaced at the next
; restart instead of aborting the setup.
Source: "{#EngineDir}\WinDivert.dll"; DestDir: "{#ServiceDir}\bin"; Flags: restartreplace uninsrestartdelete
Source: "{#EngineDir}\WinDivert64.sys"; DestDir: "{#ServiceDir}\bin"; Flags: restartreplace uninsrestartdelete
Source: "{#EngineDir}\*.dat"; DestDir: "{#ServiceDir}\bin"; Flags: ignoreversion
Source: "{#EngineDir}\*.srs"; DestDir: "{#ServiceDir}\bin"; Flags: ignoreversion
Source: "{#EngineDir}\gfw.txt"; DestDir: "{#ServiceDir}\bin"; Flags: ignoreversion
; The WebView2 bootstrapper: 1.7 MB that downloads the runtime when the machine
; has none. Deleted after use — it is a tool, not part of the installation.
Source: "MicrosoftEdgeWebview2Setup.exe"; DestDir: "{tmp}"; Flags: deleteafterinstall

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\Vair.exe"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\Vair.exe"; Tasks: desktopicon

[Run]
; Autostart is switched on by the PROGRAM, not by the installer writing the Run
; key itself. The program keeps its own setting for it, and the switch in
; Settings has to agree with what Windows will actually do — an installer that
; wrote only the registry would leave that switch saying "off" about a program
; that starts by itself.
;
; Both as the user who started the setup, not as the administrator it runs as:
; the Run key is that user's, and Vair must never run elevated — with the
; service it has no need to, and an elevated copy would be the one thing the
; split exists to avoid. A copy that had autostart before the move from a
; per-user install gets it back the same way, from CurStepChanged.
Filename: "{app}\Vair.exe"; Parameters: "--enable-autostart"; Flags: runhidden waituntilterminated runasoriginaluser; Tasks: autostart
Filename: "{app}\Vair.exe"; Description: "{cm:LaunchApp}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[Code]
{ WebView2 is what draws every pixel of Vair's interface. Windows 11 has it,
  Windows 10 usually has it via Edge, and a fresh or stripped-down Windows 10 has
  nothing — the app then starts and shows no window at all, which is the worst
  possible first impression. Detecting it is a registry read; fixing it is the
  1.7 MB bootstrapper the setup carries. }
function WebView2Installed(): Boolean;
var
  Version: String;
begin
  Result := False;
  { Per-machine, 64-bit and 32-bit views, then per-user. A "pv" of 0.0.0.0 means
    the key survived an uninstall and the runtime is gone. }
  if RegQueryStringValue(HKLM, 'SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Version) then
    Result := (Version <> '') and (Version <> '0.0.0.0');
  if not Result then
    if RegQueryStringValue(HKLM, 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Version) then
      Result := (Version <> '') and (Version <> '0.0.0.0');
  if not Result then
    if RegQueryStringValue(HKCU, 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Version) then
      Result := (Version <> '') and (Version <> '0.0.0.0');
end;

procedure InstallWebView2();
var
  ResultCode: Integer;
begin
  WizardForm.StatusLabel.Caption := CustomMessage('InstallingWebView2');
  { //silent //install is the bootstrapper's own unattended mode. It needs the
    network; on a machine with none it fails, and saying so beats a window that
    never appears. }
  if not Exec(ExpandConstant('{tmp}\MicrosoftEdgeWebview2Setup.exe'), '/silent /install', '',
              SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
    MsgBox(CustomMessage('WebView2Failed'), mbError, MB_OK);
end;

const
  AppIdKey = '{8F3C7A21-6B4E-4D2F-9E15-0C7A5B93D4E8}_is1';
  MOVEFILE_DELAY_UNTIL_REBOOT = 4;
  GENERIC_READ = $80000000;
  FILE_SHARE_READ = $00000001;
  OPEN_EXISTING = 3;
  UninstallRoot = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\';
  ServiceName = 'VairHelper';
  SC_MANAGER_CONNECT = $0001;
  SERVICE_QUERY_STATUS = $0004;
  SERVICE_STOPPED = 1;

type
  TServiceStatus = record
    dwServiceType: Cardinal;
    dwCurrentState: Cardinal;
    dwControlsAccepted: Cardinal;
    dwWin32ExitCode: Cardinal;
    dwServiceSpecificExitCode: Cardinal;
    dwCheckPoint: Cardinal;
    dwWaitHint: Cardinal;
  end;

function OpenSCManager(lpMachineName, lpDatabaseName: String; dwDesiredAccess: Cardinal): THandle;
  external 'OpenSCManagerW@advapi32.dll stdcall';
function OpenService(hSCManager: THandle; lpServiceName: String; dwDesiredAccess: Cardinal): THandle;
  external 'OpenServiceW@advapi32.dll stdcall';
function QueryServiceStatus(hService: THandle; var ServiceStatus: TServiceStatus): Boolean;
  external 'QueryServiceStatus@advapi32.dll stdcall';
function CloseServiceHandle(hSCObject: THandle): Boolean;
  external 'CloseServiceHandle@advapi32.dll stdcall';
function CreateFile(lpFileName: String; dwDesiredAccess, dwShareMode, lpSecurityAttributes,
  dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile: Cardinal): Integer;
  external 'CreateFileW@kernel32.dll stdcall';
function CloseHandle(hObject: Integer): Boolean;
  external 'CloseHandle@kernel32.dll stdcall';
function MoveFileEx(lpExistingFileName: String; lpNewFileName: Cardinal; dwFlags: Cardinal): Boolean;
  external 'MoveFileExW@kernel32.dll stdcall';

var
  { The uninstaller a release up to 3.0.1 left in the program's folder, read
    off the old uninstall entry before this setup replaces it. }
  OldUninstaller: String;
  { Where the previous install put the program, from the same entry. }
  OldLocation: String;
  HadOldAutostart: Boolean;
  { The service this setup stopped, and whether the new files went in: a
    setup that stops and then fails puts the old service back. }
  StoppedService: Boolean;
  { The service this setup set to "disabled" so nothing could start it while
    its files were being replaced; -install-service sets it back to automatic,
    and a setup that fails does so itself (DeinitializeSetup). }
  DisabledService: Boolean;
  Installed: Boolean;

{ The service's folder, and whether the user put the program elsewhere. }
function ServiceDir(): String;
begin
  Result := ExpandConstant('{#ServiceDir}');
end;

function SameDir(A, B: String): Boolean;
begin
  Result := CompareText(RemoveBackslash(A), RemoveBackslash(B)) = 0;
end;

function AppOutsideServiceDir(): Boolean;
begin
  Result := not SameDir(ExpandConstant('{app}'), ServiceDir());
end;

{ The folder page says where the rest goes: the user picks the program's
  folder, and the service and the engines are not in it. }
procedure InitializeWizard();
var
  Note: TNewStaticText;
begin
  Note := TNewStaticText.Create(WizardForm);
  Note.Parent := WizardForm.SelectDirPage;
  Note.Left := WizardForm.DirEdit.Left;
  Note.Top := WizardForm.DirEdit.Top + WizardForm.DirEdit.Height + ScaleY(16);
  Note.Width := WizardForm.SelectDirPage.Width - Note.Left;
  Note.AutoSize := False;
  Note.WordWrap := True;
  Note.Height := ScaleY(60);
  Note.Caption := FmtMessage(CustomMessage('ServiceDirNote'), [ServiceDir()]);
end;

function UpdateReadyMemo(Space, NewLine, MemoUserInfoInfo, MemoDirInfo, MemoTypeInfo,
  MemoComponentsInfo, MemoGroupInfo, MemoTasksInfo: String): String;
begin
  Result := '';
  if MemoUserInfoInfo <> '' then
    Result := Result + MemoUserInfoInfo + NewLine + NewLine;
  if MemoDirInfo <> '' then
    Result := Result + MemoDirInfo + NewLine + NewLine;
  Result := Result + CustomMessage('ReadyServiceDir') + NewLine + Space + ServiceDir() + NewLine + NewLine;
  if MemoTypeInfo <> '' then
    Result := Result + MemoTypeInfo + NewLine + NewLine;
  if MemoComponentsInfo <> '' then
    Result := Result + MemoComponentsInfo + NewLine + NewLine;
  if MemoGroupInfo <> '' then
    Result := Result + MemoGroupInfo + NewLine + NewLine;
  if MemoTasksInfo <> '' then
    Result := Result + MemoTasksInfo + NewLine + NewLine;
end;

{ One file a release up to 3.0.1 left: deleted, or at the next restart when it
  is in use (WinDivert's driver may be). }
procedure RemoveLeft(Path: String);
begin
  if not FileExists(Path) then
    Exit;
  if DeleteFile(Path) then
    Log('removed ' + Path)
  else if MoveFileEx(Path, 0, MOVEFILE_DELAY_UNTIL_REBOOT) then
    Log(Path + ' is removed at the next restart')
  else
    Log(Path + ' could not be removed');
end;

procedure RemoveLeftMatching(Dir, Pattern: String);
var
  FindRec: TFindRec;
begin
  if FindFirst(AddBackslash(Dir) + Pattern, FindRec) then
  begin
    try
      repeat
        if FindRec.Attributes and FILE_ATTRIBUTE_DIRECTORY = 0 then
          RemoveLeft(AddBackslash(Dir) + FindRec.Name);
      until not FindNext(FindRec);
    finally
      FindClose(FindRec);
    end;
  end;
end;

{ Releases up to 3.0.1 put the service and the engines beside the program. In a
  folder the user picked they are left from before — and a folder anyone can
  change is why they no longer go there — so they are removed: from this
  install's folder, and from the previous one when the user picked another this
  time (with the old program, too). By name only: the folder may hold other
  programs' files. Program Files\Vair keeps its engines — they are this
  install's. }
procedure RemoveLeftInstall(Dir: String; WithApp: Boolean);
var
  Bin: String;
begin
  Dir := RemoveBackslash(Dir);
  if Dir = '' then
    Exit;
  if WithApp then
    RemoveLeft(Dir + '\Vair.exe');
  if SameDir(Dir, ServiceDir()) then
    Exit;
  Bin := Dir + '\bin';
  RemoveLeft(Dir + '\vair-helper.exe');
  RemoveLeft(Bin + '\sing-box.exe');
  RemoveLeft(Bin + '\xray.exe');
  RemoveLeft(Bin + '\winws2.exe');
  RemoveLeft(Bin + '\cygwin1.dll');
  RemoveLeft(Bin + '\WinDivert.dll');
  RemoveLeft(Bin + '\WinDivert64.sys');
  RemoveLeft(Bin + '\gfw.txt');
  RemoveLeftMatching(Bin, 'geoip*.dat');
  RemoveLeftMatching(Bin, 'geosite*.dat');
  RemoveLeftMatching(Bin, 'geoip-*.srs');
  RemoveLeftMatching(Bin, 'geosite-*.srs');
  RemoveDir(Bin);
  if WithApp then
    RemoveDir(Dir);
end;

{ Whether a service is down: stopped, or not there at all. Asked of the
  service manager rather than read off net.exe, whose exit code is the same
  for "was not running" and "would not stop". }
function NamedServiceDown(Name: String): Boolean;
var
  Manager, Service: THandle;
  Status: TServiceStatus;
begin
  Result := False;
  Manager := OpenSCManager('', 'ServicesActive', SC_MANAGER_CONNECT);
  if Manager = 0 then
    Exit;
  Service := OpenService(Manager, Name, SERVICE_QUERY_STATUS);
  if Service = 0 then
    Result := True
  else
  begin
    if QueryServiceStatus(Service, Status) then
      Result := Status.dwCurrentState = SERVICE_STOPPED;
    CloseServiceHandle(Service);
  end;
  CloseServiceHandle(Manager);
end;

function ServiceDown(): Boolean;
begin
  Result := NamedServiceDown(ServiceName);
end;

{ Whether the service is registered at all. }
function ServiceInstalled(): Boolean;
var
  Manager, Service: THandle;
begin
  Result := False;
  Manager := OpenSCManager('', 'ServicesActive', SC_MANAGER_CONNECT);
  if Manager = 0 then
    Exit;
  Service := OpenService(Manager, ServiceName, SERVICE_QUERY_STATUS);
  if Service <> 0 then
  begin
    Result := True;
    CloseServiceHandle(Service);
  end;
  CloseServiceHandle(Manager);
end;

{ The service's start type, through sc.exe: 'disabled' or 'auto'. }
procedure SetServiceStart(Mode: String);
var
  ResultCode: Integer;
begin
  Exec(ExpandConstant('{sys}\sc.exe'), 'config ' + ServiceName + ' start= ' + Mode, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  if ResultCode <> 0 then
    Log('sc.exe config start= ' + Mode + ' returned ' + IntToStr(ResultCode));
end;

{ The service is stopped before its files are replaced — by its own program
  when the installed one has it, which takes the tunnel down and waits for
  the stop; otherwise through the service manager. A persistent block stays
  up through the update: its filters are the filtering engine's, not the
  service's process. }
function StopService(): String;
var
  ResultCode, I: Integer;
  Helper: String;
begin
  Result := '';
  { Disabled first, stopped second. A running Vair starts a stopped service
    again the moment it finds it gone — an interactive user may — and an
    upgrade over an open window then found vair-helper.exe in use a second
    after stopping it, and rolled back. A disabled service cannot be started
    by anyone until -install-service sets it back to automatic. }
  if ServiceInstalled() then
  begin
    SetServiceStart('disabled');
    DisabledService := True;
  end;
  if ServiceDown() then
    Exit;
  StoppedService := True;
  { Only the copy in Program Files: a release up to 3.0.1 may have left its
    helper in a folder anyone can change, and this setup runs as
    administrator. The service manager stops that one just as well. }
  Helper := ServiceDir() + '\vair-helper.exe';
  if not (FileExists(Helper) and Exec(Helper, '-stop-service', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0)) then
    Exec(ExpandConstant('{sys}\net.exe'), 'stop ' + ServiceName, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  for I := 1 to 60 do
  begin
    if ServiceDown() then
      Exit;
    Sleep(500);
  end;
  Result := FmtMessage(CustomMessage('StopServiceFailed'), [IntToStr(ResultCode)]);
end;

{ The WinDivert driver the DPI engine loads: let go of it, so its files can be
  replaced or removed. It has no process of its own — it is a kernel driver
  service, and it stays loaded after winws2 exits until it is stopped. Run once
  the helper service is down, so no engine of ours holds it. Best effort: another
  program using WinDivert keeps it loaded, and then the [Files] flags replace it
  at the next restart instead. }
procedure ReleaseWinDivert();
var
  ResultCode, I: Integer;
begin
  if NamedServiceDown('WinDivert') then
    Exit;
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop WinDivert', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  for I := 1 to 10 do
  begin
    if NamedServiceDown('WinDivert') then
      Exit;
    Sleep(500);
  end;
  Log('WinDivert did not stop (sc.exe ' + IntToStr(ResultCode) + '); its files are replaced at the next restart if they must be.');
end;

{ The folder the installed copy is in, from its uninstall entry; '' if none. }
function InstalledLocation(): String;
begin
  if not RegQueryStringValue(HKLM, UninstallRoot + AppIdKey, 'InstallLocation', Result) then
    Result := '';
end;

{ The Restart Manager closes a Vair running from the folder being installed to.
  When the program moves to another folder, the copy running from the old one
  is closed the same way: its file goes (RemoveLeftInstall), and two copies
  must not be left talking to one service. }
procedure RegisterExtraCloseApplicationsResources();
var
  Location: String;
begin
  Location := InstalledLocation();
  if (Location <> '') and not SameDir(Location, ExpandConstant('{app}')) then
    RegisterExtraCloseApplicationsResource(AddBackslash(Location) + 'Vair.exe');
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Uninstaller: String;
begin
  { A release up to 3.0.1 kept its uninstaller beside the program; this one
    keeps it in ServiceDir and writes a new entry. The old one is removed once
    this copy is in place (RemoveOldUninstaller). }
  if RegQueryStringValue(HKLM, UninstallRoot + AppIdKey, 'UninstallString', Uninstaller) then
  begin
    Uninstaller := RemoveQuotes(Uninstaller);
    if not SameDir(ExtractFileDir(Uninstaller), ServiceDir()) then
      OldUninstaller := Uninstaller;
  end;
  OldLocation := InstalledLocation();
  Result := StopService();
  if Result = '' then
    ReleaseWinDivert();
end;

{ A copy from 2.7.0 or earlier installed for this user only: its own
  uninstaller takes it away — closing it, putting back what it changed and
  removing its files — and leaves the data in %LOCALAPPDATA%\vair, which this
  copy goes on using. Done once this copy is in place, so a setup that fails
  leaves the old one rather than none. Its autostart entry goes with it, and
  is put back for this copy if it was there. }
procedure RemoveOldPerUserCopy();
var
  Uninstaller, Location: String;
  RunValue: String;
  ResultCode: Integer;
  Failed: String;
begin
  if not RegQueryStringValue(HKCU, UninstallRoot + AppIdKey, 'UninstallString', Uninstaller) then
    Exit;
  Uninstaller := RemoveQuotes(Uninstaller);
  if not RegQueryStringValue(HKCU, UninstallRoot + AppIdKey, 'InstallLocation', Location) then
    Location := ExtractFileDir(Uninstaller);
  if not FileExists(Uninstaller) then
  begin
    { The files are already gone; only the entry is left. }
    RegDeleteKeyIncludingSubkeys(HKCU, UninstallRoot + AppIdKey);
    Exit;
  end;
  if RegQueryStringValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'Vair', RunValue) then
    HadOldAutostart := Pos(Lowercase(RemoveBackslashUnlessRoot(Location)), Lowercase(RunValue)) > 0;
  { /SUPPRESSMSGBOXES answers "keep your configurations?" with its default,
    which is yes. }
  Failed := '';
  if not Exec(Uninstaller, '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    Failed := SysErrorMessage(ResultCode)
  else if ResultCode <> 0 then
    Failed := IntToStr(ResultCode);
  if Failed <> '' then
  begin
    SuppressibleMsgBox(FmtMessage(CustomMessage('OldCopyFailed'), [Location, Failed]), mbError, MB_OK, IDOK);
    Exit;
  end;
  { Setup saw the per-user entry when it wrote this copy's and named this one
    "Vair (all users)" to tell the two apart; with the old one gone there is
    nothing to tell apart. }
  if not RegKeyExists(HKCU, UninstallRoot + AppIdKey) then
    RegWriteStringValue(HKLM, UninstallRoot + AppIdKey, 'DisplayName', '{#AppName}');
end;

{ The old uninstaller and its record, from a release that kept them beside the
  program — only those two files, by the name the old entry gave. }
procedure RemoveOldUninstaller();
var
  Dat: String;
begin
  if (OldUninstaller = '') or not FileExists(OldUninstaller) then
    Exit;
  Dat := ChangeFileExt(OldUninstaller, '.dat');
  if not DeleteFile(OldUninstaller) then
    Log('the old uninstaller ' + OldUninstaller + ' could not be removed');
  if FileExists(Dat) and not DeleteFile(Dat) then
    Log('the old uninstaller record ' + Dat + ' could not be removed');
end;

{ After the files: the service is installed, or its registration brought up to
  date, and started, by its own program. A failure does not undo the install —
  the program works without the service in proxy mode and can repair it from
  its settings — but it is said, not swallowed. }
procedure InstallService();
var
  ResultCode: Integer;
begin
  WizardForm.StatusLabel.Caption := CustomMessage('InstallingService');
  if not Exec(ServiceDir() + '\vair-helper.exe', '-install-service -app "' + ExpandConstant('{app}\Vair.exe') + '"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    SuppressibleMsgBox(FmtMessage(CustomMessage('ServiceFailed'), [SysErrorMessage(ResultCode)]), mbError, MB_OK, IDOK)
  else if ResultCode <> 0 then
    SuppressibleMsgBox(FmtMessage(CustomMessage('ServiceFailed'), [IntToStr(ResultCode)]), mbError, MB_OK, IDOK);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    Installed := True;
    { The old copy first: its cleanup puts back what it changed, and the
      service then starts on a machine with nothing of the old copy left. }
    RemoveOldPerUserCopy();
    RemoveOldUninstaller();
    RemoveLeftInstall(ExpandConstant('{app}'), False);
    if (OldLocation <> '') and not SameDir(OldLocation, ExpandConstant('{app}')) then
      RemoveLeftInstall(OldLocation, True);
    InstallService();
    if HadOldAutostart and not WizardIsTaskSelected('autostart') then
      ExecAsOriginalUser(ExpandConstant('{app}\Vair.exe'), '--enable-autostart', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    if not WebView2Installed() then
      InstallWebView2();
  end;
end;

{ A setup that stopped the service and then did not install — cancelled, or
  a file it could not replace — sets it back to automatic and starts the old
  one again: its files are still the ones in place. }
procedure DeinitializeSetup();
var
  ResultCode: Integer;
begin
  if DisabledService and not Installed then
    SetServiceStart('auto');
  if StoppedService and not Installed then
    Exec(ExpandConstant('{sys}\net.exe'), 'start ' + ServiceName, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

{ Runs the installed program's --uninstall-cleanup as administrator; the
  result code, or 1 when it did not run. In ServiceDir that is as safe as the
  uninstaller itself. In a folder the user picked, the file is held so nobody
  can change or replace it, and run only if it is still the one this setup
  installed: anything else there would get the administrator's rights. A file
  that is not is skipped, not failed on — the uninstall would otherwise never
  get past it — and the service's own uninstall, from Program Files, still
  takes the blocks and the rules down. }
function RunAppCleanup(App: String): Integer;
var
  Held: Integer;
  Elevated: Boolean;
begin
  Result := 1;
  Held := -1;
  if AppOutsideServiceDir() then
  begin
    Held := CreateFile(App, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    if Held = -1 then
    begin
      Log('could not hold ' + App + '; its cleanup is not run');
      Result := 0;
      Exit;
    end;
    if CompareText(GetSHA256OfFile(App), '{#AppSHA256}') <> 0 then
    begin
      Log(App + ' is not the program this setup installed; its cleanup is not run');
      CloseHandle(Held);
      Result := 0;
      Exit;
    end;
  end;
  Log('running ' + App + ' --uninstall-cleanup');
  Elevated := ShellExec('runas', App, '--uninstall-cleanup', '', SW_HIDE, ewWaitUntilTerminated, Result);
  { Elevation can be refused, or be impossible — a silent uninstall has
    nobody at the screen to answer the prompt. Then the cleanup ran not at
    all, so run it again without elevation: the registry entries, the
    system proxy and a copy started without administrator rights do not
    need it, and the program will say so itself if what is left does. }
  if (not Elevated) or (Result <> 0) then
  begin
    if not ShellExec('open', App, '--uninstall-cleanup', '', SW_HIDE, ewWaitUntilTerminated, Result) then
      Result := 1;
  end;
  Log('the cleanup returned ' + IntToStr(Result));
  if Held <> -1 then
    CloseHandle(Held);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ResultCode: Integer;
  DataDir: String;
  LogPath: String;
begin
  { Before the files go: ask the program to undo what it does to the SYSTEM.
    This matters more here than in most uninstallers. Vair can be holding a
    block on every outbound connection (the kill switch), a system proxy
    pointing at a listener that is about to disappear, and a TUN adapter with
    routes through it. Delete the exe with those in place and the machine has
    no internet and nothing left to fix it with.

    The program closes a running copy of itself first: the uninstaller does not
    (Restart Manager is for Setup only), and Vair lives in the tray. Then the
    helper service takes down everything it holds — the tunnel, every filter,
    its firewall rules, leftover adapters — and removes itself.

    If either cannot, the uninstall is called off rather than carried on: these
    programs are the one thing that can still take the block down, and the
    message says what is left and what to do. }
  if CurUninstallStep = usUninstall then
  begin
    if FileExists(ExpandConstant('{app}\Vair.exe')) then
    begin
      ResultCode := RunAppCleanup(ExpandConstant('{app}\Vair.exe'));
      if ResultCode <> 0 then
      begin
        { One statement per line, and never a line that starts with "[": the
          script parser reads that as a section header even inside [Code]. }
        LogPath := ExpandConstant('{localappdata}\vair\uninstall.log');
        SuppressibleMsgBox(FmtMessage(CustomMessage('CleanupFailed'), [LogPath]), mbError, MB_OK, IDOK);
        Abort;
      end;
    end;
    if FileExists(ServiceDir() + '\vair-helper.exe') then
    begin
      if not Exec(ServiceDir() + '\vair-helper.exe', '-uninstall-service', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
        ResultCode := -1;
      if ResultCode <> 0 then
      begin
        SuppressibleMsgBox(FmtMessage(CustomMessage('ServiceRemoveFailed'), [IntToStr(ResultCode)]), mbError, MB_OK, IDOK);
        Abort;
      end;
    end;
    { The service is gone, and with it every engine of ours: let go of the
      driver so its file can be deleted now rather than at the next restart. }
    ReleaseWinDivert();
  end;

  { Configurations, the measurement history and settings are the user's, and are
    kept unless they say otherwise. Only this user's copy can be removed: in an
    all-users install every account has its own, and the uninstaller runs as one
    of them. }
  if CurUninstallStep = usPostUninstall then
  begin
    DataDir := ExpandConstant('{localappdata}\vair');
    if DirExists(DataDir) then
      if SuppressibleMsgBox(FmtMessage(CustomMessage('KeepData'), [DataDir]),
                            mbConfirmation, MB_YESNO, IDYES) = IDNO then
        DelTree(DataDir, True, True, True);
  end;
end;

