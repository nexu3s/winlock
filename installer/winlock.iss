; WinLock Production Windows Installer (Inno Setup 6)
; Installs winlock-service.exe (LocalSystem Windows Service + Kernel ETW)
; and winlock-ui.exe (Native Windows 11 WinUI 3 / Mica Alt Desktop App).

#define MyAppName "WinLock"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "WinLock (nexu3s)"
#define MyAppURL "https://github.com/nexu3s/winlock"
#ifndef MyArch
  #define MyArch "x64"
#endif
#define MyAppExeName "winlock-ui.exe"
#define MyServiceExeName "winlock-service.exe"

[Setup]
AppId={{7B6E3A4D-9C12-4F55-9B87-61D4A2E8C011}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
VersionInfoVersion={#MyAppVersion}.0
VersionInfoDescription={#MyAppName} Windows Installer
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
#if MyArch == "arm64"
ArchitecturesAllowed=arm64
ArchitecturesInstallIn64BitMode=arm64
#else
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
#endif
PrivilegesRequired=admin
OutputDir=..\dist-installer
OutputBaseFilename=WinLock-Setup-{#MyAppVersion}-{#MyArch}
SetupIconFile=..\apps\winlock-ui\src-tauri\icons\icon.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName} {#MyAppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
MinVersion=10.0.19041

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Additional shortcuts:"
Name: "autostart"; Description: "Start WinLock automatically in the System Tray when Windows starts (Recommended)"; GroupDescription: "Windows integration:"

[Files]
Source: "..\target\release\winlock-service.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\apps\winlock-ui\src-tauri\target\release\winlock-ui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\SECURITY_CHECKLIST.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "WinLock"; ValueData: """{app}\{#MyAppExeName}"" --minimized"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
; Register, harden DACL, configure crash recovery, and immediately start LocalSystem WinLockService
Filename: "{app}\{#MyServiceExeName}"; Parameters: "--install"; StatusMsg: "Installing and starting WinLock Guard Service (LocalSystem)..."; Flags: runhidden waituntilterminated
; Launch WinLock UI as the interactive user so WebView2 and Windows Hello work seamlessly
Filename: "{app}\{#MyAppExeName}"; Description: "Launch WinLock"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
Filename: "taskkill.exe"; Parameters: "/F /IM {#MyAppExeName}"; Flags: runhidden; RunOnceId: "KillWinLockUi"
Filename: "{app}\{#MyServiceExeName}"; Parameters: "--uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "UninstallWinLockService"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Result := '';
  // Cleanly close any running WinLock UI or previous WinLockService / --dev instance before upgrading binaries
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM winlock-ui.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop WinLockService', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM winlock-service.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(600);
end;
