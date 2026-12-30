; Setup program for Windows, built by release.ps1 with Inno Setup 6.
; Installs for the current user only, so neither it nor an update needs an administrator.

#ifndef Version
  #error Build this with release.ps1
#endif

[Setup]
; Never change the AppId: it is how a new version finds the installed one.
AppId={{6E0B5C0A-6B0E-4E0B-9C57-2B1D8B1F6A43}
AppName=Kestrel
AppVersion={#Version}
AppVerName=Kestrel {#Version}
AppPublisher=dabhans
AppPublisherURL=https://github.com/dabhans/Kestrel
VersionInfoVersion={#Version}
DefaultDirName={autopf}\Kestrel
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
SetupIconFile=..\assets\icon.ico
; Kestrel is asked to close by the check below, never closed by force.
CloseApplications=no
UninstallDisplayName=Kestrel
UninstallDisplayIcon={app}\kestrel.exe
OutputDir={#Out}
OutputBaseFilename=kestrel-{#Version}-setup

[Tasks]
Name: desktopicon; Description: "{cm:CreateDesktopIcon}"; Flags: unchecked

[Files]
Source: "{#Files}\kestrel.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Files}\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#Files}\THIRD-PARTY-NOTICES.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Kestrel"; Filename: "{app}\kestrel.exe"
Name: "{autodesktop}\Kestrel"; Filename: "{app}\kestrel.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\kestrel.exe"; Description: "{cm:LaunchProgram,Kestrel}"; Flags: nowait postinstall skipifsilent
Filename: "{app}\kestrel.exe"; Flags: nowait; Check: IsUpdate

[Code]
{ Started by Kestrel itself, which closes right after that. }
function IsUpdate: Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 1 to ParamCount do
    if CompareText(ParamStr(I), '/UPDATE') = 0 then
      Result := True;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Tries: Integer;
begin
  Result := '';
  Tries := 0;
  while IsUpdate and CheckForMutexes('KestrelIsRunning') and (Tries < 300) do begin
    Sleep(200);
    Tries := Tries + 1;
  end;
  if CheckForMutexes('KestrelIsRunning') then
    Result := 'Kestrel is still open. Close all its windows, then try again.';
end;

function InitializeUninstall: Boolean;
begin
  Result := True;
  while Result and CheckForMutexes('KestrelIsRunning') do
    Result := SuppressibleMsgBox('Kestrel is still open. Close all its windows, then try again.', mbError, MB_RETRYCANCEL, IDCANCEL) = IDRETRY;
end;
