; Inno Setup 6 script: Windows installer for Asgard.
;   iscc /DAppVersion=0.4.0 /DDistDir=..\dist\asgard /DOutputDir=..\.. packaging\windows\asgard.iss
; Produces asgard-setup-windows-x64.exe. The user chooses "only for me" (no
; administrator rights) or "for all users". The analysis database and settings
; live in the user's AppData folders and are never removed on uninstall.

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef DistDir
  #define DistDir "..\dist\asgard"
#endif
#ifndef OutputDir
  #define OutputDir "..\.."
#endif

[Setup]
AppId={{7C1E5A2B-4D3F-4B8A-9E61-A5D0C3F2B417}
AppName=Asgard
AppVersion={#AppVersion}
AppVerName=Asgard {#AppVersion}
AppPublisher=Asgard project
AppPublisherURL=https://github.com/Cydwrex/asgard
AppSupportURL=https://github.com/Cydwrex/asgard/issues
AppUpdatesURL=https://github.com/Cydwrex/asgard/releases
VersionInfoVersion={#AppVersion}
VersionInfoDescription=Asgard Setup
DefaultDirName={autopf}\Asgard
DefaultGroupName=Asgard
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
LicenseFile=..\..\LICENSE
SetupIconFile=..\..\src\asgard\resources\branding\asgard.ico
UninstallDisplayIcon={app}\asgard.exe
UninstallDisplayName=Asgard {#AppVersion}
OutputDir={#OutputDir}
OutputBaseFilename=asgard-setup-windows-x64
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "tr"; MessagesFile: "compiler:Languages\Turkish.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
tr.GuideName=Asgard Kullanım Kılavuzu
en.GuideName=Asgard User Guide (Turkish)
tr.SelfCheckName=Asgard kurulum denetimi
en.SelfCheckName=Asgard self-check

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[InstallDelete]
; Remove the files of an older version first so no stale library is loaded.
Type: filesandordirs; Name: "{app}\_internal"

[Files]
Source: "{#DistDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\Asgard"; Filename: "{app}\asgard.exe"
Name: "{autoprograms}\{cm:GuideName}"; Filename: "{app}\Asgard-Kullanim-Kilavuzu.pdf"
Name: "{autoprograms}\{cm:SelfCheckName}"; Filename: "{cmd}"; \
  Parameters: "/k ""{app}\asgard-cli.exe"" --self-check"; WorkingDir: "{app}"
Name: "{autodesktop}\Asgard"; Filename: "{app}\asgard.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\asgard.exe"; Description: "{cm:LaunchProgram,Asgard}"; \
  Flags: nowait postinstall skipifsilent
