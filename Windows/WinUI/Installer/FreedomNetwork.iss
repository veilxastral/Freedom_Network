; Freedom Network for Windows 10 and 11: per-user installer (no administrator needed).
; Built in CI with: iscc /DAppVersion=1.0.0 /DSourceDir=<dotnet publish output> /DOutputDir=<dir> FreedomNetwork.iss

#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif
#ifndef SourceDir
  #error SourceDir must point to the dotnet publish output
#endif
#ifndef OutputDir
  #define OutputDir "."
#endif

[Setup]
; Never change AppId: Windows uses it to tell an update from a second install.
AppId={{6C1F7E2A-4B9D-4E1F-9A3C-5D2B8E7F1A40}
AppName=Freedom Network
AppVersion={#AppVersion}
AppVerName=Freedom Network {#AppVersion}
AppPublisher=Freedom Network
VersionInfoVersion={#AppVersion}
DefaultDirName={autopf}\Freedom Network
DefaultGroupName=Freedom Network
DisableProgramGroupPage=yes
DisableDirPage=auto
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Windows 10 version 1809 or newer, like the app itself.
MinVersion=10.0.17763
; The app holds this name while it runs, so setup and uninstall ask for it to be closed first.
; Closing it normally stops the connection and puts Windows' proxy setting back.
AppMutex=FreedomNetworkWinUI
CloseApplications=no
SetupIconFile={#SourceDir}\Assets\AppIcon.ico
UninstallDisplayIcon={app}\FreedomNetwork.exe
UninstallDisplayName=Freedom Network
OutputDir={#OutputDir}
OutputBaseFilename=FreedomNetwork-Setup-{#AppVersion}-x64
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ShowLanguageDialog=auto

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"
Name: "tr"; MessagesFile: "compiler:Languages\Turkish.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\Freedom Network"; Filename: "{app}\FreedomNetwork.exe"
Name: "{autodesktop}\Freedom Network"; Filename: "{app}\FreedomNetwork.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\FreedomNetwork.exe"; Description: "{cm:LaunchProgram,Freedom Network}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Safety net: if an earlier run was killed while connected, put Windows' proxy setting back.
Filename: "{app}\FreedomNetwork.exe"; Parameters: "--cleanup"; Flags: runhidden waituntilterminated; RunOnceId: "RestoreProxy"
; Settings, sign-in and logs in %LOCALAPPDATA%\FreedomNetwork are kept on purpose,
; so reinstalling keeps the account signed in.
