[Setup]
AppId={{B80A0C6D-6071-41E4-B882-E9F95F12F478}
AppName=SignerTools
AppVersion={#PackageVersion}
AppPublisher=SignerTools contributors
DefaultDirName={localappdata}\Programs\SignerTools
DefaultGroupName=SignerTools
DisableProgramGroupPage=yes
AllowNoIcons=yes
PrivilegesRequired=lowest
SetupArchitecture=x64
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
MinVersion=10.0.15063
OutputDir={#OutputDirectory}
OutputBaseFilename=SignerTools-{#PackageVersion}-windows-x64-setup
SetupIconFile=..\..\assets\signertools.ico
UninstallDisplayIcon={app}\signer-tools.exe
SignedUninstaller=no
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "chinesesimp"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"

[Files]
Source: "{#StageDirectory}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Icons]
Name: "{group}\SignerTools"; Filename: "{app}\signer-tools.exe"; WorkingDir: "{app}"
Name: "{userdesktop}\SignerTools"; Filename: "{app}\signer-tools.exe"; WorkingDir: "{app}"; Tasks: desktopicon

[UninstallDelete]
Type: dirifempty; Name: "{app}\data\keystores"
Type: dirifempty; Name: "{app}\data"
