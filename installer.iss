; Inno Setup 6 Script for AirBridge
; Automatically compiled into AirBridge-Setup-1.1.0.exe by GitHub Actions

#define MyAppName "AirBridge"
#define MyAppVersion "1.1.0"
#define MyAppPublisher "AirBridge"
#define MyAppExeName "AirBridge.exe"

[Setup]
AppId={{8F4E9B2A-3D71-4C8A-9E12-7B5A1D0C4410}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
OutputDir=Output
OutputBaseFilename=AirBridge-Setup-{#MyAppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "autostart"; Description: "Start AirBridge automatically every time I turn on Windows (Recommended)"; GroupDescription: "Daily Convenience:"

[Files]
Source: "AirBridge.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autoprograms}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
; Configure Windows Firewall for Private/Home Wi-Fi only
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""AirBridge (IPP)"""; Flags: runhidden
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""AirBridge (mDNS)"""; Flags: runhidden
Filename: "netsh.exe"; Parameters: "advfirewall firewall add rule name=""AirBridge (IPP)"" dir=in action=allow protocol=TCP localport=631 profile=private,domain"; Flags: runhidden
Filename: "netsh.exe"; Parameters: "advfirewall firewall add rule name=""AirBridge (mDNS)"" dir=in action=allow protocol=UDP localport=5353 profile=private,domain"; Flags: runhidden

; Configure automatic startup when Windows logs in
Filename: "schtasks.exe"; Parameters: "/Create /TN ""AirBridgeAutoStart"" /TR ""\""{app}\{#MyAppExeName}\"" --silent"" /SC ONLOGON /RL HIGHEST /F"; Flags: runhidden; Tasks: autostart

; Launch AirBridge immediately when the user clicks Finish
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "taskkill.exe"; Parameters: "/F /IM {#MyAppExeName}"; Flags: runhidden; RunOnceId: "KillAirBridge"
Filename: "schtasks.exe"; Parameters: "/Delete /TN ""AirBridgeAutoStart"" /F"; Flags: runhidden; RunOnceId: "DelAutoStart"
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""AirBridge (IPP)"""; Flags: runhidden; RunOnceId: "DelFwIPP"
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""AirBridge (mDNS)"""; Flags: runhidden; RunOnceId: "DelFwMDNS"
