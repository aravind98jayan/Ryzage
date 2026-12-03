; Inno Setup script (free, jrsoftware.org). Build first with build_windows.bat, then compile this.
; Installs per-user (no admin rights), adds a Start menu entry and an uninstaller.
#define AppVer "2.42.163"
[Setup]
AppName=Ryzage
AppVersion={#AppVer}
AppPublisher=Aravind Jayan
DefaultDirName={localappdata}\Programs\Ryzage
DefaultGroupName=Ryzage
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=Ryzage-Setup-{#AppVer}
Compression=lzma
SolidCompression=yes
UninstallDisplayName=Ryzage
[Files]
Source: "..\dist\Ryzage\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion
[Icons]
Name: "{group}\Ryzage"; Filename: "{app}\Ryzage.exe"
Name: "{userdesktop}\Ryzage"; Filename: "{app}\Ryzage.exe"; Tasks: desktopicon
[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"
Name: "contextmenu"; Description: "Add ""Scan with Ryzage"" to the right-click menu (Windows 11: Show more options)"; Flags: unchecked
[Registry]
; the right-click entries are per user (no admin rights). The app can also switch them on and off in Settings, so the
; uninstaller removes the keys whichever way they were created.
Root: HKCU; Subkey: "Software\Classes\*\shell\Ryzage"; ValueType: string; ValueData: "Scan with Ryzage"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\*\shell\Ryzage"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\Ryzage.exe"; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\*\shell\Ryzage\command"; ValueType: string; ValueData: """{app}\Ryzage.exe"" ""%1"""; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\shell\Ryzage"; ValueType: string; ValueData: "Scan with Ryzage"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\shell\Ryzage"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\Ryzage.exe"; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\shell\Ryzage\command"; ValueType: string; ValueData: """{app}\Ryzage.exe"" ""%1"""; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\*\shell\Ryzage"; ValueType: none; Flags: dontcreatekey uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\Directory\shell\Ryzage"; ValueType: none; Flags: dontcreatekey uninsdeletekey
[Run]
Filename: "{app}\Ryzage.exe"; Description: "Start Ryzage"; Flags: nowait postinstall skipifsilent
