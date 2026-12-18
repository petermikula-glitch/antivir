; Instalátor programu Antivir (Inno Setup 6)
; Sestavení:  iscc /DMyAppVersion=1.0.0 installer\antivir.iss

#ifndef MyAppVersion
  #define MyAppVersion "1.0.0"
#endif
#define MyAppName "Antivir"
#define MyAppExe "Antivir.exe"

[Setup]
AppId={{8C3F6A2E-5B1D-4E7A-9C2F-1A2B3C4D5E6F}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppName}
DefaultDirName={localappdata}\Programs\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=Antivir-Setup-{#MyAppVersion}
SetupIconFile=..\build\antivir.ico
UninstallDisplayIcon={app}\{#MyAppExe}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes
RestartApplications=no
; Běžící Antivir hlídá [Code] níže (AppMutex by tichou aktualizaci rovnou přerušil).

[Languages]
Name: "czech"; MessagesFile: "compiler:Languages\Czech.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "autostart"; Description: "Spouštět Antivir po přihlášení do Windows (ochrana v reálném čase)"; GroupDescription: "Ochrana:"
Name: "contextmenu"; Description: "Položka „Skenovat Antivirem“ v nabídce pravého tlačítka myši"; GroupDescription: "Ochrana:"

[Files]
Source: "..\dist\Antivir\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExe}"; AppUserModelID: "Antivir.Desktop"
Name: "{group}\Odinstalovat {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExe}"; Tasks: desktopicon

[Registry]
; Oznámení Windows s tlačítky (adresa antivir:… a jméno odesílatele) – zapisuje je i program sám
Root: HKCU; Subkey: "Software\Classes\antivir"; Flags: uninsdeletekey dontcreatekey
Root: HKCU; Subkey: "Software\Classes\AppUserModelId\Antivir.Desktop"; Flags: uninsdeletekey dontcreatekey
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "{#MyAppName}"; ValueData: """{app}\{#MyAppExe}"" --minimized"; Flags: uninsdeletevalue; Tasks: autostart

Root: HKCU; Subkey: "Software\Classes\*\shell\AntivirScan"; ValueType: string; ValueName: ""; ValueData: "Skenovat Antivirem"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\*\shell\AntivirScan"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#MyAppExe}"",0"; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\*\shell\AntivirScan\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExe}"" --scan ""%1"""; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\shell\AntivirScan"; ValueType: string; ValueName: ""; ValueData: "Skenovat Antivirem"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\shell\AntivirScan"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#MyAppExe}"",0"; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Directory\shell\AntivirScan\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExe}"" --scan ""%1"""; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Drive\shell\AntivirScan"; ValueType: string; ValueName: ""; ValueData: "Skenovat Antivirem"; Flags: uninsdeletekey; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Drive\shell\AntivirScan"; ValueType: string; ValueName: "Icon"; ValueData: """{app}\{#MyAppExe}"",0"; Tasks: contextmenu
Root: HKCU; Subkey: "Software\Classes\Drive\shell\AntivirScan\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExe}"" --scan ""%1"""; Tasks: contextmenu

[Run]
Filename: "{app}\{#MyAppExe}"; Description: "{cm:LaunchProgram,{#MyAppName}}"; Flags: nowait postinstall skipifsilent
; Po tiché instalaci (automatická aktualizace z programu) Antivir znovu spustit.
Filename: "{app}\{#MyAppExe}"; Parameters: "--minimized"; Flags: nowait; Check: WizardSilent

[InstallDelete]
; Staré knihovny z předchozí verze odstranit – jinak by je kontrola souborů hlásila jako přidané.
Type: filesandordirs; Name: "{app}\_internal"

[UninstallRun]
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""Antivir Watchdog"" /F"; Flags: runhidden; RunOnceId: "DelWatchdog"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM {#MyAppExe}"; Flags: runhidden; RunOnceId: "StopAntivir"
Filename: "{sys}\reg.exe"; Parameters: "delete ""HKCU\Software\Classes\*\shell\AntivirScan"" /f"; Flags: runhidden; RunOnceId: "CtxFile"
Filename: "{sys}\reg.exe"; Parameters: "delete ""HKCU\Software\Classes\Directory\shell\AntivirScan"" /f"; Flags: runhidden; RunOnceId: "CtxDir"
Filename: "{sys}\reg.exe"; Parameters: "delete ""HKCU\Software\Classes\Drive\shell\AntivirScan"" /f"; Flags: runhidden; RunOnceId: "CtxDrive"

[UninstallDelete]
; Databáze signatur, karanténa, nastavení a protokol.
Type: filesandordirs; Name: "{localappdata}\{#MyAppName}"
Type: dirifempty; Name: "{app}"

[Code]
const
  AppMutexName = 'Local\AntivirSingleInstance';

var
  InstallDone: Boolean;

function InitializeSetup(): Boolean;
var
  I: Integer;
begin
  Result := True;
  if WizardSilent then begin
    { Tichá aktualizace spuštěná z Antiviru: Antivir se právě ukončuje – počkat nejdéle minutu.
      Když ani pak neskončí (visí), instalace pokračuje a /FORCECLOSEAPPLICATIONS ho ukončí. }
    I := 0;
    while CheckForMutexes(AppMutexName) and (I < 120) do begin
      Sleep(500);
      I := I + 1;
    end;
    if CheckForMutexes(AppMutexName) then
      Log('Antivir po minute stale bezi - bude ukoncen spravcem restartu.');
  end else begin
    while CheckForMutexes(AppMutexName) do begin
      if MsgBox('Antivir je spuštěný. Ukončete ho (pravým tlačítkem na ikonu štítu vedle hodin → Ukončit) ' +
                'a klikněte na Opakovat.', mbError, MB_RETRYCANCEL) = IDCANCEL then begin
        Result := False;
        Exit;
      end;
    end;
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssDone then
    InstallDone := True;
end;

procedure DeinitializeSetup();
var
  Exe: String;
  Code: Integer;
begin
  { Tichá aktualizace se nepovedla: spustit původní verzi, aby počítač nezůstal bez ochrany. }
  if WizardSilent and not InstallDone then begin
    Exe := ExpandConstant('{localappdata}\Programs\{#MyAppName}\{#MyAppExe}');
    if FileExists(Exe) then begin
      Log('Instalace se nedokoncila - spoustim puvodni Antivir.');
      ShellExec('', Exe, '--minimized', '', SW_SHOWNORMAL, ewNoWait, Code);
    end;
  end;
end;
