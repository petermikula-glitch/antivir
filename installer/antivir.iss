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
; Běžící Antivir hlídá [Code]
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
