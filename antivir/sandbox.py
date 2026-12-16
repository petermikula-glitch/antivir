"""Spuštění nedůvěryhodného souboru ve Windows Sandbox.

Windows Sandbox je jednorázový izolovaný počítač uvnitř Windows: co se v něm
stane, po zavření okna zmizí. Antivir soubor zkopíruje do samostatné složky,
připojí ji do sandboxu jen pro čtení, vypne síť a schránku a soubor spustí.
Dostupné ve Windows 10/11 Pro, Enterprise a Education (ne Home).
"""

from __future__ import annotations

import os
import shutil
import uuid
from pathlib import Path
from xml.sax.saxutils import escape

from . import winutil
from .config import IS_WINDOWS, data_dir

SANDBOX_DESKTOP = r"C:\Users\WDAGUtilityAccount\Desktop\Antivir"
FEATURE = "Containers-DisposableClientVM"


def sandbox_exe() -> str | None:
    root = os.environ.get("SystemRoot", r"C:\Windows")
    for p in (os.path.join(root, "System32", "WindowsSandbox.exe"), shutil.which("WindowsSandbox.exe")):
        if p and os.path.isfile(p):
            return p
    return None


def edition() -> str:
    if not IS_WINDOWS:
        return ""
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as k:
            return str(winreg.QueryValueEx(k, "EditionID")[0])
    except OSError:
        return ""


def status() -> tuple[str, str]:
    """(ready / disabled / unsupported, popis)"""
    if not IS_WINDOWS:
        return "unsupported", "Windows Sandbox je jen ve Windows."
    if sandbox_exe():
        return "ready", "Windows Sandbox je připraven."
    ed = edition()
    if ed.lower().startswith("core") or "home" in ed.lower():
        return "unsupported", ("Windows Home Sandbox neobsahuje (je jen ve verzích Pro, Enterprise a Education). "
                               "Podezřelý soubor raději nespouštějte vůbec, nebo ho ověřte na VirusTotal.")
    return "disabled", ("Windows Sandbox není zapnutý. Antivir ho může zapnout (vyžaduje oprávnění správce, "
                        "podporu virtualizace v BIOSu a restart počítače).")


def enable() -> bool:
    return winutil.run_elevated_powershell(
        f"Enable-WindowsOptionalFeature -Online -FeatureName {FEATURE} -All -NoRestart | Out-Null", timeout=1800)


def build_config(host_folder: str, file_name: str, networking: bool = False) -> str:
    target = f"{SANDBOX_DESKTOP}\\{file_name}"
    command = f'cmd.exe /c start "" "{target}"' if file_name else f"explorer.exe {SANDBOX_DESKTOP}"
    return f"""<Configuration>
  <Networking>{"Enable" if networking else "Disable"}</Networking>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <PrinterRedirection>Disable</PrinterRedirection>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <MemoryInMB>4096</MemoryInMB>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>{escape(host_folder)}</HostFolder>
      <SandboxFolder>{escape(SANDBOX_DESKTOP)}</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>{escape(command)}</Command>
  </LogonCommand>
</Configuration>
"""


def prepare(path: str, networking: bool = False) -> Path:
    """Zkopíruje soubor do samostatné složky a vytvoří konfiguraci .wsb. Vrací cestu k .wsb."""
    base = data_dir() / "sandbox"
    if base.exists():
        for old in base.iterdir():  # úklid po předchozích spuštěních
            shutil.rmtree(old, ignore_errors=True) if old.is_dir() else old.unlink(missing_ok=True)
    work = base / uuid.uuid4().hex[:12]
    share = work / "soubory"
    share.mkdir(parents=True)
    name = os.path.basename(path)
    shutil.copy2(path, share / name)
    wsb = work / "antivir.wsb"
    wsb.write_text(build_config(str(share), name, networking), encoding="utf-8")
    return wsb


def run(path: str, networking: bool = False) -> Path:
    if sandbox_exe() is None:
        raise RuntimeError(status()[1])
    wsb = prepare(path, networking)
    os.startfile(str(wsb))  # type: ignore[attr-defined]
    return wsb
