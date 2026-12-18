"""Zkouška tiché aktualizace v CI (Windows): instalátor se spustí stejným příkazem jako z Antiviru,
zatímco jiný proces drží zámek jediné instance – instalátor musí počkat, pak nainstalovat a skončit kódem 0.

Použití: python tools/ci_install_test.py dist\\Antivir-Setup-X.exe
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from antivir import selfupdate  # noqa: E402

def run(setup: Path, hold: int, min_wait: float) -> bool:
    """hold = jak dlouho „Antivir“ drží zámek; instalátor musí počkat aspoň min_wait s a skončit kódem 0."""
    log = Path(os.environ.get("RUNNER_TEMP", ".")) / f"ci-install-{hold}.log"
    holder = subprocess.Popen(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                               "$m = [Threading.Mutex]::new($true, 'Local\\AntivirSingleInstance'); "
                               f"Start-Sleep -Seconds {hold}; $m.ReleaseMutex()"])
    time.sleep(2.5)  # PowerShell musí zámek stihnout vytvořit
    start = time.monotonic()
    proc = subprocess.Popen(selfupdate.installer_command(setup, log))
    code = proc.wait(timeout=600)
    elapsed = time.monotonic() - start
    holder.wait(timeout=60)
    text = log.read_text(encoding="utf-8", errors="replace") if log.exists() else "(log chybí)"
    print("\n".join(text.splitlines()[-25:]))
    exe = Path(os.environ["LOCALAPPDATA"]) / "Programs" / "Antivir" / "Antivir.exe"
    print(f"Kód: {code}, trvání: {elapsed:.1f} s, Antivir.exe: {exe.exists()}")
    subprocess.run(["taskkill.exe", "/F", "/IM", "Antivir.exe"], capture_output=True)  # spustil ho [Run]
    if code != 0 or not exe.exists():
        print(f"CHYBA: tichá instalace selhala (zámek {hold} s)")
        return False
    if elapsed < min_wait:
        print("CHYBA: instalátor nepočkal na ukončení Antiviru")
        return False
    print(f"OK   tichá aktualizace (zámek {hold} s)")
    return True


def main() -> int:
    setup = Path(sys.argv[1]).resolve()
    ok = run(setup, 6, 3)
    # Antivir, který se neukončí (visí): instalátor čeká minutu a pak pokračuje (jinak by aktualizace selhala).
    ok = run(setup, 80, 55) and ok
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
