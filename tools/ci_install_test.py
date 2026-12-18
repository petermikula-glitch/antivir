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

HOLD = 6


def main() -> int:
    setup = Path(sys.argv[1]).resolve()
    log = Path(os.environ.get("RUNNER_TEMP", ".")) / "ci-install.log"
    holder = subprocess.Popen(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                               "$m = [Threading.Mutex]::new($true, 'Local\\AntivirSingleInstance'); "
                               f"Start-Sleep -Seconds {HOLD}; $m.ReleaseMutex()"])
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
        print("CHYBA: tichá instalace selhala")
        return 1
    if elapsed < HOLD - 3:
        print("CHYBA: instalátor nepočkal na ukončení Antiviru")
        return 1
    print("OK   tichá aktualizace")
    return 0


if __name__ == "__main__":
    sys.exit(main())
