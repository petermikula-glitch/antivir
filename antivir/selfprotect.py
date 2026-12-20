"""Samooprava: Antivir se znovu spustí, když ho něco ukončí, a pozná, že k tomu došlo.

- Naplánovaná úloha „Antivir Watchdog“ každých 5 minut spustí `Antivir.exe --minimized --watchdog`.
  Pokud Antivir běží, nová instance hned skončí; pokud neběží (malware ho ukončil nebo spadl),
  spustí se. Když ho uživatel sám ukončil, úloha ho znovu nespouští.
- Záznam relace (session.json): při spuštění se uloží čas startu systému a přihlášení, při
  řádném ukončení důvod. Chybí-li důvod a systém se mezitím nerestartoval ani se uživatel
  neodhlásil, Antivir byl ukončen neočekávaně – po novém spuštění to ohlásí.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from xml.sax.saxutils import escape

from . import __version__
from .config import IS_WINDOWS, data_dir

log = logging.getLogger(__name__)

TASK_NAME = "Antivir Watchdog"
INTERVAL_MIN = 5
UPDATE_GRACE = 20 * 60  # s – během instalace aktualizace úlohu nespouštět

try:
    import psutil
except Exception:  # pragma: no cover
    psutil = None


# ------------------------------------------------------------- záznam relace
def boot_time() -> float:
    return float(psutil.boot_time()) if psutil is not None else 0.0


def logon_mark() -> float:
    """Čas spuštění Průzkumníka (nejstaršího explorer.exe) – mění se s každým přihlášením."""
    if psutil is None:
        return 0.0
    times = []
    for p in psutil.process_iter(["name", "create_time"]):
        if (p.info.get("name") or "").lower() == "explorer.exe":
            times.append(p.info.get("create_time") or 0.0)
    return round(min(times), 1) if times else 0.0


class Session:
    def __init__(self, path: Path | None = None, boot=boot_time, logon=logon_mark, clock=time.time):
        self.path = path or (data_dir() / "session.json")
        self._boot, self._logon, self._clock = boot, logon, clock

    def read(self) -> dict:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _write(self, data: dict) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError as exc:
            log.debug("Záznam relace nelze uložit: %s", exc)

    def unexpected_end(self) -> dict | None:
        """Předchozí běh skončil neočekávaně (ve stejné relaci Windows)? Vrátí jeho záznam."""
        prev = self.read()
        if not prev or prev.get("end"):
            return None
        if prev.get("version") != __version__:
            # Předchozí běh byla jiná verze: ukončil ji instalátor aktualizace (zavírá i Antivir,
            # který se mezitím znovu spustil), nejde o útok.
            return None
        same_boot = abs(float(prev.get("boot") or 0) - self._boot()) < 5
        same_logon = abs(float(prev.get("logon") or 0) - self._logon()) < 5
        return prev if same_boot and same_logon else None

    def start(self) -> None:
        self._write({"start": self._clock(), "pid": os.getpid(), "boot": self._boot(), "logon": self._logon(),
                     "version": __version__})

    def end(self, reason: str) -> None:
        """reason: user (uživatel ukončil), update (instalace aktualizace), session (odhlášení/vypnutí)."""
        data = self.read()
        data.update({"end": reason, "end_time": self._clock()})
        self._write(data)

    def watchdog_should_start(self) -> bool:
        """Má hlídací úloha Antivir spustit? (Ne, když ho uživatel ukončil nebo běží aktualizace.)"""
        prev = self.read()
        if prev.get("end") == "user":
            return False
        if prev.get("end") == "update" and self._clock() - float(prev.get("end_time") or 0) < UPDATE_GRACE:
            return False
        return True


# ------------------------------------------------------------ naplánovaná úloha
def task_xml(exe: str, user: str = "") -> str:
    """Definice úlohy: po přihlášení a pak každých 5 minut; i na baterii; bez časového limitu."""
    author = f"<Author>{escape(user)}</Author>" if user else ""
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>{author}<Description>Znovu spustí Antivir, pokud ho něco ukončí.</Description></RegistrationInfo>
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled><Delay>PT2M</Delay>{f"<UserId>{escape(user)}</UserId>" if user else ""}</LogonTrigger>
    <TimeTrigger>
      <Repetition><Interval>PT{INTERVAL_MIN}M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition>
      <StartBoundary>2024-01-01T00:00:00</StartBoundary><Enabled>true</Enabled>
    </TimeTrigger>
  </Triggers>
  <Principals><Principal id="Author"><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec><Command>{escape(exe)}</Command><Arguments>--minimized --watchdog</Arguments></Exec>
  </Actions>
</Task>
"""


def supported() -> bool:
    """Úloha má smysl jen u nainstalovaného programu (ne ze zdrojových kódů)."""
    return IS_WINDOWS and bool(getattr(sys, "frozen", False))


def _schtasks(*args: str) -> subprocess.CompletedProcess:
    from .winutil import NO_WINDOW

    return subprocess.run(["schtasks.exe", *args], capture_output=True, text=True, timeout=30,
                          creationflags=NO_WINDOW)


def task_installed() -> bool:
    if not IS_WINDOWS:
        return False
    try:
        return _schtasks("/Query", "/TN", TASK_NAME).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def install_task(exe: str | None = None) -> bool:
    if not supported():
        return False
    exe = exe or sys.executable
    user = os.environ.get("USERDOMAIN", "") + "\\" + os.environ.get("USERNAME", "") \
        if os.environ.get("USERNAME") else ""
    fd, tmp = tempfile.mkstemp(suffix=".xml")
    try:
        with os.fdopen(fd, "w", encoding="utf-16") as fh:
            fh.write(task_xml(exe, user))
        r = _schtasks("/Create", "/TN", TASK_NAME, "/XML", tmp, "/F")
        if r.returncode != 0:
            log.warning("Hlídací úlohu nelze vytvořit: %s", (r.stderr or r.stdout).strip())
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning("Hlídací úlohu nelze vytvořit: %s", exc)
        return False
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass


def remove_task() -> bool:
    if not IS_WINDOWS:
        return False
    try:
        return _schtasks("/Delete", "/TN", TASK_NAME, "/F").returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def ensure_task(enabled: bool) -> None:
    """Úlohu vytvoří (nebo aktualizuje cestu k programu) či odstraní podle nastavení."""
    if not supported():
        return
    if enabled:
        install_task()
    elif task_installed():
        remove_task()
