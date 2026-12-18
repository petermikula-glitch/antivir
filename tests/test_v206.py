"""Verze 2.0.6: aktualizace z programu – proces Antiviru skončí, instalátor ho nečeká donekonečna."""

from __future__ import annotations

import sys
import threading
import time
from pathlib import Path

import pytest

from antivir import selfupdate, winutil

win = pytest.mark.skipif(sys.platform != "win32", reason="jen ve Windows")


def test_installer_command_force_closes():
    cmd = selfupdate.installer_command(Path("C:/a/Setup.exe"), Path("C:/a/u.log"))
    assert "/CLOSEAPPLICATIONS /FORCECLOSEAPPLICATIONS" in cmd


def test_finish_process_forces_exit_when_threads_hang():
    """Vlákno, které visí (rozečtený soubor), nesmí zdržet ukončení – za pár sekund se proces ukončí."""
    pytest.importorskip("tkinter")
    from antivir.gui.app import finish_process

    exited = threading.Event()
    hang = threading.Event()
    threading.Thread(target=hang.wait, daemon=False).start()
    try:
        timer = finish_process(grace=0.2, exit_fn=lambda code: exited.set())
        assert timer.daemon
        assert exited.wait(3)
    finally:
        hang.set()


def test_release_single_instance_is_safe():
    winutil.release_single_instance()
    winutil.release_single_instance()  # podruhé nic


def test_iss_relaunches_after_failed_silent_install():
    iss = (Path(__file__).resolve().parent.parent / "installer" / "antivir.iss").read_text(encoding="utf-8")
    assert "procedure DeinitializeSetup" in iss and "InstallDone" in iss
    assert "AppMutex=" not in iss


@win
def test_launch_installer_detects_immediate_exit(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIVIR_HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    fake = tmp_path / "Setup.bat"
    fake.write_text("@exit /b 5\r\n", encoding="ascii")
    with pytest.raises(selfupdate.UpdateError, match="hned skončil"):
        selfupdate.launch_installer(fake, "9.9.9")
    assert not (tmp_path / "home" / selfupdate.PENDING_FILE).exists()
    slow = tmp_path / "Slow.bat"
    slow.write_text("@ping -n 6 127.0.0.1 > nul\r\n", encoding="ascii")
    t0 = time.monotonic()
    selfupdate.launch_installer(slow, "9.9.9")  # běží dál → v pořádku
    assert time.monotonic() - t0 < 5
    assert (tmp_path / "home" / selfupdate.PENDING_FILE).exists()
