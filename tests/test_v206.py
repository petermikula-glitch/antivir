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


def test_iss_keeps_all_sections():
    text = (Path(__file__).resolve().parents[1] / "installer" / "antivir.iss").read_text(encoding="utf-8")
    for section in ("[Setup]", "[Languages]", "[Tasks]", "[Files]", "[Icons]", "[Registry]", "[Run]",
                    "[InstallDelete]", "[UninstallRun]", "[UninstallDelete]", "[Code]"):
        assert f"\n{section}\n" in text, section
    assert text.index("[Code]") < text.index("const")


def test_unknown_cfa_state_counts_as_blocking(tmp_path, monkeypatch):
    from antivir import defender

    monkeypatch.setenv("ANTIVIR_HOME", str(tmp_path))
    exe = str(tmp_path / "Antivir.exe")
    denied = {defender.CFA_KEYS[0]}

    def reader(key, value=None):
        if key in denied:
            raise PermissionError(5, "Přístup byl odepřen")
        return None

    assert defender.cfa_mode(reader) is None
    monkeypatch.setattr(defender, "cfa_mode", lambda reader=None: None)
    assert defender.cfa_blocks(exe, allowed=False)          # neznámý stav → nezapisovat
    assert not defender.cfa_blocks(exe, allowed=True)
    monkeypatch.undo()
    monkeypatch.setenv("ANTIVIR_HOME", str(tmp_path))
    defender.remember_cfa_mode(0)                           # zjištěno Kontrolou zabezpečení
    assert defender.cached_cfa_mode() == 0
    assert defender.cfa_mode(reader) == 0
    defender.remember_cfa_mode(1)
    assert defender.cfa_mode(reader) == 1
    assert defender.cfa_mode(lambda key, value=None: None) == 1  # registr bez hodnoty → poslední zjištěný stav


def test_canary_write_denied_stops_and_is_remembered(tmp_path, monkeypatch):
    from antivir import defender, ransomware
    from antivir.config import Settings

    monkeypatch.setenv("ANTIVIR_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(ransomware, "IS_WINDOWS", True)
    monkeypatch.setattr(ransomware, "_set_attrs", lambda *a: None, raising=False)
    monkeypatch.setattr(ransomware, "_get_attrs", lambda *a: 0x6, raising=False)
    folders = []
    for name in ("Dokumenty", "Obrazky"):
        (tmp_path / name).mkdir()
        folders.append(str(tmp_path / name))
    attempts = []
    real_open = open

    def denied_open(path, mode="r", *a, **kw):
        if "w" in mode and str(path).startswith(str(tmp_path / "Dokumenty")):
            attempts.append(path)
            raise PermissionError(13, "Řízený přístup ke složkám")
        return real_open(path, mode, *a, **kw)

    monkeypatch.setattr("builtins.open", denied_open)
    guard = ransomware.RansomwareGuard(Settings())
    guard.cfa_check = lambda: False
    assert guard.deploy_canaries(folders) == 0
    assert len(attempts) == 1 and guard.cfa_blocked          # jediný pokus, žádná další oznámení
    assert not any((tmp_path / "Obrazky").iterdir())
    assert defender.cached_cfa_mode() == defender.CFA_BLOCK
