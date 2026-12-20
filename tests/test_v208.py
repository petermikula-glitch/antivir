"""Verze 2.0.8: bez planých hlášení po aktualizaci a u starých stažených souborů."""

from __future__ import annotations

import json

from antivir import motw, selfprotect
from antivir.config import Settings
from antivir.scanner import ScanResult

SHA = "a" * 64


def test_update_by_installer_is_not_unexpected_end(tmp_path):
    st = {"boot": 100.0, "logon": 200.0}
    s = selfprotect.Session(tmp_path / "session.json", boot=lambda: st["boot"], logon=lambda: st["logon"],
                            clock=lambda: 1000.0)
    s.start()
    assert s.unexpected_end() is not None                       # stejná verze bez řádného konce
    data = json.loads((tmp_path / "session.json").read_text(encoding="utf-8"))
    data["version"] = "2.0.2"                                   # starou verzi ukončil instalátor nové
    (tmp_path / "session.json").write_text(json.dumps(data), encoding="utf-8")
    assert s.unexpected_end() is None
    data.pop("version")                                         # záznam verzí, které verzi neukládaly
    (tmp_path / "session.json").write_text(json.dumps(data), encoding="utf-8")
    assert s.unexpected_end() is None


def test_clean_download_reported_once_across_restarts(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIVIR_HOME", str(tmp_path / "home"))
    from antivir.engine import Engine

    settings = Settings(tmp_path / "home" / "settings.json")
    settings.set("defender_realtime", False)
    f = tmp_path / "setup.exe"
    f.write_bytes(b"MZ" + b"\0" * 200)
    monkeypatch.setattr(motw, "read", lambda p, opener=open: motw.MotW(3, "https://example.com/setup.exe"))

    def engine():
        eng = Engine(settings)
        monkeypatch.setattr(eng.scanner, "scan_file", lambda p, use_defender=False: ScanResult(p, "clean", sha256=SHA))
        return eng

    first = engine()
    assert first.realtime.check_now(str(f)).action == "downloaded"
    assert first.realtime.check_now(str(f)) is None
    second = engine()                                           # Antivir se znovu spustil
    assert second.realtime.check_now(str(f)) is None
    assert SHA in json.loads((tmp_path / "home" / "downloads-seen.json").read_text(encoding="utf-8"))
