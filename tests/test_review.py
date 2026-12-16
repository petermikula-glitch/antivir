"""Opravy z revize verze 1.7.0."""

import hashlib
import time

import pytest

FAKE = b"antivir-test-sample: tento soubor neni skodlivy"


@pytest.fixture()
def engine(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIVIR_HOME", str(tmp_path / "home"))
    from antivir.config import Settings
    from antivir.engine import Engine

    settings = Settings(tmp_path / "home" / "settings.json")
    settings.set("watch_folders", [])
    settings.set("scan_cache", False)
    eng = Engine(settings)
    eng.sigdb.add_many([(hashlib.sha256(FAKE).hexdigest(), "Test.FakeMalware")])
    return eng


def test_realtime_respects_exclusions(engine, tmp_path):
    excluded = tmp_path / "vyjimka"
    excluded.mkdir()
    bad = excluded / "nastroj.exe"
    bad.write_bytes(FAKE)
    engine.settings.set("exclusions", [str(excluded)])
    assert engine.realtime.check_now(str(bad)) is None
    assert bad.exists()  # soubor ve výjimce zůstal na místě
    other = tmp_path / "jinde.exe"
    other.write_bytes(FAKE)
    ev = engine.realtime.check_now(str(other))
    assert ev is not None and ev.action == "quarantined"


def test_realtime_worker_survives_errors(engine, tmp_path):
    watched = tmp_path / "sledovano"
    watched.mkdir()
    rt = engine.realtime
    calls = []

    def boom(path):
        calls.append(path)
        raise RuntimeError("neočekávaná chyba")

    rt._check = boom
    rt.start([str(watched)])
    try:
        rt.enqueue(str(watched / "a.txt"))
        (watched / "a.txt").write_text("x")
        deadline = time.monotonic() + 10
        while not calls and time.monotonic() < deadline:
            time.sleep(0.2)
        assert calls
        time.sleep(0.7)
        assert rt.running  # vlákno po chybě běží dál
    finally:
        rt.stop()
    assert not rt.running


def test_realtime_running_detects_dead_worker(engine, tmp_path):
    rt = engine.realtime
    rt.start([str(tmp_path)])
    try:
        assert rt.running
        rt._stop.set()          # vlákno kontroly skončí (jako by spadlo)
        rt._worker.join(timeout=3)
        assert not rt.running   # samooprava ho pak spustí znovu
    finally:
        rt.stop()


def test_scan_continues_after_unexpected_error(engine, tmp_path, monkeypatch):
    for i in range(3):
        (tmp_path / f"s{i}.exe").write_bytes(b"MZ" + bytes([i]) * 100)
    real = engine.scanner.scan_file

    def flaky(path, use_defender=False):
        if path.endswith("s1.exe"):
            raise ValueError("vadná knihovna")
        return real(path, use_defender=use_defender)

    monkeypatch.setattr(engine.scanner, "scan_file", flaky)
    engine.settings.set("scan_only_risky", False)
    summary = engine.scanner.scan_paths([str(tmp_path)], use_cache=False, workers=2)
    assert summary.files_scanned >= 3
    assert summary.errors == 1


def test_ransomware_compressed_formats_not_entropy_checked():
    from antivir.ransomware import KNOWN_EXT, LOW_ENTROPY_EXT, is_suspicious_rename

    for ext in (".tif", ".tiff", ".psd", ".dwg"):
        assert ext not in LOW_ENTROPY_EXT
        assert ext in KNOWN_EXT
    assert not is_suspicious_rename("sken.pdf", "sken.tif")
    assert is_suspicious_rename("vykres.dwg", "vykres.dwg.lockbit")


def test_ransomware_guard_running_follows_observer(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIVIR_HOME", str(tmp_path / "home"))
    from antivir.config import Settings
    from antivir.ransomware import RansomwareGuard

    settings = Settings(tmp_path / "home" / "settings.json")
    settings.set("ransomware_canaries", False)
    g = RansomwareGuard(settings)
    g.start([str(tmp_path)])
    try:
        assert g.running
        g._observer.stop()
        g._observer.join(timeout=5)
        assert not g.running
    finally:
        g.stop()


def test_rar_reading_has_deadline(tmp_path, monkeypatch):
    import subprocess
    from types import SimpleNamespace

    from antivir import archives

    calls = []

    def fake_run(args, **kw):
        return SimpleNamespace(returncode=0, stdout=b"\n".join(b"f%d.txt" % i for i in range(50)))

    class FakePopen:
        def __init__(self, args, **kw):
            calls.append(args)
            import io
            self.stdout = io.BytesIO(b"obsah")
            self.returncode = 0

        def wait(self, timeout=None):
            return 0

        def kill(self):
            pass

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    clock = iter(range(0, 10_000, 50))
    monkeypatch.setattr(archives.time, "monotonic", lambda: next(clock))
    got = list(archives.read_with_tar("tar", "x.rar", 1000))
    assert 0 < len(got) < 50  # po vypršení limitu se další soubory už nečtou
    assert len(calls) == len(got)


def test_sysguard_survives_failing_check(tmp_path, monkeypatch):
    import threading

    from antivir import sysguard

    monkeypatch.setattr(sysguard, "POLL_INTERVAL", 0.0)
    monkeypatch.setattr(sysguard, "ERROR_PAUSE", 0.05)
    calls = {"n": 0}

    def bad_hosts_mtime():
        calls["n"] += 1
        if calls["n"] > 1:
            raise OSError("zamčeno")
        return 0.0

    g = sysguard.SystemGuard({"clickfix_guard": False, "extension_watch": False}, store=tmp_path / "s.json",
                             sources={"autoruns": dict, "services": dict, "tasks": dict, "proxy": lambda: None,
                                      "runmru": list, "extensions": dict, "dns": list,
                                      "hosts": lambda: None, "hosts_mtime": bad_hosts_mtime,
                                      "startup_mtime": lambda: ()})
    monkeypatch.setattr(g, "check_all", lambda tasks=True: [])
    t = threading.Thread(target=g._loop, daemon=True)
    t.start()
    try:
        deadline = time.monotonic() + 10
        while calls["n"] < 3 and time.monotonic() < deadline:
            time.sleep(0.1)
        assert calls["n"] >= 3 and t.is_alive()  # chyba se opakuje, ale hlídač běží dál
    finally:
        g._stop.set()
        t.join(timeout=5)


def test_usb_guard_survives_lister_error():
    from antivir.tools import UsbGuard

    state = {"n": 0}

    def lister():
        state["n"] += 1
        if state["n"] == 2:
            raise OSError("disk zmizel")
        return []

    g = UsbGuard(lambda d: None, interval=0.05, lister=lister)
    g.start()
    try:
        time.sleep(0.4)
        assert g.running and state["n"] > 2
    finally:
        g.stop()


def test_kill_waits_for_exit(monkeypatch):
    from antivir import ransomware

    events = []

    class P:
        def __init__(self, pid):
            pass

        def kill(self):
            events.append("kill")

        def wait(self, timeout=None):
            events.append(("wait", timeout))

    monkeypatch.setattr(ransomware.psutil, "Process", P)
    assert ransomware.kill(123)
    assert events == ["kill", ("wait", 3.0)]


def test_action_dialog_runs_action_once():
    from types import SimpleNamespace

    pytest.importorskip("tkinter")

    from antivir.gui.common import ActionDialog

    dlg = object.__new__(ActionDialog)
    dlg._handled = False
    dlg.top = SimpleNamespace(destroy=lambda: None)
    done = []
    dlg._click(lambda: done.append(1))   # tlačítko v okně
    dlg._click(lambda: done.append(2))   # totéž tlačítko v oznámení Windows
    assert done == [1]
