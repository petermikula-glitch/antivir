"""Testy funkcí verze 1.5: podpisy balíčků MSIX, otisky z ThreatFoxu, rozšířená kontrola
zabezpečení, Mark of the Web, přílohy e-mailů, automatické aktualizace aplikací,
vícevláknový sken, štít chování, diagnostika, oznámení Windows a tmavý vzhled."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import xml.dom.minidom
import zipfile

import pytest

from antivir import behavior, diagnostics, motw, security_check, software_updater, toast, winutil
from antivir.config import Settings
from antivir.netshield import Blocklist, parse_threatfox, parse_threatfox_hashes
from antivir.scanner import Scanner
from antivir.signatures import SignatureDB

FAKE = b"antivir-test-fake-malware-v15"
SHA_A = "a" * 64
SHA_B = "b" * 64


@pytest.fixture(autouse=True)
def _data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIVIR_HOME", str(tmp_path / "data"))


@pytest.fixture()
def settings(tmp_path):
    s = Settings(tmp_path / "home" / "settings.json")
    s.set("watch_folders", [])
    return s


# --------------------------------------------------------------- 1. MSIX
PACKAGES = [
    {"l": r"C:\Program Files\WindowsApps\NahimicApp_1.0_x64__abc", "k": "Store",
     "p": "CN=4C6A3D2E-1234-4F6B-9D1F-1A2B3C4D5E6F", "n": "A-Volute.Nahimic", "s": "Ok"},
    {"l": r"C:\Windows\SystemApps\MicrosoftWindows.Client.WebExperience_cw5n1h2txyewy", "k": "System",
     "p": "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US",
     "n": "MicrosoftWindows.Client.WebExperience", "s": "Ok"},
    {"l": r"C:\Dev\MyApp", "k": "Developer", "p": "CN=Me", "n": "MyApp", "s": "Ok"},
    {"l": r"C:\Program Files\WindowsApps\Broken_1.0", "k": "Store", "p": "CN=X, O=Broken s.r.o.",
     "n": "Broken", "s": "Tampered"},
]


def _win(path: str) -> str:
    return path.replace("\\", os.sep)


def test_publisher_name():
    assert winutil.publisher_name("CN=Microsoft Windows, O=Microsoft Corporation, C=US") == "Microsoft Corporation"
    assert winutil.publisher_name("CN=Mozilla Corporation") == "Mozilla Corporation"
    assert winutil.publisher_name("CN=4C6A3D2E-1234-4F6B-9D1F-1A2B3C4D5E6F", "A-Volute.Nahimic") == "Nahimic"


def test_match_packages_trusts_store_and_system_only():
    pkgs = [dict(p, l=_win(p["l"])) for p in PACKAGES]
    paths = [_win(r"C:\Program Files\WindowsApps\NahimicApp_1.0_x64__abc\NahimicSvc.exe"),
             _win(r"C:\Windows\SystemApps\MicrosoftWindows.Client.WebExperience_cw5n1h2txyewy\Widgets.exe"),
             _win(r"C:\Dev\MyApp\app.exe"),
             _win(r"C:\Program Files\WindowsApps\Broken_1.0\b.exe"),
             _win(r"C:\Program Files\WindowsApps\NahimicApp_1.0_x64__abcdef\evil.exe")]
    res = winutil.match_packages(paths, pkgs)
    key = os.path.normcase
    assert res[key(paths[0])] == ("Valid", "Nahimic (Microsoft Store)")
    assert res[key(paths[1])] == ("Valid", "Microsoft Corporation (Windows)")
    assert key(paths[2]) not in res        # vývojářský podpis – nedůvěřujeme
    assert key(paths[3]) not in res        # poškozený balíček
    assert key(paths[4]) not in res        # jen podobný název složky
    assert winutil.signature_label(res[key(paths[0])]).startswith("✔ Nahimic")


# --------------------------------------------------------------- 2. ThreatFox
TF_CSV = [
    '# ThreatFox IOCs',
    '"first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias",'
    '"malware_printable","last_seen_utc","confidence_level","reference","tags","anonymous","reporter"',
    f'"2026-12-15 10:00:00","1","{SHA_A}","sha256_hash","payload","win.lumma","","Lumma Stealer","","100","","","0","x"',
    f'"2026-12-15 10:00:00","2","{SHA_B}","sha256_hash","payload","win.x","","Unknown","","25","","","0","x"',
    '"2026-12-15 10:00:00","3","45.9.148.10:443","ip:port","botnet_cc","win.x","","Remcos","","90","","","0","x"',
    '"2026-12-15 10:00:00","4","d41d8cd98f00b204e9800998ecf8427e","md5_hash","payload","win.x","","Remcos","","90","","","0","x"',
]


def test_threatfox_hashes_parsed():
    assert parse_threatfox_hashes(TF_CSV) == [(SHA_A, "Lumma Stealer [ThreatFox]")]
    ips, _ = parse_threatfox(TF_CSV)
    assert "45.9.148.10" in ips


def test_threatfox_hashes_go_to_signature_db(tmp_path, monkeypatch):
    from antivir import updater

    def fake_download(url, dest, key="", progress=None):
        if "threatfox" in url:
            dest.write_text("\n".join(TF_CSV), encoding="utf-8")
        else:
            dest.write_text("# prázdné\n", encoding="utf-8")

    monkeypatch.setattr(updater, "_download", fake_download)
    db = SignatureDB(tmp_path / "s.db")
    bl = Blocklist(tmp_path / "bl.json")
    updater.update_network_lists(bl, auth_key="k", sigdb=db)
    assert bl.hashes_added == 1
    assert db.lookup(SHA_A) == "Lumma Stealer [ThreatFox]"
    assert db.lookup(SHA_B) is None


# ------------------------------------------------- 4. kontrola zabezpečení
def _ids(checks):
    return {c.id: c for c in checks}


def test_security_hardware_checks_good():
    data = {"secure_boot": 1, "tpm": {"present": True, "ok": True, "name": "Trusted Platform Module 2.0"},
            "bitlocker": 1, "hvci": 1, "driver_blocklist": None, "sac": 1,
            "backup": {"folders": {"documents": _win(r"C:\Users\p\OneDrive\Dokumenty")},
                       "onedrive": [_win(r"C:\Users\p\OneDrive")], "file_history": False}}
    c = _ids(security_check.evaluate(data))
    for cid in ("secure_boot", "tpm", "bitlocker", "hvci", "driver_blocklist", "sac", "backup"):
        assert c[cid].status == security_check.OK, cid
    assert "OneDrive (Dokumenty)" in c["backup"].detail


def test_security_hardware_checks_bad():
    data = {"secure_boot": 0, "tpm": {"present": False}, "bitlocker": 2, "hvci": 0, "vbs_running": [],
            "driver_blocklist": 0, "sac": 0,
            "backup": {"folders": {"documents": _win(r"C:\Users\p\Documents")},
                       "onedrive": [_win(r"C:\Users\p\OneDrive")], "file_history": False}}
    c = _ids(security_check.evaluate(data))
    assert c["secure_boot"].status == security_check.WARN
    assert c["tpm"].status == security_check.INFO
    assert c["bitlocker"].status == security_check.INFO and c["bitlocker"].fix_label
    assert c["hvci"].status == security_check.INFO
    assert c["driver_blocklist"].status == security_check.WARN
    assert c["sac"].status == security_check.INFO
    assert c["backup"].status == security_check.WARN
    # pořadí: problémy nahoře
    statuses = [x.status for x in security_check.evaluate(data)]
    assert statuses == sorted(statuses, key=security_check.STATUS_ORDER.get)


def test_backup_file_history_and_missing_data():
    ok, how = security_check.backup_ok({"folders": {}, "onedrive": [], "file_history": True})
    assert ok and how == "Historie souborů"
    # bez údajů (Linux) se nic nepřidá
    assert not {"secure_boot", "tpm", "bitlocker", "backup"} & set(_ids(security_check.evaluate({})))


# ------------------------------------------------------- 3. Mark of the Web
def test_motw_parse_and_source():
    m = motw.parse("[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.org/dl\r\n"
                   "HostUrl=https://cdn.example.com/setup.exe\r\n")
    assert m.zone == 3 and m.from_internet and m.source == "cdn.example.com"
    assert motw.parse("ZoneId=2").from_internet is False
    assert motw.parse("nic") is None
    assert motw.parse("ZoneId=3").source == "internet"


def test_motw_read_with_opener(tmp_path):
    import io

    def opener(path, *a, **kw):
        assert path.endswith(":Zone.Identifier")
        return io.StringIO("[ZoneTransfer]\nZoneId=4\n")

    assert motw.read("x.exe", opener=opener).zone == 4

    def missing(path, *a, **kw):
        raise FileNotFoundError(path)

    assert motw.read("x.exe", opener=missing) is None
    assert motw.is_risky("a.EXE") and motw.is_risky("faktura.iso") and not motw.is_risky("foto.jpg")


def test_realtime_reports_clean_download_once(tmp_path, settings, monkeypatch):
    from antivir.engine import Engine

    eng = Engine(settings)
    events = []
    eng.realtime.on_event = events.append
    f = tmp_path / "setup.exe"
    f.write_bytes(b"MZ" + b"\0" * 200)
    calls = []
    monkeypatch.setattr(motw, "read", lambda p, opener=open: motw.MotW(3, "https://example.com/setup.exe"))
    monkeypatch.setattr(eng.scanner, "scan_file",
                        lambda p, use_defender=False: calls.append(use_defender) or
                        __import__("antivir.scanner", fromlist=["ScanResult"]).ScanResult(p, "clean", sha256=SHA_A))
    settings.set("defender_realtime", False)
    ev = eng.realtime.check_now(str(f))
    assert ev is not None and ev.action == "downloaded" and ev.origin.source == "example.com"
    assert calls == [True]  # programy z internetu vždy ověří i Defender
    assert eng.realtime.check_now(str(f)) is None  # stejný soubor se nehlásí znovu
    settings.set("motw_check", False)
    assert eng.realtime.check_now(str(tmp_path / "other.exe")) is None


# --------------------------------------------------- 5. přílohy e-mailů
def test_email_attachment_folders_added(tmp_path, settings, monkeypatch):
    from antivir import realtime

    att = tmp_path / "Content.Outlook"
    att.mkdir()
    dl = tmp_path / "Downloads"
    dl.mkdir()
    monkeypatch.setattr(realtime, "attachment_folders", lambda: [str(att)])
    settings.set("watch_folders", [str(dl)])
    from antivir.engine import Engine

    eng = Engine(settings)
    try:
        assert set(eng.realtime.start()) == {str(dl), str(att)}
    finally:
        eng.realtime.stop()
    settings.set("watch_email_attachments", False)
    try:
        assert eng.realtime.start() == [str(dl)]
    finally:
        eng.realtime.stop()


# -------------------------------------------- 6. automatické aktualizace aplikací
def _upd(name, id_, ver="1.0", new="2.0", src="winget"):
    return software_updater.AppUpdate(name, id_, ver, new, src)


def test_auto_candidates_filters():
    items = [_upd("Firefox", "Mozilla.Firefox"), _upd("Zkrácené", "Vendor.VeryLong…"),
             _upd("Neznámá", "Some.App", ver="Unknown"), _upd("Starší", "Old.App", ver="< 2.0"),
             _upd("Vynechaná", "Skip.Me")]
    assert [u.id for u in software_updater.auto_candidates(items, ["skip.me"])] == ["Mozilla.Firefox"]


def test_upgrade_quiet_commands_and_results():
    calls = []

    def runner(cmd, **kw):
        calls.append(cmd)
        assert kw["creationflags"] == winutil.NO_WINDOW
        if "Bad.App" in cmd:
            return subprocess.CompletedProcess(cmd, -1978335189)
        if "Slow.App" in cmd:
            raise subprocess.TimeoutExpired(cmd, 1)
        return subprocess.CompletedProcess(cmd, 0)

    res = software_updater.upgrade_quiet(
        [_upd("A", "Good.App"), _upd("B", "Bad.App"), _upd("C", "Slow.App"), _upd("S", "9NBLGGH4NNS1", src="msstore")],
        runner=runner, exe="winget.exe")
    assert [(r[0].id, r[1]) for r in res] == [("Good.App", True), ("Bad.App", False), ("Slow.App", False),
                                              ("9NBLGGH4NNS1", True)]
    assert res[1][2] == "chyba 0x8a15002b" and res[2][2] == "vypršel čas"
    assert "--silent" in calls[0] and "--disable-interactivity" in calls[0] and "--exact" in calls[0]
    assert calls[3][-2:] == ["--source", "msstore"]


# ------------------------------------------------------ 8. vícevláknový sken
def test_parallel_scan_matches_sequential(tmp_path, settings):
    folder = tmp_path / "data"
    folder.mkdir()
    bad = set()
    for i in range(60):
        f = folder / f"f{i}.exe"
        if i % 15 == 0:
            f.write_bytes(FAKE + bytes([i]))
            bad.add(str(f))
        else:
            f.write_bytes(b"MZ" + os.urandom(64))
    db = SignatureDB(tmp_path / "s.db")
    db.add_many((hashlib.sha256(FAKE + bytes([i])).hexdigest(), "Test.Fake") for i in range(0, 60, 15))
    scanner = Scanner(settings, db, None)
    seq = scanner.scan_paths([str(folder)], workers=1, use_cache=False)
    par = scanner.scan_paths([str(folder)], workers=4, use_cache=False)
    assert seq.files_scanned == par.files_scanned == 60
    assert {r.path for r in seq.threats} == {r.path for r in par.threats} == bad


def test_parallel_scan_cancel(tmp_path, settings):
    import threading
    import time

    from antivir.scanner import ScanResult

    folder = tmp_path / "d"
    folder.mkdir()
    for i in range(40):
        (folder / f"{i}.exe").write_bytes(b"MZ" + bytes([i]))
    cancel = threading.Event()
    calls = []
    scanner = Scanner(settings, SignatureDB(tmp_path / "s.db"), None)

    def slow_scan(path, use_defender=False):
        calls.append(path)
        if len(calls) >= 5:
            cancel.set()
        time.sleep(0.02)
        return ScanResult(path, "clean")

    scanner.scan_file = slow_scan
    summary = scanner.scan_paths([str(folder)], cancel=cancel, workers=3, use_cache=False)
    assert summary.cancelled and summary.files_scanned < 40 and len(calls) < 40


def test_scan_workers_setting(settings, tmp_path):
    scanner = Scanner(settings, SignatureDB(tmp_path / "s.db"), None)
    assert 1 <= scanner.scan_workers() <= 4
    settings.set("scan_threads", 2)
    assert scanner.scan_workers() == 2


# ---------------------------------------------------------- 7. štít chování
def test_behavior_skips_unwatched_processes(monkeypatch):
    class FakeProc:
        reads = 0

        def __init__(self, pid):
            self.pid = pid

        def oneshot(self):
            import contextlib

            return contextlib.nullcontext()

        def name(self):
            return {10: "notepad.exe", 11: "powershell.exe", 1: "winword.exe"}[self.pid]

        def exe(self):
            FakeProc.reads += 1
            return "C:/x.exe"

        def cmdline(self):
            return ["powershell", "-enc", "A" * 60]

        def ppid(self):
            return 1

    monkeypatch.setattr(behavior.psutil, "Process", FakeProc)

    class S:
        def get(self, k):
            return []

    mon = behavior.BehaviorMonitor(S())
    assert mon.check_pid(10) is None and FakeProc.reads == 0
    alert = mon.check_pid(11)
    assert alert is not None and alert.rule_id == "encoded_ps" and FakeProc.reads == 1
    assert "notepad.exe" not in behavior.WATCHED and "powershell.exe" in behavior.WATCHED


def test_device_guard_uses_poll_with_custom_reader():
    from antivir.privacy import DeviceGuard, DeviceUse

    uses = [DeviceUse("webcam", "spy.exe", False, None, None, "")]
    g = DeviceGuard(reader=lambda: [])
    g._active = set()
    g.reader = lambda: [type("U", (), {"device": "webcam", "app": "x", "active": True})()]
    assert len(g.poll()) == 1 and g.poll() == []
    assert uses  # typ DeviceUse lze sestavit


# ------------------------------------------------------------ 9. diagnostika
def test_diagnostics_redacts_secrets(tmp_path):
    base = tmp_path / "base"
    base.mkdir()
    (base / "antivir.log").write_text(
        "INFO stahuji https://mb-api.abuse.ch/v2/files/exports/SECRETKEY123/recent.csv\nVT klíč abcdef0123\n",
        encoding="utf-8")
    (base / "events.jsonl").write_text('{"text": "ok"}\n', encoding="utf-8")
    data = {"abusech_auth_key": "SECRETKEY123", "vt_api_key": "dpapi:xyz", "github_token": "", "theme": "dark"}
    out = diagnostics.create(tmp_path, data, {"Signatur": 5}, secrets=["abcdef0123"], base=base)
    with zipfile.ZipFile(out) as zf:
        names = set(zf.namelist())
        settings = json.loads(zf.read("settings.json"))
        log = zf.read("antivir.log").decode("utf-8")
        info = zf.read("system.txt").decode("utf-8")
    assert names == {"system.txt", "settings.json", "antivir.log", "events.jsonl"}
    assert settings == {"abusech_auth_key": "***", "vt_api_key": "***", "github_token": "", "theme": "dark"}
    assert "SECRETKEY123" not in log and "abcdef0123" not in log and "***" in log
    assert "Signatur: 5" in info and "Antivir" in info


# ------------------------------------------------------- 10. oznámení Windows
def test_toast_xml_is_escaped_and_valid():
    x = toast.build_xml('Hrozba <b>&"', "soubor C:\\a&b.exe", [("Do karantény", "antivir:act/abcdefghij")],
                        important=True)
    doc = xml.dom.minidom.parseString(x)
    texts = [t.firstChild.data for t in doc.getElementsByTagName("text")]
    assert texts == ['Hrozba <b>&"', "soubor C:\\a&b.exe"]
    assert doc.documentElement.getAttribute("scenario") == "reminder"
    action = doc.getElementsByTagName("action")[0]
    assert action.getAttribute("arguments") == "antivir:act/abcdefghij"
    assert "scenario" not in toast.build_xml("a", "b")  # bez tlačítek se nepoužije


def test_toast_uri_parsing_is_strict():
    assert toast.parse_uri("antivir:page/quarantine") == ("page", "quarantine")
    assert toast.parse_uri('"antivir:show/"') == ("show", "")
    assert toast.parse_uri("antivir:act/AbC-_12345678") == ("act", "AbC-_12345678")
    assert toast.parse_uri("antivir:scan/quick") == ("scan", "quick")
    for bad in ("antivir:page/evil", "antivir:act/short", "antivir:kill/123", "http://x", "antivir:page/../x", ""):
        assert toast.parse_uri(bad) is None, bad


def test_toast_action_registry_one_shot():
    reg = toast.ActionRegistry(limit=2)
    hits = []
    _, uri1 = reg.add("A", lambda: hits.append(1))
    _, uri2 = reg.add("B", lambda: hits.append(2))
    _, uri3 = reg.add("C", lambda: hits.append(3))
    t1, t3 = uri1.split("/")[-1], uri3.split("/")[-1]
    assert toast.parse_uri(uri3) == ("act", t3)
    assert reg.pop(t1) is None  # nejstarší vypadla (limit)
    reg.pop(t3)()
    assert hits == [3] and reg.pop(t3) is None
    assert uri2


def test_toast_show_fallback():
    import threading

    done = threading.Event()
    toast.show("T", "M", runner=lambda script, timeout: (1, ""), fallback=done.set)
    assert done.wait(5)
    ok = threading.Event()
    toast.show("T", "M", runner=lambda script, timeout: (ok.set() or 0, ""), fallback=lambda: pytest.fail("x"))
    assert ok.wait(5)


def test_ipc_uri_roundtrip():
    from antivir import ipc

    ipc.send("uri", uri="antivir:page/quarantine")
    reqs = ipc.receive()
    assert reqs and reqs[0]["action"] == "uri" and reqs[0]["uri"] == "antivir:page/quarantine"


# ----------------------------------------------------------- 11. tmavý vzhled
def test_resolve_theme():
    pytest.importorskip("tkinter")
    from antivir.gui import common

    assert common.resolve_theme("dark", False) == "dark"
    assert common.resolve_theme("light", True) == "light"
    assert common.resolve_theme("system", True) == "dark"
    assert common.resolve_theme(None, False) == "light"
