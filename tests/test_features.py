import datetime as dt
import hashlib
import os
import sys
import time
from types import SimpleNamespace

import pytest

FAKE = b"antivir-test-sample: tento soubor neni skodlivy"


@pytest.fixture()
def engine(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIVIR_HOME", str(tmp_path / "home"))
    from antivir.config import Settings
    from antivir.engine import Engine

    settings = Settings(tmp_path / "home" / "settings.json")
    settings.set("watch_folders", [])
    eng = Engine(settings)
    eng.sigdb.add_many([(hashlib.sha256(FAKE).hexdigest(), "Test.FakeMalware")])
    return eng


# ------------------------------------------------------------- ransomware
def test_detector_mass_rename():
    from antivir.ransomware import RansomwareDetector, is_suspicious_rename

    assert is_suspicious_rename("a/smlouva.docx", "a/smlouva.docx.locked")
    assert is_suspicious_rename("a/foto.jpg", "a/foto.jpg.x7k2q")
    assert not is_suspicious_rename("a/foto.jpg", "a/dovolena.jpg")
    assert not is_suspicious_rename("a/x.docx.crdownload", "a/x.docx")
    d = RansomwareDetector(threshold=10, window=20)
    reason = None
    for i in range(10):
        reason = d.record("rename", f"/d/f{i}.locked", now=100 + i)
    assert reason and "10" in reason


def test_detector_window_expires():
    from antivir.ransomware import RansomwareDetector

    d = RansomwareDetector(threshold=5, window=10)
    for i in range(20):
        assert d.record("rename", f"f{i}", now=i * 5.0) is None


def test_detector_notes_and_canary():
    from antivir.ransomware import RansomwareDetector, is_encrypted_copy_name, is_ransom_note

    assert is_ransom_note("/x/HOW_TO_DECRYPT.txt")
    assert is_ransom_note("/x/README-RECOVER-FILES.html")
    assert not is_ransom_note("/x/poznamky.txt")
    assert is_encrypted_copy_name("/x/faktura.pdf.encrypted")
    assert not is_encrypted_copy_name("/x/archiv.tar.gz")
    d = RansomwareDetector()
    assert d.record("note", "/a/HOW_TO_DECRYPT.txt", now=1) is None
    assert d.record("note", "/b/HOW_TO_DECRYPT.txt", now=2) is None
    assert d.record("note", "/c/HOW_TO_DECRYPT.txt", now=3)
    assert "návnadový" in d.record("canary", "/a/x", now=4)


def test_entropy():
    from antivir.ransomware import entropy

    assert entropy(b"a" * 1000) == 0
    assert entropy(os.urandom(65536)) > 7.9
    assert entropy("Dobrý den, toto je obyčejný text. ".encode() * 100) < 5


def _wait_for(pred, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if pred():
            return True
        time.sleep(0.2)
    return False


def _unhide(path):
    """Ransomware před zápisem odstraní atribut „skrytý“; test to napodobí."""
    if sys.platform == "win32":
        import ctypes

        ctypes.windll.kernel32.SetFileAttributesW(str(path), 0x80)


def test_guard_canary_triggers(engine, tmp_path):
    folder = tmp_path / "Dokumenty"
    folder.mkdir()
    guard = engine.ransomware
    guard.culprit_finder = lambda trusted: []
    alerts = []
    guard.on_alert = alerts.append
    guard.start([str(folder)])
    try:
        canaries = [p for p in folder.iterdir() if "antivir-kontrola" in p.name]
        assert len(canaries) == 2
        # Obnovení stejného obsahu poplach nespustí.
        _unhide(canaries[0])
        canaries[0].write_bytes(canaries[0].read_bytes())
        time.sleep(1.5)
        assert not alerts
        canaries[0].write_bytes(os.urandom(4096))  # „zašifrování“
        assert _wait_for(lambda: alerts)
    finally:
        guard.stop()
        guard.remove_canaries([str(folder)])
    assert "návnadový" in alerts[0].reason
    assert not any("antivir-kontrola" in p.name for p in folder.iterdir())


def test_guard_mass_encryption(engine, tmp_path):
    folder = tmp_path / "Fotky"
    folder.mkdir()
    for i in range(15):
        (folder / f"dokument{i}.txt").write_text("obyčejný text " * 200, encoding="utf-8")
    engine.settings.set("ransomware_canaries", False)
    guard = engine.ransomware
    guard.culprit_finder = lambda trusted: []
    alerts = []
    guard.on_alert = alerts.append
    guard.start([str(folder)])
    try:
        time.sleep(0.5)
        for i in range(15):
            src = folder / f"dokument{i}.txt"
            src.write_bytes(os.urandom(8192))
            src.rename(folder / f"dokument{i}.txt.crypt")
        assert _wait_for(lambda: alerts)
    finally:
        guard.stop()
    assert "podezřele změněno" in alerts[0].reason


def test_protected_process_rules():
    from antivir.ransomware import _is_protected_process

    assert _is_protected_process("explorer.exe", "C:/x/explorer.exe", [])
    assert _is_protected_process("x.exe", "", [])
    assert _is_protected_process("zaloha.exe", "/opt/zaloha.exe", ["/opt/zaloha.exe"])
    assert not _is_protected_process("zlo.exe", "/tmp/zlo.exe", [])


# ------------------------------------------------------------- síťový štít
def test_netshield_parsers():
    from antivir.netshield import parse_hostfile, parse_ip_list, parse_threatfox_csv

    ips = parse_ip_list(["# komentář", "1.2.3.4", "5.6.7.8 # x", "nesmysl", ""], "C2")
    assert ips == {"1.2.3.4": "C2", "5.6.7.8": "C2"}
    tf = parse_threatfox_csv([
        "# ThreatFox",
        '"2025-01-01 00:00:00", "123", "9.9.9.9:443", "ip:port", "botnet_cc", "win.x", "alias", "Cobalt Strike", "100"',
    ])
    assert tf == {"9.9.9.9": "Cobalt Strike [ThreatFox]"}
    hosts = parse_hostfile(["# URLhaus", "127.0.0.1\tzlo.example.com", "127.0.0.1\tlocalhost"])
    assert list(hosts) == ["zlo.example.com"]


def test_netshield_detection(engine):
    from antivir.netshield import NetworkShield

    bl = engine.blocklist
    bl.ips = {"203.0.113.5": "Emotet"}
    bl.domains = {"zlo.example": "malware"}
    alerts = []
    shield = NetworkShield(engine.settings, bl, alerts.append)
    conn = SimpleNamespace(raddr=SimpleNamespace(ip="203.0.113.5", port=443), pid=None)
    ok = SimpleNamespace(raddr=SimpleNamespace(ip="8.8.8.8", port=53), pid=None)
    shield.check_connections([conn, ok, SimpleNamespace(raddr=(), pid=None)])
    shield.check_connections([conn])  # opakovaný poplach se potlačí
    assert len(alerts) == 1 and alerts[0].indicator == "203.0.113.5"
    shield.check_domains(["www.cdn.zlo.example", "seznam.cz"])
    assert alerts[-1].kind == "domain" and alerts[-1].indicator == "www.cdn.zlo.example"


def test_blocklist_update_and_persist(engine, tmp_path):
    from antivir.netshield import Blocklist

    payload = {
        "feodo": "# x\n45.9.148.1\n",
        "threatfox": ('# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias",'
                      '"malware_printable","last_seen_utc","confidence_level"\n'
                      '"2026-12-15 10:00:00", "1", "45.9.148.2:80", "ip:port", "botnet_cc", "win.qakbot", "", '
                      '"QakBot", "", "100"\n'),
        "urlhaus": ('# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n'
                    '"1","2026-12-15 10:00:00","http://bad.example.org/x.exe","online","","malware_download",'
                    '"exe","https://urlhaus.abuse.ch/url/1/","r"\n'),
    }

    def download(url, dest):
        key = "feodo" if "feodo" in url else "threatfox" if "threatfox" in url else "urlhaus"
        dest.write_text(payload[key], encoding="utf-8")

    n = engine.blocklist.update(download, auth_key="tajny-klic")
    assert n == 3 and engine.blocklist.errors == []
    again = Blocklist(engine.blocklist.path)
    assert again.match_ip("45.9.148.2").startswith("QakBot")
    assert again.match_domain("x.bad.example.org")


# ------------------------------------------------------------ autostart
def test_resolve_path(tmp_path):
    from antivir.autoruns import resolve_path

    exe = tmp_path / "Program Files" / "App" / "app.exe"
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"MZ")
    assert resolve_path(f'"{exe}" --tray') == str(exe)
    assert resolve_path(f"{exe} --tray") == str(exe)
    dll = tmp_path / "x.dll"
    dll.write_bytes(b"MZ")
    assert resolve_path(f'rundll32.exe "{dll}",Start') == str(dll)
    assert resolve_path(f"rundll32.exe {dll},Start") == str(dll)


def test_startup_folder_disable_enable(engine, tmp_path, monkeypatch):
    from antivir import autoruns

    folder = tmp_path / "Startup"
    folder.mkdir()
    (folder / "zlo.bat").write_text("echo ahoj", encoding="utf-8")
    entries = autoruns.list_startup_folder([folder])
    assert len(entries) == 1
    entry = entries[0]
    entry.path = autoruns.resolve_path(entry.command)
    autoruns.inspect(entries, engine.scanner, with_signatures=False)
    assert entry.result is not None and entry.result.verdict == "clean"
    assert autoruns.disable(entry)
    assert not (folder / "zlo.bat").exists()
    disabled = autoruns.list_disabled_by_us()
    assert disabled and disabled[0].name == "zlo.bat" and not disabled[0].enabled
    assert autoruns.enable(disabled[0])
    assert (folder / "zlo.bat").exists()
    assert autoruns.list_disabled_by_us() == []


@pytest.mark.skipif(sys.platform != "win32", reason="jen Windows")
def test_windows_listing_runs(engine):
    from antivir import autoruns, processes

    entries = autoruns.list_all()
    autoruns.inspect(entries, engine.scanner)
    procs = processes.scan_processes(engine.scanner, with_signatures=False)
    assert procs


# ------------------------------------------------------------ procesy
def test_scan_processes(engine):
    from antivir import processes

    procs = processes.scan_processes(engine.scanner, with_signatures=False)
    me = [p for p in procs if p.pid == os.getpid()]
    assert me and me[0].result is not None


# ------------------------------------------------------- kontrola zabezpečení
def test_security_evaluate():
    from antivir.security_check import BAD, OK, WARN, decode_product_state, evaluate

    assert decode_product_state(397568) == (True, True)    # Defender zapnutý, aktuální
    assert decode_product_state(393472) == (False, True)   # vypnutý
    assert decode_product_state(397584) == (True, False)   # zapnutý, zastaralý
    data = {
        "av": [{"name": "Windows Defender", "state": 397568}],
        "mp": {"rtp": True, "am": True, "age": 0, "tamper": True},
        "cfa": 0, "pua": 0,
        "fw": [{"name": "Domain", "enabled": True}, {"name": "Public", "enabled": False}],
        "wu": "2000-01-01",
        "uac": 1, "uac_prompt": 5, "rdp_deny": 0, "smb1": True,
        "wifi": {"ssid": "Kavarna", "auth": "Open"},
        "updates": 3,
    }
    checks = {c.id: c for c in evaluate(data)}
    assert checks["antivirus"].status == OK
    assert checks["firewall"].status == BAD and "Public" in checks["firewall"].detail
    assert checks["windows_update"].status == WARN
    assert checks["rdp"].status == WARN
    assert checks["smb1"].status == WARN
    assert checks["wifi"].status == WARN
    assert checks["apps"].status == WARN
    assert checks["pua"].fix_label == "Zapnout"
    ordered = evaluate(data)
    assert ordered[0].status == BAD


def test_security_no_antivirus():
    from antivir.security_check import BAD, evaluate

    # productState 0x40010 = antivirus vypnutý
    checks = {c.id: c for c in evaluate({"av": {"name": "Avast", "state": 0x40010}})}
    assert checks["antivirus"].status == BAD


@pytest.mark.skipif(sys.platform != "win32", reason="jen Windows")
def test_security_gather_windows():
    from antivir.security_check import run_all

    assert run_all()


# ------------------------------------------------------------ nástroje
def test_winget_parser():
    from antivir.software_updater import parse_winget_upgrade

    text = (
        "   - \r   \\ \r"
        "Název                        ID                     Verze        K dispozici  Zdroj\n"
        "------------------------------------------------------------------------------------\n"
        "Mozilla Firefox (x64 cs)     Mozilla.Firefox.cs     132.0.1      133.0        winget\n"
        "7-Zip 23.01 (x64)            7zip.7zip              23.01        24.08        winget\n"
        "Microsoft Visual C++ 2015…   Microsoft.VCRedist.2…  < 14.40      14.42.34433  winget\n"
        "3 aktualizace k dispozici.\n"
    )
    ups = parse_winget_upgrade(text)
    assert [u.id for u in ups] == ["Mozilla.Firefox.cs", "7zip.7zip", "Microsoft.VCRedist.2…"]
    assert ups[0].name == "Mozilla Firefox (x64 cs)" and ups[0].available == "133.0"
    assert ups[2].version == "< 14.40" and not ups[2].id_complete


def test_shredder(tmp_path):
    from antivir.tools import shred_paths

    f = tmp_path / "tajne.txt"
    f.write_bytes(b"heslo123" * 1000)
    d = tmp_path / "slozka" / "pod"
    d.mkdir(parents=True)
    (d / "a.txt").write_text("x")
    done, errors = shred_paths([str(f), str(tmp_path / "slozka")])
    assert done == 2 and not errors
    assert not f.exists() and not (tmp_path / "slozka").exists()
    assert list(tmp_path.iterdir()) == []


def test_pwned_count():
    from antivir.tools import pwned_count

    digest = hashlib.sha1(b"password").hexdigest().upper()
    sent = []

    def fake_fetch(url):
        sent.append(url)
        return f"0000000000000000000000000000000000A:3\r\n{digest[5:]}:9999\r\n"

    assert pwned_count("password", fake_fetch) == 9999
    assert sent[0].endswith(digest[:5])  # odešle se jen 5 znaků otisku
    assert pwned_count("jine-heslo-xyz", fake_fetch) == 0


def test_schedule():
    from antivir.tools import scheduled_scan_due

    now = dt.datetime(2026, 12, 13, 15, 0)  # neděle
    sunday_noon = dt.datetime(2026, 12, 13, 12, 0).timestamp()
    assert scheduled_scan_due("weekly", 6, "12:00", sunday_noon - 3600, now)
    assert not scheduled_scan_due("weekly", 6, "12:00", sunday_noon + 60, now)
    # Dnešní termín 16:00 ještě nenastal a ten minulý (6. 12.) už proběhl.
    assert not scheduled_scan_due("weekly", 6, "16:00", sunday_noon - 3600, now)
    assert scheduled_scan_due("daily", 0, "08:30", dt.datetime(2026, 12, 12, 9, 0).timestamp(), now)
    assert not scheduled_scan_due("off", 0, "08:30", None, now)


def test_usb_guard():
    from antivir.tools import UsbGuard

    drives = ["E:\\"]
    seen = []
    g = UsbGuard(seen.append, lister=lambda: list(drives))
    g._known = set(drives)
    assert g.poll() == []
    drives.append("F:\\")
    assert g.poll() == ["F:\\"] and seen == ["F:\\"]
    drives.remove("F:\\")
    assert g.poll() == []


def test_autorun_inf_on_usb(engine, tmp_path):
    f = tmp_path / "autorun.inf"
    f.write_text("[autorun]\nopen=setup.exe\n", encoding="utf-8")
    assert engine.scanner.scan_file(str(f)).verdict == "suspicious"
