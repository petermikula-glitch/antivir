"""Testy funkcí verze 1.4: kamera/mikrofon, sandbox, domácí síť, bezpečné DNS, týdenní zpráva."""

from __future__ import annotations

import socket
import time
import xml.dom.minidom
from datetime import datetime, timezone

import pytest

from antivir import lan, privacy, report, sandbox, securedns
from antivir.history import EventHistory


@pytest.fixture(autouse=True)
def _data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTIVIR_HOME", str(tmp_path / "data"))


# ------------------------------------------------------------ kamera/mikrofon
def _ft(dt: datetime) -> int:
    return int((dt - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 10_000_000)


def test_filetime_conversion():
    dt = datetime(2026, 12, 15, 10, 30, tzinfo=timezone.utc)
    assert privacy.filetime(_ft(dt)) == dt
    assert privacy.filetime(0) is None
    assert privacy.filetime("x") is None


def test_parse_entry_active_and_names():
    start = _ft(datetime(2026, 12, 15, 10, 0, tzinfo=timezone.utc))
    u = privacy.parse_entry("webcam", r"C:#Users#pavel#AppData#Local#Temp#spy.exe", False,
                            {"LastUsedTimeStart": start, "LastUsedTimeStop": 0})
    assert u.active and u.name == "spy.exe" and u.path == r"C:\Users\pavel\AppData\Local\Temp\spy.exe"
    assert not u.known
    done = privacy.parse_entry("microphone", "Microsoft.WindowsCamera_8wekyb3d8bbwe", True,
                               {"LastUsedTimeStart": start, "LastUsedTimeStop": start + 10})
    assert not done.active and done.name == "Microsoft.WindowsCamera" and done.known and done.path == ""
    zoom = privacy.parse_entry("webcam", r"C:#Program Files#Zoom#bin#Zoom.exe", False, {"LastUsedTimeStart": start})
    assert zoom.known


def test_device_guard_reports_only_new_use():
    start = datetime(2026, 12, 15, tzinfo=timezone.utc)
    state = {"uses": [privacy.DeviceUse("webcam", "already", False, start, None)]}
    seen = []
    guard = privacy.DeviceGuard(on_start=seen.append, reader=lambda: state["uses"])
    guard._active = {(u.device, u.app) for u in state["uses"] if u.active}  # jako při start()
    assert guard.poll() == []
    new = privacy.DeviceUse("microphone", "spy.exe", False, start, None)
    state["uses"] = state["uses"] + [new]
    assert guard.poll() == [new] and seen == [new]
    assert guard.poll() == []  # stále běží – nehlásit znovu
    state["uses"] = [state["uses"][0]]
    guard.poll()
    state["uses"].append(new)
    assert guard.poll() == [new]  # nové zapnutí po vypnutí se hlásí


# ------------------------------------------------------------------ sandbox
def test_sandbox_config_is_valid_and_isolated():
    cfg = sandbox.build_config(r"C:\Data\run & test", "setup <1>.exe")
    doc = xml.dom.minidom.parseString(cfg)
    get = lambda tag: doc.getElementsByTagName(tag)[0].firstChild.data  # noqa: E731
    assert get("Networking") == "Disable"
    assert get("ClipboardRedirection") == "Disable"
    assert get("ReadOnly") == "true"
    assert get("HostFolder") == r"C:\Data\run & test"
    assert get("Command") == 'cmd.exe /c start "" "C:\\Users\\WDAGUtilityAccount\\Desktop\\Antivir\\setup <1>.exe"'
    assert "<Networking>Enable" in sandbox.build_config("x", "a.exe", networking=True)


def test_sandbox_prepare_copies_file(tmp_path):
    src = tmp_path / "vzorek.exe"
    src.write_bytes(b"MZ test")
    wsb = sandbox.prepare(str(src))
    assert wsb.exists() and (wsb.parent / "soubory" / "vzorek.exe").read_bytes() == b"MZ test"
    wsb2 = sandbox.prepare(str(src))
    assert not wsb.parent.exists() and wsb2.exists()  # stará spuštění se uklidí


def test_sandbox_status_non_windows():
    if not sandbox.IS_WINDOWS:
        assert sandbox.status()[0] == "unsupported"


# ------------------------------------------------------------- domácí síť
def test_probe_alive_and_open_ports():
    def fake_connect(ip, port, timeout):
        if port == 80:
            return
        if port == 443:
            raise ConnectionRefusedError
        raise socket.timeout

    alive, ports = lan.probe("192.168.1.5", [22, 80, 443], connect=fake_connect)
    assert alive and ports == [80]
    alive, ports = lan.probe("192.168.1.6", [22], connect=lambda *a: (_ for _ in ()).throw(ConnectionRefusedError()))
    assert alive and ports == []
    alive, _ = lan.probe("192.168.1.7", [22], connect=lambda *a: (_ for _ in ()).throw(socket.timeout()))
    assert not alive


def test_evaluate_risks():
    d = lan.evaluate(lan.Device("192.168.1.20", ports=[23, 80]))
    assert d.risk == "bad" and any("Telnet" in n for n in d.notes)
    cam = lan.evaluate(lan.Device("192.168.1.30", ports=[554]))
    assert cam.risk == "info" and cam.kind == "kamera"
    gw = lan.evaluate(lan.Device("192.168.1.1", ports=[53, 80], is_gateway=True))
    assert gw.kind == "router" and gw.risk == "info"
    me = lan.evaluate(lan.Device("192.168.1.10", ports=[3389, 445], is_self=True))
    assert me.risk == "ok" and me.kind == "tento počítač"
    printer = lan.evaluate(lan.Device("192.168.1.40", ports=[9100, 80]))
    assert printer.kind == "tiskárna" and printer.risk == "ok"


def test_random_mac():
    assert lan.Device("1", mac="DA-A1-19-00-00-01").random_mac
    assert not lan.Device("1", mac="00-1A-2B-3C-4D-5E").random_mac
    assert not lan.Device("1", mac="").random_mac


def test_scan_uses_prober(monkeypatch):
    import ipaddress

    monkeypatch.setattr(lan, "local_networks", lambda: [(ipaddress.ip_network("192.168.50.0/29"), "192.168.50.2")])
    monkeypatch.setattr(lan, "default_gateway", lambda: "192.168.50.1")
    monkeypatch.setattr(lan, "arp_table", lambda: {"192.168.50.4": "DA-00-00-00-00-01"})
    monkeypatch.setattr(lan.socket, "gethostbyaddr", lambda ip: (_ for _ in ()).throw(OSError()))
    alive = {"192.168.50.1": [80, 53], "192.168.50.3": [23]}
    devices = lan.scan(prober=lambda ip: (ip in alive, alive.get(ip, [])))
    by_ip = {d.ip: d for d in devices}
    assert set(by_ip) == {"192.168.50.1", "192.168.50.2", "192.168.50.3", "192.168.50.4"}
    assert by_ip["192.168.50.1"].is_gateway and by_ip["192.168.50.2"].is_self
    assert by_ip["192.168.50.3"].risk == "bad"
    assert by_ip["192.168.50.4"].kind == "telefon / tablet"


# ---------------------------------------------------------- bezpečné DNS
def test_securedns_detection():
    st = {"adapters": [{"index": 5, "name": "Wi-Fi", "v4": ["9.9.9.9", "149.112.112.112"]},
                       {"index": 7, "name": "Ethernet", "v4": ["9.9.9.9"]}],
          "doh": [{"ip": "9.9.9.9", "template": "https://dns.quad9.net/dns-query", "auto": True},
                  {"ip": "149.112.112.112", "template": "https://dns.quad9.net/dns-query", "auto": True}]}
    assert securedns.active_provider(st) == "quad9"
    assert securedns.encrypted(st, "quad9")
    st["doh"][1]["auto"] = False
    assert not securedns.encrypted(st, "quad9")
    st["adapters"][1]["v4"] = ["192.168.1.1"]
    assert securedns.active_provider(st) is None
    assert securedns.active_provider({"adapters": []}) is None


def test_securedns_apply_script(monkeypatch):
    scripts = []
    monkeypatch.setattr(securedns.winutil, "run_elevated_powershell", lambda s, timeout=0: scripts.append(s) or True)
    st = {"adapters": [{"index": 12, "name": "Wi-Fi", "v4": ["192.168.1.1"], "v6": [], "dhcp": True}], "doh": []}
    assert securedns.apply("quad9", st)
    sc = scripts[0]
    assert "Add-DnsClientDohServerAddress -ServerAddress '9.9.9.9'" in sc
    assert "-AutoUpgrade $true" in sc and "https://dns.quad9.net/dns-query" in sc
    assert "Set-DnsClientServerAddress -InterfaceIndex 12" in sc
    assert securedns.has_snapshot()
    assert securedns.revert()
    assert "-ResetServerAddresses" in scripts[1] and not securedns.has_snapshot()


# ---------------------------------------------------------- týdenní zpráva
def test_weekly_report(tmp_path):
    h = EventHistory(tmp_path / "events.jsonl")
    now = time.time()
    h.add("malware", "Souborový štít", "Trojan.Test", r"C:\x\<evil>.exe", "Karanténa", when=now - 3600)
    h.add("malware", "Souborový štít", "starý nález", when=now - 10 * 86400)
    h.add("suspicious", "Štít chování", "PowerShell stahuje kód", when=now - 7200)
    h.add("info", "Čištění PC", "Uvolněno 1,2 GB", when=now - 100)
    st = report.collect(h, now)
    assert st.threats == 1 and st.warnings == 1
    assert st.by_source["Souborový štít"] == 1 and st.infos == ["Uvolněno 1,2 GB"]
    html_text = report.render(st, {"protection": "Jste chráněni", "signatures": 1234567, "checks": [
        ("⚠", "Firewall", "vypnutý")]})
    assert "&lt;evil&gt;.exe" in html_text and "<evil>" not in html_text
    assert "1 234 567" in html_text and "Firewall" in html_text
    path = report.save(html_text, now)
    assert path.exists() and path.suffix == ".html"
    assert report.due(now - 8 * 86400, now) and not report.due(now - 86400, now) and not report.due(None, now)


# ------------------------------------------------- nové exporty abuse.ch (2026)
def test_export_url_puts_key_in_path():
    from antivir.updater import export_url

    assert export_url("bazaar", " ab/c ") == "https://mb-api.abuse.ch/v2/files/exports/ab%2Fc/recent.csv"
    assert export_url("threatfox", "k").startswith("https://threatfox-api.abuse.ch/v2/files/exports/k/")
    assert export_url("urlhaus", "k", "x.zip").endswith("/k/x.zip")


@pytest.fixture()
def sigdb(tmp_path):
    from antivir.signatures import SignatureDB

    return SignatureDB(tmp_path / "sig.db")


def test_signatures_need_key(sigdb):
    from antivir.updater import AuthKeyMissing, short_error, update_signatures

    with pytest.raises(AuthKeyMissing) as exc:
        update_signatures(sigdb, auth_key="")
    assert "auth.abuse.ch" in short_error(exc.value)


def test_signatures_full_falls_back(sigdb, monkeypatch):
    import urllib.error

    from antivir import updater

    tried = []
    sha = "e" * 64

    def fake(url, dest, key="", progress=None):
        tried.append(url.rsplit("/", 1)[1])
        if not url.endswith("recent.csv"):
            raise urllib.error.HTTPError(url, 404, "nf", {}, None)
        assert "/v2/files/exports/KEY/" in url
        dest.write_text('# "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name",'
                        '"file_type_guess","mime_type","signature"\n'
                        f'"2026-12-15 10:00:00","{sha}","x","y","r","a.exe","exe","m","Lumma"\n', encoding="utf-8")

    monkeypatch.setattr(updater, "_download", fake)
    assert updater.update_signatures(sigdb, full=True, auth_key="KEY") == 1
    assert tried == ["full.csv.zip", "full.zip", "recent.csv"]
    assert sigdb.lookup(sha) == "Lumma [MalwareBazaar]"


def test_bazaar_header_with_other_column_order():
    from antivir.updater import parse_bazaar_csv

    sha = "f" * 64
    lines = ["sha256_hash,signature,file_type\n", f"{sha},n/a,dll\n"]
    assert list(parse_bazaar_csv(iter(lines))) == [(sha, "Malware (dll) [MalwareBazaar]")]


def test_threatfox_and_urlhaus_parsers_skip_shared_hosts():
    from antivir.netshield import parse_threatfox, parse_urlhaus_csv

    tf = [
        '# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias",'
        '"malware_printable","last_seen_utc","confidence_level"',
        '"t","1","evil-c2.top","domain","botnet_cc","x","","Remcos","","100"',
        '"t","2","https://raw.githubusercontent.com/a/b/x.exe","url","payload_delivery","x","","Lumma","","100"',
        '"t","3","http://91.92.240.10:8080/gate.php","url","botnet_cc","x","","Vidar","","90"',
        '"t","4","maybe.example.net","domain","botnet_cc","x","","Low","","25"',
        '"t","5","10.0.0.5:443","ip:port","botnet_cc","x","","Priv","","100"',
        '"t","6","' + "a" * 64 + '","sha256_hash","payload","x","","Hash","","100"',
    ]
    ips, domains = parse_threatfox(tf)
    assert domains == {"evil-c2.top": "Remcos [ThreatFox]"}
    assert ips == {"91.92.240.10": "Vidar [ThreatFox]"}
    uh = [
        "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter",
        '"1","d","http://evil-dl.xyz/a.exe","online","","malware_download","","l","r"',
        '"2","d","http://dead.xyz/a.exe","offline","","malware_download","","l","r"',
        '"3","d","https://cdn.discordapp.com/attachments/1/x.exe","online","","malware_download","","l","r"',
        '"4","d","http://103.45.1.9:5000/bins/mozi.m","online","","malware_download","","l","r"',
    ]
    ips, domains = parse_urlhaus_csv(uh)
    assert list(domains) == ["evil-dl.xyz"] and list(ips) == ["103.45.1.9"]


# ------------------------------------------------------ opravy po zkoušce na Windows
def test_net_retry_and_errors():
    import http.client
    import ssl
    import urllib.error

    from antivir import net

    calls = []

    def flaky():
        calls.append(1)
        if len(calls) < 3:
            raise http.client.IncompleteRead(b"x" * 10)
        return "ok"

    assert net.retry(flaky, sleep=lambda s: None) == "ok" and len(calls) == 3
    cert = urllib.error.URLError(ssl.SSLCertVerificationError(1, "[SSL: CERTIFICATE_VERIFY_FAILED] unable to get local"))
    assert not net.is_transient(cert) and "certifikát" in net.describe(cert)
    assert not net.is_transient(urllib.error.HTTPError("u", 404, "nf", {}, None))
    assert net.is_transient(urllib.error.HTTPError("u", 503, "busy", {}, None))
    assert net.describe(OSError(22, "Invalid argument")).startswith("OSError")
    assert net.describe(http.client.IncompleteRead(b"")) == "spojení se přerušilo během stahování"


def test_yara_forge_reads_in_chunks(tmp_path):
    import io
    import zipfile

    from antivir import yara_forge

    rules = b"/* Creation Date: 2026-12-13\n Number of Rules: 1 */\nrule t { condition: false }\n"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("packages/core/yara-rules-core.yar", rules)
    payload = buf.getvalue()
    sizes = []

    class Resp(io.BytesIO):
        def read(self, n=-1):
            sizes.append(n)
            return super().read(n)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    info = yara_forge.update(opener=lambda req, timeout: Resp(payload), validate=lambda p: None)
    assert info == {"date": "2026-12-13", "rules": 1}
    assert all(0 < n <= 1024 * 1024 for n in sizes)


def test_rule_files_are_not_flagged_by_yara(tmp_path):
    from antivir.config import Settings
    from antivir.scanner import Scanner, is_yara_rules
    from antivir.signatures import SignatureDB

    class FakeYara:
        available = True
        fingerprint = "x"

        def match(self, data):
            from antivir.heuristics import Finding

            return [Finding("malware", "yara", "HackTool_Mimikatz")] if b"mimikatz" in data else []

    text = b'rule HackTool_Mimikatz {\n strings: $a = "mimikatz"\n condition: $a\n}\n'
    assert is_yara_rules("default.yar", text) and is_yara_rules("pravidla.txt", text)
    assert not is_yara_rules("nastroj.exe", b"MZ...mimikatz...")
    settings = Settings(tmp_path / "s.json")
    sc = Scanner(settings, SignatureDB(tmp_path / "db"), FakeYara())
    (tmp_path / "default.yar").write_bytes(text)
    (tmp_path / "nastroj.exe").write_bytes(b"MZ mimikatz")
    assert sc.scan_file(str(tmp_path / "default.yar")).verdict == "clean"
    assert sc.scan_file(str(tmp_path / "nastroj.exe")).verdict == "malware"


def test_winget_parser_handles_spaces_and_store_ids():
    from antivir.software_updater import parse_winget_upgrade

    text = (
        "Název   ID   Verze   K dispozici   Zdroj\n" + "-" * 60 + "\n"
        "Adobe Creative Cloud   XPDP264X2DK8NB   6.5.0.348   6.11.0.478.6   msstore\n"
        "Python 3.14.10 (64-bit)   Python.Python.3.14   3.14.10   3.14.11   winget\n"
        "Python Launcher   Python.Launcher   < 3.15.2   3.15.3   winget\n"
        "Visual Studio Build Tools 2022   Microsoft.VisualStudio.2022.BuildTools   17.14.23 (November 2025)"
        "   17.14.47   winget\n"
        "17 upgrades available.\n"
    )
    ups = {u.id: u for u in parse_winget_upgrade(text)}
    assert ups["XPDP264X2DK8NB"].name == "Adobe Creative Cloud" and ups["XPDP264X2DK8NB"].source == "msstore"
    assert ups["Python.Python.3.14"].name == "Python 3.14.10 (64-bit)"
    assert ups["Python.Launcher"].version == "< 3.15.2"
    vs = ups["Microsoft.VisualStudio.2022.BuildTools"]
    assert vs.name == "Visual Studio Build Tools 2022" and vs.version == "17.14.23 (November 2025)"
    assert vs.available == "17.14.47"
