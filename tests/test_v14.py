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
