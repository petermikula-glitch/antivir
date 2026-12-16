"""Kontrola domácí sítě: zařízení v místní síti a riziková otevřená rozhraní.

Prohledává se jen soukromý rozsah adres vlastní sítě (nejvýše 254 adres), a to
lehce – pokusem o připojení na několik běžných portů. Používejte jen ve vlastní síti.
"""

from __future__ import annotations

import ipaddress
import logging
import socket
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable

from . import winutil
from .config import IS_WINDOWS

log = logging.getLogger(__name__)

try:
    import psutil
except Exception:  # pragma: no cover
    psutil = None

PORTS = [21, 22, 23, 53, 80, 139, 443, 445, 554, 1883, 3389, 5000, 5900, 7547, 8000, 8009, 8080, 8443, 9100,
         62078]
PORT_NAMES = {21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "web", 139: "NetBIOS", 443: "web (HTTPS)",
              445: "sdílení souborů", 554: "video (RTSP)", 1883: "MQTT", 3389: "vzdálená plocha", 5000: "web/NAS",
              5900: "VNC", 7547: "TR-069", 8000: "web", 8009: "Chromecast", 8080: "web", 8443: "web (HTTPS)",
              9100: "tisk", 62078: "iPhone/iPad"}
VIRTUAL_ADAPTERS = ("vethernet", "virtualbox", "vmware", "hyper-v", "wsl", "docker", "loopback", "tailscale",
                    "zerotier", "vpn", "wireguard", "npcap", "bluetooth")


@dataclass
class Device:
    ip: str
    mac: str = ""
    name: str = ""
    ports: list[int] = field(default_factory=list)
    is_self: bool = False
    is_gateway: bool = False
    kind: str = ""
    risk: str = "ok"  # ok / info / warn / bad
    notes: list[str] = field(default_factory=list)

    @property
    def random_mac(self) -> bool:
        try:
            return bool(int(self.mac.replace("-", ":").split(":")[0], 16) & 0x02)
        except (ValueError, IndexError):
            return False


def local_networks() -> list[tuple[ipaddress.IPv4Network, str]]:
    """[(síť /24 nebo menší, vlastní IP)] aktivních fyzických adaptérů."""
    if psutil is None:
        return []
    stats = psutil.net_if_stats()
    nets = []
    for name, addrs in psutil.net_if_addrs().items():
        if any(v in name.lower() for v in VIRTUAL_ADAPTERS) or (name in stats and not stats[name].isup):
            continue
        for a in addrs:
            if a.family != socket.AF_INET or not a.netmask:
                continue
            try:
                iface = ipaddress.ip_interface(f"{a.address}/{a.netmask}")
            except ValueError:
                continue
            ip = iface.ip
            if not ip.is_private or ip.is_loopback or ip.is_link_local:
                continue
            net = iface.network if iface.network.prefixlen >= 24 else ipaddress.ip_interface(f"{ip}/24").network
            if all(net != n for n, _ in nets):
                nets.append((net, str(ip)))
    return nets


def default_gateway() -> str:
    if not IS_WINDOWS:
        try:
            with open("/proc/net/route") as fh:
                for line in fh.readlines()[1:]:
                    parts = line.split()
                    if parts[1] == "00000000":
                        return socket.inet_ntoa(bytes.fromhex(parts[2])[::-1])
        except (OSError, IndexError, ValueError):
            pass
        return ""
    data = winutil.powershell_json(
        "@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | "
        "Select-Object -First 1 -ExpandProperty NextHop) | ConvertTo-Json -Compress", timeout=20)
    if isinstance(data, list):
        data = data[0] if data else ""
    return data if isinstance(data, str) else ""


def arp_table() -> dict[str, str]:
    if not IS_WINDOWS:
        return {}
    data = winutil.powershell_json(
        "@(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
        "Where-Object { $_.State -ne 'Unreachable' -and $_.LinkLayerAddress -and "
        "$_.LinkLayerAddress -ne '00-00-00-00-00-00' -and $_.LinkLayerAddress -ne 'FF-FF-FF-FF-FF-FF' } | "
        "ForEach-Object { @{ ip = $_.IPAddress; mac = $_.LinkLayerAddress } }) | ConvertTo-Json -Compress",
        timeout=30)
    if isinstance(data, dict):
        data = [data]
    return {d["ip"]: d["mac"] for d in (data or []) if isinstance(d, dict) and d.get("ip")}


def probe(ip: str, ports: list[int] = PORTS, timeout: float = 0.35,
          connect: Callable | None = None) -> tuple[bool, list[int]]:
    """(zařízení odpovídá, otevřené porty). Odmítnuté spojení také znamená, že zařízení existuje."""
    alive, open_ports = False, []
    for port in ports:
        try:
            if connect:
                connect(ip, port, timeout)
            else:
                with socket.create_connection((ip, port), timeout=timeout):
                    pass
            open_ports.append(port)
            alive = True
        except ConnectionRefusedError:
            alive = True
        except OSError:
            continue
    return alive, open_ports


def evaluate(dev: Device) -> Device:
    p = set(dev.ports)
    notes = []
    risk = "ok"

    def raise_to(level):
        nonlocal risk
        order = ["ok", "info", "warn", "bad"]
        if order.index(level) > order.index(risk):
            risk = level

    if 23 in p:
        notes.append("Telnet – nešifrovaný vzdálený přístup, častý cíl botnetů (Mirai). Vypněte ho.")
        raise_to("bad")
    if 21 in p:
        notes.append("FTP – přenáší hesla nešifrovaně.")
        raise_to("warn")
    if 5900 in p:
        notes.append("VNC – vzdálené ovládání; ověřte, že má silné heslo.")
        raise_to("warn")
    if 3389 in p and not dev.is_self:
        notes.append("Vzdálená plocha – pokud ji nepoužíváte, vypněte ji.")
        raise_to("warn")
    if 7547 in p:
        notes.append("TR-069 – vzdálená správa poskytovatelem; zneužívaná v minulosti botnety.")
        raise_to("warn")
    if 1883 in p:
        notes.append("MQTT – chytrá domácnost bez šifrování.")
        raise_to("info")
    if 554 in p:
        notes.append("Kamera (RTSP) – změňte výchozí heslo a aktualizujte firmware.")
        raise_to("info")
    if dev.is_gateway and (80 in p or 8080 in p) and not (443 in p or 8443 in p):
        notes.append("Správa routeru jen přes nešifrované HTTP – nastavte silné heslo a aktualizujte firmware.")
        raise_to("info")
    if dev.is_gateway and not notes:
        notes.append("Router – pravidelně aktualizujte firmware a změňte výchozí heslo.")
    dev.risk = risk
    dev.notes = notes
    if not dev.kind:
        dev.kind = guess_kind(dev)
    return dev


def guess_kind(dev: Device) -> str:
    p = set(dev.ports)
    if dev.is_self:
        return "tento počítač"
    if dev.is_gateway:
        return "router"
    if 9100 in p:
        return "tiskárna"
    if 554 in p:
        return "kamera"
    if 62078 in p:
        return "iPhone/iPad"
    if 8009 in p:
        return "Chromecast / TV"
    if 5000 in p and 445 in p:
        return "NAS"
    if 445 in p or 3389 in p or 139 in p:
        return "počítač"
    if dev.random_mac:
        return "telefon / tablet"
    return ""


def scan(progress: Callable[[int, int], None] | None = None, cancel: threading.Event | None = None,
         prober=probe) -> list[Device]:
    nets = local_networks()
    if not nets:
        return []
    gateway = default_gateway()
    own = {ip for _, ip in nets}
    hosts = []
    for net, _ in nets:
        hosts += [str(h) for h in net.hosts()][:254]
    done = [0]
    lock = threading.Lock()
    found: dict[str, Device] = {}

    def work(ip):
        if cancel is not None and cancel.is_set():
            return
        alive, ports = prober(ip)
        with lock:
            done[0] += 1
            if progress:
                progress(done[0], len(hosts))
            if alive or ip in own:
                found[ip] = Device(ip, ports=ports, is_self=ip in own, is_gateway=ip == gateway)

    with ThreadPoolExecutor(max_workers=64) as pool:
        list(pool.map(work, hosts))
    for ip, mac in arp_table().items():
        if ip in hosts:
            found.setdefault(ip, Device(ip, is_gateway=ip == gateway)).mac = mac

    def name(dev):
        try:
            dev.name = socket.gethostbyaddr(dev.ip)[0]
        except (OSError, UnicodeError):
            pass

    with ThreadPoolExecutor(max_workers=32) as pool:
        list(pool.map(name, found.values()))
    devices = [evaluate(d) for d in found.values()]
    devices.sort(key=lambda d: tuple(int(x) for x in d.ip.split(".")))
    return devices
