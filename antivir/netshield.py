"""Síťový štít: hlídá spojení se známými řídicími servery malwaru (botnety)
a dotazy na nebezpečné domény.

Zdroje (abuse.ch, zdarma):
  - Feodo Tracker – IP adresy řídicích serverů bankovních trojanů a botnetů
  - ThreatFox      – IP:port aktuálních hrozeb
  - URLhaus        – domény šířící malware
"""

from __future__ import annotations

import csv
import ipaddress
import json
import logging
import os
import re
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

from . import winutil
from .config import IS_WINDOWS, Settings

log = logging.getLogger(__name__)

try:
    import psutil
except Exception:  # pragma: no cover
    psutil = None

FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"
THREATFOX_URL = "https://threatfox.abuse.ch/export/csv/ip-port/recent/"
URLHAUS_HOSTS_URL = "https://urlhaus.abuse.ch/downloads/hostfile/"

IP_PORT_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d+)$")
DOMAIN_RE = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,}$")


def parse_ip_list(lines: Iterable[str], name: str) -> dict[str, str]:
    result = {}
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        ip = line.split()[0].split(",")[0]
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        result[ip] = name
    return result


def parse_threatfox_csv(lines: Iterable[str]) -> dict[str, str]:
    result = {}
    data = (line for line in lines if line.strip() and not line.lstrip().startswith("#"))
    for row in csv.reader(data, skipinitialspace=True):
        ip = None
        for cell in row:
            m = IP_PORT_RE.match(cell.strip())
            if m:
                ip = m.group(1)
                break
        if not ip:
            continue
        name = row[7].strip() if len(row) > 7 and row[7].strip() not in ("", "n/a") else "hrozba"
        result[ip] = f"{name} [ThreatFox]"
    return result


def parse_hostfile(lines: Iterable[str]) -> dict[str, str]:
    result = {}
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        domain = (parts[1] if len(parts) > 1 else parts[0]).lower().rstrip(".")
        if DOMAIN_RE.match(domain):
            result[domain] = "šíření malwaru [URLhaus]"
    return result


class Blocklist:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.ips: dict[str, str] = {}
        self.domains: dict[str, str] = {}
        self.updated: str | None = None
        self.load()

    def load(self) -> None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self.ips = data.get("ips", {})
            self.domains = data.get("domains", {})
            self.updated = data.get("updated")
        except (OSError, ValueError):
            pass

    def save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"ips": self.ips, "domains": self.domains, "updated": self.updated}),
                       encoding="utf-8")
        os.replace(tmp, self.path)

    def match_ip(self, ip: str) -> str | None:
        return self.ips.get(ip)

    def match_domain(self, domain: str) -> str | None:
        domain = domain.lower().rstrip(".")
        parts = domain.split(".")
        # Kontrola domény i nadřazených domén (a.b.zlo.com -> b.zlo.com -> zlo.com).
        for i in range(len(parts) - 1):
            hit = self.domains.get(".".join(parts[i:]))
            if hit:
                return hit
        return None

    def update(self, download: Callable[[str, Path], None], progress: Callable[[str], None] | None = None) -> int:
        """Stáhne všechny seznamy. `download(url, cil)` stáhne soubor."""
        ips: dict[str, str] = {}
        domains: dict[str, str] = {}
        errors = []
        with tempfile.TemporaryDirectory() as tmp:
            for url, kind in ((FEODO_URL, "feodo"), (THREATFOX_URL, "threatfox"), (URLHAUS_HOSTS_URL, "urlhaus")):
                dest = Path(tmp) / kind
                try:
                    if progress:
                        progress(f"Stahuji seznam nebezpečných adres ({kind})…")
                    download(url, dest)
                    lines = dest.read_text(encoding="utf-8", errors="ignore").splitlines()
                except Exception as exc:
                    from .updater import short_error

                    errors.append((kind, short_error(exc)))
                    continue
                if kind == "feodo":
                    ips.update(parse_ip_list(lines, "řídicí server botnetu [Feodo Tracker]"))
                elif kind == "threatfox":
                    for ip, name in parse_threatfox_csv(lines).items():
                        ips.setdefault(ip, name)
                else:
                    domains.update(parse_hostfile(lines))
        if not ips and not domains:
            msgs = {m for _, m in errors}
            if len(msgs) == 1:
                raise RuntimeError(f"{', '.join(k for k, _ in errors)}: {msgs.pop()}")
            raise RuntimeError("; ".join(f"{k}: {m}" for k, m in errors) or "žádná data")
        if ips:
            self.ips = ips
        if domains:
            self.domains = domains
        self.updated = time.strftime("%Y-%m-%d %H:%M:%S")
        self.save()
        if errors:
            log.warning("Některé síťové seznamy se nepodařilo stáhnout: %s", "; ".join(f"{k}: {m}" for k, m in errors))
        return len(self.ips) + len(self.domains)


@dataclass
class NetAlert:
    kind: str          # "ip" nebo "domain"
    indicator: str     # IP adresa nebo doména
    threat: str
    pid: int | None = None
    process: str = ""
    exe: str = ""
    port: int | None = None


class NetworkShield:
    def __init__(self, settings: Settings, blocklist: Blocklist,
                 on_alert: Callable[[NetAlert], None] | None = None):
        self.settings = settings
        self.blocklist = blocklist
        self.on_alert = on_alert
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._seen: dict[tuple, float] = {}
        self.conn_interval = 5.0
        self.dns_interval = 120.0

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    @property
    def available(self) -> bool:
        return psutil is not None

    def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="netshield", daemon=True)
        self._thread.start()
        log.info("Síťový štít zapnut (%d IP, %d domén)", len(self.blocklist.ips), len(self.blocklist.domains))

    def stop(self) -> None:
        if not self.running:
            return
        self._stop.set()
        self._thread.join(timeout=5)
        self._thread = None
        log.info("Síťový štít vypnut")

    def _run(self) -> None:
        last_dns = 0.0
        while not self._stop.is_set():
            try:
                self.check_connections(self._connections())
                if IS_WINDOWS and time.monotonic() - last_dns > self.dns_interval:
                    last_dns = time.monotonic()
                    self.check_domains(self._dns_cache())
            except Exception:
                log.exception("Chyba síťového štítu")
            self._stop.wait(self.conn_interval)

    @staticmethod
    def _connections():
        if psutil is None:
            return []
        try:
            return psutil.net_connections(kind="inet")
        except (psutil.Error, OSError):
            return []

    @staticmethod
    def _dns_cache() -> list[str]:
        data = winutil.powershell_json(
            "@(Get-DnsClientCache -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Entry -Unique) "
            "| ConvertTo-Json -Compress", timeout=30)
        if isinstance(data, str):
            return [data]
        return [d for d in (data or []) if isinstance(d, str)]

    def _fresh(self, key: tuple) -> bool:
        now = time.monotonic()
        if now - self._seen.get(key, -1e9) < 600:
            return False
        self._seen[key] = now
        return True

    def check_connections(self, conns) -> list[NetAlert]:
        alerts = []
        for c in conns:
            raddr = getattr(c, "raddr", None)
            if not raddr:
                continue
            ip = raddr.ip if hasattr(raddr, "ip") else raddr[0]
            port = raddr.port if hasattr(raddr, "port") else raddr[1]
            threat = self.blocklist.match_ip(ip)
            if not threat or not self._fresh(("ip", c.pid, ip)):
                continue
            name, exe = "", ""
            if c.pid and psutil is not None:
                try:
                    p = psutil.Process(c.pid)
                    name, exe = p.name(), p.exe()
                except (psutil.Error, OSError):
                    pass
            alert = NetAlert("ip", ip, threat, c.pid, name, exe, port)
            alerts.append(alert)
            self._emit(alert)
        return alerts

    def check_domains(self, domains: Iterable[str]) -> list[NetAlert]:
        alerts = []
        for d in domains:
            threat = self.blocklist.match_domain(d)
            if threat and self._fresh(("dns", d)):
                alert = NetAlert("domain", d, threat)
                alerts.append(alert)
                self._emit(alert)
        return alerts

    def _emit(self, alert: NetAlert) -> None:
        log.warning("Síťový štít: %s %s (%s) proces %s", alert.kind, alert.indicator, alert.threat,
                    alert.process or "?")
        if self.on_alert:
            try:
                self.on_alert(alert)
            except Exception:
                log.exception("Chyba v obsluze síťového poplachu")


def block_ip_firewall(ip: str) -> bool:
    """Zablokuje IP adresu ve Windows Firewallu (vyžaduje potvrzení správce)."""
    ipaddress.ip_address(ip)  # ověření vstupu
    name = winutil.ps_quote(f"Antivir – blokace {ip}")
    return winutil.run_elevated_powershell(
        f"New-NetFirewallRule -DisplayName {name} -Direction Outbound -RemoteAddress {ip} -Action Block | Out-Null\n"
        f"New-NetFirewallRule -DisplayName {name} -Direction Inbound -RemoteAddress {ip} -Action Block | Out-Null"
    )
