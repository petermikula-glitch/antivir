"""Síťový štít: hlídá spojení se známými řídicími servery malwaru (botnety)
a dotazy na nebezpečné domény.

Zdroje (abuse.ch, zdarma):
  - Feodo Tracker – IP adresy řídicích serverů bankovních trojanů a botnetů
  - ThreatFox      – IP:port aktuálních hrozeb
  - URLhaus        – domény šířící malware
"""

from __future__ import annotations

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
from urllib.parse import urlsplit

from . import winutil
from .config import IS_WINDOWS, Settings

log = logging.getLogger(__name__)

try:
    import psutil
except Exception:  # pragma: no cover
    psutil = None

FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"  # stále bez klíče
# ThreatFox a URLhaus: exporty s Auth-Key v adrese (updater.export_url); staré bez klíče vrací 410.

# Sdílené hostingy a zkracovače odkazů: malware se z nich sice šíří, ale zablokování celé
# domény by hlásilo poplach u běžných stránek (GitHub, Disk Google, Discord…).
SHARED_HOSTS = (
    "github.com", "githubusercontent.com", "github.io", "gitlab.com", "bitbucket.org", "sourceforge.net",
    "google.com", "googleusercontent.com", "googleapis.com", "gstatic.com", "goo.gl", "youtube.com",
    "microsoft.com", "live.com", "office.com", "sharepoint.com", "onedrive.com", "1drv.ms", "windows.net",
    "azureedge.net", "amazonaws.com", "dropbox.com", "dropboxusercontent.com", "discord.com", "discordapp.com",
    "discordapp.net", "telegram.org", "t.me", "mediafire.com", "mega.nz", "mega.io", "pastebin.com", "paste.ee",
    "yandex.ru", "yandex.net", "archive.org", "apple.com", "icloud.com", "facebook.com", "fbcdn.net",
    "whatsapp.net", "jsdelivr.net", "unpkg.com", "wetransfer.com", "cloudflare.com", "bit.ly", "tinyurl.com",
    "t.co", "is.gd", "cutt.ly", "rb.gy", "shorturl.at", "localhost",
)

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


def is_shared_host(domain: str) -> bool:
    domain = domain.lower().rstrip(".")
    return any(domain == h or domain.endswith("." + h) for h in SHARED_HOSTS)


def _public_ip(text: str) -> str | None:
    try:
        ip = ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        return None
    return str(ip) if ip.is_global else None


def host_of(url: str) -> str:
    try:
        return (urlsplit(url if "://" in url else "http://" + url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _add_host(host: str, name: str, ips: dict, domains: dict) -> None:
    if not host:
        return
    ip = _public_ip(host)
    if ip:
        ips.setdefault(ip, name)
    elif DOMAIN_RE.match(host) and not is_shared_host(host):
        domains.setdefault(host, name)


def parse_threatfox(lines: Iterable[str]) -> tuple[dict[str, str], dict[str, str]]:
    """Export ThreatFox (CSV) → (IP adresy, domény). Bere IOC typu ip:port, domain a url."""
    from .updater import EMPTY, col, csv_records

    ips: dict[str, str] = {}
    domains: dict[str, str] = {}
    for header, row in csv_records(lines):
        value = col(header, row, "ioc_value", "ioc")
        kind = col(header, row, "ioc_type").lower()
        name = col(header, row, "malware_printable", "malware")
        conf = col(header, row, "confidence_level")
        if not header or not value:
            value = next((c for c in row if IP_PORT_RE.match(c)), "")
            kind = "ip:port" if value else ""
            name = row[7] if len(row) > 7 else ""
        if conf.isdigit() and int(conf) < 50:
            continue
        label = f"{name if name.lower() not in EMPTY else 'hrozba'} [ThreatFox]"
        if kind == "ip:port":
            m = IP_PORT_RE.match(value)
            ip = _public_ip(m.group(1)) if m else None
            if ip:
                ips.setdefault(ip, label)
        elif kind == "domain":
            _add_host(value.lower().rstrip("."), label, ips, domains)
        elif kind == "url":
            _add_host(host_of(value), label, ips, domains)
    return ips, domains


def parse_threatfox_hashes(lines: Iterable[str]) -> list[tuple[str, str]]:
    """Otisky SHA-256 malwaru z exportu ThreatFox → [(sha256, název)] pro databázi virů."""
    from .updater import EMPTY, HEX64, col, csv_records

    result = []
    for header, row in csv_records(lines):
        if not header:
            continue
        value = col(header, row, "ioc_value", "ioc").lower()
        if col(header, row, "ioc_type").lower() != "sha256_hash" or not HEX64.match(value):
            continue
        conf = col(header, row, "confidence_level")
        if conf.isdigit() and int(conf) < 50:
            continue
        name = col(header, row, "malware_printable", "malware")
        result.append((value, f"{name if name.lower() not in EMPTY else 'Malware'} [ThreatFox]"))
    return result


def parse_threatfox_csv(lines: Iterable[str]) -> dict[str, str]:
    return parse_threatfox(lines)[0]


def parse_urlhaus_csv(lines: Iterable[str]) -> tuple[dict[str, str], dict[str, str]]:
    """Export URLhaus (CSV s adresami URL) → (IP adresy, domény) serverů, které šíří malware."""
    from .updater import col, csv_records

    ips: dict[str, str] = {}
    domains: dict[str, str] = {}
    for header, row in csv_records(lines):
        url = col(header, row, "url") or next((c for c in row if "://" in c), "")
        status = col(header, row, "url_status").lower()
        if not url or status == "offline":
            continue
        threat = col(header, row, "threat")
        label = "šíření malwaru [URLhaus]" if not threat or threat == "malware_download" else f"{threat} [URLhaus]"
        _add_host(host_of(url), label, ips, domains)
    return ips, domains


def parse_hostfile(lines: Iterable[str]) -> dict[str, str]:
    result = {}
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        domain = (parts[1] if len(parts) > 1 else parts[0]).lower().rstrip(".")
        if DOMAIN_RE.match(domain) and not is_shared_host(domain):
            result[domain] = "šíření malwaru [URLhaus]"
    return result


class Blocklist:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.ips: dict[str, str] = {}
        self.domains: dict[str, str] = {}
        self.updated: str | None = None
        self.errors: list[tuple[str, str]] = []
        self.hashes: list[tuple[str, str]] = []
        self.hashes_added = 0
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

    def update(self, download: Callable[[str, Path], None], progress: Callable[[str], None] | None = None,
               auth_key: str = "") -> int:
        """Stáhne všechny seznamy. `download(url, cil)` stáhne soubor."""
        from .updater import KEY_HINT, export_url, short_error

        ips: dict[str, str] = {}
        domains: dict[str, str] = {}
        hashes: list[tuple[str, str]] = []
        errors = []
        sources = [("feodo", FEODO_URL)]
        for kind in ("threatfox", "urlhaus"):
            if auth_key:
                sources.append((kind, export_url(kind, auth_key)))
            else:
                errors.append((kind, KEY_HINT))
        with tempfile.TemporaryDirectory() as tmp:
            for kind, url in sources:
                dest = Path(tmp) / kind
                try:
                    if progress:
                        progress(f"Stahuji seznam nebezpečných adres ({kind})…")
                    download(url, dest)
                    from .updater import _lines

                    lines = list(_lines(dest))
                except Exception as exc:
                    errors.append((kind, short_error(exc)))
                    continue
                if kind == "feodo":
                    ips.update(parse_ip_list(lines, "řídicí server botnetu [Feodo Tracker]"))
                else:
                    if kind == "threatfox":
                        hashes = parse_threatfox_hashes(lines)
                    new_ips, new_domains = (parse_threatfox if kind == "threatfox" else parse_urlhaus_csv)(lines)
                    for ip, name in new_ips.items():
                        ips.setdefault(ip, name)
                    for d, name in new_domains.items():
                        domains.setdefault(d, name)
        self.errors = errors
        self.hashes = hashes
        if not ips and not domains:
            errors.sort(key=lambda e: ["feodo", "threatfox", "urlhaus"].index(e[0]))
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
