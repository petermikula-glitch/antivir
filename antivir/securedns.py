"""Bezpečné DNS: přepnutí na DNS server, který blokuje škodlivé domény, se šifrováním (DoH).

Windows 11 umí DNS over HTTPS. Pro servery ze svého seznamu známých poskytovatelů
(Quad9, Cloudflare, Google…) šifrování zapne automaticky, pokud je povoleno
„automatické povýšení“ (AutoUpgrade). Windows 10 šifrování systémově neumí –
server se tam nastaví bez šifrování (blokování škodlivých domén funguje i tak).
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass

from . import winutil
from .config import IS_WINDOWS, data_dir

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Provider:
    id: str
    name: str
    description: str
    ipv4: tuple[str, ...]
    ipv6: tuple[str, ...]
    doh: str


PROVIDERS = {
    "quad9": Provider("quad9", "Quad9", "Blokuje škodlivé a podvodné domény, nesbírá osobní údaje (Švýcarsko).",
                      ("9.9.9.9", "149.112.112.112"), ("2620:fe::fe", "2620:fe::9"),
                      "https://dns.quad9.net/dns-query"),
    "cloudflare": Provider("cloudflare", "Cloudflare (ochrana před malwarem)",
                           "Rychlé DNS 1.1.1.2 s blokováním malwaru.",
                           ("1.1.1.2", "1.0.0.2"), ("2606:4700:4700::1112", "2606:4700:4700::1002"),
                           "https://security.cloudflare-dns.com/dns-query"),
    "cloudflare_family": Provider("cloudflare_family", "Cloudflare pro rodiny",
                                  "Blokuje malware i obsah pro dospělé.",
                                  ("1.1.1.3", "1.0.0.3"), ("2606:4700:4700::1113", "2606:4700:4700::1003"),
                                  "https://family.cloudflare-dns.com/dns-query"),
}

SNAPSHOT = "dns_snapshot.json"

STATUS_SCRIPT = r"""
$r = @{ adapters = @(); doh = @() }
try {
  $up = Get-NetAdapter -Physical -ErrorAction Stop | Where-Object Status -eq 'Up'
  foreach ($a in $up) {
    $v4 = (Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses
    $v6 = (Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses
    $dhcp = $true
    try { $p = Get-ItemProperty -Path ("HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\" + $a.InterfaceGuid) -ErrorAction Stop
          if ($p.NameServer) { $dhcp = $false } } catch {}
    $r.adapters += @{ index = $a.ifIndex; name = [string]$a.Name; v4 = @($v4); v6 = @($v6); dhcp = $dhcp }
  }
} catch { $r.error = $_.Exception.Message }
try { $r.doh = @(Get-DnsClientDohServerAddress -ErrorAction Stop | ForEach-Object {
  @{ ip = [string]$_.ServerAddress; template = [string]$_.DohTemplate; auto = [bool]$_.AutoUpgrade } }) } catch { $r.nodoh = $true }
$r | ConvertTo-Json -Depth 4 -Compress
"""


def get_status() -> dict:
    if not IS_WINDOWS:
        return {}
    data = winutil.powershell_json(STATUS_SCRIPT, timeout=60) or {}
    for key in ("adapters", "doh"):
        v = data.get(key) or []
        data[key] = [v] if isinstance(v, dict) else v
    for a in data["adapters"]:
        for fam in ("v4", "v6"):
            v = a.get(fam) or []
            a[fam] = [v] if isinstance(v, str) else v
    return data


def active_provider(status: dict) -> str | None:
    """ID poskytovatele, pokud ho používají všechny aktivní adaptéry."""
    adapters = status.get("adapters") or []
    if not adapters:
        return None
    for pid, p in PROVIDERS.items():
        if all(a.get("v4") and set(a["v4"]) <= set(p.ipv4) for a in adapters):
            return pid
    return None


def encrypted(status: dict, provider: str) -> bool:
    p = PROVIDERS[provider]
    doh = {d.get("ip"): d for d in status.get("doh") or []}
    return all(doh.get(ip, {}).get("auto") and doh.get(ip, {}).get("template") for ip in p.ipv4)


def _snapshot_path():
    return data_dir() / SNAPSHOT


def has_snapshot() -> bool:
    return _snapshot_path().exists()


def apply(provider: str, status: dict | None = None) -> bool:
    p = PROVIDERS[provider]
    status = status if status is not None else get_status()
    adapters = status.get("adapters") or []
    if not adapters:
        raise RuntimeError("Nebyl nalezen žádný aktivní síťový adaptér.")
    if not has_snapshot():
        _snapshot_path().write_text(json.dumps(adapters, ensure_ascii=False), encoding="utf-8")
    q = winutil.ps_quote
    lines = ["$ErrorActionPreference = 'Continue'"]
    if not status.get("nodoh"):
        for ip in p.ipv4 + p.ipv6:
            lines.append(
                f"if (Get-DnsClientDohServerAddress -ServerAddress {q(ip)} -ErrorAction SilentlyContinue) "
                f"{{ Set-DnsClientDohServerAddress -ServerAddress {q(ip)} -DohTemplate {q(p.doh)} "
                "-AllowFallbackToUdp $false -AutoUpgrade $true | Out-Null } "
                f"else {{ Add-DnsClientDohServerAddress -ServerAddress {q(ip)} -DohTemplate {q(p.doh)} "
                "-AllowFallbackToUdp $false -AutoUpgrade $true | Out-Null }")
    servers = ",".join(q(ip) for ip in p.ipv4 + p.ipv6)
    for a in adapters:
        lines.append(f"Set-DnsClientServerAddress -InterfaceIndex {int(a['index'])} -ServerAddresses @({servers})")
    lines.append("Clear-DnsClientCache")
    ok = winutil.run_elevated_powershell("\n".join(lines), timeout=120)
    log.info("Bezpečné DNS %s: %s", p.name, "nastaveno" if ok else "nenastaveno")
    return ok


def revert() -> bool:
    try:
        adapters = json.loads(_snapshot_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        adapters = get_status().get("adapters") or []
        for a in adapters:
            a["dhcp"] = True
    q = winutil.ps_quote
    lines = []
    for a in adapters:
        idx = int(a["index"])
        if a.get("dhcp", True) or not a.get("v4"):
            lines.append(f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ResetServerAddresses")
        else:
            servers = ",".join(q(ip) for ip in list(a.get("v4") or []) + list(a.get("v6") or []))
            lines.append(f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses @({servers})")
    lines.append("Clear-DnsClientCache")
    ok = winutil.run_elevated_powershell("\n".join(lines), timeout=120)
    if ok:
        _snapshot_path().unlink(missing_ok=True)
    return ok
