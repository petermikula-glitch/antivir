"""Kontrola prohlížečů a síťových nastavení proti „únosu“ (hijacking).

Malware a adware často: přesměrují weby přes soubor hosts, nastaví vlastní proxy
nebo DNS server, vnutí prohlížeči domovskou stránku / vyhledávač či rozšíření
přes zásady (policies), nebo upraví zástupce prohlížeče tak, aby otevíral jejich
stránku. Tento modul to vše zkontroluje a u většiny nálezů nabídne opravu.
"""

from __future__ import annotations

import glob
import ipaddress
import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from urllib.parse import urlparse

from . import winutil
from .config import IS_WINDOWS, data_dir
from .security_check import BAD, INFO, OK, UNKNOWN, WARN

log = logging.getLogger(__name__)


@dataclass
class Item:
    id: str
    area: str
    title: str
    status: str
    detail: str
    fix_label: str = ""
    data: dict = field(default_factory=dict)


# ------------------------------------------------------------------- hosts
HOSTS_SENSITIVE = (
    "google.", "gstatic.", "youtube.", "microsoft.", "windowsupdate.", "live.com", "office.", "bing.", "apple.",
    "facebook.", "paypal.", "seznam.", "email.cz", "github.", "virustotal.", "abuse.ch", "avast.", "avg.",
    "eset.", "kaspersky.", "malwarebytes.", "bitdefender.", "norton.", "mcafee.", "sophos.", "trendmicro.",
    "banka", "bank.", "csob.", "kb.cz", "rb.cz", "fio.cz", "airbank.", "moneta.", "mbank.", "unicreditbank.",
)
LOCAL_NAMES = {"localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback"}
DEFAULT_HOSTS = """# Copyright (c) 1993-2009 Microsoft Corp.
#
# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.
#
# localhost name resolution is handled within DNS itself.
#\t127.0.0.1       localhost
#\t::1             localhost
"""


def hosts_path() -> str:
    return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "drivers", "etc", "hosts")


def parse_hosts(text: str) -> list[tuple[str, str]]:
    entries = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        for name in parts[1:]:
            entries.append((parts[0], name.lower()))
    return entries


def check_hosts_entries(entries: list[tuple[str, str]]) -> Item:
    relevant = [(ip, n) for ip, n in entries if n not in LOCAL_NAMES]
    if not relevant:
        return Item("hosts", "Systém", "Soubor hosts", OK, "Bez úprav.")
    blocking = [(ip, n) for ip, n in relevant if ip in ("0.0.0.0", "127.0.0.1", "::1", "::")]
    redirects = [(ip, n) for ip, n in relevant if (ip, n) not in blocking]
    sensitive = [(ip, n) for ip, n in relevant if any(s in n for s in HOSTS_SENSITIVE)]
    if sensitive:
        sample = ", ".join(f"{n} → {ip}" for ip, n in sensitive[:4])
        return Item("hosts", "Systém", "Soubor hosts", BAD,
                    f"Přesměrování nebo blokování důležitých webů ({len(sensitive)}×): {sample}. Malware tak "
                    "blokuje aktualizace antivirů nebo podvrhuje stránky bank.", "Obnovit výchozí", {"n": len(relevant)})
    if redirects:
        sample = ", ".join(f"{n} → {ip}" for ip, n in redirects[:4])
        return Item("hosts", "Systém", "Soubor hosts", WARN,
                    f"Přesměrování domén ({len(redirects)}×): {sample}. Pokud jste je nenastavili vy, obnovte "
                    "výchozí soubor.", "Obnovit výchozí")
    return Item("hosts", "Systém", "Soubor hosts", INFO,
                f"Blokuje {len(blocking)} domén (např. blokování reklam). Pokud jste ho neupravovali, obnovte ho.",
                "Obnovit výchozí")


def check_hosts() -> Item:
    try:
        with open(hosts_path(), encoding="utf-8", errors="ignore") as fh:
            return check_hosts_entries(parse_hosts(fh.read()))
    except OSError as exc:
        return Item("hosts", "Systém", "Soubor hosts", UNKNOWN, f"Nelze přečíst: {exc}")


def reset_hosts() -> bool:
    backup = data_dir() / f"hosts-zaloha-{time.strftime('%Y%m%d-%H%M%S')}.txt"
    try:
        with open(hosts_path(), "rb") as src:
            backup.write_bytes(src.read())
    except OSError:
        pass
    content = DEFAULT_HOSTS.replace("'", "''")
    return winutil.run_elevated_powershell(
        f"Set-Content -LiteralPath {winutil.ps_quote(hosts_path())} -Value '{content}' -Encoding ASCII -Force\n"
        "ipconfig /flushdns | Out-Null")


# ------------------------------------------------------------------- proxy
INET_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"


def _read_proxy() -> dict:
    if not IS_WINDOWS:
        return {}
    import winreg

    out = {}
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INET_KEY) as k:
            for name in ("ProxyEnable", "ProxyServer", "AutoConfigURL"):
                try:
                    out[name] = winreg.QueryValueEx(k, name)[0]
                except OSError:
                    pass
    except OSError:
        pass
    return out


def check_proxy_values(values: dict) -> Item:
    pac = values.get("AutoConfigURL")
    server = values.get("ProxyServer") if values.get("ProxyEnable") == 1 else None
    if not pac and not server:
        return Item("proxy", "Systém", "Proxy server", OK, "Nepoužívá se.")
    what = "; ".join(x for x in (f"proxy {server}" if server else "", f"skript {pac}" if pac else "") if x)
    return Item("proxy", "Systém", "Proxy server", WARN,
                f"Veškerý webový provoz jde přes: {what}. Doma to obvykle není potřeba a malware tak odposlouchává "
                "provoz. V práci to může být v pořádku.", "Vypnout proxy")


def check_proxy() -> Item:
    return check_proxy_values(_read_proxy())


def disable_proxy() -> bool:
    if not IS_WINDOWS:
        return False
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INET_KEY, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 0)
            try:
                winreg.DeleteValue(k, "AutoConfigURL")
            except OSError:
                pass
        return True
    except OSError as exc:
        log.error("Proxy nelze vypnout: %s", exc)
        return False


# --------------------------------------------------------------------- DNS
KNOWN_DNS = {
    "1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare", "1.1.1.2": "Cloudflare (malware)", "1.0.0.2": "Cloudflare",
    "1.1.1.3": "Cloudflare (rodina)", "1.0.0.3": "Cloudflare", "8.8.8.8": "Google", "8.8.4.4": "Google",
    "9.9.9.9": "Quad9", "149.112.112.112": "Quad9", "9.9.9.10": "Quad9", "9.9.9.11": "Quad9",
    "208.67.222.222": "OpenDNS", "208.67.220.220": "OpenDNS", "94.140.14.14": "AdGuard", "94.140.15.15": "AdGuard",
    "185.228.168.9": "CleanBrowsing", "76.76.2.0": "Control D", "76.76.10.0": "Control D",
    "193.17.47.1": "CZ.NIC ODVR", "185.43.135.1": "CZ.NIC ODVR",
    "2606:4700:4700::1111": "Cloudflare", "2606:4700:4700::1001": "Cloudflare", "2001:4860:4860::8888": "Google",
    "2001:4860:4860::8844": "Google", "2620:fe::fe": "Quad9", "2620:fe::9": "Quad9",
    "2001:148f:ffff::1": "CZ.NIC ODVR", "2001:148f:fffe::1": "CZ.NIC ODVR",
}


def classify_dns(server: str) -> str:
    """local / known / unknown"""
    try:
        ip = ipaddress.ip_address(server.split("%")[0])
    except ValueError:
        return "unknown"
    if ip.is_private or ip.is_loopback or ip.is_link_local or (ip.version == 6 and ip.is_site_local):
        return "local"
    return "known" if str(ip) in KNOWN_DNS else "unknown"


def check_dns_servers(servers: list[str]) -> Item:
    if not servers:
        return Item("dns", "Systém", "DNS servery", UNKNOWN, "Nepodařilo se zjistit.")
    unknown = [s for s in servers if classify_dns(s) == "unknown"]
    names = ", ".join(f"{s} ({KNOWN_DNS[s]})" if s in KNOWN_DNS else s for s in servers[:5])
    if unknown:
        return Item("dns", "Systém", "DNS servery", WARN,
                    f"Neznámé veřejné DNS servery: {', '.join(unknown[:4])}. Podvržený DNS server může přesměrovat "
                    "weby (i banku) na podvodné stránky. Pokud je nenastavil váš poskytovatel, změňte je.",
                    "Nastavení sítě")
    return Item("dns", "Systém", "DNS servery", OK, names)


def dns_servers() -> list[str]:
    if not IS_WINDOWS:
        return []
    data = winutil.powershell_json(
        "@(Get-DnsClientServerAddress -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses } | "
        "ForEach-Object { $_.ServerAddresses }) | Select-Object -Unique | ConvertTo-Json -Compress", timeout=30)
    if isinstance(data, str):
        data = [data]
    return [d for d in (data or []) if isinstance(d, str) and not d.startswith("fec0:")]


# ---------------------------------------------------------- zásady prohlížečů
POLICY_KEYS = {
    "Google Chrome": r"SOFTWARE\Policies\Google\Chrome",
    "Microsoft Edge": r"SOFTWARE\Policies\Microsoft\Edge",
    "Brave": r"SOFTWARE\Policies\BraveSoftware\Brave",
    "Firefox": r"SOFTWARE\Policies\Mozilla\Firefox",
}
RISKY_POLICIES = {
    "ExtensionInstallForcelist": "vnucená rozšíření",
    "HomepageLocation": "domovská stránka",
    "RestoreOnStartupURLs": "stránky po spuštění",
    "NewTabPageLocation": "nová karta",
    "DefaultSearchProviderSearchURL": "vyhledávač",
    "DefaultSearchProviderName": "vyhledávač",
    "ProxyServer": "proxy",
    "ProxySettings": "proxy",
    "Extensions": "rozšíření",
    "SearchEngines": "vyhledávač",
    "Homepage": "domovská stránka",
}


def _reg_policies(hive, path: str) -> dict[str, str]:
    import winreg

    found: dict[str, str] = {}
    try:
        root = winreg.OpenKey(hive, path)
    except OSError:
        return found
    with root:
        i = 0
        while True:
            try:
                name, value, _ = winreg.EnumValue(root, i)
            except OSError:
                break
            i += 1
            found[name] = str(value)[:200]
        i = 0
        while True:
            try:
                sub = winreg.EnumKey(root, i)
            except OSError:
                break
            i += 1
            vals = _reg_policies(hive, path + "\\" + sub)
            if vals:
                found[sub] = "; ".join(v for v in vals.values())[:300]
    return found


def read_policies() -> dict[str, dict]:
    if not IS_WINDOWS:
        return {}
    import winreg

    out = {}
    for browser, path in POLICY_KEYS.items():
        for hive_name, hive in (("HKLM", winreg.HKEY_LOCAL_MACHINE), ("HKCU", winreg.HKEY_CURRENT_USER)):
            vals = _reg_policies(hive, path)
            risky = {k: v for k, v in vals.items() if k in RISKY_POLICIES}
            if risky:
                out[f"{browser} ({hive_name})"] = {"hive": hive_name, "path": path, "values": risky}
    return out


def check_policies_data(policies: dict[str, dict]) -> list[Item]:
    items = []
    for key, info in policies.items():
        values = info["values"]
        what = ", ".join(sorted({RISKY_POLICIES[k] for k in values}))
        detail = "; ".join(f"{k} = {v}" for k, v in list(values.items())[:3])
        status = BAD if any(k in ("ExtensionInstallForcelist", "Extensions") for k in values) else WARN
        items.append(Item(f"policy:{key}", "Prohlížeče", f"Zásady prohlížeče {key}", status,
                          f"Nastavení vnucené zásadami ({what}): {detail}. Na domácím počítači to obvykle "
                          "znamená adware. Ve firemním počítači to může nastavit správce.", "Odstranit zásady",
                          {"hive": info["hive"], "path": info["path"], "names": list(values)}))
    return items


def remove_policies(item: Item) -> bool:
    hive, path, names = item.data["hive"], item.data["path"], item.data["names"]
    root = "HKLM:" if hive == "HKLM" else "HKCU:"
    lines = []
    for name in names:
        full = f"{root}\\{path}"
        lines.append(f"Remove-ItemProperty -LiteralPath {winutil.ps_quote(full)} -Name {winutil.ps_quote(name)} "
                     "-ErrorAction SilentlyContinue")
        lines.append(f"Remove-Item -LiteralPath {winutil.ps_quote(full + chr(92) + name)} -Recurse -Force "
                     "-ErrorAction SilentlyContinue")
    script = "$ErrorActionPreference = 'SilentlyContinue'\n" + "\n".join(lines)
    if hive == "HKLM":
        return winutil.run_elevated_powershell(script)
    rc, _ = winutil.run_powershell(script)
    return rc == 0


# --------------------------------------------------- nastavení prohlížečů
KNOWN_SEARCH = ("google.", "bing.com", "duckduckgo.com", "seznam.cz", "yahoo.com", "ecosia.org", "startpage.com",
                "search.brave.com", "qwant.com", "ya.ru", "yandex.", "perplexity.ai", "chatgpt.com", "kagi.com")
CHROMIUM_BROWSERS = {
    "Google Chrome": r"%LOCALAPPDATA%\Google\Chrome\User Data",
    "Microsoft Edge": r"%LOCALAPPDATA%\Microsoft\Edge\User Data",
    "Brave": r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data",
    "Vivaldi": r"%LOCALAPPDATA%\Vivaldi\User Data",
    "Opera": r"%APPDATA%\Opera Software\Opera Stable",
}


EXTENSION_PAGES = {
    "Google Chrome": ("chrome", "chrome://extensions/"), "Microsoft Edge": ("msedge", "edge://extensions/"),
    "Brave": ("brave", "brave://extensions/"), "Vivaldi": ("vivaldi", "vivaldi://extensions/"),
    "Opera": ("opera", "opera://extensions/"), "Firefox": ("firefox", "about:addons"),
}


def open_extensions_page(browser: str, ext_id: str = "") -> bool:
    """Otevře správu rozšíření v daném prohlížeči (stránky chrome:// nejde otevřít přes výchozí prohlížeč)."""
    exe, url = EXTENSION_PAGES.get(browser, ("", ""))
    if not exe or not IS_WINDOWS:
        return False
    if ext_id and "://extensions" in url:
        url += f"?id={ext_id}"
    import subprocess

    try:
        subprocess.Popen(["cmd.exe", "/c", "start", "", exe, url], creationflags=0x08000000)
        return True
    except OSError:
        return False


def _expand(path: str) -> str:
    return re.sub(r"%([^%]+)%", lambda m: os.environ.get(m.group(1), m.group(0)), path).replace("\\", os.sep)


def chromium_profiles() -> list[tuple[str, str, str]]:
    """[(prohlížeč, název profilu, cesta)]"""
    out = []
    for browser, base in CHROMIUM_BROWSERS.items():
        base = _expand(base)
        if "%" in base or not os.path.isdir(base):
            continue
        if browser == "Opera":
            out.append((browser, "Default", base))
            continue
        for prof in sorted(glob.glob(os.path.join(glob.escape(base), "*"))):
            name = os.path.basename(prof)
            if (name == "Default" or name.startswith("Profile ")) and os.path.isfile(os.path.join(prof, "Preferences")):
                out.append((browser, name, prof))
    return out


def _load_json(path: str) -> dict:
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _domain(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def check_browser_settings(browser: str, profile: str, prefs: dict) -> list[Item]:
    items = []
    label = f"{browser} ({profile})"
    search = ((prefs.get("default_search_provider_data") or {}).get("template_url_data") or {})
    url = search.get("url") or ""
    if url and not any(k in _domain(url) for k in KNOWN_SEARCH):
        items.append(Item(f"search:{label}", "Prohlížeče", f"Vyhledávač – {label}", WARN,
                          f"Neobvyklý vyhledávač: {search.get('short_name') or ''} {_domain(url)}. Únosci prohlížeče "
                          "tak sledují, co hledáte. Změňte ho v nastavení prohlížeče.", "Otevřít nastavení",
                          {"browser": browser}))
    urls = []
    if prefs.get("homepage") and not prefs.get("homepage_is_newtabpage", True):
        urls.append(prefs["homepage"])
    session = prefs.get("session") or {}
    if session.get("restore_on_startup") == 4:
        urls += session.get("startup_urls") or []
    odd = [u for u in urls if isinstance(u, str) and _domain(u) and not any(k in _domain(u) for k in KNOWN_SEARCH)
           and not u.startswith(("chrome://", "edge://", "brave://", "about:"))]
    if odd:
        items.append(Item(f"start:{label}", "Prohlížeče", f"Úvodní stránky – {label}", INFO,
                          "Po spuštění se otevírá: " + ", ".join(odd[:3]) + ". Pokud jste to nenastavili vy, změňte to "
                          "v nastavení prohlížeče.", "Otevřít nastavení", {"browser": browser}))
    return items


# -------------------------------------------------------------- rozšíření
RISKY_PERMISSIONS = {"<all_urls>", "*://*/*", "http://*/*", "https://*/*", "webRequest", "webRequestBlocking",
                     "proxy", "nativeMessaging", "debugger", "management", "cookies", "history", "clipboardRead",
                     "declarativeNetRequestWithHostAccess", "scripting", "privacy", "downloads"}
PUP_EXT_WORDS = ("search", "hledání", "new tab", "nová karta", "pdf converter", "coupon", "kupón", "weather",
                 "počasí", "video downloader", "manuals", "maps & directions", "free vpn", "shopping", "deals")
COMPONENT_LOCATIONS = {5, 10}  # součást prohlížeče


@dataclass
class Extension:
    browser: str
    profile: str
    id: str
    name: str
    version: str
    enabled: bool
    source: str
    permissions: list[str]
    risk: str  # ok / info / warn / bad
    reasons: list[str]
    path: str
    listed: str = ""  # malicious / disputed – rozšíření je v databázi škodlivých (extlist)


def _msg(text: str, ext_dir: str, locale: str | None) -> str:
    m = re.fullmatch(r"__MSG_(\w+)__", text or "")
    if not m:
        return text or ""
    key = m.group(1).lower()
    for loc in filter(None, (locale, "cs", "en", "en_US")):
        data = _load_json(os.path.join(ext_dir, "_locales", loc, "messages.json"))
        for k, v in data.items():
            if k.lower() == key and isinstance(v, dict):
                return v.get("message", text)
    return text


def evaluate_extension(manifest: dict, settings: dict) -> tuple[str, list[str], list[str]]:
    perms = [p for p in (manifest.get("permissions") or []) + (manifest.get("host_permissions") or [])
             if isinstance(p, str)]
    for cs in manifest.get("content_scripts") or []:
        perms += [m for m in cs.get("matches") or [] if isinstance(m, str)]
    risky = sorted({p for p in perms if p in RISKY_PERMISSIONS})
    reasons = []
    location = settings.get("location")
    from_store = settings.get("from_webstore", True) or location in COMPONENT_LOCATIONS
    if location == 4:
        reasons.append("rozbalené (vývojářský režim)")
    elif not from_store and location not in (None, 1):
        reasons.append("nainstalováno jiným programem nebo zásadami")
    elif not from_store:
        reasons.append("nainstalováno mimo obchod s rozšířeními")
    name = (manifest.get("name") or "").lower()
    if any(w in name for w in PUP_EXT_WORDS) and ("search_provider" in json.dumps(
            manifest.get("chrome_settings_overrides") or {}) or manifest.get("chrome_url_overrides")):
        reasons.append("mění vyhledávač nebo novou kartu (typické pro adware)")
    elif manifest.get("chrome_settings_overrides") or manifest.get("chrome_url_overrides"):
        reasons.append("mění vyhledávač, domovskou stránku nebo novou kartu")
    if reasons:
        risk = "bad" if len(reasons) > 1 or ("adware" in reasons[-1]) else "warn"
    elif risky:
        risk = "info"
    else:
        risk = "ok"
    return risk, reasons, risky


def list_extensions() -> list[Extension]:
    out = []
    for browser, profile, prof in chromium_profiles():
        prefs = _load_json(os.path.join(prof, "Preferences"))
        secure = _load_json(os.path.join(prof, "Secure Preferences"))
        settings = {}
        for src in (prefs, secure):
            settings.update(((src.get("extensions") or {}).get("settings")) or {})
        for ext_id, st in settings.items():
            if not isinstance(st, dict) or st.get("location") in COMPONENT_LOCATIONS:
                continue
            manifest = st.get("manifest") or {}
            ext_dir = ""
            if not manifest:
                versions = sorted(glob.glob(os.path.join(glob.escape(prof), "Extensions", ext_id, "*")))
                if versions:
                    ext_dir = versions[-1]
                    manifest = _load_json(os.path.join(ext_dir, "manifest.json"))
            elif st.get("path"):
                ext_dir = st["path"] if os.path.isabs(st["path"]) else os.path.join(prof, "Extensions", st["path"])
            if not manifest or manifest.get("theme"):
                continue
            name = _msg(manifest.get("name", ext_id), ext_dir, manifest.get("default_locale"))
            risk, reasons, perms = evaluate_extension(manifest, st)
            enabled = st.get("state", 1) == 1 and not st.get("disable_reasons")
            source = "obchod" if st.get("from_webstore") else {4: "rozbalené", 1: "jiný zdroj"}.get(
                st.get("location"), "externí")
            out.append(Extension(browser, profile, ext_id, name, manifest.get("version", ""), enabled, source,
                                 perms, risk, reasons, ext_dir))
    for prof in glob.glob(os.path.join(glob.escape(_expand(r"%APPDATA%\Mozilla\Firefox\Profiles")), "*")):
        data = _load_json(os.path.join(prof, "extensions.json"))
        for addon in data.get("addons") or []:
            if addon.get("type") != "extension" or (addon.get("location") or "").startswith("app-builtin") \
                    or addon.get("location") == "app-system-defaults":
                continue
            reasons = []
            if (addon.get("signedState") or 0) <= 0 and addon.get("location") == "app-profile":
                reasons.append("není podepsané Mozillou")
            if addon.get("location") not in ("app-profile", "app-system-addons"):
                reasons.append("nainstalováno jiným programem")
            perms = ((addon.get("userPermissions") or {}).get("permissions") or []) + \
                ((addon.get("userPermissions") or {}).get("origins") or [])
            risky = sorted({p for p in perms if p in RISKY_PERMISSIONS})
            risk = "warn" if reasons else ("info" if risky else "ok")
            name = (addon.get("defaultLocale") or {}).get("name") or addon.get("id", "")
            out.append(Extension("Firefox", os.path.basename(prof), addon.get("id", ""), name,
                                 addon.get("version", ""), addon.get("active", True), "Firefox", risky, risk, reasons,
                                 addon.get("path") or ""))
    try:
        from . import extlist

        extlist.mark(extlist.shared(), out)
    except Exception as exc:  # databáze rozšíření je jen doplněk
        log.debug("Databáze škodlivých rozšíření: %s", exc)
    order = {"bad": 0, "warn": 1, "info": 2, "ok": 3}
    out.sort(key=lambda e: (not e.listed, order.get(e.risk, 9), e.browser, e.name.lower()))
    return out


# ------------------------------------------------------------- zástupci
BROWSER_EXES = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "launcher.exe", "vivaldi.exe",
                "iexplore.exe"}


def shortcut_args_suspicious(target: str, args: str) -> bool:
    if re.split(r"[\\/]", target or "")[-1].lower() not in BROWSER_EXES:
        return False
    return bool(re.search(r"(https?://|www\.|\.exe\b|\.(com|net|org|xyz|top|ru)\b(?!\.))", args or "", re.I))


def check_shortcuts() -> list[Item]:
    if not IS_WINDOWS:
        return []
    from .cleaner import shortcut_folders

    folders = shortcut_folders()
    taskbar = _expand(r"%APPDATA%\Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar")
    if os.path.isdir(taskbar):
        folders.append(taskbar)
    links = []
    for folder in folders:
        for dirpath, _, files in os.walk(folder):
            links += [os.path.join(dirpath, f) for f in files if f.lower().endswith(".lnk")]
    if not links:
        return []
    arr = ",".join(winutil.ps_quote(p) for p in links)
    data = winutil.powershell_json(
        f"$sh = New-Object -ComObject WScript.Shell; @(@({arr}) | ForEach-Object {{ $l = $sh.CreateShortcut($_); "
        "[pscustomobject]@{ p = $_; t = $l.TargetPath; a = $l.Arguments } }) | ConvertTo-Json -Compress", timeout=120)
    if isinstance(data, dict):
        data = [data]
    items = []
    for d in data or []:
        if isinstance(d, dict) and shortcut_args_suspicious(d.get("t", ""), d.get("a", "")):
            items.append(Item(f"lnk:{d['p']}", "Prohlížeče", f"Upravený zástupce: {os.path.basename(d['p'])}", BAD,
                              f"Zástupce prohlížeče otevírá navíc: {d.get('a')}. Takto adware vnucuje svou stránku.",
                              "Opravit zástupce", {"path": d["p"]}))
    return items


def fix_shortcut(path: str) -> bool:
    rc, _ = winutil.run_powershell(
        f"$sh = New-Object -ComObject WScript.Shell; $l = $sh.CreateShortcut({winutil.ps_quote(path)}); "
        "$l.Arguments = ''; $l.Save()")
    return rc == 0


# ------------------------------------------------------------------ celkem
def run_all() -> list[Item]:
    items = [check_hosts(), check_proxy(), check_dns_servers(dns_servers())] if IS_WINDOWS else []
    if IS_WINDOWS:
        items += check_policies_data(read_policies())
    for browser, profile, prof in chromium_profiles():
        items += check_browser_settings(browser, profile, _load_json(os.path.join(prof, "Preferences")))
    try:
        items += check_shortcuts()
    except Exception as exc:
        log.debug("Kontrola zástupců: %s", exc)
    order = {BAD: 0, WARN: 1, INFO: 2, UNKNOWN: 3, OK: 4}
    items.sort(key=lambda i: order.get(i.status, 9))
    return items


SETTINGS_PAGES = {"Google Chrome": "chrome://settings/search", "Microsoft Edge": "edge://settings/search",
                  "Brave": "brave://settings/search", "Vivaldi": "vivaldi://settings/search",
                  "Opera": "opera://settings/search"}


def fix(item: Item) -> bool:
    if item.id == "hosts":
        return reset_hosts()
    if item.id == "proxy":
        return disable_proxy()
    if item.id == "dns":
        winutil.open_uri("ms-settings:network-status")
        return True
    if item.id.startswith("policy:"):
        return remove_policies(item)
    if item.id.startswith("lnk:"):
        return fix_shortcut(item.data["path"])
    return False
