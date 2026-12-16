"""Kontrola zabezpečení Windows (podobně jako „Inteligentní kontrola“ v Avastu)."""

from __future__ import annotations

import logging
import subprocess
import time
from dataclasses import dataclass

from . import software_updater, winutil
from .config import IS_WINDOWS

log = logging.getLogger(__name__)

OK, WARN, BAD, INFO, UNKNOWN = "ok", "warn", "bad", "info", "unknown"
STATUS_ICONS = {OK: "✔", WARN: "⚠", BAD: "✖", INFO: "ℹ", UNKNOWN: "?"}
STATUS_ORDER = {BAD: 0, WARN: 1, INFO: 2, UNKNOWN: 3, OK: 4}


@dataclass
class Check:
    id: str
    title: str
    status: str
    detail: str
    fix_label: str | None = None


GATHER_SCRIPT = r"""
$r = @{}
try { $r.av = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop |
      ForEach-Object { @{ name = [string]$_.displayName; state = [int]$_.productState } }) } catch {}
try { $s = Get-MpComputerStatus -ErrorAction Stop
      $r.mp = @{ rtp = [bool]$s.RealTimeProtectionEnabled; am = [bool]$s.AMServiceEnabled;
                 age = [int]$s.AntivirusSignatureAge; tamper = [bool]$s.IsTamperProtected } } catch {}
try { $p = Get-MpPreference -ErrorAction Stop
      $r.cfa = [int]$p.EnableControlledFolderAccess; $r.pua = [int]$p.PUAProtection
      $r.np = [int]$p.EnableNetworkProtection
      $r.asr_on = @($p.AttackSurfaceReductionRules_Actions | Where-Object { $_ -eq 1 }).Count } catch {}
try { $r.fw = @(Get-NetFirewallProfile -ErrorAction Stop |
      ForEach-Object { @{ name = [string]$_.Name; enabled = ([string]$_.Enabled -eq 'True') } }) } catch {}
try { $d = (New-Object -ComObject Microsoft.Update.AutoUpdate).Results.LastInstallationSuccessDate
      if ($d) { $r.wu = ([datetime]$d).ToString('yyyy-MM-dd') } } catch {}
$r | ConvertTo-Json -Depth 4 -Compress
"""


def decode_product_state(state: int) -> tuple[bool, bool]:
    """productState z Centra zabezpečení -> (zapnuto, aktuální)."""
    enabled = ((state >> 8) & 0xF0) == 0x10
    up_to_date = (state & 0xFF) == 0x00
    return enabled, up_to_date


def _reg_dword(hive_name: str, key: str, value: str):
    import winreg

    hive = winreg.HKEY_LOCAL_MACHINE if hive_name == "HKLM" else winreg.HKEY_CURRENT_USER
    try:
        with winreg.OpenKey(hive, key) as k:
            return winreg.QueryValueEx(k, value)[0]
    except OSError:
        return None


def _reg_key_exists(key: str) -> bool:
    import winreg

    try:
        winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key).Close()
        return True
    except OSError:
        return False


def _wifi() -> dict | None:
    try:
        out = subprocess.run(["netsh", "wlan", "show", "interfaces"], capture_output=True, timeout=15,
                             creationflags=winutil.NO_WINDOW).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    text = out.decode("utf-8", errors="ignore") + out.decode("cp852", errors="ignore")
    if "SSID" not in text:
        return None
    ssid, auth = "", ""
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key, value = key.strip(), value.strip()
        if key == "SSID" and not ssid:
            ssid = value
        if key.lower() in ("authentication", "ověřování", "overovani") and not auth:
            auth = value
    if not ssid:
        return None
    return {"ssid": ssid, "auth": auth}


def gather(app_updates: list | None = None) -> dict:
    """Shromáždí stav systému (jen Windows). `app_updates` = již zjištěné aktualizace aplikací."""
    data: dict = {}
    if not IS_WINDOWS:
        return data
    data.update(winutil.powershell_json(GATHER_SCRIPT, timeout=90) or {})
    policies = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    data["uac"] = _reg_dword("HKLM", policies, "EnableLUA")
    data["uac_prompt"] = _reg_dword("HKLM", policies, "ConsentPromptBehaviorAdmin")
    data["rdp_deny"] = _reg_dword("HKLM", r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections")
    data["smb1"] = _reg_key_exists(r"SYSTEM\CurrentControlSet\Services\mrxsmb10")
    data["wifi"] = _wifi()
    if app_updates is None:
        try:
            app_updates = software_updater.list_updates()
        except Exception:
            app_updates = None
    data["updates"] = len(app_updates) if app_updates is not None else None
    return data


def _as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def evaluate(data: dict) -> list[Check]:
    checks: list[Check] = []

    # Antivirus
    avs = _as_list(data.get("av"))
    active = []
    for av in avs:
        enabled, current = decode_product_state(int(av.get("state", 0)))
        if enabled:
            active.append((av.get("name", "?"), current))
    defender_active = any("defender" in n.lower() for n, _ in active)
    if active:
        outdated = [n for n, cur in active if not cur]
        names = ", ".join(n for n, _ in active)
        if outdated:
            checks.append(Check("antivirus", "Antivirus", WARN,
                                f"{names} – databáze není aktuální.", "Otevřít Zabezpečení Windows"))
        else:
            checks.append(Check("antivirus", "Antivirus", OK, f"Aktivní: {names}"))
    elif avs:
        checks.append(Check("antivirus", "Antivirus", BAD,
                            "Žádný antivirus není zapnutý! Zapněte Microsoft Defender.",
                            "Otevřít Zabezpečení Windows"))
    else:
        checks.append(Check("antivirus", "Antivirus", UNKNOWN, "Stav se nepodařilo zjistit."))

    mp = data.get("mp") or {}
    if defender_active and mp:
        if not mp.get("rtp"):
            checks.append(Check("defender_rtp", "Ochrana Defenderu v reálném čase", BAD,
                                "Ochrana v reálném čase je vypnutá.", "Otevřít Zabezpečení Windows"))
        age = mp.get("age")
        if age is not None and age > 3:
            checks.append(Check("defender_sig", "Aktualizace Defenderu", WARN,
                                f"Databáze Defenderu je stará {age} dní.", "Aktualizovat"))
        else:
            checks.append(Check("defender_sig", "Aktualizace Defenderu", OK, "Databáze Defenderu je aktuální."))
        if not mp.get("tamper"):
            checks.append(Check("tamper", "Ochrana před falšováním", WARN,
                                "Malware může vypnout Defender. Zapněte „Ochranu před falšováním“.",
                                "Otevřít Zabezpečení Windows"))
        cfa = data.get("cfa")
        if cfa == 1:
            checks.append(Check("cfa", "Řízený přístup ke složkám", OK,
                                "Zapnuto – Defender brání ransomwaru měnit dokumenty."))
        elif cfa is not None:
            checks.append(Check("cfa", "Řízený přístup ke složkám", INFO,
                                "Doporučeno: Defender pak nedovolí neznámým programům měnit Dokumenty, "
                                "Obrázky a další složky (silná ochrana proti ransomwaru). Některé programy "
                                "bude potřeba povolit ručně.", "Zapnout"))
        pua = data.get("pua")
        if pua == 1:
            checks.append(Check("pua", "Blokování nežádoucích aplikací", OK, "Zapnuto."))
        elif pua is not None:
            checks.append(Check("pua", "Blokování nežádoucích aplikací", WARN,
                                "Vypnuto – adware a nechtěné „přibalené“ programy nejsou blokovány.", "Zapnout"))
        np, asr_on = data.get("np"), data.get("asr_on")
        if np is not None and asr_on is not None:
            if np == 1 and asr_on >= 10:
                checks.append(Check("hardening", "Zpřísnění Defenderu", OK,
                                    f"Síťová ochrana zapnuta, aktivních pravidel ASR: {asr_on}."))
            else:
                checks.append(Check("hardening", "Zpřísnění Defenderu", WARN,
                                    "Síťová ochrana nebo pravidla ASR (blokují makra Office, škodlivé skripty, "
                                    "krádež hesel) nejsou zapnuté.", "Nastavit"))

    # Firewall
    fw = _as_list(data.get("fw"))
    if fw:
        off = [p.get("name", "?") for p in fw if not p.get("enabled")]
        if off:
            checks.append(Check("firewall", "Firewall", BAD, "Vypnutý profil: " + ", ".join(off), "Zapnout"))
        else:
            checks.append(Check("firewall", "Firewall", OK, "Windows Firewall je zapnutý."))
    else:
        checks.append(Check("firewall", "Firewall", UNKNOWN, "Stav se nepodařilo zjistit.",
                            "Otevřít nastavení firewallu"))

    # Windows Update
    wu = data.get("wu")
    days = None
    if wu:
        try:
            parsed = time.strptime(wu, "%Y-%m-%d")
            # „nikdy“ hlásí Windows jako rok 1601 – takové datum bereme jako nezjištěné
            if parsed.tm_year >= 2000:
                days = int((time.time() - time.mktime(parsed)) // 86400)
        except (ValueError, OverflowError):
            pass
        if days is None:
            wu = None
    if wu:
        if days > 35:
            checks.append(Check("windows_update", "Aktualizace Windows", WARN,
                                f"Poslední aktualizace byla nainstalována před {days} dny.",
                                "Otevřít Windows Update"))
        else:
            checks.append(Check("windows_update", "Aktualizace Windows", OK,
                                f"Poslední instalace aktualizací: {wu}"))
    elif IS_WINDOWS or "wu" in data:
        checks.append(Check("windows_update", "Aktualizace Windows", UNKNOWN,
                            "Datum poslední aktualizace se nepodařilo zjistit.", "Otevřít Windows Update"))

    # UAC
    if data.get("uac") is not None:
        if data["uac"] == 0 or data.get("uac_prompt") == 0:
            checks.append(Check("uac", "Řízení uživatelských účtů (UAC)", BAD,
                                "UAC je vypnuté – programy mohou bez dotazu získat práva správce.",
                                "Otevřít nastavení UAC"))
        else:
            checks.append(Check("uac", "Řízení uživatelských účtů (UAC)", OK, "Zapnuto."))

    # Vzdálená plocha
    if data.get("rdp_deny") is not None:
        if data["rdp_deny"] == 0:
            checks.append(Check("rdp", "Vzdálená plocha", WARN,
                                "Vzdálená plocha je zapnutá. Pokud ji nepoužíváte, vypněte ji – je to "
                                "častý cíl útoků.", "Otevřít nastavení"))
        else:
            checks.append(Check("rdp", "Vzdálená plocha", OK, "Vypnuta."))

    # SMBv1
    if "smb1" in data:
        if data["smb1"]:
            checks.append(Check("smb1", "Zastaralý protokol SMBv1", WARN,
                                "SMBv1 je nainstalován (zneužil ho ransomware WannaCry). Doporučeno odebrat.",
                                "Odebrat"))
        else:
            checks.append(Check("smb1", "Zastaralý protokol SMBv1", OK, "Není nainstalován."))

    # Wi-Fi
    wifi = data.get("wifi")
    if wifi:
        auth = (wifi.get("auth") or "").upper()
        if "WEP" in auth or "OPEN" in auth or "OTEVŘ" in auth:
            checks.append(Check("wifi", "Zabezpečení Wi-Fi", WARN,
                                f"Síť „{wifi['ssid']}“ je nezabezpečená ({wifi.get('auth')}). Nezadávejte "
                                "hesla a citlivé údaje, nebo použijte VPN."))
        elif "WPA" in auth:
            checks.append(Check("wifi", "Zabezpečení Wi-Fi", OK, f"Síť „{wifi['ssid']}“: {wifi.get('auth')}"))

    # Zastaralé aplikace
    updates = data.get("updates")
    if updates:
        checks.append(Check("apps", "Zastaralé aplikace", WARN,
                            f"{updates} aplikací má k dispozici novější verzi. Staré verze mohou mít "
                            "bezpečnostní chyby.", "Zobrazit"))
    elif updates == 0:
        checks.append(Check("apps", "Zastaralé aplikace", OK, "Všechny aplikace jsou aktuální."))

    checks.sort(key=lambda c: STATUS_ORDER.get(c.status, 9))
    return checks


def run_all(app_updates: list | None = None) -> list[Check]:
    return evaluate(gather(app_updates))


SETTINGS_URI = {
    "antivirus": "windowsdefender://threat/",
    "defender_rtp": "windowsdefender://threatsettings/",
    "tamper": "windowsdefender://threatsettings/",
    "firewall": "windowsdefender://network/",
    "windows_update": "ms-settings:windowsupdate",
    "rdp": "ms-settings:remotedesktop",
}


def fix(check_id: str) -> bool:
    """Provede opravu. True = provedeno (nebo otevřeno nastavení)."""
    if check_id in SETTINGS_URI and check_id != "firewall":
        winutil.open_uri(SETTINGS_URI[check_id])
        return True
    if check_id == "uac":
        subprocess.Popen(["UserAccountControlSettings.exe"])
        return True
    scripts = {
        "firewall": "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True",
        "cfa": "Set-MpPreference -EnableControlledFolderAccess Enabled",
        "pua": "Set-MpPreference -PUAProtection Enabled",
        "defender_sig": "Update-MpSignature",
        "smb1": "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart | Out-Null",
    }
    script = scripts.get(check_id)
    if not script:
        return False
    ok = winutil.run_elevated_powershell(script, timeout=600)
    if not ok and check_id == "firewall":
        winutil.open_uri(SETTINGS_URI["firewall"])
    return ok
