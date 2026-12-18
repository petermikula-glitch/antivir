"""Kontrola zabezpečení Windows (podobně jako „Inteligentní kontrola“ v Avastu)."""

from __future__ import annotations

import logging
import os
import subprocess
import time
from dataclasses import dataclass

from . import defender, software_updater, winutil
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
      $r.asr_on = @($p.AttackSurfaceReductionRules_Actions | Where-Object { $_ -eq 1 }).Count
      $ids = @($p.AttackSurfaceReductionRules_Ids); $acts = @($p.AttackSurfaceReductionRules_Actions)
      for ($i = 0; $i -lt $ids.Count; $i++) {
          if ([string]$ids[$i] -eq '01443614-cd74-433a-b99e-2ecdc07bfc25') { $r.asr_rep = [int]$acts[$i] } } } catch {}
try { $r.fw = @(Get-NetFirewallProfile -ErrorAction Stop |
      ForEach-Object { @{ name = [string]$_.Name; enabled = ([string]$_.Enabled -eq 'True') } }) } catch {}
try { $d = (New-Object -ComObject Microsoft.Update.AutoUpdate).Results.LastInstallationSuccessDate
      if ($d) { $r.wu = ([datetime]$d).ToString('yyyy-MM-dd') } } catch {}
try { $t = @(Get-PnpDevice -Class SecurityDevices -PresentOnly -ErrorAction Stop |
      Where-Object { $_.FriendlyName -match 'Trusted Platform|TPM' })
      $r.tpm = @{ present = ($t.Count -gt 0); ok = (@($t | Where-Object { $_.Status -eq 'OK' }).Count -gt 0);
                  name = [string]($t | Select-Object -First 1).FriendlyName } } catch {}
try { $drive = $env:SystemDrive
      $r.bitlocker = [int](New-Object -ComObject Shell.Application).NameSpace($drive + '\').Self.ExtendedProperty(
          'System.Volume.BitLockerProtection') } catch {}
try { $dg = Get-CimInstance -Namespace root/Microsoft/Windows/DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop
      $r.vbs_running = @($dg.SecurityServicesRunning) } catch {}
$r | ConvertTo-Json -Depth 4 -Compress
"""

# System.Volume.BitLockerProtection: 1 zapnuto, 2 vypnuto, 3 šifruje se, 4 dešifruje se,
# 5 pozastaveno, 6 zapnuto (zamčeno), 0 nelze šifrovat
BITLOCKER_ON = {1, 3, 6}
BITLOCKER_OFF = {2, 4, 5}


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


def _user_folder(name: str) -> str:
    """Skutečné umístění složky Dokumenty/Plocha (může být přesměrováno do OneDrivu)."""
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders") as k:
            return os.path.expandvars(winreg.QueryValueEx(k, name)[0])
    except OSError:
        return ""


def backup_status() -> dict:
    """Zjistí, zda se dokumenty zálohují (OneDrive, Historie souborů)."""
    folders = {"documents": _user_folder("Personal"), "desktop": _user_folder("Desktop")}
    onedrive = [os.environ.get(v, "") for v in ("OneDrive", "OneDriveConsumer", "OneDriveCommercial")]
    local = os.environ.get("LOCALAPPDATA", "")
    file_history = bool(local) and os.path.isdir(
        os.path.join(local, "Microsoft", "Windows", "FileHistory", "Configuration"))
    return {"folders": folders, "onedrive": [o for o in onedrive if o], "file_history": file_history}


def backup_ok(info: dict) -> tuple[bool, str]:
    """(zálohováno, popis) podle `backup_status()`."""
    roots = [os.path.normcase(r).rstrip("\\/") for r in info.get("onedrive") or []]
    synced = [name for name, path in (info.get("folders") or {}).items()
              if path and any(os.path.normcase(path).startswith(r + os.sep) or os.path.normcase(path) == r
                              for r in roots)]
    ways = []
    if synced:
        ways.append("OneDrive (" + ", ".join({"documents": "Dokumenty", "desktop": "Plocha"}[n] for n in synced) + ")")
    if info.get("file_history"):
        ways.append("Historie souborů")
    return bool(ways), ", ".join(ways)


def gather(app_updates: list | None = None) -> dict:
    """Shromáždí stav systému (jen Windows). `app_updates` = již zjištěné aktualizace aplikací."""
    data: dict = {}
    if not IS_WINDOWS:
        return data
    data.update(winutil.powershell_json(GATHER_SCRIPT, timeout=90) or {})
    if data.get("cfa") is not None:
        defender.remember_cfa_mode(data["cfa"])  # registr Defenderu běžný uživatel často nepřečte
    policies = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    data["uac"] = _reg_dword("HKLM", policies, "EnableLUA")
    data["uac_prompt"] = _reg_dword("HKLM", policies, "ConsentPromptBehaviorAdmin")
    data["rdp_deny"] = _reg_dword("HKLM", r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections")
    data["smb1"] = _reg_key_exists(r"SYSTEM\CurrentControlSet\Services\mrxsmb10")
    control = r"SYSTEM\CurrentControlSet\Control"
    data["secure_boot"] = _reg_dword("HKLM", control + r"\SecureBoot\State", "UEFISecureBootEnabled")
    data["hvci"] = _reg_dword("HKLM", control + r"\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
                              "Enabled")
    data["driver_blocklist"] = _reg_dword("HKLM", control + r"\CI\Config", "VulnerableDriverBlocklistEnable")
    data["sac"] = _reg_dword("HKLM", control + r"\CI\Policy", "VerifiedAndReputablePolicyState")
    data["backup"] = backup_status()
    data["vuln_drivers"] = _vulnerable_drivers()
    data["scripts"] = _script_status()
    data["bad_extensions"] = _bad_extensions()
    data["autoplay"] = _autoplay_status()
    data["wifi"] = _wifi()
    if app_updates is None:
        try:
            app_updates = software_updater.list_updates()
        except Exception:
            app_updates = None
    data["updates"] = len(app_updates) if app_updates is not None else None
    return data


def _vulnerable_drivers() -> list[dict] | None:
    """Nainstalované ovladače ze seznamu zneužívaných (None = seznam ještě není stažený)."""
    from . import drivers

    dlist = drivers.DriverList()
    if not len(dlist):
        return None
    try:
        return [{"name": h.name, "path": h.path, "service": h.service, "category": h.category}
                for h in drivers.check_installed(dlist)]
    except Exception:
        return None


def _bad_extensions() -> list[dict] | None:
    """Nainstalovaná rozšíření z databáze škodlivých (None = databáze ještě není stažená)."""
    from . import extlist

    elist = extlist.shared()
    if not len(elist):
        return None
    try:
        return [{"name": h.name, "browser": h.browser, "id": h.id, "category": h.category, "label": h.label}
                for h in extlist.check_installed(elist)]
    except Exception:
        return None


def _autoplay_status() -> bool | None:
    try:
        from . import hardening

        return hardening.autoplay_disabled()
    except Exception:
        return None


def _script_status() -> dict | None:
    try:
        from . import hardening

        return hardening.script_status() or None
    except Exception as exc:
        log.debug("Přidružení skriptů nelze zjistit: %s", exc)
        return None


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
        exe = defender.app_exe()
        if exe and cfa == 1 and not defender.self_allowed(exe):
            checks.append(Check("defender_self", "Řízený přístup ke složkám blokuje Antivir", WARN,
                                "Antivir nemůže přesouvat hrozby z Dokumentů či Plochy do karantény a vytvářet "
                                "návnady proti ransomwaru (Windows při tom hlásí „Neautorizované změny jsou "
                                "blokovány“). Povolte ho.", "Povolit Antivir"))
        if data.get("asr_rep") == 1:
            checks.append(Check("asr_reputation", "Pravidlo „Blokovat neznámé a nové programy“", INFO,
                                "Blokuje bez možnosti spuštění i nové verze legitimních programů, včetně "
                                "aktualizací Antiviru. Doporučeno přepnout na „Varovat“ – neznámý program pak "
                                "půjde po upozornění spustit.", "Přepnout na Varovat"))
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

    # Ochrana hardwaru a systému
    sb = data.get("secure_boot")
    if sb == 1:
        checks.append(Check("secure_boot", "Bezpečné spouštění (Secure Boot)", OK, "Zapnuto."))
    elif sb == 0:
        checks.append(Check("secure_boot", "Bezpečné spouštění (Secure Boot)", WARN,
                            "Vypnuto – malware typu bootkit se může spustit dřív než Windows. Zapíná se "
                            "v nastavení UEFI (BIOSu) počítače."))
    tpm = data.get("tpm")
    if isinstance(tpm, dict):
        if tpm.get("present") and tpm.get("ok"):
            checks.append(Check("tpm", "Bezpečnostní čip TPM", OK, tpm.get("name") or "Přítomen."))
        elif tpm.get("present"):
            checks.append(Check("tpm", "Bezpečnostní čip TPM", WARN, "Čip TPM hlásí chybu.",
                                "Otevřít Zabezpečení zařízení"))
        else:
            checks.append(Check("tpm", "Bezpečnostní čip TPM", INFO,
                                "Nenalezen nebo vypnutý v UEFI (BIOSu). Bez něj nefunguje BitLocker ani "
                                "Windows Hello naplno."))
    bl = data.get("bitlocker")
    if bl in BITLOCKER_ON:
        checks.append(Check("bitlocker", "Šifrování disku (BitLocker)", OK,
                            "Systémový disk je šifrovaný." if bl != 3 else "Disk se právě šifruje."))
    elif bl in BITLOCKER_OFF:
        checks.append(Check("bitlocker", "Šifrování disku (BitLocker)", INFO,
                            ("Šifrování je pozastavené." if bl == 5 else "Systémový disk není šifrovaný.")
                            + " Při ztrátě nebo krádeži notebooku si pak kdokoli přečte vaše soubory.",
                            "Otevřít nastavení"))
    hvci = data.get("hvci")
    running = data.get("vbs_running")
    hvci_on = hvci == 1 or (isinstance(running, list) and 2 in running)
    if hvci is not None or running is not None:
        if hvci_on:
            checks.append(Check("hvci", "Integrita paměti", OK, "Zapnuto – ovladače nemohou podvrhnout kód jádra."))
        else:
            checks.append(Check("hvci", "Integrita paměti", INFO,
                                "Vypnuto. Integrita paměti brání škodlivým ovladačům ovládnout jádro Windows. "
                                "Zapíná se v Zabezpečení zařízení → Izolace jádra (může vyžadovat restart; "
                                "některé starší ovladače ji blokují).", "Otevřít Izolaci jádra"))
    dbl = data.get("driver_blocklist")
    if dbl == 0:
        checks.append(Check("driver_blocklist", "Blokování zranitelných ovladačů", WARN,
                            "Vypnuto – útočníci zneužívají známé zranitelné ovladače k vypnutí antiviru.",
                            "Otevřít Izolaci jádra"))
    elif dbl == 1 or hvci_on:
        checks.append(Check("driver_blocklist", "Blokování zranitelných ovladačů", OK, "Zapnuto."))
    sac = data.get("sac")
    if sac == 1:
        checks.append(Check("sac", "Inteligentní řízení aplikací", OK,
                            "Zapnuto – Windows blokuje neznámé a nepodepsané programy."))
    elif sac == 2:
        checks.append(Check("sac", "Inteligentní řízení aplikací", INFO,
                            "Ve zkušebním režimu – Windows zjišťuje, zda ho lze zapnout.",
                            "Otevřít nastavení"))
    elif sac == 0:
        checks.append(Check("sac", "Inteligentní řízení aplikací", INFO,
                            "Vypnuto. Smart App Control blokuje neznámé programy ještě před spuštěním.",
                            "Otevřít nastavení"))
    backup = data.get("backup")
    if isinstance(backup, dict):
        ok, how = backup_ok(backup)
        if ok:
            checks.append(Check("backup", "Zálohování dokumentů", OK, f"Zálohuje se: {how}."))
        else:
            checks.append(Check("backup", "Zálohování dokumentů", WARN,
                                "Dokumenty se nezálohují. Záloha je nejlepší ochrana proti ransomwaru i "
                                "poruše disku – zapněte zálohu do OneDrivu nebo Historii souborů na externí disk.",
                                "Nastavit zálohu"))

    # Zneužitelné ovladače (BYOVD)
    vuln = data.get("vuln_drivers")
    if vuln:
        names = ", ".join(f"{d['name']} ({d['service']})" for d in vuln[:4])
        bad = any(d.get("category") == "malicious" for d in vuln)
        checks.append(Check("vuln_drivers", "Zneužitelné ovladače", BAD,
                            f"{'Škodlivý' if bad else 'Zranitelný'} ovladač jádra: {names}. Útočníci takové "
                            "ovladače používají k vypnutí antiviru. Pokud ho nepotřebujete (starý nástroj na "
                            "přetaktování, ladění hardwaru…), zakažte ho a program odinstalujte.",
                            "Zakázat ovladače"))
    elif vuln == []:
        checks.append(Check("vuln_drivers", "Zneužitelné ovladače", OK,
                            "Žádný nainstalovaný ovladač není na seznamu zneužívaných (LOLDrivers)."))

    # Škodlivá rozšíření prohlížečů (databáze chrome-mal-ids)
    exts = data.get("bad_extensions")
    if exts:
        names = ", ".join(f"{e['name']} ({e['browser']})" for e in exts[:4])
        malicious = any(e.get("category") == "malicious" for e in exts)
        checks.append(Check("bad_extensions", "Škodlivá rozšíření prohlížečů", BAD if malicious else WARN,
                            f"Rozšíření na seznamu {'škodlivých' if malicious else 'podezřelých'}: {names}. "
                            "Taková rozšíření kradou hesla, sledují prohlížení nebo podvrhují reklamy. Odeberte "
                            "je ve správě rozšíření prohlížeče.", "Zobrazit rozšíření"))
    elif exts == []:
        checks.append(Check("bad_extensions", "Škodlivá rozšíření prohlížečů", OK,
                            "Žádné nainstalované rozšíření není na seznamu škodlivých."))

    # Automatické přehrávání (AutoPlay) vyměnitelných médií
    autoplay = data.get("autoplay")
    if autoplay is False:
        checks.append(Check("autoplay", "Automatické přehrávání (AutoPlay)", INFO,
                            "Po připojení flash disku nebo telefonu Windows nabízí rovnou spustit jeho obsah. "
                            "Jedno neopatrné kliknutí tak může spustit malware z cizího disku. Doporučujeme "
                            "automatické přehrávání vypnout – disk pak otevřete sami v Průzkumníku.",
                            "Vypnout automatické přehrávání"))
    elif autoplay is True:
        checks.append(Check("autoplay", "Automatické přehrávání (AutoPlay)", OK,
                            "Automatické přehrávání je vypnuté – obsah připojených disků se sám nespouští."))

    # Skripty z příloh (ClickFix, falešné aktualizace přes mshta)
    scripts = data.get("scripts")
    if isinstance(scripts, dict) and scripts:
        running = [ext for ext, run in scripts.items() if run]
        if running:
            checks.append(Check("scripts", "Spouštění skriptů dvojklikem", WARN,
                                f"Soubory {', '.join(running)} se po dvojkliku spustí. Takové skripty běžně "
                                "nepotřebujete, ale útočníci je posílají v přílohách a falešné „aktualizace "
                                "Windows“ přes ně spouštějí malware. Doporučujeme je otevírat v Poznámkovém "
                                "bloku (vrátit lze v Nastavení → Rozšířená ochrana).",
                                "Otevírat v Poznámkovém bloku"))
        else:
            checks.append(Check("scripts", "Spouštění skriptů dvojklikem", OK,
                                "Skripty (.hta, .js, .vbs, .wsf) se po dvojkliku jen otevřou v Poznámkovém bloku."))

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


# Kolik bodů skóre stojí jednotlivé problémy (vážnější oblasti mají vyšší váhu).
STATUS_PENALTY = {BAD: 20, WARN: 8, INFO: 3}
HEAVY = {"antivirus": 1.5, "defender_rtp": 1.5, "firewall": 1.25, "windows_update": 1.25, "backup": 1.25,
         "uac": 1.25}


def score(checks: list[Check]) -> tuple[int, list[tuple[str, int]]]:
    """Skóre zabezpečení 0–100 a seznam (oblast, kolik bodů přidá oprava) od nejpřínosnějšího."""
    gains = []
    for c in checks:
        penalty = STATUS_PENALTY.get(c.status, 0)
        if penalty:
            gains.append((c.title, int(round(penalty * HEAVY.get(c.id, 1.0)))))
    gains.sort(key=lambda g: g[1], reverse=True)
    return max(0, 100 - sum(g for _, g in gains)), gains


def score_text(value: int, gains: list[tuple[str, int]]) -> str:
    if not gains:
        return f"Skóre zabezpečení: {value}/100 – výborně, vše je v pořádku."
    tips = ", ".join(f"{t} (+{g})" for t, g in gains[:2])
    return f"Skóre zabezpečení: {value}/100 – nejvíc pomůže: {tips}"


def run_all(app_updates: list | None = None) -> list[Check]:
    return evaluate(gather(app_updates))


SETTINGS_URI = {
    "antivirus": "windowsdefender://threat/",
    "defender_rtp": "windowsdefender://threatsettings/",
    "tamper": "windowsdefender://threatsettings/",
    "firewall": "windowsdefender://network/",
    "windows_update": "ms-settings:windowsupdate",
    "rdp": "ms-settings:remotedesktop",
    "tpm": "windowsdefender://devicesecurity/",
    "hvci": "windowsdefender://coreisolation/",
    "driver_blocklist": "windowsdefender://coreisolation/",
    "sac": "windowsdefender://smartapp/",
    "backup": "ms-settings:backup",
    "bitlocker": "ms-settings:deviceencryption",
}


def fix(check_id: str) -> bool:
    """Provede opravu. True = provedeno (nebo otevřeno nastavení)."""
    if check_id == "bitlocker":
        # Edice Pro/Enterprise mají ovládací panel BitLockeru, Home jen „Šifrování zařízení“.
        try:
            subprocess.Popen(["control.exe", "/name", "Microsoft.BitLockerDriveEncryption"])
        except OSError:
            winutil.open_uri(SETTINGS_URI["bitlocker"])
        return True
    if check_id in SETTINGS_URI and check_id != "firewall":
        winutil.open_uri(SETTINGS_URI[check_id])
        return True
    if check_id == "autoplay":
        from . import hardening

        hardening.set_autoplay_disabled(True)
        return hardening.autoplay_disabled() is True
    if check_id == "scripts":
        from . import hardening

        hardening.protect_scripts()
        return hardening.scripts_protected() is not False
    if check_id == "defender_self":
        from . import defender_ctl

        return defender_ctl.allow_self()[0]
    if check_id == "asr_reputation":
        from . import defender_ctl

        ok, errors = defender_ctl.set_rule(defender.REPUTATION_RULE, 6)
        return ok and not errors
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
    if check_id == "vuln_drivers":
        from . import drivers

        hits = drivers.check_installed(drivers.DriverList())
        scripts["vuln_drivers"] = "; ".join(drivers.disable_script(h.service) for h in hits if h.service)
    script = scripts.get(check_id)
    if not script:
        return False
    exe = defender.app_exe()
    if check_id == "cfa" and exe:  # Antivir sám musí smět do chráněných složek (karanténa, návnady)
        script += "; " + "; ".join(defender.allow_self_steps(exe))
    ok = winutil.run_elevated_powershell(script, timeout=600)
    if ok and check_id == "cfa" and exe:
        defender.mark_cfa_allowed(exe)
    if not ok and check_id == "firewall":
        winutil.open_uri(SETTINGS_URI["firewall"])
    return ok
