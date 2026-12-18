"""Řízení Microsoft Defenderu: stav, zpřísnění ochrany (profily), vrácení zpět,
skeny Defenderu, offline sken a historie detekcí.

Identifikátory pravidel ASR odpovídají bezpečnostní dokumentaci Microsoftu.
"""

from __future__ import annotations

import json
import logging
import subprocess
import uuid
from dataclasses import dataclass

from . import defender, winutil
from .config import IS_WINDOWS, data_dir

log = logging.getLogger(__name__)

# GUID: (český název, profil "recommended"/"max", poznámka)
ASR_RULES: dict[str, tuple[str, str, str]] = {
    "56a863a9-875e-4185-98a7-b882c64b5ce5": ("Blokovat zneužití zranitelných podepsaných ovladačů", "recommended", ""),
    "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2": ("Blokovat krádež hesel z procesu LSASS", "recommended", ""),
    "e6db77e5-3df2-4cf1-b95a-636979351e5b": ("Blokovat skryté spouštění přes WMI", "recommended", ""),
    "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550": ("Blokovat spustitelné přílohy z e-mailu a webmailu", "recommended", ""),
    "d3e037e1-3eb8-44c8-a917-57927947596d": ("Blokovat skripty JS/VBS spouštějící stažené programy", "recommended", ""),
    "5beb7efe-fd9a-4556-801d-275e5ffc04cc": ("Blokovat zamaskované (obfuskované) skripty", "recommended", ""),
    "d4f940ab-401b-4efc-aadc-ad5f3c50688a": ("Office nesmí spouštět jiné programy", "recommended",
                                             "může vadit některým doplňkům Office"),
    "3b576869-a4ec-4529-8536-b80a7769e899": ("Office nesmí vytvářet spustitelné soubory", "recommended", ""),
    "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84": ("Office nesmí vkládat kód do jiných procesů", "recommended", ""),
    "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b": ("Blokovat volání Win32 API z maker Office", "recommended", ""),
    "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c": ("Adobe Reader nesmí spouštět jiné programy", "recommended", ""),
    "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4": ("Blokovat nepodepsané programy z USB disků", "recommended", ""),
    "c1db55ab-c21a-4637-bb3f-a12568109d35": ("Rozšířená ochrana proti ransomwaru", "recommended", ""),
    "01443614-cd74-433a-b99e-2ecdc07bfc25": ("Blokovat neznámé a nové programy (podle reputace)", "max",
                                             "Antivir ho nastavuje na „Varovat“ – nové programy jde "
                                             "po upozornění spustit"),
    "d1e49aac-8f56-4280-b9ba-993a6d77406c": ("Blokovat spouštění procesů přes PsExec a WMI", "max",
                                             "může vadit nástrojům pro správu"),
    "26190899-1602-49e8-8b27-eb1d0a1ce869": ("Outlook nesmí spouštět jiné programy", "max", ""),
    "33ddedf1-c6e0-47cb-833e-de6133960387": ("Blokovat restart do nouzového režimu (preview)", "max", ""),
    "c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb": ("Blokovat kopie systémových nástrojů (preview)", "max", ""),
}
ASR_ACTIONS = {0: "Vypnuto", 1: "Blokovat", 2: "Jen zaznamenat", 6: "Varovat"}
ASR_ACTION_NAMES = {0: "Disabled", 1: "Enabled", 2: "AuditMode", 6: "Warn"}
CLOUD_NAMES = {0: "Default", 1: "Moderate", 2: "High", 4: "HighPlus", 6: "ZeroTolerance"}
CLOUD_LABELS = {0: "výchozí", 1: "střední", 2: "vysoká", 4: "velmi vysoká", 6: "nulová tolerance"}
MAPS_NAMES = {0: "Disabled", 1: "Basic", 2: "Advanced"}
STATE_NAMES = {0: "Disabled", 1: "Enabled", 2: "AuditMode"}

PROFILES = {
    "recommended": {"pua": 1, "np": 1, "cloud": 2, "timeout": 50, "maps": 2, "cfa": None},
    "max": {"pua": 1, "np": 1, "cloud": 4, "timeout": 50, "maps": 2, "cfa": 1},
}
PROFILE_LABELS = {"default": "Výchozí (Microsoft)", "custom": "Vlastní", "recommended": "Doporučená",
                  "max": "Maximální"}

STATUS_SCRIPT = r"""
$r = @{}
try { $s = Get-MpComputerStatus -ErrorAction Stop
  $r.rtp = [bool]$s.RealTimeProtectionEnabled; $r.mode = [string]$s.AMRunningMode
  $r.engine = [string]$s.AMEngineVersion; $r.sigver = [string]$s.AntivirusSignatureVersion
  $r.sigage = [int]$s.AntivirusSignatureAge; $r.tamper = [bool]$s.IsTamperProtected
  $r.behavior = [bool]$s.BehaviorMonitorEnabled
  if ($s.QuickScanEndTime) { $r.quick = $s.QuickScanEndTime.ToString('yyyy-MM-dd HH:mm') }
  if ($s.FullScanEndTime) { $r.full = $s.FullScanEndTime.ToString('yyyy-MM-dd HH:mm') }
} catch { $r.error = $_.Exception.Message }
try { $p = Get-MpPreference -ErrorAction Stop
  $r.pua = [int]$p.PUAProtection; $r.np = [int]$p.EnableNetworkProtection
  $r.cfa = [int]$p.EnableControlledFolderAccess; $r.cloud = [int]$p.CloudBlockLevel
  $r.maps = [int]$p.MAPSReporting; $r.timeout = [int]$p.CloudExtendedTimeout
  $r.asr_ids = @($p.AttackSurfaceReductionRules_Ids | ForEach-Object { [string]$_ })
  $r.asr_actions = @($p.AttackSurfaceReductionRules_Actions | ForEach-Object { [int]$_ })
} catch { $r.perror = $_.Exception.Message }
$r | ConvertTo-Json -Depth 3 -Compress
"""


@dataclass
class DefenderStatus:
    raw: dict

    @property
    def available(self) -> bool:
        return bool(self.raw) and "rtp" in self.raw

    @property
    def active(self) -> bool:
        """Defender je hlavním antivirem (ne v pasivním režimu)."""
        mode = (self.raw.get("mode") or "").lower()
        return self.available and "passive" not in mode and "disabled" not in mode

    def asr(self) -> dict[str, int]:
        ids = self.raw.get("asr_ids") or []
        actions = self.raw.get("asr_actions") or []
        if isinstance(ids, str):
            ids = [ids]
        if isinstance(actions, int):
            actions = [actions]
        return {i.lower(): (actions[n] if n < len(actions) else 0) for n, i in enumerate(ids)
                if isinstance(i, str) and len(i) == 36}

    def level(self) -> str:
        return detect_level(self.raw, self.asr())


def detect_level(raw: dict, asr: dict[str, int]) -> str:
    def satisfies(profile: str) -> bool:
        p = PROFILES[profile]
        if raw.get("pua") != 1 or raw.get("np") != 1:
            return False
        if (raw.get("cloud") or 0) < p["cloud"] or (raw.get("maps") or 0) < p["maps"]:
            return False
        if p["cfa"] and raw.get("cfa") != 1:
            return False
        return all(asr.get(g) == 1 for g in profile_rules(profile))

    if satisfies("max"):
        return "max"
    if satisfies("recommended"):
        return "recommended"
    if not asr and raw.get("np") in (0, None) and (raw.get("cloud") or 0) == 0:
        return "default"
    return "custom"


def rule_action(guid: str) -> str:
    """Pravidlo reputace jen varuje: blokovalo by i každou novou verzi Antiviru a jiných nepodepsaných
    programů (pár hodin po vydání jsou „neznámé“). Po upozornění jde program spustit."""
    return "Warn" if guid == defender.REPUTATION_RULE else "Enabled"


def profile_rules(profile: str) -> list[str]:
    levels = ("recommended",) if profile == "recommended" else ("recommended", "max")
    return [g for g, (_, lvl, _) in ASR_RULES.items() if lvl in levels]


def get_status() -> DefenderStatus:
    if not IS_WINDOWS:
        return DefenderStatus({})
    return DefenderStatus(winutil.powershell_json(STATUS_SCRIPT, timeout=60) or {})


# --------------------------------------------------------------- zpřísnění
def _snapshot_path():
    return data_dir() / "defender_snapshot.json"


def has_snapshot() -> bool:
    return _snapshot_path().exists()


def _run_admin_steps(steps: list[str]) -> tuple[bool, list[str]]:
    """Provede příkazy s právy správce; vrací (spuštěno, seznam chyb)."""
    out = data_dir() / "tmp" / f"result_{uuid.uuid4().hex}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    body = ["$errs = @()"]
    for step in steps:
        body.append(f"try {{ {step} -ErrorAction Stop }} catch {{ $errs += ({winutil.ps_quote(step[:60])} + ': ' + "
                    "$_.Exception.Message) }")
    body.append(f"ConvertTo-Json -InputObject @($errs) -Compress | Set-Content -Encoding UTF8 -Path "
                f"{winutil.ps_quote(str(out))}")
    ran = winutil.run_elevated_powershell("$ErrorActionPreference = 'Continue'\n" + "\n".join(body), timeout=300)
    errors: list[str] = []
    try:
        errors = json.loads(out.read_text(encoding="utf-8-sig")) or []
        out.unlink()
    except (OSError, ValueError):
        if ran:
            errors = []
        else:
            return False, ["akce byla zrušena nebo se nepodařilo získat oprávnění správce"]
    return True, [e for e in errors if e]


def apply_profile(profile: str, status: DefenderStatus | None = None) -> tuple[bool, list[str]]:
    """Zapne profil 'recommended' nebo 'max'. Před první změnou uloží původní nastavení."""
    status = status or get_status()
    if not status.active:
        return False, ["Microsoft Defender není hlavním antivirem – zpřísnění nelze použít."]
    if not has_snapshot():
        _snapshot_path().write_text(json.dumps({"raw": status.raw, "asr": status.asr()}), encoding="utf-8")
    p = PROFILES[profile]
    steps = [
        "Set-MpPreference -PUAProtection Enabled",
        "Set-MpPreference -EnableNetworkProtection Enabled",
        f"Set-MpPreference -CloudBlockLevel {CLOUD_NAMES[p['cloud']]}",
        f"Set-MpPreference -CloudExtendedTimeout {p['timeout']}",
        f"Set-MpPreference -MAPSReporting {MAPS_NAMES[p['maps']]}",
    ]
    rules = profile_rules(profile)
    steps.append("Add-MpPreference -AttackSurfaceReductionRules_Ids " + ",".join(rules)
                 + " -AttackSurfaceReductionRules_Actions " + ",".join(rule_action(g) for g in rules))
    if p["cfa"]:
        steps.append("Set-MpPreference -EnableControlledFolderAccess Enabled")
    exe = defender.app_exe()
    if exe:  # zpřísněný Defender nesmí blokovat Antivir samotný ani jeho aktualizace
        steps += defender.allow_self_steps(exe)
    ok, errors = _run_admin_steps(steps)
    if ok and exe and not any("ControlledFolderAccessAllowed" in e for e in errors):
        defender.mark_cfa_allowed(exe)
    log.info("Zpřísnění Defenderu (%s): %s %s", profile, "OK" if ok else "zrušeno", "; ".join(errors))
    return ok, errors


def allow_self() -> tuple[bool, list[str]]:
    """Povolí Antiviru měnit složky chráněné řízeným přístupem (návnady, karanténa)."""
    exe = defender.app_exe()
    if not exe:
        return False, ["funguje jen v nainstalovaném programu"]
    ok, errors = _run_admin_steps(defender.allow_self_steps(exe))
    if ok and not errors:
        defender.mark_cfa_allowed(exe)
    return ok and not errors, errors


def revert() -> tuple[bool, list[str]]:
    """Vrátí nastavení Defenderu do stavu před prvním zpřísněním."""
    try:
        snap = json.loads(_snapshot_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False, ["Uložené původní nastavení nebylo nalezeno."]
    raw, old_asr = snap.get("raw", {}), snap.get("asr", {})
    steps = [
        f"Set-MpPreference -PUAProtection {STATE_NAMES.get(raw.get('pua', 0), 'Disabled')}",
        f"Set-MpPreference -EnableNetworkProtection {STATE_NAMES.get(raw.get('np', 0), 'Disabled')}",
        f"Set-MpPreference -CloudBlockLevel {CLOUD_NAMES.get(raw.get('cloud', 0), 'Default')}",
        f"Set-MpPreference -CloudExtendedTimeout {int(raw.get('timeout') or 0)}",
        f"Set-MpPreference -MAPSReporting {MAPS_NAMES.get(raw.get('maps', 2), 'Advanced')}",
        f"Set-MpPreference -EnableControlledFolderAccess {STATE_NAMES.get(raw.get('cfa', 0), 'Disabled')}",
    ]
    current = get_status().asr()
    added = [g for g in current if g not in old_asr]
    if added:
        steps.append("Remove-MpPreference -AttackSurfaceReductionRules_Ids " + ",".join(added))
    if old_asr:
        steps.append("Add-MpPreference -AttackSurfaceReductionRules_Ids " + ",".join(old_asr)
                     + " -AttackSurfaceReductionRules_Actions "
                     + ",".join(ASR_ACTION_NAMES.get(int(a), "Disabled") for a in old_asr.values()))
    ok, errors = _run_admin_steps(steps)
    if ok:
        _snapshot_path().unlink(missing_ok=True)
    log.info("Nastavení Defenderu vráceno: %s %s", "OK" if ok else "zrušeno", "; ".join(errors))
    return ok, errors


def set_rule(guid: str, action: int) -> tuple[bool, list[str]]:
    if guid not in ASR_RULES or action not in ASR_ACTION_NAMES:
        return False, ["neplatné pravidlo"]
    return _run_admin_steps([f"Add-MpPreference -AttackSurfaceReductionRules_Ids {guid} "
                             f"-AttackSurfaceReductionRules_Actions {ASR_ACTION_NAMES[action]}"])


def allow_program(path: str) -> tuple[bool, list[str]]:
    """Povolí program, který zpřísněná ochrana neprávem blokuje (ASR i řízený přístup ke složkám)."""
    q = winutil.ps_quote(path)
    return _run_admin_steps([f"Add-MpPreference -AttackSurfaceReductionOnlyExclusions {q}",
                             f"Add-MpPreference -ControlledFolderAccessAllowedApplications {q}"])


# ------------------------------------------------------------------- skeny
def run_scan(kind: str, timeout: int = 6 * 3600) -> tuple[int | None, str]:
    """kind: 'quick' | 'full'. Vrací (návratový kód, výstup). 2 = nalezena hrozba."""
    exe = defender.find_mpcmdrun()
    if not exe:
        return None, "Microsoft Defender nebyl nalezen."
    scan_type = "1" if kind == "quick" else "2"
    try:
        proc = subprocess.run([exe, "-Scan", "-ScanType", scan_type], capture_output=True, timeout=timeout,
                              creationflags=winutil.NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, str(exc)
    return proc.returncode, proc.stdout.decode("utf-8", errors="ignore")


def update_signatures() -> bool:
    exe = defender.find_mpcmdrun()
    if not exe:
        return False
    try:
        proc = subprocess.run([exe, "-SignatureUpdate"], capture_output=True, timeout=900,
                              creationflags=winutil.NO_WINDOW)
        return proc.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def start_offline_scan() -> tuple[bool, list[str]]:
    """Microsoft Defender Offline – restartuje počítač a skenuje před startem Windows."""
    return _run_admin_steps(["Start-MpWDOScan"])


HISTORY_SCRIPT = r"""
$names = @{}
try { Get-MpThreat -ErrorAction Stop | ForEach-Object { $names[[string]$_.ThreatID] = @{ n = [string]$_.ThreatName; s = [int]$_.SeverityID } } } catch {}
$out = @()
try {
  Get-MpThreatDetection -ErrorAction Stop | Sort-Object InitialDetectionTime -Descending | Select-Object -First 200 |
  ForEach-Object {
    $t = $names[[string]$_.ThreatID]
    $out += @{ time = $_.InitialDetectionTime.ToString('yyyy-MM-dd HH:mm'); id = [string]$_.ThreatID;
      name = $(if ($t) { $t.n } else { '' }); sev = $(if ($t) { $t.s } else { 0 });
      res = (@($_.Resources) -join '; '); ok = [bool]$_.ActionSuccess; status = [int]$_.ThreatStatusID }
  }
} catch { $out = @(@{ error = $_.Exception.Message }) }
ConvertTo-Json -InputObject @($out) -Depth 3 -Compress
"""
SEVERITY = {0: "", 1: "nízká", 2: "střední", 4: "vysoká", 5: "závažná"}
THREAT_STATUS = {0: "neznámý", 1: "zjištěno", 2: "vyčištěno", 3: "v karanténě", 4: "odstraněno", 5: "povoleno",
                 6: "zablokováno", 102: "vyčištění selhalo", 103: "karanténa selhala", 104: "odstranění selhalo",
                 105: "povolení selhalo", 106: "zastaralé", 107: "blokování selhalo"}


def threat_history() -> tuple[list[dict], str | None]:
    if not IS_WINDOWS:
        return [], None
    data = winutil.powershell_json(HISTORY_SCRIPT, timeout=90)
    if isinstance(data, dict):
        data = [data]
    data = data or []
    if data and "error" in data[0]:
        return [], data[0]["error"]
    for d in data:
        d["severity"] = SEVERITY.get(d.get("sev", 0), "")
        d["state"] = THREAT_STATUS.get(d.get("status", 0), str(d.get("status")))
    return data, None

