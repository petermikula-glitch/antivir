"""Heuristická detekce podezřelých souborů (názvy a obsah skriptů).

Heuristika nikdy neoznačí soubor jako jistý malware, jen jako „podezřelý“.
Rozhodnutí o karanténě pak zůstává na uživateli.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import PurePath

MALWARE = "malware"
SUSPICIOUS = "suspicious"


@dataclass(frozen=True)
class Finding:
    severity: str  # MALWARE nebo SUSPICIOUS
    engine: str    # "signatura", "heuristika", "yara", "defender"
    name: str

    def __str__(self) -> str:
        return f"{self.engine}: {self.name}"


EXECUTABLE_EXT = {
    ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".wsh", ".hta", ".ps1", ".msi", ".lnk", ".jar", ".cpl", ".dll",
}
DECOY_EXT = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".jpg", ".jpeg",
    ".png", ".gif", ".txt", ".rtf", ".zip", ".rar", ".mp3", ".mp4", ".avi", ".mov",
}
SCRIPT_EXT = {
    ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".bat", ".cmd",
}
# Typy souborů, které má smysl kontrolovat při „rychlém“ režimu skenování.
RISKY_EXT = EXECUTABLE_EXT | SCRIPT_EXT | {
    ".sys", ".ocx", ".msp", ".msix", ".appx", ".iso", ".img", ".vhd", ".vhdx",
    ".zip", ".rar", ".7z", ".cab", ".gz", ".tar",
    ".doc", ".docm", ".docx", ".xls", ".xlsm", ".xlsx", ".xlsb", ".ppt", ".pptm",
    ".pptx", ".rtf", ".pdf", ".one", ".chm", ".reg", ".inf", ".url", ".apk",
    ".py", ".pyw", ".sh", ".elf", ".bin", ".svg", ".html", ".htm",
    ".shtml", ".xhtml", ".mht", ".mhtml",
}

RTLO = "\u202e"

# (regulární výraz, body, popis) – soubor je podezřelý od SCRIPT_THRESHOLD bodů.
SCRIPT_PATTERNS: list[tuple[re.Pattern, int, str]] = [
    (re.compile(rb"-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{80,}", re.I), 3, "zakódovaný PowerShell příkaz"),
    (re.compile(rb"FromBase64String", re.I), 1, "dekódování Base64"),
    (re.compile(rb"\b(IEX|Invoke-Expression)\b", re.I), 1, "spouštění dynamického kódu"),
    (re.compile(rb"DownloadString|DownloadFile|DownloadData|Invoke-WebRequest|Net\.WebClient|Start-BitsTransfer", re.I), 1, "stahování z internetu"),
    (re.compile(rb"-w(indowstyle)?\s+hid(den)?", re.I), 1, "skryté okno"),
    (re.compile(rb"Set-MpPreference\s+.*-Disable(RealtimeMonitoring|BehaviorMonitoring|IOAVProtection)", re.I), 4, "vypínání Microsoft Defenderu"),
    (re.compile(rb"Add-MpPreference\s+.*-ExclusionPath", re.I), 3, "přidání výjimky do Defenderu"),
    (re.compile(rb"vssadmin(\.exe)?\s+delete\s+shadows", re.I), 4, "mazání stínových kopií (ransomware)"),
    (re.compile(rb"wmic(\.exe)?\s+shadowcopy\s+delete", re.I), 4, "mazání stínových kopií (ransomware)"),
    (re.compile(rb"bcdedit(\.exe)?\s+/set\s+\S+\s+recoveryenabled\s+no", re.I), 3, "vypnutí obnovy systému"),
    (re.compile(rb"wbadmin(\.exe)?\s+delete\s+catalog", re.I), 3, "mazání záloh"),
    (re.compile(rb"certutil(\.exe)?\s+.*-(urlcache|decode)", re.I), 2, "zneužití certutil"),
    (re.compile(rb"mshta(\.exe)?\s+[\"']?(https?|javascript|vbscript):", re.I), 3, "mshta spouští vzdálený kód"),
    (re.compile(rb"regsvr32(\.exe)?\s+.*/i:\s*https?://", re.I), 4, "regsvr32 spouští vzdálený kód"),
    (re.compile(rb"bitsadmin(\.exe)?\s+/transfer", re.I), 1, "stahování přes bitsadmin"),
    (re.compile(rb"WScript\.Shell", re.I), 1, "spouštění příkazů ze skriptu"),
    (re.compile(rb"MSXML2\.(Server)?XMLHTTP|WinHttp\.WinHttpRequest", re.I), 1, "HTTP požadavek ze skriptu"),
    (re.compile(rb"ADODB\.Stream", re.I), 1, "zápis stažených dat na disk"),
    (re.compile(rb"\[char\]\s*\d+\s*\+\s*\[char\]\s*\d+(\s*\+\s*\[char\]\s*\d+){8,}", re.I), 2, "obfuskace pomocí [char]"),
    (re.compile(rb"schtasks(\.exe)?\s+/create", re.I), 1, "vytvoření naplánované úlohy"),
    (re.compile(rb"CurrentVersion\\Run", re.I), 1, "zápis do automatického spouštění"),
]
SCRIPT_THRESHOLD = 4
MAX_SCRIPT_BYTES = 2 * 1024 * 1024


def _in_recent(path: str) -> bool:
    low = str(path).replace("/", "\\").lower()
    return "\\microsoft\\windows\\recent\\" in low


def check_name(path: str) -> list[Finding]:
    name = PurePath(path).name
    findings = []
    if RTLO in name:
        findings.append(Finding(SUSPICIOUS, "heuristika", "skrytá přípona (znak RTLO v názvu)"))
    suffixes = [s.lower() for s in PurePath(name).suffixes]
    # Knihovny .dll se nespouštějí dvojklikem a tečky v názvu mají běžně (Aspose.Pdf.dll, System.Zip.dll);
    # zástupce ve složce Poslední soubory (soubor.zip.lnk) vytváří Windows sám.
    benign = suffixes[-1:] == [".dll"] or (suffixes[-1:] == [".lnk"] and _in_recent(path))
    if len(suffixes) >= 2 and suffixes[-1] in EXECUTABLE_EXT and suffixes[-2] in DECOY_EXT and not benign:
        findings.append(
            Finding(SUSPICIOUS, "heuristika", f"dvojitá přípona „{suffixes[-2]}{suffixes[-1]}“")
        )
    return findings


def check_script(path: str, data: bytes) -> list[Finding]:
    if PurePath(path).suffix.lower() not in SCRIPT_EXT:
        return []
    sample = data[:MAX_SCRIPT_BYTES]
    # Skripty v UTF-16 (běžné u PowerShellu) převedeme na prosté bajty.
    if sample[:2] in (b"\xff\xfe", b"\xfe\xff") or sample[1:200:2].count(0) > 50:
        try:
            enc = "utf-16" if sample[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-16-le"
            sample = sample.decode(enc, errors="ignore").encode("utf-8", errors="ignore")
        except Exception:
            pass
    score, reasons = 0, []
    for pattern, points, label in SCRIPT_PATTERNS:
        if pattern.search(sample):
            score += points
            if label not in reasons:
                reasons.append(label)
    if score >= SCRIPT_THRESHOLD:
        return [Finding(SUSPICIOUS, "heuristika", "podezřelý skript: " + ", ".join(reasons[:4]))]
    return []


AUTORUN_RE = re.compile(rb"^\s*(open|shellexecute|shell\\[^\\]+\\command)\s*=", re.I | re.M)


def check_autorun_inf(path: str, data: bytes) -> list[Finding]:
    """autorun.inf, který se snaží spustit program (typické pro viry na USB discích)."""
    if PurePath(path).name.lower() != "autorun.inf":
        return []
    if AUTORUN_RE.search(data[:65536]):
        return [Finding(SUSPICIOUS, "heuristika", "autorun.inf se pokouší spustit program")]
    return []
