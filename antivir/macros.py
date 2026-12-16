"""Rozbor maker v dokumentech Office (Word, Excel, PowerPoint) pomocí knihovny oletools.

Samotné makro škodlivé není – hlásí se až kombinace typická pro malware: makro se
spustí samo při otevření dokumentu A stahuje z internetu nebo spouští programy
(případně je zamaskované). Dokument, který makrem stáhne a spustí program, je
škodlivý téměř jistě."""

from __future__ import annotations

import logging
import os
import sys

from .heuristics import MALWARE, SUSPICIOUS, Finding

log = logging.getLogger(__name__)
for _name in ("olevba", "oletools", "olefile"):
    logging.getLogger(_name).setLevel(logging.ERROR)

OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
OFFICE_EXT = (".doc", ".docm", ".dot", ".dotm", ".xls", ".xlsm", ".xlsb", ".xlt", ".xltm", ".xla", ".xlam",
              ".ppt", ".pptm", ".pps", ".ppsm", ".potm", ".ppam", ".rtf", ".mht", ".mhtml", ".slk")
MAX_SIZE = 40 * 1024 * 1024

DOWNLOAD = ("urldownloadtofile", "xmlhttp", "winhttp", "adodb.stream", "downloadfile", "downloadstring",
            "net.webclient", "invoke-webrequest", "bitsadmin", "certutil", "internetopen", "inetcpl")
EXECUTE = ("shell", "wscript", "shellexecute", "powershell", "cmd.exe", "cmd /c", "mshta", "rundll32",
           "regsvr32", "win32_process", "createprocess", "macscript", "exec", "run")
EXE_IN_URL = (".exe", ".scr", ".dll", ".msi", ".ps1", ".vbs", ".js", ".hta", ".bat", ".cmd", ".jar")
OBFUSCATION = ("hex string", "base64 string", "dridex string")


def is_candidate(path: str, data: bytes) -> bool:
    """Má smysl dokument rozebírat? (OLE dokument, Office s makry, RTF…)"""
    if len(data) > MAX_SIZE:
        return False
    if data[:8] == OLE_MAGIC:
        return True
    if data[:4] == b"PK\x03\x04":
        head = data[: 2 * 1024 * 1024]
        return b"vbaProject" in head or b"macrosheets" in head or b"vbaData" in head
    return path.lower().endswith(OFFICE_EXT)


def classify(analysis: list[tuple[str, str, str]], stomping: bool = False, xlm: bool = False) -> list[Finding]:
    """Výsledek `VBA_Parser.analyze_macros()` → nálezy (prázdné = nic podezřelého)."""
    autoexec = [kw for t, kw, _ in analysis if t.lower() == "autoexec"]
    suspicious = [kw for t, kw, _ in analysis if t.lower() == "suspicious"]
    low = [s.lower() for s in suspicious]
    download = sorted({s for s, lo in zip(suspicious, low) if any(d in lo for d in DOWNLOAD)})
    execute = sorted({s for s, lo in zip(suspicious, low) if any(e == lo or e in lo for e in EXECUTE)})
    # Odkaz na spustitelný soubor (http://…/a.exe) se počítá jako stahování, i když chybí známé API.
    if not download:
        download = sorted({kw for t, kw, _ in analysis if t.lower() == "ioc" and "://" in kw
                           and kw.lower().split("?")[0].endswith(EXE_IN_URL)})[:1]
    obfuscated = any(t.lower() in OBFUSCATION for t, _, _ in analysis)
    findings: list[Finding] = []
    trigger = f" (spouští se samo: {', '.join(sorted(set(autoexec))[:2])})" if autoexec else ""
    if autoexec and download and execute:
        findings.append(Finding(MALWARE, "makro", "Makro stahuje a spouští program" + trigger
                                + f" – {', '.join((download + execute)[:4])}"))
    elif autoexec and (download or execute):
        what = "stahuje z internetu" if download else "spouští programy"
        extra = ", zamaskovaný kód" if obfuscated else ""
        findings.append(Finding(SUSPICIOUS, "makro", f"Makro {what}{extra}" + trigger
                                + f" – {', '.join((download or execute)[:3])}"))
    if stomping:
        findings.append(Finding(SUSPICIOUS, "makro", "Makro se skrytým upraveným kódem (VBA stomping)"))
    if xlm and autoexec and (execute or download):
        if not findings:
            findings.append(Finding(SUSPICIOUS, "makro", "Makro Excel 4.0 (XLM) s automatickým spuštěním"))
    return findings


def ensure_std_streams() -> None:
    """Okenní program (bez konzole) má sys.stdout/stderr = None; knihovny, které do nich píší, by spadly."""
    for name in ("stdout", "stderr"):
        if getattr(sys, name) is None:
            setattr(sys, name, open(os.devnull, "w", encoding="utf-8"))


def check_macros(path: str, data: bytes) -> list[Finding]:
    if not is_candidate(path, data):
        return []
    try:
        ensure_std_streams()  # olevba na Windows zapíná colorclass, který potřebuje sys.stdout
        from oletools.olevba import VBA_Parser
    except Exception as exc:  # pragma: no cover - balíček je v požadavcích
        log.debug("Rozbor maker není k dispozici: %s", exc)
        return []
    parser = None
    try:
        parser = VBA_Parser(path or "dokument", data=data, relaxed=True)
        if not parser.detect_vba_macros() and not parser.detect_xlm_macros():
            return []
        analysis = parser.analyze_macros(show_decoded_strings=False, deobfuscate=False) or []
        try:
            stomping = bool(parser.detect_vba_stomping())
        except Exception:
            stomping = False
        return classify(list(analysis), stomping, bool(getattr(parser, "contains_xlm_macros", False)))
    except Exception as exc:  # poškozený dokument, nepodporovaný formát
        log.debug("Makra v %s nelze rozebrat: %s", path, exc)
        return []
    finally:
        if parser is not None:
            try:
                parser.close()
            except Exception:
                pass
