"""Skenovací jádro: kombinuje signatury, YARA, heuristiku a Microsoft Defender."""

from __future__ import annotations

import hashlib
import logging
import os
import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Iterator

from . import __version__, archives, defender
from .config import IS_WINDOWS, Settings, quarantine_dir
from .heuristics import (
    EXECUTABLE_EXT,
    MALWARE,
    RISKY_EXT,
    SCRIPT_EXT,
    SUSPICIOUS,
    Finding,
    check_autorun_inf,
    check_name,
    check_script,
)
from .macros import check_macros
from .phishing import check_phishing
from .signatures import SignatureDB
from .yara_engine import YaraEngine

log = logging.getLogger(__name__)

CLEAN, ERROR, SKIPPED = "clean", "error", "skipped"
VERDICT_LABELS = {
    MALWARE: "Škodlivý",
    SUSPICIOUS: "Podezřelý",
    CLEAN: "Čistý",
    ERROR: "Chyba",
    SKIPPED: "Přeskočen",
}
MAX_ARCHIVE_MEMBERS = archives.MAX_MEMBERS
# Uvnitř ISO/IMG je zástupce nebo skript téměř vždy návnada (ISO obchází značku „staženo z internetu“).
IMAGE_LURE_EXT = (".lnk", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".cmd", ".bat", ".ps1", ".scr", ".url")
TRUSTED_SIGNERS = ("Microsoft Windows", "Microsoft Corporation", "Microsoft Windows Publisher",
                   "Microsoft Windows Hardware Compatibility Publisher")


YARA_RULE_EXT = (".yar", ".yara", ".yarc", ".rule", ".rules")
_YARA_RULE_RE = re.compile(rb"(?m)^\s*(?:(?:private|global)\s+)*rule\s+\w+[^{]*\{")


def is_yara_rules(path: str, data: bytes) -> bool:
    """Soubor s pravidly YARA (antivirů, včetně našich) obsahuje přesně ty řetězce, které hledá –
    pravidla by ho označila za malware. Takové soubory YARA nekontroluje (signatury ano)."""
    if path.lower().endswith(YARA_RULE_EXT):
        return True
    head = data[:65536]
    return b"condition:" in head and bool(_YARA_RULE_RE.search(head))


@dataclass
class ScanResult:
    path: str
    verdict: str
    findings: list[Finding] = field(default_factory=list)
    sha256: str | None = None
    error: str | None = None

    @property
    def is_threat(self) -> bool:
        return self.verdict in (MALWARE, SUSPICIOUS)

    @property
    def description(self) -> str:
        if self.error:
            return self.error
        return "; ".join(str(f) for f in self.findings)


@dataclass
class ScanProgress:
    percent: int | None      # None = celkový počet souborů se ještě počítá
    rate: float              # souborů za sekundu
    remaining: float | None  # odhad zbývajících sekund (None = zatím nelze odhadnout)


def scan_progress(done: int, total: int | None, elapsed: float) -> ScanProgress:
    """Procenta, rychlost a odhad zbývajícího času probíhajícího skenu.
    Do dokončení ukazuje nejvýš 99 % (soubory mohou během skenu přibývat)."""
    rate = done / elapsed if elapsed > 0 else 0.0
    if total is None or total <= 0:
        return ScanProgress(None, rate, None)
    total = max(total, done)
    percent = min(99, int(done * 100 / total))
    remaining = None
    if elapsed >= 3 and done >= 20 and rate > 0:
        remaining = (total - done) / rate
    return ScanProgress(percent, rate, remaining)


def format_remaining(seconds: float | None) -> str:
    """„zbývá asi 5 min“ – zaokrouhleně, aby odhad zbytečně neskákal."""
    if seconds is None:
        return ""
    if seconds < 50:
        return "zbývá méně než minuta"
    minutes = int(round(seconds / 60))
    if minutes < 60:
        return f"zbývá asi {minutes} min"
    hours, minutes = divmod(minutes, 60)
    minutes = int(round(minutes / 10) * 10) % 60
    return f"zbývá asi {hours} h {minutes} min" if minutes else f"zbývá asi {hours} h"


def short_path(path: str, limit: int = 70) -> str:
    """Zkrátí dlouhou cestu uprostřed: C:\\Users\\…\\Downloads\\složka."""
    if len(path) <= limit:
        return path
    keep = limit - 1
    head = keep // 3
    return path[:head] + "…" + path[-(keep - head):]


@dataclass
class ScanSummary:
    files_scanned: int = 0
    threats: list[ScanResult] = field(default_factory=list)
    errors: int = 0
    cached: int = 0
    duration: float = 0.0
    cancelled: bool = False


# Soubory „k dispozici online“ (OneDrive, iCloud, Dropbox…): data nejsou na disku, přečtení je stáhne.
CLOUD_ATTRS = 0x400000 | 0x40000 | 0x1000  # RECALL_ON_DATA_ACCESS | RECALL_ON_OPEN | OFFLINE


def is_cloud_only(entry: os.DirEntry) -> bool:
    attrs = getattr(entry.stat(follow_symlinks=False), "st_file_attributes", 0)
    return bool(attrs & CLOUD_ATTRS)


def program_files_dirs() -> list[str]:
    dirs = [os.environ.get(k) for k in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432")]
    return [os.path.normcase(os.path.abspath(d)) + os.sep for d in dict.fromkeys(dirs) if d]


def in_program_files(path: str) -> bool:
    p = os.path.normcase(os.path.abspath(path))
    return any(p.startswith(d) for d in program_files_dirs())


def system_dirs() -> list[str]:
    root = os.environ.get("SystemRoot") or os.environ.get("windir")
    if not root:
        return []
    return [os.path.normcase(os.path.abspath(os.path.join(root, d))) + os.sep
            for d in ("System32", "SysWOW64", "WinSxS")]


def in_admin_only_dir(path: str) -> bool:
    """Program Files a systémové složky Windows – zapisovat do nich smí jen správce nebo instalátor."""
    p = os.path.normcase(os.path.abspath(path))
    return any(p.startswith(d) for d in program_files_dirs() + system_dirs())


def in_component_store(path: str) -> bool:
    """C:\\Windows\\WinSxS – záložní kopie součástí Windows; ovladače se odtud nenačítají."""
    p = os.path.normcase(os.path.abspath(path))
    return any(p.startswith(d) for d in system_dirs() if d.rstrip(os.sep).lower().endswith("winsxs"))


def low_confidence(finding: Finding) -> bool:
    """Komunitní pravidla YARA s častými planými poplachy na běžných programech:
    automaticky generovaná pravidla Malpedie (*_Auto), pravidla sandboxu CAPE (určená pro rozbalený
    malware v paměti, ne pro soubory na disku) a obecné indikátory (SUSP – např. obfuskátor .NET Reactor,
    kterým chrání své programy i legitimní firmy)."""
    if finding.engine != "yara" or finding.severity != SUSPICIOUS:
        return False
    rule = finding.name.split(" – ", 1)[0].upper()
    return (rule.startswith("MALPEDIA_") and rule.endswith("_AUTO")) or rule.startswith("CAPE_") or "SUSP" in rule


def _verdict(findings: list[Finding]) -> str:
    if any(f.severity == MALWARE for f in findings):
        return MALWARE
    if findings:
        return SUSPICIOUS
    return CLEAN


class Scanner:
    def __init__(self, settings: Settings, sigdb: SignatureDB, yara_engine: YaraEngine | None = None,
                 cache=None, signature_checker=None):
        self.settings = settings
        self.sigdb = sigdb
        self.yara = yara_engine
        self.cache = cache
        self._signature_checker = signature_checker
        self.drivers = None  # seznam zneužívaných ovladačů (drivers.DriverList), nastaví Engine

    def generation(self) -> str:
        """Identifikace pravidel a nastavení – při změně se mezipaměť skenování zneplatní."""
        s = self.settings
        flags = "".join("1" if s.get(k) else "0" for k in ("use_heuristics", "use_yara", "scan_archives", "scan_macros"))
        yara_fp = getattr(self.yara, "fingerprint", "") if self.yara is not None and self.yara.available else "-"
        return f"{__version__}|{flags}|{s.get('max_file_size_mb')}|{yara_fp}"

    # ------------------------------------------------- důvěryhodné podpisy
    def trusted_signature(self, path: str) -> str | None:
        """Jméno vydavatele, pokud je soubor platně podepsán Microsoftem (jinak None)."""
        if not self.settings.get("trust_microsoft_signed"):
            return None
        checker = self._signature_checker
        if checker is None:
            if not IS_WINDOWS:
                return None
            from .winutil import get_signatures as checker
        try:
            info = checker([path]).get(os.path.normcase(os.path.abspath(path)))
        except Exception:
            return None
        if info and info[0] == "Valid" and any(t.lower() in (info[1] or "").lower() for t in TRUSTED_SIGNERS):
            return info[1]
        return None

    def valid_signer(self, path: str) -> str | None:
        """Vydavatel platného podpisu (kterékoli firmy), jinak None."""
        if not self.settings.get("trust_microsoft_signed"):
            return None
        checker = self._signature_checker
        if checker is None:
            if not IS_WINDOWS:
                return None
            from .winutil import get_signatures as checker
        try:
            info = checker([path]).get(os.path.normcase(os.path.abspath(path)))
        except Exception:
            return None
        return (info[1] or "?") if info and info[0] == "Valid" else None

    # ------------------------------------------------------------------ obsah
    def _scan_bytes(self, display_path: str, data: bytes) -> tuple[list[Finding], str]:
        sha = hashlib.sha256(data).hexdigest()
        findings: list[Finding] = []
        name = self.sigdb.lookup(sha)
        if name:
            findings.append(Finding(MALWARE, "signatura", name))
        driver = self._driver(sha)
        if driver:
            findings.append(driver)
        if self.settings.get("use_heuristics"):
            findings += check_name(display_path)
            findings += check_script(display_path, data)
            findings += check_autorun_inf(display_path, data)
            findings += check_phishing(display_path, data)
            if self.settings.get("scan_macros"):
                findings += check_macros(display_path, data)
        if self.yara is not None and self.settings.get("use_yara") and not is_yara_rules(display_path, data):
            findings += self.yara.match(data)
        return findings, sha

    def _driver(self, sha: str) -> Finding | None:
        """Zneužitelný nebo škodlivý ovladač ze seznamu LOLDrivers."""
        hit = self.drivers.lookup(sha) if self.drivers is not None else None
        if not hit:
            return None
        category, name = hit
        if category == "malicious":
            return Finding(MALWARE, "ovladače", f"Škodlivý ovladač jádra ({name})")
        return Finding(SUSPICIOUS, "ovladače", f"Zranitelný ovladač zneužívaný k vypnutí antiviru ({name})")

    def _scan_archive(self, path: str, data: bytes, depth: int = 0) -> list[Finding]:
        """Obsah archivu ZIP/7z/RAR nebo obrazu disku ISO (vnořené archivy do hloubky 2)."""
        kind = archives.kind_of(data)
        if kind is None or depth > 2:
            return []
        findings: list[Finding] = []
        max_size = self.settings.get("max_file_size_mb") * 1024 * 1024
        risky_inside = []
        for member in archives.members(kind, data, path if depth == 0 else "", max_size):
            if kind == archives.ISO and member.name.lower().endswith(IMAGE_LURE_EXT):
                risky_inside.append(member.name)
            if member.data is None:
                continue
            inner, _ = self._scan_bytes(member.name, member.data)
            inner += self._scan_archive(member.name, member.data, depth + 1)
            for f in inner:
                findings.append(Finding(f.severity, f.engine, f"{f.name} (v archivu: {member.name})"))
        if risky_inside and self.settings.get("use_heuristics"):
            findings.append(Finding(SUSPICIOUS, "heuristika",
                                    "Obraz disku obsahuje zástupce nebo skript (" + ", ".join(risky_inside[:3])
                                    + ") – častý způsob šíření malwaru"))
        return findings

    # --------------------------------------------------------------- soubory
    def scan_file(self, path: str, use_defender: bool = False) -> ScanResult:
        path = str(path)
        max_size = self.settings.get("max_file_size_mb") * 1024 * 1024
        try:
            size = os.path.getsize(path)
            if size > max_size:
                # Velké soubory jen podle názvu.
                findings = check_name(path) if self.settings.get("use_heuristics") else []
                return ScanResult(path, _verdict(findings) if findings else SKIPPED, findings,
                                  error=None if findings else "soubor je příliš velký")
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError as exc:
            return ScanResult(path, ERROR, error=exc.strerror or str(exc))

        findings, sha = self._scan_bytes(path, data)
        if self.settings.get("scan_archives"):
            findings += self._scan_archive(path, data)

        if use_defender and not any(f.severity == MALWARE for f in findings):
            ext = Path(path).suffix.lower()
            if ext in EXECUTABLE_EXT or ext in SCRIPT_EXT or data[:2] == b"MZ" or archives.kind_of(data):
                detected, threat = defender.scan_file(path)
                if detected:
                    findings.append(Finding(MALWARE, "defender", threat or "hrozba"))
        verdict = _verdict(findings)
        if verdict == SUSPICIOUS and all(f.engine == "makro" for f in findings) and in_program_files(path):
            # Doplňky Office nainstalované do Program Files (Analytické nástroje, Řešitel…) makra spouštějí
            # záměrně a zapisovat tam smí jen správce. Makrový malware přichází v dokumentech od uživatelů.
            log.info("Podezření u %s zrušeno – doplněk v Program Files (%s)", path,
                     "; ".join(str(f) for f in findings))
            return ScanResult(path, CLEAN, [], sha256=sha)
        if findings and all(f.engine == "ovladače" and f.severity == SUSPICIOUS for f in findings) \
                and in_component_store(path):
            # Zranitelný ovladač jen v záložním úložišti součástí Windows: nenačítá se, smazat ho nelze
            # a hlídá ho seznam blokovaných ovladačů Microsoftu.
            log.info("Nález u %s vynechán – záloha součástí Windows (%s)", path,
                     "; ".join(str(f) for f in findings))
            return ScanResult(path, CLEAN, [], sha256=sha)
        if verdict == SUSPICIOUS and all(low_confidence(f) for f in findings):
            # Méně spolehlivá komunitní pravidla: u podepsaného programu nebo souboru, který mohl zapsat
            # jen správce (instalátor), je nález téměř jistě omyl.
            why = "složka jen pro správce" if in_admin_only_dir(path) else self.valid_signer(path)
            if why:
                log.info("Podezření u %s zrušeno – %s (%s)", path, why, "; ".join(str(f) for f in findings))
                return ScanResult(path, CLEAN, [], sha256=sha)
        if verdict == SUSPICIOUS and not any(f.engine in ("signatura", "ovladače") for f in findings):
            # (Zranitelné ovladače bývají platně podepsané i Microsoftem – podpis je neomlouvá.)
            # Podezření z heuristiky/YARA u souboru platně podepsaného Microsoftem je téměř jistě omyl.
            signer = self.trusted_signature(path)
            if signer:
                log.info("Podezření u %s zrušeno – platný podpis: %s (%s)", path, signer,
                         "; ".join(str(f) for f in findings))
                return ScanResult(path, CLEAN, [], sha256=sha)
        return ScanResult(path, verdict, findings, sha256=sha)

    def _excluded(self, path: str, exclusions: list[str]) -> bool:
        p = os.path.normcase(os.path.abspath(path))
        for ex in exclusions:
            ex = os.path.normcase(os.path.abspath(ex))
            if p == ex or p.startswith(ex.rstrip("\\/") + os.sep):
                return True
        return False

    def _wanted(self, path: str) -> bool:
        if not self.settings.get("scan_only_risky"):
            return True
        if Path(path).suffix.lower() in RISKY_EXT:
            return True
        # Bez „nebezpečné“ přípony: kontrola hlavičky spustitelného souboru / archivu.
        try:
            with open(path, "rb") as fh:
                head = fh.read(4)
        except OSError:
            return False
        return head[:2] == b"MZ" or head == b"PK\x03\x04" or head == b"\x7fELF" or head == b"7z\xbc\xaf" \
            or head == b"Rar!" or head == b"\xd0\xcf\x11\xe0"

    def iter_files(self, targets: Iterable[str], seen: list | None = None,
                   check_content: bool = True, cancel: Callable[[], bool] | None = None) -> Iterator[str]:
        """Soubory ke kontrole. `seen` = [počet] – započítá každý prošlý soubor (i ten, který se pak
        nekontroluje); `check_content=False` vrací všechny soubory bez čtení hlaviček (rychlé počítání).

        Soubory jen v cloudu (OneDrive, iCloud, Dropbox – „k dispozici online“) se přeskakují: přečtení by je
        celé stáhlo z internetu (sken by stahoval celý cloudový disk a nešel by zastavit). Zkontrolují se,
        až se stáhnou a otevřou (souborový štít). `cancel` se kontroluje u každého souboru."""
        exclusions = list(self.settings.get("exclusions") or []) + [str(quarantine_dir())]
        for target in targets:
            if cancel is not None and cancel():
                return
            if self._excluded(target, exclusions):
                continue
            if os.path.isfile(target):
                if seen is not None:
                    seen[0] += 1
                yield target
                continue
            stack = [target]
            while stack:
                folder = stack.pop()
                try:
                    with os.scandir(folder) as it:
                        entries = sorted(it, key=lambda e: e.name)
                except OSError:
                    continue
                subdirs = []
                for entry in entries:
                    if cancel is not None and cancel():
                        return
                    try:
                        if entry.is_symlink():
                            continue
                        is_dir = entry.is_dir(follow_symlinks=False)
                        if is_dir:
                            if not self._excluded(entry.path, exclusions):
                                subdirs.append(entry.path)
                            continue
                        if not entry.is_file(follow_symlinks=False):
                            continue
                        cloud = is_cloud_only(entry)
                    except OSError:
                        continue
                    full = entry.path
                    if self._excluded(full, exclusions):
                        continue
                    if seen is not None:
                        seen[0] += 1
                    if cloud:
                        continue
                    if not check_content or self._wanted(full):
                        yield full
                stack.extend(reversed(subdirs))

    def count_files(self, targets: Iterable[str], cancel: Callable[[], bool] | None = None) -> int | None:
        """Kolik souborů sken projde (jen názvy, bez otevírání souborů). None = přerušeno."""
        n = 0
        stopped = []

        def stop() -> bool:
            if cancel is not None and cancel():
                stopped.append(True)
                return True
            return False

        for _ in self.iter_files(targets, check_content=False, cancel=stop):
            n += 1
        return None if stopped else n

    def scan_workers(self) -> int:
        """Počet souběžně kontrolovaných souborů (čtení disku, otisk i YARA uvolňují GIL)."""
        configured = int(self.settings.get("scan_threads") or 0)
        if configured > 0:
            return min(configured, 16)
        return max(1, min(4, (os.cpu_count() or 2) - 1))

    def _scan_one(self, path: str, cache, generation: str, use_defender: bool) -> tuple[str, ScanResult | None]:
        """Zkontroluje jeden soubor; None = nezměněný čistý soubor z mezipaměti."""
        st = None
        if cache is not None:
            try:
                st = os.stat(path)
                sha = cache.lookup(path, st, generation)
            except OSError:
                sha = None
            if sha and not self.sigdb.lookup(sha) and self._driver(sha) is None:
                return path, None
        try:
            result = self.scan_file(path, use_defender=use_defender)
        except Exception as exc:  # neočekávaná chyba knihovny u jednoho souboru nesmí ukončit celý sken
            log.exception("Kontrola %s selhala", path)
            return path, ScanResult(path, ERROR, error=f"chyba kontroly: {exc}")
        if cache is not None and st is not None and result.verdict == CLEAN and result.sha256:
            cache.mark_clean(path, st, generation, result.sha256)
        return path, result

    def scan_paths(
        self,
        targets: Iterable[str],
        on_progress: Callable[[int, str], None] | None = None,
        on_threat: Callable[[ScanResult], None] | None = None,
        cancel: threading.Event | None = None,
        use_defender: bool | None = None,
        use_cache: bool = True,
        workers: int | None = None,
        seen: list | None = None,
    ) -> ScanSummary:
        """Zkontroluje soubory a složky. Zpětná volání běží ve vlákně, které funkci zavolalo."""
        if use_defender is None:
            use_defender = bool(self.settings.get("defender_on_scan"))
        workers = self.scan_workers() if workers is None else max(1, workers)
        summary = ScanSummary()
        start = time.monotonic()
        last_report = [0.0]
        cache = self.cache if use_cache and self.settings.get("scan_cache") else None
        generation = self.generation() if cache is not None else ""

        def handle(path: str, result: ScanResult | None) -> None:
            summary.files_scanned += 1
            if result is None:
                summary.cached += 1
            else:
                if result.verdict == ERROR:
                    summary.errors += 1
                if result.is_threat:
                    summary.threats.append(result)
                    log.warning("Nalezeno: %s – %s", path, result.description)
                    if on_threat:
                        on_threat(result)
            now = time.monotonic()
            if on_progress and now - last_report[0] > 0.1:
                last_report[0] = now
                on_progress(summary.files_scanned, path)

        def cancelled() -> bool:
            if cancel is not None and cancel.is_set():
                summary.cancelled = True
                return True
            return False

        stop = (lambda: cancel.is_set()) if cancel is not None else None
        if workers <= 1:
            for path in self.iter_files(targets, seen, cancel=stop):
                if cancelled():
                    break
                handle(*self._scan_one(path, cache, generation, use_defender))
            cancelled()
        else:
            from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait

            pool = ThreadPoolExecutor(workers, thread_name_prefix="scan")
            pending: set = set()
            try:
                for path in self.iter_files(targets, seen, cancel=stop):
                    if cancelled():
                        break
                    pending.add(pool.submit(self._scan_one, path, cache, generation, use_defender))
                    while len(pending) >= workers * 4 and not cancelled():
                        done, pending = wait(pending, timeout=0.5, return_when=FIRST_COMPLETED)
                        for fut in done:
                            handle(*fut.result())
                while pending and not cancelled():
                    done, pending = wait(pending, timeout=0.5, return_when=FIRST_COMPLETED)
                    for fut in done:
                        handle(*fut.result())
            finally:
                # Po zastavení se nečeká na rozečtené soubory (velký soubor nebo soubor z cloudu se může
                # číst dlouho) – vlákna doběhnou na pozadí a jejich výsledky se zahodí.
                pool.shutdown(wait=not summary.cancelled, cancel_futures=True)
        if cache is not None:
            cache.flush()
        summary.duration = time.monotonic() - start
        if on_progress:
            on_progress(summary.files_scanned, "")
        return summary
