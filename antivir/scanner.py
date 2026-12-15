"""Skenovací jádro: kombinuje signatury, YARA, heuristiku a Microsoft Defender."""

from __future__ import annotations

import hashlib
import io
import logging
import os
import threading
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Iterator

from . import defender
from .config import Settings, quarantine_dir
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
MAX_ARCHIVE_MEMBERS = 2000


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
class ScanSummary:
    files_scanned: int = 0
    threats: list[ScanResult] = field(default_factory=list)
    errors: int = 0
    duration: float = 0.0
    cancelled: bool = False


def _verdict(findings: list[Finding]) -> str:
    if any(f.severity == MALWARE for f in findings):
        return MALWARE
    if findings:
        return SUSPICIOUS
    return CLEAN


class Scanner:
    def __init__(self, settings: Settings, sigdb: SignatureDB, yara_engine: YaraEngine | None = None):
        self.settings = settings
        self.sigdb = sigdb
        self.yara = yara_engine

    # ------------------------------------------------------------------ obsah
    def _scan_bytes(self, display_path: str, data: bytes) -> tuple[list[Finding], str]:
        sha = hashlib.sha256(data).hexdigest()
        findings: list[Finding] = []
        name = self.sigdb.lookup(sha)
        if name:
            findings.append(Finding(MALWARE, "signatura", name))
        if self.settings.get("use_heuristics"):
            findings += check_name(display_path)
            findings += check_script(display_path, data)
            findings += check_autorun_inf(display_path, data)
        if self.yara is not None and self.settings.get("use_yara"):
            findings += self.yara.match(data)
        return findings, sha

    def _scan_zip(self, path: str, data: bytes) -> list[Finding]:
        findings: list[Finding] = []
        max_size = self.settings.get("max_file_size_mb") * 1024 * 1024
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for i, info in enumerate(zf.infolist()):
                    if i >= MAX_ARCHIVE_MEMBERS:
                        break
                    if info.is_dir() or info.flag_bits & 0x1 or info.file_size > max_size:
                        continue
                    try:
                        member = zf.read(info)
                    except Exception:
                        continue
                    inner, _ = self._scan_bytes(info.filename, member)
                    for f in inner:
                        findings.append(Finding(f.severity, f.engine, f"{f.name} (v archivu: {info.filename})"))
        except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError):
            pass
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
        if self.settings.get("scan_archives") and data[:4] == b"PK\x03\x04":
            findings += self._scan_zip(path, data)

        if use_defender and not any(f.severity == MALWARE for f in findings):
            ext = Path(path).suffix.lower()
            if ext in EXECUTABLE_EXT or ext in SCRIPT_EXT or data[:2] == b"MZ" or data[:4] == b"PK\x03\x04":
                detected, threat = defender.scan_file(path)
                if detected:
                    findings.append(Finding(MALWARE, "defender", threat or "hrozba"))
        return ScanResult(path, _verdict(findings), findings, sha256=sha)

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
        return head[:2] == b"MZ" or head == b"PK\x03\x04" or head == b"\x7fELF"

    def iter_files(self, targets: Iterable[str]) -> Iterator[str]:
        exclusions = list(self.settings.get("exclusions") or []) + [str(quarantine_dir())]
        for target in targets:
            if self._excluded(target, exclusions):
                continue
            if os.path.isfile(target):
                yield target
                continue
            for root, dirs, files in os.walk(target, onerror=lambda e: None):
                dirs[:] = [d for d in dirs
                           if not os.path.islink(os.path.join(root, d))
                           and not self._excluded(os.path.join(root, d), exclusions)]
                for name in files:
                    full = os.path.join(root, name)
                    if os.path.islink(full) or self._excluded(full, exclusions):
                        continue
                    if self._wanted(full):
                        yield full

    def scan_paths(
        self,
        targets: Iterable[str],
        on_progress: Callable[[int, str], None] | None = None,
        on_threat: Callable[[ScanResult], None] | None = None,
        cancel: threading.Event | None = None,
        use_defender: bool | None = None,
    ) -> ScanSummary:
        if use_defender is None:
            use_defender = bool(self.settings.get("defender_on_scan"))
        summary = ScanSummary()
        start = time.monotonic()
        last_report = 0.0
        for path in self.iter_files(targets):
            if cancel is not None and cancel.is_set():
                summary.cancelled = True
                break
            result = self.scan_file(path, use_defender=use_defender)
            summary.files_scanned += 1
            if result.verdict == ERROR:
                summary.errors += 1
            if result.is_threat:
                summary.threats.append(result)
                log.warning("Nalezeno: %s – %s", path, result.description)
                if on_threat:
                    on_threat(result)
            now = time.monotonic()
            if on_progress and now - last_report > 0.1:
                last_report = now
                on_progress(summary.files_scanned, path)
        summary.duration = time.monotonic() - start
        if on_progress:
            on_progress(summary.files_scanned, "")
        return summary
