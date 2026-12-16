"""Sestavení všech částí antiviru do jednoho objektu."""

from __future__ import annotations

import logging
import logging.handlers
from pathlib import Path

from .behavior import BehaviorMonitor
from .clipboard import ClipboardGuard, ClipboardMonitor
from .privacy import DeviceGuard
from .config import Settings, data_dir, quarantine_dir, resource_dir, user_rules_dir
from .netshield import Blocklist, NetworkShield
from .quarantine import Quarantine
from .ransomware import RansomwareGuard
from .realtime import RealtimeProtector
from .scancache import ScanCache
from .scanner import Scanner
from .signatures import SignatureDB
from .sysguard import SystemGuard
from .yara_engine import YaraEngine


def setup_logging(level: int = logging.INFO) -> Path:
    log_path = data_dir() / "antivir.log"
    root = logging.getLogger()
    if not any(isinstance(h, logging.handlers.RotatingFileHandler) for h in root.handlers):
        handler = logging.handlers.RotatingFileHandler(
            log_path, maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8"
        )
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        root.addHandler(handler)
    root.setLevel(level)
    return log_path


class Engine:
    def __init__(self, settings: Settings | None = None, background_rules: bool = False):
        self.settings = settings or Settings()
        self.sigdb = SignatureDB(data_dir() / "signatures.db")
        self.yara = YaraEngine(self.rule_dirs(), data_dir() / "cache" / "yara_rules.yarc",
                               background=background_rules)
        self.scan_cache = ScanCache(data_dir() / "cache" / "scancache.db")
        self.scanner = Scanner(self.settings, self.sigdb, self.yara, cache=self.scan_cache)
        from .drivers import DriverList

        self.drivers = DriverList(data_dir() / "vulnerable_drivers.json")
        self.scanner.drivers = self.drivers
        from . import extlist

        self.extlist = extlist.shared()
        try:
            self.scan_cache.prune(self.scanner.generation())
        except Exception as exc:  # poškozená mezipaměť nesmí zastavit program
            logging.getLogger(__name__).warning("Mezipaměť skenování: %s", exc)
        self.quarantine = Quarantine(quarantine_dir())
        self.realtime = RealtimeProtector(self.scanner, self.quarantine, self.settings)
        self.ransomware = RansomwareGuard(self.settings)
        self.blocklist = Blocklist(data_dir() / "netshield.json")
        self.netshield = NetworkShield(self.settings, self.blocklist)
        self.behavior = BehaviorMonitor(self.settings)
        self.devices = DeviceGuard()
        self.sysguard = SystemGuard(self.settings)
        self.clipboard = ClipboardMonitor(ClipboardGuard(blocklist=self.blocklist))

    def rule_dirs(self) -> list[Path]:
        dirs = [resource_dir() / "rules", user_rules_dir()]
        if self.settings.get("yara_forge_enabled"):
            from .yara_forge import forge_dir

            dirs.append(forge_dir())
        return dirs

    def reload_rules(self) -> None:
        self.yara.reload(self.rule_dirs())
        self.scan_cache.prune(self.scanner.generation())
