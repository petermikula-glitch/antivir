"""Hlavní okno: postranní menu, běh štítů, poplachy, oznamovací oblast, plánovač."""

from __future__ import annotations

import datetime
import logging
import os
import queue
import threading
import time
import tkinter as tk
from collections import deque
from pathlib import Path
from tkinter import messagebox, ttk

from .. import APP_NAME, __version__, ipc, power, processes, report, selfprotect, selfupdate, toast, winutil, yara_forge
from ..behavior import BehaviorAlert
from ..privacy import DEVICES, DEVICES_ACC, DeviceUse
from ..virustotal import VirusTotal, VTError
from ..config import IS_WINDOWS, data_dir, quick_scan_targets
from ..engine import Engine, setup_logging
from ..history import EventHistory
from ..netshield import NetAlert, block_ip_firewall
from ..ransomware import RansomwareAlert, kill, resume
from ..realtime import RealtimeEvent
from ..tools import UsbGuard, last_slot, scheduled_scan_due
from .common import FONT, GREEN, ORANGE, RED, SIDEBAR, SIDEBAR_ACTIVE, SIDEBAR_FG, ActionDialog, apply_scaling, px, setup_styles

log = logging.getLogger(__name__)
STARTED_AT = time.perf_counter()  # pro záznam doby startu do protokolu


class LazyPages(dict):
    """Slovník stránek, který stránku vytvoří až při prvním přístupu přes [].
    `get()` stránku nevytváří (vrátí None) – hodí se pro obnovení jen už existujících stránek."""

    def __init__(self, classes: dict, factory):
        super().__init__()
        self._order = list(classes)
        self._factory = factory

    def __missing__(self, key):
        if key not in self._order:
            raise KeyError(key)
        page = self._factory(key)
        self[key] = page
        return page

    def __contains__(self, key) -> bool:
        return key in self._order

    def missing(self) -> list:
        return [k for k in self._order if not dict.__contains__(self, k)]

AUTO_UPDATE_HOURS = 12
SHIELD_KEYS = {"realtime": "realtime_enabled", "ransomware": "ransomware_enabled", "netshield": "netshield_enabled",
               "usb": "usb_autoscan", "behavior": "behavior_enabled", "devices": "device_guard_enabled",
               "sysguard": "sysguard_enabled", "clipboard": "clipboard_guard"}



class _UiLogHandler(logging.Handler):
    def __init__(self, app: "App"):
        super().__init__(logging.INFO)
        self.app = app
        self.setFormatter(logging.Formatter("%(asctime)s  %(message)s", "%H:%M:%S"))

    def emit(self, record):
        try:
            self.app.post(self.app.on_log_line, self.format(record))
        except Exception:
            pass


class App:
    def __init__(self, root: tk.Tk, engine: Engine, minimized: bool = False, scan_paths: list[str] | None = None):
        from .pages_browser import BrowserPage
        from .pages_cleaner import CleanerPage
        from .pages_defender import DefenderPage
        from .pages_main import OverviewPage, QuarantinePage, ScanPage
        from .pages_protection import ProtectionPage
        from .pages_system import SecurityPage, SystemPage
        from .pages_tools import LogPage, SettingsPage, ToolsPage, UpdatePage

        self._started_at = STARTED_AT
        self.root = root
        self.engine = engine
        self.settings = engine.settings
        self._queue: queue.Queue = queue.Queue()
        self._closing = False
        self._tray = None
        self._tray_hint_shown = False
        self._updating = False
        self.events: deque = deque(maxlen=500)
        self.scan_postponed: str | None = None  # důvod odložení plánovaného skenu (šetrný režim)
        self.history = EventHistory()
        tag_of = {"warn": "suspicious"}
        for ev in reversed(self.history.recent(500)):
            self.events.append((time.strftime("%d.%m. %H:%M:%S", time.localtime(ev.time)), ev.source, ev.obj,
                                ev.action, ev.text, tag_of.get(ev.level, ev.level)))
        self.pending_update: selfupdate.ReleaseInfo | None = None
        self._app_updating = False
        self._auto_upgrading = False
        self.toast_actions = toast.ActionRegistry()
        self._toasts_ready = IS_WINDOWS and toast.register()
        self.usb = UsbGuard(lambda drive: self.post(self._on_new_drive, drive))

        root.title(f"{APP_NAME} {__version__}")
        setup_styles(root)
        sw, sh = root.winfo_screenwidth(), root.winfo_screenheight()
        root.geometry(f"{min(px(1100), sw - 40)}x{min(px(720), sh - 80)}")
        root.minsize(min(px(940), sw - 40), min(px(620), sh - 80))
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        try:
            from PIL import ImageTk

            self._icon_img = ImageTk.PhotoImage(winutil.shield_image(64))
            root.iconphoto(True, self._icon_img)
        except Exception:
            pass

        self._log_handler = _UiLogHandler(self)
        logging.getLogger().addHandler(self._log_handler)
        engine.realtime.on_event = lambda ev: self.post(self._on_realtime_event, ev)
        engine.ransomware.on_alert = lambda a: self.post(self._on_ransomware_alert, a)
        engine.netshield.on_alert = lambda a: self.post(self._on_net_alert, a)
        engine.behavior.on_alert = lambda a: self.post(self._on_behavior_alert, a)
        engine.devices.on_start = lambda u: self.post(self._on_device_use, u)
        engine.sysguard.on_alert = lambda a: self.post(self._on_sys_alert, a)
        engine.clipboard.guard.on_alert = lambda a: self.post(self._on_clipboard_alert, a)
        engine.clipboard.guard.check_commands = bool(self.settings.get("clickfix_guard"))
        engine.behavior.creds.on_alert = lambda a: self.post(self._on_credential_alert, a)
        self._vt: VirusTotal | None = None
        # Samooprava: záznam relace (pozná neočekávané ukončení) a hlídání štítů.
        self.session = selfprotect.Session()
        self._unexpected = self.session.unexpected_end()
        self.session.start()
        self._shield_seen: set[str] = set()
        self._shield_restarts: dict[str, float] = {}
        root.protocol("WM_SAVE_YOURSELF", lambda: self.session.end("session"))  # odhlášení / vypnutí Windows

        # ---------------------------------------------------------- rozvržení
        self.sidebar = tk.Frame(root, bg=SIDEBAR, width=px(220))
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)
        brand = tk.Frame(self.sidebar, bg=SIDEBAR)
        brand.pack(fill="x", pady=(18, 22), padx=16)
        try:
            from PIL import ImageTk

            self._brand_img = ImageTk.PhotoImage(winutil.shield_image(36))
            tk.Label(brand, image=self._brand_img, bg=SIDEBAR).pack(side="left")
        except Exception:
            pass
        tk.Label(brand, text=APP_NAME, bg=SIDEBAR, fg="white", font=(FONT, 16, "bold")).pack(side="left", padx=8)

        self.content = ttk.Frame(root)
        self.content.pack(side="left", fill="both", expand=True)

        page_defs = [
            ("overview", "Přehled", OverviewPage),
            ("scan", "Skenování", ScanPage),
            ("protection", "Ochrana", ProtectionPage),
            ("defender", "Microsoft Defender", DefenderPage),
            ("security", "Kontrola zabezpečení", SecurityPage),
            ("browser", "Prohlížeče a síť", BrowserPage),
            ("system", "Procesy a spouštění", SystemPage),
            ("cleaner", "Čištění PC", CleanerPage),
            ("quarantine", "Karanténa", QuarantinePage),
            ("tools", "Nástroje", ToolsPage),
            ("update", "Aktualizace", UpdatePage),
            ("settings", "Nastavení", SettingsPage),
            ("log", "Protokol", LogPage),
        ]
        # Stránky se vytvářejí postupně až po prvním vykreslení okna (rychlejší start); stránka, kterou
        # někdo potřebuje dřív, se vytvoří hned při prvním přístupu.
        self._page_classes = {key: cls for key, _label, cls in page_defs}
        self.pages: LazyPages = LazyPages(self._page_classes, self._create_page)
        self._nav: dict[str, tk.Label] = {}
        self._nav_icons: dict[str, tuple] = {}
        for key, label, _cls in page_defs:
            icons = self._make_nav_icons(key)
            nav = tk.Label(self.sidebar, text=("  " if icons else "   ") + label, bg=SIDEBAR, fg=SIDEBAR_FG,
                           anchor="w", font=(FONT, 11), padx=14, pady=7, cursor="hand2",
                           image=icons[0] if icons else "", compound="left")
            nav.pack(fill="x")
            nav.bind("<Button-1>", lambda e, k=key: self.show_page(k))
            nav.bind("<Enter>", lambda e, k=key: self._hover(k, True))
            nav.bind("<Leave>", lambda e, k=key: self._hover(k, False))
            self._nav[key] = nav
        tk.Label(self.sidebar, text=f"verze {__version__}", bg=SIDEBAR, fg="#6b7280",
                 font=(FONT, 8)).pack(side="bottom", pady=10)
        self.current_page = ""
        self.show_page("overview")

        self._poll()
        # Štíty a ikona v oznamovací oblasti až po vykreslení okna – okno se ukáže dřív.
        root.after_idle(lambda: root.after(1, self._start_background))
        if minimized and self._tray is not None:
            root.withdraw()
        else:
            root.after(1500, self.welcome_back)
        root.after(5000, self._maybe_auto_update)
        root.after(20000, self._scheduler_tick)
        root.after(30000, self._maybe_app_update)
        root.after(1000, self._ipc_tick)
        root.after(800, self._maybe_wizard)
        root.after(90000, self._maybe_security_score)
        root.after(30000, self._shield_watchdog)
        root.after(15000, self._self_protect_setup)
        root.after(20000, self._check_integrity)
        root.after(45000, self._check_bad_extensions)
        # Výsledek instalace aktualizace zapisuje pomocný skript až po skončení instalátoru,
        # tj. chvíli po spuštění nové verze – proto se kontroluje se zpožděním.
        root.after(20000, self._report_update_result)
        if self._unexpected:
            root.after(4000, self._report_unexpected_end)
        if scan_paths:
            root.after(1200, lambda: self.scan_from_shell(scan_paths))

    def _create_page(self, key: str) -> ttk.Frame:
        started = time.perf_counter()
        page = self._page_classes[key](self.content, self)
        apply_scaling(page)
        log.debug("Stránka %s vytvořena za %.0f ms", key, (time.perf_counter() - started) * 1000)
        return page

    def _start_background(self) -> None:
        self.start_services()
        self._start_tray()
        self.refresh_status()
        log.info("Antivir spuštěn za %.1f s", time.perf_counter() - self._started_at)
        self.root.after(50, self._build_next_page)

    def _build_next_page(self) -> None:
        """Dovytvoří zbývající stránky po jedné, aby okno mezitím reagovalo."""
        if self._closing:
            return
        missing = self.pages.missing()
        if missing:
            self.pages[missing[0]]
            self.root.after(20, self._build_next_page)

    # ---------------------------------------------------------------- vlákna
    def post(self, fn, *args) -> None:
        self._queue.put((fn, args))

    def _poll(self) -> None:
        if self._closing:
            return
        try:
            for _ in range(500):
                fn, args = self._queue.get_nowait()
                try:
                    fn(*args)
                except tk.TclError:
                    if self._closing:
                        return
                except Exception:
                    if fn != self.on_log_line:  # chyba výpisu protokolu by se jinak zacyklila
                        log.exception("Chyba v GUI (%s)", getattr(fn, "__qualname__", fn))
        except queue.Empty:
            pass
        self.root.after(100, self._poll)

    def run_bg(self, work, done=None, error=None) -> None:
        """Spustí `work()` na pozadí; `done(výsledek)` / `error(výjimka)` se zavolá v GUI vlákně."""

        def runner():
            try:
                result = work()
            except Exception as exc:
                log.exception("Chyba úlohy na pozadí")
                if error:
                    self.post(error, exc)
                return
            if done:
                self.post(done, result)

        threading.Thread(target=runner, daemon=True).start()

    # -------------------------------------------------------------- navigace
    def _make_nav_icons(self, key: str) -> tuple | None:
        """(běžná, aktivní) ikona položky menu, nebo None (písmo ikon chybí – jiný systém než Windows)."""
        from .common import NAV_ICONS, icon_image, px

        char = NAV_ICONS.get(key)
        if not char:
            return None
        try:
            from PIL import ImageTk

            normal, active = icon_image(char, px(16), SIDEBAR_FG), icon_image(char, px(16), "#ffffff")
            if normal is None or active is None:
                return None
            icons = (ImageTk.PhotoImage(normal, master=self.root), ImageTk.PhotoImage(active, master=self.root))
        except Exception:
            return None
        self._nav_icons[key] = icons
        return icons

    def _nav_style(self, key: str, active: bool) -> None:
        icons = self._nav_icons.get(key)
        self._nav[key].configure(bg=GREEN if active else SIDEBAR, fg="white" if active else SIDEBAR_FG,
                                 **({"image": icons[1 if active else 0]} if icons else {}))

    def _hover(self, key: str, inside: bool) -> None:
        if key != self.current_page:
            self._nav[key].configure(bg=SIDEBAR_ACTIVE if inside else SIDEBAR)

    def show_page(self, key: str) -> None:
        if self.current_page:
            self.pages[self.current_page].pack_forget()
            self._nav_style(self.current_page, False)
        self.current_page = key
        self._nav_style(key, True)
        page = self.pages[key]
        page.pack(fill="both", expand=True)
        page.on_show()

    def show_window(self) -> None:
        returning = not self.window_visible()
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()
        self.root.after(300, self._maybe_wizard)
        if returning:
            self.welcome_back()

    def mark_away(self) -> None:
        """Okno se zavírá – od teď se sbírá souhrn „Zatímco jste byli pryč“."""
        self.settings.set("ui_last_seen", time.time())

    def welcome_back(self) -> None:
        """Po návratu do okna shrne hrozby a upozornění, které přišly mezitím."""
        from ..history import KEEP_LINES, away_summary

        since = float(self.settings.get("ui_last_seen") or 0)
        if since <= 0:
            return

        def done(summary):
            if summary:
                self.pages["overview"].show_away(summary, since)
            else:  # starý souhrn z minulého návratu už neplatí
                self.pages["overview"].hide_away()

        self.run_bg(lambda: away_summary(self.history.recent(KEEP_LINES, since), since), done)

    # ------------------------------------------------------------- průvodce
    def open_wizard(self) -> None:
        from .wizard import SetupWizard

        win = getattr(self, "_wizard", None)
        if win is not None and win.top.winfo_exists():
            win.top.lift()
            return
        self._wizard = SetupWizard(self)

    def _maybe_wizard(self) -> None:
        """Při prvním spuštění nabídne průvodce (jen když je okno vidět)."""
        if self.settings.get("wizard_done") or not self.window_visible():
            return
        if self.settings.get("abusech_auth_key"):
            self.settings.set("wizard_done", True)  # aktualizace ze starší verze – už nastaveno
            return
        self.open_wizard()

    def apply_restored_settings(self, changed: list[str]) -> None:
        """Po obnovení zálohy zapne/vypne/restartuje dotčené štíty a obnoví stránky."""
        restart = {"realtime": {"watch_folders", "watch_email_attachments"},
                   "ransomware": {"ransomware_folders", "ransomware_canaries"}}
        for name, key in SHIELD_KEYS.items():
            if key in changed:
                if self.settings.get(key):
                    if not self.shield_running(name):
                        self._start_shield(name)
                elif self.shield_running(name):
                    self._stop_shield(name)
            elif restart.get(name, set()) & set(changed):
                self.restart_shield(name)
        for key, var in self.pages["settings"].vars.items():
            var.set(bool(self.settings.get(key)))
        if "abusech_auth_key" in changed:
            self.pages["update"].key_var.set(self.settings.get("abusech_auth_key") or "")
        self.pages["protection"].reload_lists()
        self.refresh_status()

    def window_visible(self) -> bool:
        return self.root.state() != "withdrawn"

    def on_log_line(self, line: str) -> None:
        self.pages["log"].append(line)

    # ----------------------------------------------------------------- štíty
    def start_services(self) -> None:
        s = self.settings
        for name, key in SHIELD_KEYS.items():
            if s.get(key):
                self._start_shield(name)

    def _start_shield(self, name: str) -> None:
        e = self.engine
        try:
            if name == "realtime":
                e.realtime.start()  # složky z nastavení + přílohy e-mailů
            elif name == "ransomware":
                e.ransomware.start(self.settings.get("ransomware_folders"))
            elif name == "netshield":
                e.netshield.start()
            elif name == "usb":
                self.usb.start()
            elif name == "behavior":
                e.behavior.start()
            elif name == "devices":
                e.devices.start()
            elif name == "sysguard":
                e.sysguard.start()
            elif name == "clipboard":
                e.clipboard.start()
        except Exception as exc:
            log.error("Štít %s se nepodařilo spustit: %s", name, exc)

    def _stop_shield(self, name: str) -> None:
        e = self.engine
        if name == "realtime":
            e.realtime.stop()
        elif name == "ransomware":
            e.ransomware.stop()
            e.ransomware.remove_canaries(self.settings.get("ransomware_folders"))
        elif name == "netshield":
            e.netshield.stop()
        elif name == "usb":
            self.usb.stop()
        elif name == "behavior":
            e.behavior.stop()
        elif name == "devices":
            e.devices.stop()
        elif name == "sysguard":
            e.sysguard.stop()
        elif name == "clipboard":
            e.clipboard.stop()

    def shield_running(self, name: str) -> bool:
        e = self.engine
        return {"realtime": e.realtime.running, "ransomware": e.ransomware.running,
                "netshield": e.netshield.running, "usb": self.usb.running, "behavior": e.behavior.running,
                "devices": e.devices.running, "sysguard": e.sysguard.running,
                "clipboard": e.clipboard.running}[name]

    def set_shield(self, name: str, enabled: bool) -> None:
        self.settings.set(SHIELD_KEYS[name], enabled)
        if enabled:
            self._start_shield(name)
        else:
            self._stop_shield(name)
        self.refresh_status()

    def restart_shield(self, name: str) -> None:
        if self.shield_running(name):
            self._stop_shield(name)
            self._start_shield(name)
        self.refresh_status()

    def status(self) -> tuple[str, str, str]:
        """(barva, nadpis, podnadpis) celkového stavu ochrany."""
        count = self.engine.sigdb.count()
        if not self.shield_running("realtime"):
            return RED, "Nejste plně chráněni", "Souborový štít (ochrana v reálném čase) je vypnutý."
        labels = {"ransomware": "ochrana proti ransomwaru", "netshield": "síťový štít", "usb": "USB štít",
                  "behavior": "štít chování"}
        if IS_WINDOWS:
            labels["devices"] = "ochrana kamery a mikrofonu"
            labels["sysguard"] = "hlídač systému"
            labels["clipboard"] = "ochrana schránky"
        off = [n for n in labels if not self.shield_running(n)]
        if off:
            return ORANGE, "Ochrana je částečně vypnutá", "Vypnuto: " + ", ".join(labels[n] for n in off)
        if count < 1000:
            return ORANGE, "Databáze virů není aktuální", "Spusťte aktualizaci v sekci Aktualizace."
        return GREEN, "Jste chráněni", "Všechny štíty jsou zapnuté."

    def refresh_status(self) -> None:
        color, _, _ = self.status()
        for key in ("overview", "protection", "update"):
            page = self.pages.get(key)
            if page is not None and hasattr(page, "refresh"):
                page.refresh()
        self._update_tray_icon(color)

    # -------------------------------------------------------------- události
    def add_event(self, shield: str, obj: str, action: str, detail: str, tag: str = "malware",
                  count: bool = True) -> None:
        ev = (time.strftime("%d.%m. %H:%M:%S"), shield, obj, action, detail, tag)
        self.events.appendleft(ev)
        self.history.add(tag, shield, detail, obj, action)
        self.pages["protection"].add_event(ev)
        if tag == "malware" and count:
            self.settings.increment("stats_blocked")
        self.pages["overview"].refresh()

    def add_history(self, level: str, source: str, text: str) -> None:
        """Záznam do historie událostí (level: threat / warn / info); nezapočítává se do statistiky."""
        tag = {"threat": "malware", "warn": "suspicious"}.get(level, "info")
        action = {"threat": "Varování", "warn": "Upozornění"}.get(level, "Informace")
        self.add_event(source, "", action, text, tag, count=False)

    def notify(self, title: str, message: str, important: bool = False,
               actions: list[tuple[str, object]] | None = None) -> None:
        """Oznámení. `actions` = [(popisek, funkce nebo stránka)] – tlačítka v oznámení Windows."""
        if not important and self.settings.get("dnd_mode") and winutil.user_is_busy():
            log.info("(režim nerušit) %s: %s", title, message.replace("\n", " "))
            return

        def bubble():
            if self._tray is not None:
                try:
                    self._tray.notify(message[:250], title)
                except Exception:
                    pass

        if IS_WINDOWS and self.settings.get("native_toasts") and self._toasts_ready:
            buttons = []
            for label, target in (actions or [("Otevřít Antivir", "overview")]):
                if callable(target):
                    buttons.append(self.toast_actions.add(label, target))
                else:
                    buttons.append((label, f"antivir:page/{target}"))
            toast.show(title, message, buttons, important, fallback=lambda: self.post(bubble))
            return
        bubble()

    def _alert(self, title: str, text: str, dialog_title: str, msg: str, buttons: list,
               recommended: int | None = 0) -> None:
        """Poplach: výrazné okno s akcemi + oznámení Windows se stejnými tlačítky.
        `recommended` = index doporučené akce (zvýrazní se), None = rozhodnutí nechat na uživateli."""
        dlg = ActionDialog(self.root, dialog_title, msg, buttons, recommended=recommended)
        actions = [(label, lambda cb=cb: dlg._click(cb)) for label, cb in buttons if cb][:2]
        self.notify(title, text, important=True, actions=actions or None)

    def handle_uri(self, uri: str) -> None:
        """Kliknutí na oznámení nebo jeho tlačítko (adresa antivir:…)."""
        parsed = toast.parse_uri(uri)
        if parsed is None:
            log.info("Neznámá adresa z oznámení ignorována: %s", uri[:80])
            return
        kind, arg = parsed
        if kind == "act":
            fn = self.toast_actions.pop(arg)
            if fn is None:
                self.show_window()  # akce už proběhla nebo patřila předchozímu spuštění
                return
            try:
                fn()
            except Exception:
                log.exception("Akce z oznámení selhala")
            return
        self.show_window()
        if kind == "page" and arg in self.pages:
            self.show_page(arg)
        elif kind == "scan":
            self.show_page("scan")
            self.pages["scan"].start_scan(quick_scan_targets(), "Rychlý sken")
        elif kind == "update":
            self.show_page("update")
            self.update_all()

    def _on_realtime_event(self, ev: RealtimeEvent) -> None:
        r = ev.result
        if ev.action == "downloaded":
            self._on_download(ev)
            return
        action = {"quarantined": "Karanténa", "detected": "Nahlášeno",
                  "quarantine_failed": "Karanténa selhala"}[ev.action]
        self.add_event("Souborový štít", r.path, action, r.description, r.verdict)
        if ev.action == "quarantined":
            self.notify("Hrozba zablokována", f"{r.path}\nbyl přesunut do karantény.",
                        actions=[("Zobrazit karanténu", "quarantine")])
            self.pages["quarantine"].refresh()
        else:
            def to_quarantine():
                try:
                    self.engine.quarantine.add(r.path, r.description, r.sha256)
                    self.add_event("Souborový štít", r.path, "Karanténa", r.description, r.verdict, count=False)
                    self.pages["quarantine"].refresh()
                except OSError as exc:
                    messagebox.showerror(APP_NAME, f"Soubor nelze přesunout do karantény: {exc}")

            self.notify("Podezřelý soubor" if r.verdict == "suspicious" else "Nalezena hrozba",
                        f"{r.path}\n{r.description}", important=r.verdict == "malware",
                        actions=[("Do karantény", to_quarantine), ("Otevřít Antivir", "protection")])
            if r.verdict == "suspicious" and r.sha256 and self.settings.get("vt_auto") and self.vt.configured:
                self._vt_second_opinion(r)
            if self._tray is None and r.verdict == "malware":
                messagebox.showwarning(APP_NAME, f"{r.path}\n\n{r.description}")

    def _on_ransomware_alert(self, alert: RansomwareAlert) -> None:
        self.add_event("Ransomware", ", ".join(c.name for c in alert.culprits) or "?",
                       "Pozastaveno" if any(c.suspended for c in alert.culprits) else "Poplach", alert.reason)
        samples = "\n".join("  • " + s for s in alert.samples[:4])
        if alert.culprits:
            procs = "\n".join(f"  • {c.name} (PID {c.pid}) – {c.exe}" for c in alert.culprits)
            msg = (f"Zjištěna činnost typická pro ransomware (šifrování souborů):\n{alert.reason}\n\n"
                   f"Podezřelé programy byly POZASTAVENY:\n{procs}\n\nDotčené soubory:\n{samples}\n\n"
                   "Pokud tyto programy neznáte, ukončete je a přesuňte do karantény.")

            def kill_all():
                for c in alert.culprits:
                    kill(c.pid)
                    try:
                        self.engine.quarantine.add(c.exe, f"ransomware: {alert.reason}")
                        log.warning("Ransomware %s ukončen a přesunut do karantény", c.exe)
                    except OSError as exc:
                        log.error("Karanténa %s selhala: %s", c.exe, exc)
                self.pages["quarantine"].refresh()
                self.notify("Hrozba zastavena", "Podezřelé programy byly ukončeny a dány do karantény.", True)

            def trust():
                trusted = self.settings.get("ransomware_trusted")
                for c in alert.culprits:
                    resume(c.pid)
                    if c.exe and c.exe not in trusted:
                        trusted.append(c.exe)
                self.settings.set("ransomware_trusted", trusted)
                self.pages["protection"].reload_lists()

            def resume_all():
                for c in alert.culprits:
                    resume(c.pid)

            buttons = [("Ukončit a dát do karantény", kill_all), ("Je to důvěryhodný program", trust),
                       ("Jen pokračovat", resume_all)]
        else:
            msg = (f"Zjištěna činnost typická pro ransomware:\n{alert.reason}\n\nDotčené soubory:\n{samples}\n\n"
                   "Program, který soubory mění, se nepodařilo určit. Pokud jste sami nespouštěli hromadné "
                   "přejmenování nebo šifrování, ihned odpojte zálohovací disky a spusťte úplný sken.")
            buttons = [("Spustit úplný sken", lambda: self.pages["scan"].full_scan()), ("Zavřít", None)]
        self._alert("POZOR: možný ransomware!", alert.reason, "Možný útok ransomwaru!", msg, buttons)

    def _on_net_alert(self, alert: NetAlert) -> None:
        if alert.kind == "domain":
            self.add_event("Síťový štít", alert.indicator, "Nahlášeno", alert.threat, "suspicious")
            self.notify("Nebezpečná doména",
                        f"Počítač kontaktoval {alert.indicator} ({alert.threat}). Doporučujeme spustit sken.")
            return
        who = f"{alert.process} (PID {alert.pid})" if alert.pid else "neznámý program"
        self.add_event("Síťový štít", f"{alert.indicator}:{alert.port}", "Poplach", f"{who} – {alert.threat}")
        msg = (f"Program {who} komunikuje se serverem, který řídí malware:\n\n"
               f"  Adresa: {alert.indicator}:{alert.port}\n  Hrozba: {alert.threat}\n"
               f"  Soubor: {alert.exe or '?'}\n\nTo obvykle znamená, že je počítač infikován.")
        buttons = []
        if alert.pid and alert.exe:
            def kill_q():
                processes.terminate(alert.pid)
                try:
                    self.engine.quarantine.add(alert.exe, f"síťový štít: {alert.threat}")
                    self.pages["quarantine"].refresh()
                except OSError as exc:
                    messagebox.showerror(APP_NAME, f"Soubor nelze přesunout do karantény: {exc}")
            buttons.append(("Ukončit a dát do karantény", kill_q))
        buttons.append(("Zablokovat adresu ve firewallu",
                        lambda: self.run_bg(lambda: block_ip_firewall(alert.indicator),
                                            lambda ok: log.info("Blokace %s: %s", alert.indicator,
                                                                "OK" if ok else "zrušeno/selhalo"))))
        buttons.append(("Ignorovat", None))
        self._alert("Nebezpečné síťové spojení!", f"{who} → {alert.indicator}", "Spojení se serverem malwaru!",
                    msg, buttons)

    # ------------------------------------------------------------ VirusTotal
    @property
    def vt(self) -> VirusTotal:
        key = winutil.unprotect_secret(self.settings.get("vt_api_key") or "")
        if self._vt is None or self._vt.api_key != key:
            self._vt = VirusTotal(key, self.settings)
        return self._vt

    def _on_download(self, ev: RealtimeEvent) -> None:
        """Program stažený z internetu prošel kontrolou bez nálezu – ověřit podpis a VirusTotal."""
        r, origin = ev.result, ev.origin
        source = origin.source if origin else "internet"
        name = os.path.basename(r.path)
        use_vt = bool(r.sha256) and self.settings.get("vt_auto") and self.vt.configured

        def work():
            sig = winutil.signature_label(winutil.get_signatures([r.path]).get(os.path.normcase(r.path)))
            vt = None
            if use_vt:
                try:
                    vt = self.vt.lookup(r.sha256)
                except VTError as exc:
                    log.info("VirusTotal (%s): %s", name, exc)
            return sig, vt

        def done(res):
            sig, vt = res
            parts = [f"staženo z {source}"]
            if sig:
                parts.append(sig)
            if vt is not None:
                parts.append(vt.summary)
            text = "; ".join(parts)
            if vt is not None and vt.verdict == "malware":
                self._vt_second_opinion(r, vt)
                return
            if vt is not None and vt.verdict == "suspicious":
                self.add_event("Souborový štít", r.path, "Nahlášeno", text, "suspicious")
                self.notify("Podezřelý stažený soubor", f"{name}\n{vt.summary}")
                return
            level = "info"
            if sig == "nepodepsáno" and (vt is None or not vt.known):
                # Nepodepsaný program, který nikdo nezná: nejvyšší riziko mezi „čistými“ soubory.
                text += "; neznámý nepodepsaný program – spouštějte jen pokud zdroji důvěřujete"
                level = "warn"
            self.add_history(level, "Stažený soubor", f"{r.path}: {text}")

        self.run_bg(work, done, lambda exc: log.debug("Kontrola staženého souboru: %s", exc))

    def _vt_second_opinion(self, r, known=None) -> None:
        def done(res):
            self.add_history("info" if res.verdict != "malware" else "threat", "VirusTotal",
                             f"{r.path}: {res.summary}")
            if res.verdict == "malware" and self.settings.get("auto_quarantine") and os.path.exists(r.path):
                try:
                    self.engine.quarantine.add(r.path, f"VirusTotal: {res.malicious}/{res.total} – {res.label}")
                    self.add_event("Souborový štít", r.path, "Karanténa", res.summary)
                    self.pages["quarantine"].refresh()
                    self.notify("Hrozba zablokována", f"{r.path}\n{res.summary}", True)
                except OSError as exc:
                    log.error("Karanténa %s selhala: %s", r.path, exc)

        if known is not None:
            done(known)
            return
        self.run_bg(lambda: self.vt.lookup(r.sha256), done,
                    lambda exc: log.info("VirusTotal: %s", exc))

    def vt_check_file(self, path: str, sha256: str | None, callback) -> None:
        """Ověří soubor na VirusTotal na pozadí; callback(VTResult | VTError)."""
        def work():
            sha = sha256
            if not sha:
                import hashlib

                h = hashlib.sha256()
                with open(path, "rb") as fh:
                    for chunk in iter(lambda: fh.read(1 << 20), b""):
                        h.update(chunk)
                sha = h.hexdigest()
            return self.vt.lookup(sha)

        self.run_bg(work, callback, lambda exc: callback(exc if isinstance(exc, VTError) else VTError(str(exc))))

    # -------------------------------------------------------- štít chování
    def _on_behavior_alert(self, alert: BehaviorAlert) -> None:
        state = "Pozastaveno" if alert.suspended else "Poplach"
        self.add_event("Štít chování", f"{alert.name} (PID {alert.pid})", state, alert.title,
                       "malware" if alert.severity == "high" else "suspicious")
        msg = (f"{alert.title}\n\nProgram: {alert.name} (PID {alert.pid})\n{alert.exe}\n"
               f"Spustil ho: {alert.parent or '?'}\n\nPříkaz:\n{alert.cmdline[:600]}")
        if alert.extra:
            msg += "\n\nDalší nálezy: " + "; ".join(alert.extra)
        if alert.suspended:
            msg += "\n\nProgram byl preventivně POZASTAVEN."

        def kill_it():
            from ..ransomware import kill

            kill(alert.pid)
            log.warning("Štít chování: ukončen %s (PID %d)", alert.name, alert.pid)

        def trust():
            from ..ransomware import resume

            resume(alert.pid)
            trusted = self.settings.get("behavior_trusted")
            marker = alert.cmdline[:200] or alert.exe
            if marker and marker not in trusted:
                trusted.append(marker)
                self.settings.set("behavior_trusted", trusted)
                self.pages["protection"].reload_lists()

        def let_run():
            from ..ransomware import resume

            resume(alert.pid)

        buttons = [("Ukončit program", kill_it), ("Povolit (důvěřuji)", trust), ("Nechat běžet", let_run)]
        if alert.rule_id == "clickfix":
            msg += ("\n\nPříkaz byl vložen do okna Spustit (Win+R) – takto navádějí podvodné stránky „ověřte, "
                    "že nejste robot“. Program ukončete.")
        elif alert.rule_id == "browser_debug" and alert.parent_pid and alert.parent.lower() not in (
                "explorer.exe", "services.exe", "svchost.exe"):
            def kill_both():
                kill_it()
                kill(alert.parent_pid)
                log.warning("Štít chování: ukončen i rodičovský proces %s (PID %d)", alert.parent,
                            alert.parent_pid)
            buttons.insert(0, (f"Ukončit i {alert.parent}", kill_both))
        if alert.severity == "high" or alert.suspended:
            self._alert("Nebezpečné chování programu!", f"{alert.name}: {alert.title}", "Podezřelé chování programu",
                        msg, buttons)
        else:
            self.notify("Podezřelé chování programu", f"{alert.name}: {alert.title}")

    # ------------------------------------------------- kamera a mikrofon
    # ------------------------------------------------------ hlídač systému
    def _on_sys_alert(self, a) -> None:
        from .. import autoruns, hijack

        if a.kind == "runcmd":
            self._on_run_command(a)
            return
        if a.kind == "extension":
            self._on_extension_alert(a)
            return
        if a.kind in ("hosts", "proxy", "dns"):
            self.add_event("Hlídač systému", a.title, "Upozornění", a.detail, "suspicious")
            if a.kind == "hosts":
                fix = ("Obnovit výchozí soubor hosts", lambda: self.run_bg(
                    hijack.reset_hosts, lambda ok: log.info("Obnova hosts: %s", "OK" if ok else "zrušeno/selhalo")))
            elif a.kind == "proxy":
                fix = ("Vypnout proxy", lambda: self.run_bg(hijack.disable_proxy, lambda ok: None))
            else:
                fix = ("Otevřít nastavení sítě", lambda: winutil.open_uri("ms-settings:network-status"))
            msg = (a.detail + "\n\nPokud jste tuto změnu sami neprovedli (nebo neinstalovali VPN či firemní "
                   "software), mohl ji udělat malware.")
            self._alert(a.title, a.detail[:200], a.title, msg, [fix, ("Je to v pořádku", None)])
            return

        def work():
            res = sig = None
            if a.path and os.path.isfile(a.path):
                res = self.engine.scanner.scan_file(a.path, use_defender=True)
                sig = winutil.get_signatures([a.path]).get(os.path.normcase(a.path))
            return res, sig

        def done(r):
            res, sig = r
            sig_label = winutil.signature_label(sig) if sig else ("" if IS_WINDOWS else "")
            signed = bool(sig) and sig[0] == "Valid"
            low = (a.path or "").lower()
            unusual = any(d in low for d in autoruns.UNUSUAL_DIRS)
            threat = res is not None and res.is_threat
            details = [a.detail]
            if a.path:
                details.append(f"Soubor: {a.path}")
            if sig_label:
                details.append(f"Podpis: {sig_label}")
            if res is not None:
                details.append("Kontrola: " + (res.description if threat else "bez nálezu"))
            if unusual:
                details.append("Umístění je neobvyklé (dočasné nebo veřejné složky používá hlavně malware).")
            text = "\n".join(details)
            tag = "malware" if threat and res.verdict == "malware" else ("suspicious" if threat or unusual
                                                                         or not signed else "info")
            self.add_event("Hlídač systému", a.title.split(": ", 1)[-1], "Nová položka", text.replace("\n", "; "),
                           tag, count=tag == "malware")
            if signed and not threat and not unusual:
                self.notify(a.title, f"{sig_label}", actions=[("Zobrazit", "system")])
                return
            buttons = []
            if a.entry is not None:
                def disable():
                    ok = autoruns.disable(a.entry)
                    if ok and threat and a.path:
                        try:
                            self.engine.quarantine.add(a.path, f"hlídač systému: {res.description}", res.sha256)
                            self.pages["quarantine"].refresh()
                        except OSError as exc:
                            log.error("Karanténa %s selhala: %s", a.path, exc)
                    if not ok:
                        messagebox.showerror(APP_NAME, "Automatické spuštění se nepodařilo vypnout.")
                buttons.append(("Vypnout a dát do karantény" if threat else "Vypnout spouštění", disable))
            elif a.kind == "service" and threat and a.data.get("key"):
                from .. import drivers

                def disable_service():
                    self.run_bg(lambda: winutil.run_elevated_powershell(drivers.disable_script(a.data["key"])),
                                lambda ok: log.warning("Služba/ovladač %s %s", a.data["key"],
                                                       "zakázán" if ok else "nezakázán (zrušeno nebo selhalo)"))
                buttons.append(("Zakázat (vyžaduje správce)", disable_service))
            elif a.kind == "service":
                buttons.append(("Otevřít Služby", lambda: winutil.open_file("services.msc")))
            if a.path and os.path.isfile(a.path) and not threat:
                buttons.append(("Ověřit na VirusTotal", lambda: self.vt_check_file(
                    a.path, res.sha256 if res else None,
                    lambda v: messagebox.showinfo(APP_NAME, getattr(v, "summary", str(v))))))
            buttons.append(("Ponechat", None))
            msg = text + ("\n\nMalware se takto zapisuje, aby se spouštěl s Windows. Pokud jste právě "
                          "neinstalovali program, který tomu odpovídá, spouštění vypněte.")
            self._alert(a.title, sig_label or a.detail[:200], a.title, msg, buttons,
                        recommended=0 if (threat or unusual) and buttons[0][1] is not None else None)

        self.run_bg(work, done, lambda exc: log.error("Hlídač systému: %s", exc))

    # ------------------------------------------------------- ochrana schránky
    def _on_clipboard_alert(self, a) -> None:
        if a.kind == "link":
            self.add_event("Ochrana schránky", "odkaz", "Upozornění", a.detail, "suspicious")
            self.notify(a.title, a.detail, important=True)
            return
        if a.kind == "command":
            self._on_clipboard_command(a)
            return
        self.add_event("Ochrana schránky", a.process or "?", "Poplach", a.detail, "malware")

        def restore():
            ok = self.engine.clipboard.restore(a.original)
            log.info("Schránka: původní obsah %s", "vrácen" if ok else "se nepodařilo vrátit")

        buttons = [("Vrátit původní obsah", restore)]
        if a.pid and a.exe:
            def kill_q():
                restore()
                processes.terminate(a.pid)
                try:
                    self.engine.quarantine.add(a.exe, "ochrana schránky: podvržení platební adresy")
                    self.pages["quarantine"].refresh()
                except OSError as exc:
                    messagebox.showerror(APP_NAME, f"Soubor nelze přesunout do karantény: {exc}")
            buttons.insert(0, ("Ukončit program a dát do karantény", kill_q))
        buttons.append(("Zavřít", None))
        msg = a.detail + (f"\n\nProgram: {a.process} (PID {a.pid})\n{a.exe}" if a.pid else "")
        self._alert(a.title, a.detail[:200], a.title, msg, buttons)

    def _on_clipboard_command(self, a) -> None:
        """Podvod ClickFix: nebezpečný příkaz ve schránce."""
        guard = self.engine.clipboard.guard
        self.add_event("Ochrana schránky", a.process or "příkaz", "Varování", a.detail,
                       "malware" if a.severity == "high" else "suspicious")

        def clear():
            ok = self.engine.clipboard.clear()
            log.info("Schránka s nebezpečným příkazem %s", "vymazána" if ok else "se nepodařilo vymazat")

        if a.severity != "high":
            self.notify(a.title, "Příkaz ve schránce stahuje program z internetu. Vložte ho jen, pokud "
                        "víte, odkud pochází.", actions=[("Vymazat schránku", clear)])
            return
        msg = (a.detail + "\n\nZkopírovaný příkaz:\n" + a.original[:500].strip()
               + "\n\nSchránku doporučujeme vymazat. Pokud jste příkaz zkopírovali sami z návodu, kterému "
               "důvěřujete (např. instalace programu z oficiálních stránek), zvolte „Zkopíroval jsem ho záměrně“.")
        self._alert(a.title, "Podvodná stránka chce, abyste vložili a spustili příkaz. Nedělejte to.", a.title, msg,
                    [("Vymazat schránku", clear), ("Zkopíroval jsem ho záměrně", lambda: guard.allow(a.original))])

    def _on_run_command(self, a) -> None:
        """Nebezpečný příkaz se objevil v historii okna Spustit – uživatel ho už nejspíš spustil."""
        from .. import clickfix

        cmd = a.data.get("command", "")
        self.add_event("Hlídač systému", "okno Spustit", "Poplach", a.detail.replace("\n", " "), "malware")

        def stop_all():
            def work():
                procs = clickfix.related_processes(cmd)
                for pid, _name in procs:
                    kill(pid)
                clickfix.remove_from_runmru(cmd)
                return procs

            def done(procs):
                names = ", ".join(f"{n} ({pid})" for pid, n in procs) or "žádné už neběží"
                log.warning("ClickFix: ukončeny procesy: %s", names)
                if messagebox.askyesno(APP_NAME, f"Ukončené procesy: {names}.\n\nSpustit teď Inteligentní "
                                       "kontrolu? Doporučujeme také změnit hesla uložená v prohlížeči (z jiného, "
                                       "čistého zařízení) a odhlásit ostatní relace v e-mailu a bankovnictví."):
                    self.smart_scan()

            self.run_bg(work, done, lambda exc: log.error("ClickFix: %s", exc))

        msg = (a.detail + "\n\nTakový příkaz do okna Spustit (Win+R) vkládají podvodné stránky („ověřte, že "
               "nejste robot“). Pokud jste ho spustili vy, Antivir ukončí procesy, které ho provádějí, a smaže ho "
               "z historie, aby se nedal spustit znovu.")
        self._alert(a.title, "Pravděpodobně podvod ClickFix – ukončete spuštěné příkazy.", a.title, msg,
                    [("Ukončit spuštěné příkazy", stop_all), ("Zkontroluji sám", None)])

    def _on_extension_alert(self, a) -> None:
        from .. import hijack

        v = a.data.get("value") or {}
        risky = bool(v.get("reasons")) or not a.data.get("new", True)
        if v.get("listed"):  # na škodlivé rozšíření z databáze už znovu neupozorňovat
            key = f"{v.get('browser')}|{v.get('profile')}|{v.get('id')}"
            known = set(self.settings.get("ext_alerted") or [])
            self.settings.set("ext_alerted", sorted(known | {key}))
        self.add_event("Hlídač systému", f"rozšíření {v.get('name', '?')}", "Upozornění",
                       a.detail.replace("\n", "; "), "suspicious" if risky else "info", count=False)
        open_page = ("Otevřít správu rozšíření", lambda: hijack.open_extensions_page(v.get("browser", ""),
                                                                                    v.get("id", "")))
        if not risky:
            self.notify(a.title, a.detail.split("\n", 1)[-1][:200], actions=[open_page])
            return
        msg = a.detail + ("\n\nPokud jste rozšíření neinstalovali (nebo nevíte, proč potřebuje víc oprávnění), "
                          "odstraňte ho ve správě rozšíření prohlížeče.")
        self._alert(a.title, a.detail.split("\n", 1)[0][:200], a.title, msg,
                    [open_page, ("Prohlížeče a síť", lambda: self.show_page("browser")), ("Je to v pořádku", None)])

    def _check_bad_extensions(self) -> None:
        """Porovná nainstalovaná rozšíření s databází škodlivých; každé nahlásí jen jednou."""
        if self._closing or not len(self.engine.extlist):
            return
        from .. import extlist

        def done(hits):
            known = set(self.settings.get("ext_alerted") or [])
            new = [h for h in hits if f"{h.browser}|{h.profile}|{h.id}" not in known]
            if not new:
                return
            self.settings.set("ext_alerted", sorted(known | {f"{h.browser}|{h.profile}|{h.id}" for h in hits}))
            self._on_bad_extensions(new)

        self.run_bg(lambda: extlist.check_installed(self.engine.extlist), done)

    def _on_bad_extensions(self, hits) -> None:
        from .. import hijack

        bad = [h for h in hits if h.category == "malicious"] or hits
        for h in hits:
            self.add_event("Rozšíření prohlížečů", f"{h.name} ({h.browser} – {h.profile})",
                           "Varování" if h.category == "malicious" else "Upozornění",
                           f"{h.label}; ID {h.id}", "malware" if h.category == "malicious" else "suspicious",
                           count=False)
        try:
            self.pages["browser"].extensions_changed()
        except (KeyError, AttributeError):
            pass
        names = "\n".join(f"• {h.name} ({h.browser} – {h.profile}): {h.label}" for h in hits[:6])
        first = bad[0]
        msg = (f"V prohlížeči máte rozšíření, které je na veřejném seznamu škodlivých rozšíření:\n\n{names}\n\n"
               "Taková rozšíření kradou hesla a přihlášení, sledují, co na webu děláte, nebo podvrhují reklamy "
               "a výsledky vyhledávání. Odeberte je ve správě rozšíření prohlížeče (tlačítko Odebrat) a pak si "
               "pro jistotu změňte hesla k důležitým účtům.")
        title = "Škodlivé rozšíření prohlížeče" if any(h.category == "malicious" for h in hits) \
            else "Podezřelé rozšíření prohlížeče"
        self._alert(title, f"{first.name} ({first.browser}) – {first.label}", title, msg,
                    [("Otevřít správu rozšíření", lambda: hijack.open_extensions_page(first.browser, first.id)),
                     ("Prohlížeče a síť", lambda: self.show_extensions()), ("Později", None)])

    def show_extensions(self) -> None:
        self.show_page("browser")
        try:
            self.pages["browser"].show_extensions_tab()
        except (KeyError, AttributeError):
            pass

    # ---------------------------------------------------- ochrana hesel
    def _on_credential_alert(self, a) -> None:
        what = ", ".join(a.what)
        self.add_event("Ochrana hesel", f"{a.name} (PID {a.pid})", "Pozastaveno" if a.suspended else "Poplach",
                       f"otevřel {what}: {a.exe}", "malware")

        def kill_q():
            kill(a.pid)
            try:
                self.engine.quarantine.add(a.exe, f"ochrana hesel: neznámý program četl {what}")
                self.pages["quarantine"].refresh()
            except OSError as exc:
                messagebox.showerror(APP_NAME, f"Soubor nelze přesunout do karantény: {exc}")

        def trust():
            resume(a.pid)
            trusted = self.settings.get("credential_trusted") or []
            if a.exe not in trusted:
                self.settings.set("credential_trusted", trusted + [a.exe])

        msg = (f"Neznámý program sáhl na {what}.\n\nProgram: {a.name} (PID {a.pid})\n{a.exe}\n"
               f"Podpis: {a.signer or 'nepodepsaný'}\nSoubory:\n" + "\n".join(a.files[:4]) +
               ("\n\nProgram byl preventivně POZASTAVEN." if a.suspended else "") +
               "\n\nTakto pracují zloději hesel. Pokud program neznáte, ukončete ho a dejte do karantény; potom "
               "z jiného zařízení změňte důležitá hesla a odhlaste ostatní relace (e-mail, banka, sociální sítě).")
        self._alert("Program se pokusil ukrást hesla!", f"{a.name}: {what}", "Ochrana hesel v prohlížeči", msg,
                    [("Ukončit a dát do karantény", kill_q), ("Povolit (důvěřuji)", trust),
                     ("Nechat běžet", lambda: resume(a.pid))])

    # ------------------------------------------------------------ samooprava
    def _report_unexpected_end(self) -> None:
        prev = self._unexpected or {}
        when = time.strftime("%d.%m. %H:%M", time.localtime(float(prev.get("start") or time.time())))
        text = (f"Antivir (spuštěný {when}) byl neočekávaně ukončen. Mohl spadnout, nebo ho ukončil jiný "
                "program – malware se tak často zbavuje ochrany. Antivir se znovu spustil.")
        self.add_history("warn", "Samooprava", text)
        self._alert("Antivir byl neočekávaně ukončen", "Ochrana je znovu zapnutá – doporučujeme kontrolu.",
                    "Antivir byl neočekávaně ukončen", text + "\n\nDoporučujeme spustit Inteligentní kontrolu.",
                    [("Spustit inteligentní kontrolu", self.smart_scan), ("Zavřít", None)])

    def _shield_watchdog(self) -> None:
        """Štít, který spadl (vlákno skončilo chybou), se znovu spustí."""
        if self._closing:
            return
        for name, key in SHIELD_KEYS.items():
            if not self.settings.get(key):
                self._shield_seen.discard(name)
                continue
            try:
                running = self.shield_running(name)
            except Exception:
                continue
            if running:
                self._shield_seen.add(name)
                continue
            if name not in self._shield_seen:
                continue  # štít se na tomto počítači nespouští (např. chybí podpora)
            last = self._shield_restarts.get(name, 0.0)
            log.warning("Štít %s neběží – spouštím ho znovu", name)
            self._start_shield(name)
            self.add_history("warn", "Samooprava", f"Štít „{name}“ přestal běžet a byl znovu spuštěn.")
            if time.time() - last > 3600:
                self.notify("Samooprava", "Jeden ze štítů přestal běžet a byl znovu spuštěn.")
            self._shield_restarts[name] = time.time()
        self.refresh_status()
        self.root.after(60000, self._shield_watchdog)

    def _self_protect_setup(self) -> None:
        enabled = bool(self.settings.get("self_protect"))
        self.run_bg(lambda: selfprotect.ensure_task(enabled), lambda _r: None,
                    lambda exc: log.warning("Hlídací úloha: %s", exc))

    def _check_integrity(self) -> None:
        from .. import integrity

        if self._closing:
            return
        if self.settings.get("integrity_check"):
            def done(rep):
                if rep is None or rep.ok:
                    return
                text = "Soubory Antiviru byly změněny: " + rep.summary()
                self.add_history("threat", "Kontrola souborů", text)
                repo = self.settings.get("update_repo")
                self._alert("Někdo změnil soubory Antiviru!", "Ochrana může být narušená – přeinstalujte Antivir.",
                            "Kontrola souborů Antiviru",
                            text + "\n\nAntivir mohl poškodit malware, který se snaží vyřadit ochranu (nebo "
                            "nedokončená aktualizace). Stáhněte instalátor znovu a Antivir přeinstalujte; potom "
                            "spusťte Inteligentní kontrolu.",
                            [("Stáhnout instalátor", lambda: winutil.open_uri(
                                f"https://github.com/{repo}/releases/latest")), ("Zavřít", None)])

            self.run_bg(integrity.check_installation, done, lambda exc: log.error("Kontrola souborů: %s", exc))
        self.root.after(24 * 3600 * 1000, self._check_integrity)

    # --------------------------------------------------- skóre zabezpečení
    def set_security_score(self, checks) -> None:
        from .. import security_check

        if not checks:
            return
        value, gains = security_check.score(checks)
        self.settings.set("security_score", [value, security_check.score_text(value, gains), time.time()])
        self.pages["overview"].refresh()

    def _maybe_security_score(self) -> None:
        """Jednou denně zjistí skóre zabezpečení na pozadí (pro Přehled)."""
        from .. import security_check

        if self._closing or not IS_WINDOWS:
            return
        sc = self.settings.get("security_score")
        if not (isinstance(sc, list) and len(sc) >= 3 and time.time() - float(sc[2]) < 86400) \
                and not self.pages["scan"].is_scanning:
            self.run_bg(lambda: security_check.run_all(self.pages["tools"].updates), self.set_security_score,
                        lambda exc: log.debug("Skóre zabezpečení: %s", exc))
        self.root.after(6 * 3600 * 1000, self._maybe_security_score)

    def _on_device_use(self, use: DeviceUse) -> None:
        what = DEVICES.get(use.device, use.device)
        what_acc = DEVICES_ACC.get(use.device, what)
        page = self.pages["protection"]
        if hasattr(page, "refresh_devices"):
            page.refresh_devices()
        trusted = [t.lower() for t in self.settings.get("device_trusted")]
        if use.known or use.app.lower() in trusted:
            self.add_event("Kamera a mikrofon", use.name, "Použito", f"{what} – známá aplikace", "info")
            return
        self.add_event("Kamera a mikrofon", use.name, "Upozornění", f"{what} – zapnuto neznámou aplikací",
                       "suspicious", count=False)
        msg = (f"Aplikace začala používat {what_acc}:\n\n{use.name}\n{use.path or use.app}\n\n"
               "Pokud jste ji právě nespustili vy (videohovor, nahrávání), může jít o špehování.")

        def kill_it():
            import psutil

            target = os.path.normcase(use.path)
            for p in psutil.process_iter(["exe"]):
                try:
                    if target and os.path.normcase(p.info["exe"] or "") == target:
                        p.kill()
                        log.warning("Ochrana kamery: ukončen %s (PID %d)", use.name, p.pid)
                except (psutil.Error, OSError):
                    continue

        def trust():
            items = self.settings.get("device_trusted")
            if use.app not in items:
                items.append(use.app)
                self.settings.set("device_trusted", items)

        def block():
            from .. import privacy

            privacy.set_blocked(use.device, True)
            kill_it()
            if hasattr(page, "refresh_devices"):
                page.refresh_devices()

        buttons = [("Ukončit aplikaci", kill_it), (f"Zakázat {what_acc} všem", block),
                   ("Důvěřovat", trust), ("V pořádku", lambda: None)]
        if not use.packaged and use.path:
            buttons.insert(1, ("Ověřit soubor", lambda: self.pages["scan"].start_scan(
                [use.path], f"Kontrola: {use.name}", show=True, use_cache=False)))
        self._alert(f"Použití: {what}", f"{use.name} používá {what_acc}", f"Aplikace používá {what_acc}", msg, buttons,
                    recommended=None)

    # ---------------------------------------------------- izolované spuštění
    def run_in_sandbox(self, path: str) -> None:
        from .. import sandbox

        state, text = sandbox.status()
        if state != "ready":
            if state == "disabled" and messagebox.askyesno(APP_NAME, text + "\n\nZapnout Windows Sandbox teď?"):
                self.enable_sandbox()
            elif state != "disabled":
                messagebox.showinfo(APP_NAME, text)
            return
        if not messagebox.askyesno(APP_NAME, (
                f"Spustit soubor v izolovaném prostředí (Windows Sandbox)?\n\n{path}\n\n"
                "Sandbox je jednorázový oddělený Windows bez přístupu k vašim souborům a bez internetu. "
                "Po zavření okna sandboxu se vše smaže. Spuštění může trvat i minutu.")):
            return

        def done(_):
            self.add_history("info", "Izolované spuštění", f"Spuštěno v sandboxu: {os.path.basename(path)}")

        self.run_bg(lambda: sandbox.run(path), done,
                    lambda exc: messagebox.showerror(APP_NAME, f"Sandbox se nepodařilo spustit: {exc}"))

    def enable_sandbox(self) -> None:
        from .. import sandbox

        def done(ok):
            if ok:
                messagebox.showinfo(APP_NAME, "Windows Sandbox byl zapnut. Restartujte počítač, aby se dokončila "
                                              "instalace.")
            else:
                messagebox.showwarning(APP_NAME, "Sandbox se nepodařilo zapnout (zrušeno, nebo počítač nemá "
                                                 "zapnutou virtualizaci v BIOSu/UEFI).")

        self.run_bg(sandbox.enable, done)

    # ------------------------------------------------------ týdenní zpráva
    def report_status(self) -> dict:
        from .. import security_check

        color, title, sub = self.status()
        status = {"protection": f"{title} – {sub}", "color": color, "signatures": self.engine.sigdb.count(),
                  "last_scan": self.settings.get("last_scan"), "blocked_total": self.settings.get("stats_blocked") or 0,
                  "defender": "nezjištěno", "checks": []}
        try:
            for c in security_check.run_all():
                if c.status in (security_check.WARN, security_check.BAD):
                    status["checks"].append((security_check.STATUS_ICONS[c.status], c.title, c.detail))
        except Exception as exc:
            log.debug("Kontrola zabezpečení pro zprávu: %s", exc)
        try:
            from .. import defender_ctl

            st = defender_ctl.get_status()
            if st.available:
                if not st.active:
                    status["defender"] = "v pasivním režimu"
                elif st.raw.get("rtp"):
                    status["defender"] = "zapnutý"
                else:
                    status["defender"] = "ochrana v reálném čase VYPNUTÁ"
        except Exception:
            pass
        return status

    def save_diagnostics(self) -> None:
        """Uloží diagnostický balíček (protokol + nastavení bez klíčů) na zvolené místo."""
        from tkinter import filedialog

        from .. import diagnostics

        dest = filedialog.asksaveasfilename(
            parent=self.root, title="Uložit diagnostiku", defaultextension=".zip",
            initialfile=f"Antivir-diagnostika-{time.strftime('%Y%m%d-%H%M')}.zip",
            filetypes=[("Archiv ZIP", "*.zip")])
        if not dest:
            return
        bl = self.engine.blocklist
        color, title, sub = self.status()
        extra = {
            "Stav ochrany": f"{title} – {sub}",
            "Štíty": ", ".join(f"{k}={'zap' if self.shield_running(k) else 'vyp'}" for k in SHIELD_KEYS),
            "Signatur v databázi": self.engine.sigdb.count(),
            "Poslední aktualizace": self.engine.sigdb.get_meta("last_update") or "nikdy",
            "Síťový štít": f"{len(bl.ips)} IP, {len(bl.domains)} domén (aktualizováno {bl.updated or 'nikdy'})",
            "Zneužitelné ovladače": f"{len(self.engine.drivers)} otisků",
            "Škodlivá rozšíření": f"{len(self.engine.extlist)} v databázi",
            "YARA": (f"{len(self.engine.yara.rule_files)} souborů pravidel" if self.engine.yara.wait_ready(30)
                     and self.engine.yara.available else f"nedostupné ({self.engine.yara.error})"),
        }
        secrets = [winutil.unprotect_secret(self.settings.get(k) or "") for k in ("vt_api_key", "github_token")]

        def done(path):
            if messagebox.askyesno(APP_NAME, f"Diagnostika uložena:\n{path}\n\nNeobsahuje hesla ani klíče. "
                                   "Otevřít složku?"):
                winutil.open_location(str(path))

        self.run_bg(lambda: diagnostics.create(Path(dest), self.settings.snapshot(), extra, secrets), done,
                    lambda exc: messagebox.showerror(APP_NAME, f"Diagnostiku nelze uložit: {exc}"))

    def make_report(self, open_it: bool = True, notify: bool = False) -> None:
        def work():
            stats = report.collect(self.history)
            path = report.save(report.render(stats, self.report_status()))
            return stats, path

        def done(res):
            stats, path = res
            self.settings.set("last_report", time.time())
            log.info("Týdenní zpráva uložena: %s", path)
            if open_it:
                winutil.open_file(str(path))
            if notify:
                self.notify("Týdenní zpráva o zabezpečení",
                            f"Za týden: {stats.threats} hrozeb, {stats.warnings} upozornění. "
                            "Zprávu najdete v Nástrojích.")

        self.run_bg(work, done, lambda exc: log.error("Týdenní zprávu se nepodařilo vytvořit: %s", exc))

    # ----------------------------------------------------- Průzkumník / IPC
    def _ipc_tick(self) -> None:
        if self._closing:
            return
        try:
            requests = ipc.receive()
        except OSError:
            requests = []
        paths: list[str] = []
        for req in requests:
            if req["action"] == "scan":
                paths += req["paths"]
            elif req["action"] == "show":
                self.show_window()
            elif req["action"] == "uri":
                self.handle_uri(req.get("uri", ""))
        if paths:
            self.scan_from_shell(paths)
        self.root.after(1000, self._ipc_tick)

    def scan_from_shell(self, paths: list[str]) -> None:
        paths = [p for p in dict.fromkeys(paths) if os.path.exists(p)]
        if not paths:
            return
        self.show_window()
        label = os.path.basename(paths[0].rstrip("\\/")) or paths[0]
        if len(paths) > 1:
            label += f" a další ({len(paths)})"
        self.pages["scan"].start_scan(paths, f"Kontrola: {label}", show=True, use_cache=False)

    def _on_new_drive(self, drive: str) -> None:
        self.add_event("USB štít", drive, "Kontrola", "připojen nový disk", "info")
        self.notify("USB štít", f"Kontroluji nově připojený disk {drive}")
        self.pages["scan"].start_scan([drive], f"Kontrola disku {drive}", show=False, use_cache=False)
        if self.settings.get("usb_trap_fix"):
            from .. import usbtrap

            self.run_bg(lambda: usbtrap.inspect_drive(drive), lambda traps: self._on_usb_traps(drive, traps),
                        lambda exc: log.error("Kontrola zástupců na %s: %s", drive, exc))

    def _on_usb_traps(self, drive: str, traps) -> None:
        from .. import usbtrap

        if not traps:
            return
        names = "\n".join(f"• {os.path.basename(t.shortcut)} – {t.reason}" for t in traps[:6])
        self.add_event("USB štít", drive, "Poplach", f"past se zástupci ({len(traps)})", "malware")

        def repair():
            def done(r):
                removed, shown = r
                self.pages["quarantine"].refresh()
                messagebox.showinfo(APP_NAME, f"Disk {drive} opraven: zástupců do karantény {removed}, "
                                              f"znovu zobrazených složek a souborů {shown}.")
            self.run_bg(lambda: usbtrap.fix(drive, traps, self.engine.quarantine), done,
                        lambda exc: messagebox.showerror(APP_NAME, f"Opravu nelze dokončit: {exc}"))

        msg = (f"Na disku {drive} jsou zástupci, kteří se vydávají za vaše složky nebo spouštějí příkazy:\n{names}"
               "\n\nTakto se šíří červi z flash disků (např. Raspberry Robin): skryjí vaše soubory a kliknutí na "
               "„složku“ spustí malware. Na zástupce neklikejte. Oprava je přesune do karantény a skryté "
               "složky znovu zobrazí – vaše data zůstanou.")
        self._alert("Flash disk obsahuje past se zástupci!", f"{drive}: {len(traps)} podezřelých zástupců",
                    "Past se zástupci na flash disku", msg, [("Opravit disk", repair), ("Ponechat", None)])

    # ------------------------------------------------------- plán a aktualizace
    def _scheduler_tick(self) -> None:
        if self._closing:
            return
        s = self.settings
        try:
            self._scheduler_round(s)
        except Exception:
            log.exception("Plánovač selhal")
        self.root.after(60000, self._scheduler_tick)

    def _scheduler_round(self, s) -> None:
        battery = power.on_battery() if s.get("power_saver") else False
        postponed = None
        if scheduled_scan_due(s.get("scheduled_scan"), int(s.get("scheduled_day")), s.get("scheduled_time"),
                              s.get("last_scheduled_scan")):
            slot = last_slot(s.get("scheduled_scan"), int(s.get("scheduled_day")), s.get("scheduled_time"),
                             datetime.datetime.now())
            waited = time.time() - slot.timestamp() if slot else 0.0
            postponed = power.scan_wait_reason(s, waited, battery=battery)
            if postponed is None and not self.pages["scan"].is_scanning:
                s.set("last_scheduled_scan", time.time())
                log.info("Spouštím plánovaný sken")
                self.pages["scan"].start_scan(quick_scan_targets(), "Plánovaný sken", show=False)
            elif postponed and postponed != self.scan_postponed:
                log.info("Plánovaný sken odložen: %s", postponed)
        if postponed != self.scan_postponed:
            self.scan_postponed = postponed
            self.pages["overview"].refresh()
        heavy_blocked = power.heavy_task_blocked(s, battery=battery)
        last_m = s.get("last_maintenance") or 0
        if s.get("maintenance_enabled") and time.time() - float(last_m) > 7 * 86400 and not heavy_blocked \
                and not self.pages["scan"].is_scanning and not winutil.user_is_busy():
            s.set("last_maintenance", time.time())
            log.info("Spouštím automatickou údržbu (čištění)")
            self.pages["cleaner"].run_maintenance()
        if s.get("weekly_report"):
            if not s.get("last_report"):
                s.set("last_report", time.time())  # první zpráva za týden od instalace
            elif report.due(s.get("last_report")) and not winutil.user_is_busy():
                s.set("last_report", time.time())
                self.make_report(open_it=False, notify=True)
        last_a = s.get("last_auto_app_update")
        if s.get("auto_app_updates") and IS_WINDOWS and not self._auto_upgrading:
            if not last_a:
                s.set("last_auto_app_update", time.time() - 6 * 86400)  # první běh zhruba za den
            elif time.time() - float(last_a) > 7 * 86400 and not winutil.user_is_busy() \
                    and not self.pages["scan"].is_scanning and not heavy_blocked:
                s.set("last_auto_app_update", time.time())
                self.auto_upgrade_apps()

    def auto_upgrade_apps(self) -> None:
        """Týdenní tichá aktualizace aplikací přes winget (zapíná se v Nástrojích)."""
        from .. import software_updater as su

        self._auto_upgrading = True

        def work():
            items = su.auto_candidates(su.list_updates(), self.settings.get("auto_app_exclude"))
            if not items:
                return []
            self.post(self.notify, "Aktualizace aplikací",
                      f"Aktualizuji {len(items)} aplikací na pozadí. Windows se může zeptat na oprávnění.")
            return su.upgrade_quiet(items)

        def done(results):
            self._auto_upgrading = False
            if not results:
                log.info("Automatická aktualizace aplikací: vše je aktuální")
                return
            ok = [r[0].name for r in results if r[1]]
            bad = [f"{r[0].name} ({r[2]})" for r in results if not r[1]]
            text = f"Aktualizováno {len(ok)} z {len(results)} aplikací"
            if bad:
                text += ". Nepovedlo se: " + ", ".join(bad)
            stuck = [r[0] for r in results if not r[1] and r[2] == su.TIMEOUT_TEXT]
            if stuck:
                # Zaseknutý tichý instalátor by se zasekl i příště – aplikaci z automatiky vyřadit.
                excluded = list(self.settings.get("auto_app_exclude"))
                excluded += [u.id for u in stuck if u.id.lower() not in {e.lower() for e in excluded}]
                self.settings.set("auto_app_exclude", excluded)
                text += (". Vynecháno z automatiky (tichá instalace se zasekla): "
                         + ", ".join(u.name for u in stuck)
                         + " – aktualizujte je v Nástrojích tlačítkem „S průvodcem instalátoru“")
            self.add_history("warn" if bad else "info", "Aktualizace aplikací", text)
            self.notify("Aktualizace aplikací dokončena", text[:240])
            page = self.pages["tools"]
            if hasattr(page, "find_updates") and ok:
                page.find_updates()

        def error(exc):
            self._auto_upgrading = False
            log.warning("Automatická aktualizace aplikací selhala: %s", exc)

        self.run_bg(work, done, error)

    def _maybe_auto_update(self) -> None:
        if self._closing:
            return
        last = self.engine.sigdb.get_meta("last_update")
        due = True
        if last:
            try:
                due = time.time() - time.mktime(time.strptime(last, "%Y-%m-%d %H:%M:%S")) > AUTO_UPDATE_HOURS * 3600
            except (ValueError, OverflowError):
                pass
        if due and self.settings.get("auto_update"):
            self.update_all(silent=True)
        self.root.after(60 * 60 * 1000, self._maybe_auto_update)

    def update_all(self, full: bool = False, silent: bool = False) -> None:
        """Aktualizuje signatury virů i seznamy síťového štítu."""
        if self._updating:
            return
        self._updating = True
        page = self.pages["update"]
        page.set_busy(True)
        from ..updater import short_error, update_network_lists, update_signatures

        key = self.settings.get("abusech_auth_key")

        def progress(msg):
            self.post(page.set_progress, msg)

        def work():
            messages, errors = [], []
            try:
                added = update_signatures(self.engine.sigdb, full=full, auth_key=key, progress=progress)
                messages.append(f"přidáno {added} signatur virů")
            except Exception as exc:
                errors.append(f"signatury: {short_error(exc)}")
            try:
                n = update_network_lists(self.engine.blocklist, auth_key=key, progress=progress,
                                         sigdb=self.engine.sigdb)
                messages.append(f"{n} nebezpečných adres pro síťový štít")
                if self.engine.blocklist.hashes_added:
                    messages.append(f"{self.engine.blocklist.hashes_added} otisků malwaru z ThreatFoxu")
                errors += [f"{k}: {m}" for k, m in self.engine.blocklist.errors]
            except Exception as exc:
                errors.append(f"síťové seznamy: {short_error(exc)}")
            if full or self.engine.drivers.due():
                try:
                    n = self.engine.drivers.update(progress)
                    messages.append(f"{n} otisků zneužívaných ovladačů")
                except Exception as exc:
                    errors.append(f"seznam ovladačů: {short_error(exc)}")
            ext_updated = False
            if full or self.engine.extlist.due():
                try:
                    n = self.engine.extlist.update(progress)
                    messages.append(f"{n} škodlivých rozšíření prohlížečů")
                    ext_updated = True
                except Exception as exc:
                    errors.append(f"seznam rozšíření: {short_error(exc)}")
            if ext_updated:
                self.post(self._check_bad_extensions)
            s = self.settings
            if s.get("yara_forge_enabled") and (full or not silent or (yara_forge.due(s.get("last_forge_update")) or not yara_forge.installed())):
                try:
                    info = yara_forge.update(progress)
                    s.set("last_forge_update", time.time())
                    progress("Načítám nová pravidla YARA…")
                    self.engine.reload_rules()
                    messages.append(f"{info.get('rules', '?')} pravidel YARA Forge")
                except Exception as exc:
                    errors.append(f"YARA Forge: {short_error(exc)}")
            return messages, errors

        def done(result):
            messages, errors = result
            self._updating = False
            page.set_busy(False)
            text = ("Hotovo – " + ", ".join(messages) + ".") if messages else ""
            if errors:
                hint = ""
                if any("401" in e or "403" in e for e in errors) and not any("Auth-Key" in e for e in errors):
                    hint = " Server vyžaduje Auth-Key – získáte ho zdarma na auth.abuse.ch."
                text += (" " if text else "") + "Chyby: " + "; ".join(errors) + hint
                log.error("Aktualizace: %s", "; ".join(errors))
                if not silent and not messages:
                    messagebox.showerror(APP_NAME, "Aktualizace selhala:\n" + "\n".join(errors) + hint)
            page.set_progress(text)
            self.refresh_status()

        self.run_bg(work, done)

    # ------------------------------------------------- aktualizace programu
    def github_token(self) -> str:
        return winutil.unprotect_secret(self.settings.get("github_token") or "")

    def _maybe_app_update(self) -> None:
        if self._closing:
            return
        if self.settings.get("app_auto_update") and selfupdate.check_due(self.settings.get("last_app_check")):
            self.check_app_update(manual=False)
        self.root.after(60 * 60 * 1000, self._maybe_app_update)

    def check_app_update(self, manual: bool = True) -> None:
        if self._app_updating:
            return
        self._app_updating = True
        page = self.pages["update"]
        page.set_app_status("Hledám novou verzi programu…")
        s = self.settings
        repo, token, pre = s.get("update_repo"), self.github_token(), bool(s.get("app_update_prerelease"))

        def done(info):
            self._app_updating = False
            s.set("last_app_check", time.time())
            skipped = "" if manual else (s.get("skipped_version") or "")
            if not selfupdate.is_newer(info, skipped):
                self.pending_update = None
                page.set_app_status(f"Používáte nejnovější verzi {__version__}." if info or manual else "")
                return
            self.pending_update = info
            page.set_app_status(f"K dispozici je nová verze {info.version_text}.", info)
            if not manual and selfupdate.is_installed_copy():
                if self.pages["scan"].is_scanning:
                    log.info("Aktualizace programu odložena – probíhá skenování")
                    s.set("last_app_check", time.time() - selfupdate.CHECK_INTERVAL + 1800)
                    return
                self.install_app_update(confirm=False)
            elif not manual:
                self.notify("Nová verze Antiviru", f"Je k dispozici verze {info.version_text}. "
                            "Nainstalujete ji v sekci Aktualizace.",
                            actions=[("Nainstalovat", lambda: self.install_app_update(confirm=False)),
                                     ("Podrobnosti", "update")])

        def error(exc):
            self._app_updating = False
            s.set("last_app_check", time.time())
            page.set_app_status(f"Kontrola se nezdařila: {exc}", error=True)
            if manual:
                messagebox.showerror(APP_NAME, str(exc))

        self.run_bg(lambda: selfupdate.latest_release(repo, token, pre), done, error)

    def _report_update_result(self) -> None:
        result = selfupdate.check_pending_update()
        if result is None:
            if (data_dir() / selfupdate.PENDING_FILE).exists():  # instalace možná ještě běží
                self.root.after(5 * 60 * 1000, self._report_update_result)
            return
        ok, text = result
        log.info("Výsledek aktualizace: %s", text)
        if ok:
            self.add_history("info", "Aktualizace", text)
            self.notify(APP_NAME, text)
            return
        self.add_history("warn", "Aktualizace", text)
        url = f"https://github.com/{self.settings.get('update_repo')}/releases/latest"
        self._alert("Aktualizace se nezdařila", text[:200], "Aktualizace se nezdařila",
                    text + f"\n\nPodrobnosti jsou v souboru {data_dir() / selfupdate.INSTALL_LOG}.",
                    [("Otevřít stránku s novou verzí", lambda: winutil.open_uri(url)), ("Zavřít", None)])

    def install_app_update(self, confirm: bool = True) -> None:
        info = self.pending_update
        if info is None or self._app_updating:
            return
        if not selfupdate.is_installed_copy():
            if messagebox.askyesno(APP_NAME, "Tato kopie Antiviru není nainstalovaná (přenosná verze nebo "
                                   "zdrojové kódy), proto ji nelze aktualizovat automaticky.\n\n"
                                   "Otevřít stránku s novou verzí?"):
                winutil.open_uri(info.url)
            return
        if confirm and not messagebox.askyesno(APP_NAME, f"Nainstalovat Antivir {info.version_text}?\n\n"
                                               "Program se na chvíli ukončí a po instalaci se sám znovu spustí."):
            return
        self._app_updating = True
        page = self.pages["update"]

        def progress(msg):
            self.post(page.set_app_status, msg)

        def done(path):
            self._app_updating = False
            self.add_history("info", "Aktualizace", f"Instaluji Antivir {info.version_text}")
            try:
                selfupdate.launch_installer(path, info.version_text)
            except Exception as exc:
                page.set_app_status(f"Instalaci nelze spustit: {exc}", error=True)
                self.add_history("warn", "Aktualizace", f"Instalaci nelze spustit: {exc}")
                if self.window_visible():
                    messagebox.showerror(APP_NAME, f"Instalaci aktualizace nelze spustit.\n\n{exc}\n\n"
                                         "Stáhněte instalátor ze stránky vydání a spusťte ho ručně.")
                return
            self.notify(APP_NAME, f"Instaluji verzi {info.version_text} – Antivir se za chvíli znovu spustí.", True)
            self.root.after(1500, lambda: self.quit("update"))

        def error(exc):
            self._app_updating = False
            page.set_app_status(f"Aktualizace selhala: {exc}", error=True)
            self.add_history("warn", "Aktualizace", f"Aktualizace programu selhala: {exc}")
            if confirm:
                messagebox.showerror(APP_NAME, str(exc))

        self.run_bg(lambda: selfupdate.download(info, self.github_token(), progress), done, error)

    # ------------------------------------------------------- oznamovací oblast
    def _start_tray(self) -> None:
        try:
            import pystray
        except Exception:
            log.info("pystray není k dispozici – ikona v oznamovací oblasti se nezobrazí.")
            return
        menu = pystray.Menu(
            pystray.MenuItem("Otevřít Antivir", lambda *_: self.post(self.show_window), default=True),
            pystray.MenuItem("Inteligentní kontrola", lambda *_: self.post(self.smart_scan)),
            pystray.MenuItem("Rychlý sken", lambda *_: self.post(self.pages["scan"].quick_scan)),
            pystray.MenuItem("Aktualizovat", lambda *_: self.post(self.update_all)),
            pystray.MenuItem("Vyčistit PC", lambda *_: self.post(lambda: (self.show_window(),
                                                                          self.show_page("cleaner")))),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Ukončit", lambda *_: self.post(self.quit)),
        )
        try:
            self._tray = pystray.Icon(APP_NAME, winutil.shield_image(64), APP_NAME, menu)
            self._tray.run_detached()
        except Exception as exc:
            log.info("Ikonu v oznamovací oblasti nelze vytvořit: %s", exc)
            self._tray = None

    def _update_tray_icon(self, color: str) -> None:
        if self._tray is not None:
            try:
                self._tray.icon = winutil.shield_image(64, color)
            except Exception:
                pass

    def smart_scan(self) -> None:
        self.show_window()
        self.show_page("overview")
        self.pages["overview"].smart_scan()

    def on_close(self) -> None:
        if self._tray is None:
            self.quit()
            return
        self.root.withdraw()
        self.mark_away()
        if not self._tray_hint_shown:
            self._tray_hint_shown = True
            self.notify(APP_NAME, "Antivir běží dál v oznamovací oblasti a chrání počítač.")

    def quit(self, reason: str = "user") -> None:
        self.session.end(reason)
        if self.window_visible():
            self.mark_away()
        self._closing = True
        logging.getLogger().removeHandler(self._log_handler)
        self.pages["scan"].cancel()
        for name in SHIELD_KEYS:
            try:
                self._stop_shield(name)
            except Exception:
                pass
        if self._tray is not None:
            try:
                self._tray.stop()
            except Exception:
                pass
        self.root.destroy()


def run_gui(minimized: bool = False, scan_paths: list[str] | None = None, uri: str | None = None,
            watchdog: bool = False) -> int:
    setup_logging()
    if watchdog and not selfprotect.Session().watchdog_should_start():
        return 0  # uživatel Antivir sám ukončil, nebo se právě instaluje aktualizace
    if not winutil.acquire_single_instance():
        # Antivir už běží – předáme mu požadavek a skončíme.
        if uri:
            ipc.send("uri", uri=uri)
        elif scan_paths:
            ipc.send("scan", scan_paths)
        elif not minimized:
            ipc.send("show")
        return 0
    if IS_WINDOWS:
        try:
            import ctypes

            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    root = tk.Tk()
    engine = Engine(background_rules=True)
    app = App(root, engine, minimized=minimized and not scan_paths, scan_paths=scan_paths)
    if uri:
        # Akce z oznámení, které patřilo už ukončené instanci – stačí otevřít okno.
        root.after(500, lambda: app.handle_uri(uri))
    log.info("%s %s spuštěn", APP_NAME, __version__)
    root.mainloop()
    finish_process()
    return 0


EXIT_GRACE = 3.0


def finish_process(grace: float = EXIT_GRACE, exit_fn=os._exit) -> threading.Timer:
    """Po zavření okna: uvolnit zámek jediné instance a nejpozději za pár sekund proces opravdu ukončit.

    Python při ukončení čeká na vlákna na pozadí (např. rozečtený soubor zastaveného skenu nebo soubor
    z cloudu). Proces by pak běžel dál bez okna, držel zámek a instalátor aktualizace by ho nedočkal."""
    winutil.release_single_instance()
    for handler in logging.getLogger().handlers:
        try:
            handler.flush()
        except Exception:
            pass
    timer = threading.Timer(grace, lambda: exit_fn(0))
    timer.daemon = True
    timer.start()
    return timer
