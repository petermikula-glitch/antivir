"""Grafické rozhraní (tkinter) s ikonou v oznamovací oblasti (pystray)."""

from __future__ import annotations

import logging
import queue
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import APP_NAME, __version__, defender, winutil
from .config import IS_WINDOWS, full_scan_targets, quick_scan_targets, user_rules_dir
from .engine import Engine, setup_logging
from .realtime import RealtimeEvent
from .scanner import VERDICT_LABELS, ScanResult, ScanSummary

log = logging.getLogger(__name__)

GREEN, ORANGE, RED = "#2e9d4f", "#d9822b", "#c0392b"
AUTO_UPDATE_HOURS = 12


class _UiLogHandler(logging.Handler):
    def __init__(self, app: "App"):
        super().__init__(logging.INFO)
        self.app = app
        self.setFormatter(logging.Formatter("%(asctime)s  %(message)s", "%H:%M:%S"))

    def emit(self, record):
        try:
            self.app.post(self.app._append_log, self.format(record))
        except Exception:
            pass


class App:
    def __init__(self, root: tk.Tk, engine: Engine, minimized: bool = False):
        self.root = root
        self.engine = engine
        self.settings = engine.settings
        self._queue: queue.Queue = queue.Queue()
        self._scan_thread: threading.Thread | None = None
        self._scan_cancel = threading.Event()
        self._scan_results: dict[str, ScanResult] = {}
        self._updating = False
        self._tray = None
        self._tray_hint_shown = False
        self._closing = False

        root.title(f"{APP_NAME} {__version__}")
        root.geometry("940x640")
        root.minsize(760, 520)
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

        self._build()
        self._poll()

        if self.settings.get("realtime_enabled"):
            self._start_realtime()
        self._refresh_status()
        self._refresh_quarantine()
        self._start_tray()
        if minimized and self._tray is not None:
            root.withdraw()
        if self.settings.get("auto_update"):
            root.after(5000, self._maybe_auto_update)

    # ---------------------------------------------------------------- vlákna
    def post(self, fn, *args) -> None:
        """Bezpečně naplánuje volání v hlavním (GUI) vlákně."""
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
                except Exception as exc:
                    # Nelogujeme přes UI handler, aby nevznikla smyčka.
                    if sys.stderr:
                        print(f"Chyba v GUI: {exc!r}", file=sys.stderr)
        except queue.Empty:
            pass
        self.root.after(100, self._poll)

    # ---------------------------------------------------------------- vzhled
    def _build(self) -> None:
        style = ttk.Style()
        if IS_WINDOWS and "vista" in style.theme_names():
            style.theme_use("vista")
        style.configure("Big.TButton", padding=(14, 8))

        self.header = tk.Frame(self.root, bg=GREEN, height=70)
        self.header.pack(fill="x")
        self.status_title = tk.Label(self.header, text="", bg=GREEN, fg="white",
                                     font=("Segoe UI", 16, "bold"), anchor="w")
        self.status_title.pack(fill="x", padx=16, pady=(10, 0))
        self.status_sub = tk.Label(self.header, text="", bg=GREEN, fg="white",
                                   font=("Segoe UI", 9), anchor="w")
        self.status_sub.pack(fill="x", padx=16, pady=(0, 10))

        nb = ttk.Notebook(self.root)
        nb.pack(fill="both", expand=True, padx=8, pady=8)
        self.notebook = nb
        self._build_scan_tab(nb)
        self._build_realtime_tab(nb)
        self._build_quarantine_tab(nb)
        self._build_update_tab(nb)
        self._build_settings_tab(nb)
        self._build_log_tab(nb)

    def _tree(self, parent, columns: list[tuple[str, str, int]]) -> ttk.Treeview:
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True, pady=6)
        tree = ttk.Treeview(frame, columns=[c[0] for c in columns], show="headings", selectmode="extended")
        for cid, title, width in columns:
            tree.heading(cid, text=title)
            tree.column(cid, width=width, anchor="w")
        sb = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        tree.tag_configure("malware", foreground=RED)
        tree.tag_configure("suspicious", foreground=ORANGE)
        tree.tag_configure("done", foreground="gray")
        return tree

    def _build_scan_tab(self, nb) -> None:
        tab = ttk.Frame(nb, padding=10)
        nb.add(tab, text="Skenování")
        bar = ttk.Frame(tab)
        bar.pack(fill="x")
        self.scan_buttons = [
            ttk.Button(bar, text="Rychlý sken", style="Big.TButton", command=self.quick_scan),
            ttk.Button(bar, text="Úplný sken", style="Big.TButton", command=self.full_scan),
            ttk.Button(bar, text="Skenovat složku…", style="Big.TButton", command=self.scan_folder),
            ttk.Button(bar, text="Skenovat soubory…", style="Big.TButton", command=self.scan_files),
        ]
        for b in self.scan_buttons:
            b.pack(side="left", padx=(0, 6))
        self.stop_btn = ttk.Button(bar, text="Zastavit", style="Big.TButton",
                                   command=self._scan_cancel.set, state="disabled")
        self.stop_btn.pack(side="right")

        self.scan_progress = ttk.Progressbar(tab, mode="indeterminate")
        self.scan_progress.pack(fill="x", pady=(10, 2))
        self.scan_status = ttk.Label(tab, text="Připraveno.")
        self.scan_status.pack(fill="x")
        self.scan_file_lbl = ttk.Label(tab, text="", foreground="gray")
        self.scan_file_lbl.pack(fill="x")

        self.scan_tree = self._tree(tab, [("path", "Soubor", 470), ("verdict", "Výsledek", 100),
                                          ("detail", "Detekce", 330)])
        actions = ttk.Frame(tab)
        actions.pack(fill="x")
        ttk.Button(actions, text="Přesunout vybrané do karantény",
                   command=self.quarantine_selected).pack(side="left")
        ttk.Button(actions, text="Otevřít umístění",
                   command=lambda: self._open_selected(self.scan_tree, self._scan_results)).pack(side="left", padx=6)
        ttk.Button(actions, text="Vyčistit seznam", command=self._clear_scan).pack(side="right")

    def _build_realtime_tab(self, nb) -> None:
        tab = ttk.Frame(nb, padding=10)
        nb.add(tab, text="Ochrana v reálném čase")
        self.rt_var = tk.BooleanVar(value=bool(self.settings.get("realtime_enabled")))
        ttk.Checkbutton(tab, text="Zapnout ochranu v reálném čase (kontrola nových a změněných souborů)",
                        variable=self.rt_var, command=self._toggle_realtime).pack(anchor="w")

        ttk.Label(tab, text="Sledované složky:").pack(anchor="w", pady=(10, 2))
        row = ttk.Frame(tab)
        row.pack(fill="x")
        self.watch_list = tk.Listbox(row, height=6)
        self.watch_list.pack(side="left", fill="x", expand=True)
        btns = ttk.Frame(row)
        btns.pack(side="left", padx=6, anchor="n")
        ttk.Button(btns, text="Přidat…", command=self._add_watch).pack(fill="x")
        ttk.Button(btns, text="Odebrat", command=self._remove_watch).pack(fill="x", pady=4)
        for f in self.settings.get("watch_folders"):
            self.watch_list.insert("end", f)

        ttk.Label(tab, text="Poslední události:").pack(anchor="w", pady=(10, 0))
        self.rt_tree = self._tree(tab, [("time", "Čas", 70), ("path", "Soubor", 420),
                                        ("action", "Akce", 120), ("detail", "Detekce", 300)])

    def _build_quarantine_tab(self, nb) -> None:
        tab = ttk.Frame(nb, padding=10)
        nb.add(tab, text="Karanténa")
        ttk.Label(tab, text="Soubory v karanténě jsou zakódované a nemohou se spustit. "
                            "Obnovte je jen tehdy, pokud jste si jisti, že jsou bezpečné.",
                  wraplength=860).pack(anchor="w")
        self.q_tree = self._tree(tab, [("date", "Datum", 140), ("path", "Původní umístění", 440),
                                       ("detail", "Detekce", 320)])
        actions = ttk.Frame(tab)
        actions.pack(fill="x")
        ttk.Button(actions, text="Obnovit", command=self._restore_quarantine).pack(side="left")
        ttk.Button(actions, text="Smazat natrvalo", command=self._delete_quarantine).pack(side="left", padx=6)
        ttk.Button(actions, text="Obnovit seznam", command=self._refresh_quarantine).pack(side="right")

    def _build_update_tab(self, nb) -> None:
        tab = ttk.Frame(nb, padding=10)
        nb.add(tab, text="Aktualizace")
        self.db_info = ttk.Label(tab, text="", font=("Segoe UI", 10))
        self.db_info.pack(anchor="w")
        ttk.Label(tab, wraplength=860, text=(
            "Signatury se stahují z veřejné databáze MalwareBazaar (abuse.ch). "
            "Rychlá aktualizace stáhne vzorky z posledních 48 hodin, úplná celou databázi "
            "(stovky MB, trvá několik minut)."
        )).pack(anchor="w", pady=8)
        row = ttk.Frame(tab)
        row.pack(anchor="w")
        self.upd_btn = ttk.Button(row, text="Aktualizovat", style="Big.TButton",
                                  command=lambda: self.update_signatures(False))
        self.upd_btn.pack(side="left")
        self.upd_full_btn = ttk.Button(row, text="Úplná aktualizace", style="Big.TButton",
                                       command=lambda: self.update_signatures(True))
        self.upd_full_btn.pack(side="left", padx=6)
        self.upd_status = ttk.Label(tab, text="")
        self.upd_status.pack(anchor="w", pady=6)

        self.auto_upd_var = tk.BooleanVar(value=bool(self.settings.get("auto_update")))
        ttk.Checkbutton(tab, text=f"Aktualizovat automaticky (každých {AUTO_UPDATE_HOURS} hodin)",
                        variable=self.auto_upd_var,
                        command=lambda: self.settings.set("auto_update", self.auto_upd_var.get())).pack(anchor="w")

        ttk.Label(tab, text="Auth-Key pro abuse.ch (volitelný, zdarma na auth.abuse.ch):").pack(anchor="w", pady=(14, 2))
        key_row = ttk.Frame(tab)
        key_row.pack(anchor="w")
        self.key_var = tk.StringVar(value=self.settings.get("abusech_auth_key") or "")
        ttk.Entry(key_row, textvariable=self.key_var, width=60, show="•").pack(side="left")
        ttk.Button(key_row, text="Uložit",
                   command=lambda: self.settings.set("abusech_auth_key", self.key_var.get().strip())
                   ).pack(side="left", padx=6)

        ttk.Separator(tab).pack(fill="x", pady=14)
        self.engines_info = ttk.Label(tab, text="", justify="left")
        self.engines_info.pack(anchor="w")
        ttk.Button(tab, text="Znovu načíst YARA pravidla", command=self._reload_rules).pack(anchor="w", pady=6)

    def _build_settings_tab(self, nb) -> None:
        tab = ttk.Frame(nb, padding=10)
        nb.add(tab, text="Nastavení")
        self._setting_vars: dict[str, tk.Variable] = {}

        def check(key, text):
            var = tk.BooleanVar(value=bool(self.settings.get(key)))
            self._setting_vars[key] = var
            ttk.Checkbutton(tab, text=text, variable=var,
                            command=lambda: self.settings.set(key, var.get())).pack(anchor="w", pady=2)

        check("auto_quarantine", "Škodlivé soubory nalezené v reálném čase automaticky přesunout do karantény")
        check("use_heuristics", "Heuristická analýza (dvojité přípony, podezřelé skripty)")
        check("use_yara", "Detekce pomocí YARA pravidel")
        check("scan_archives", "Kontrolovat obsah ZIP archivů")
        check("scan_only_risky", "Skenovat jen rizikové typy souborů (rychlejší)")
        check("defender_realtime", "V reálném čase ověřovat programy i Microsoft Defenderem")
        check("defender_on_scan", "Při skenování ověřovat programy i Microsoft Defenderem (pomalé)")

        row = ttk.Frame(tab)
        row.pack(anchor="w", pady=8)
        ttk.Label(row, text="Maximální velikost kontrolovaného souboru (MB):").pack(side="left")
        self.size_var = tk.IntVar(value=int(self.settings.get("max_file_size_mb")))
        sp = ttk.Spinbox(row, from_=1, to=2000, width=7, textvariable=self.size_var,
                         command=self._save_size)
        sp.pack(side="left", padx=6)
        sp.bind("<FocusOut>", lambda e: self._save_size())

        if winutil.autostart_supported():
            self.autostart_var = tk.BooleanVar(value=winutil.get_autostart())
            ttk.Checkbutton(tab, text="Spouštět Antivir po přihlášení do Windows",
                            variable=self.autostart_var, command=self._toggle_autostart).pack(anchor="w", pady=2)

        ttk.Label(tab, text="Výjimky (tyto soubory a složky se nebudou kontrolovat):").pack(anchor="w", pady=(12, 2))
        row = ttk.Frame(tab)
        row.pack(fill="x")
        self.excl_list = tk.Listbox(row, height=5)
        self.excl_list.pack(side="left", fill="x", expand=True)
        btns = ttk.Frame(row)
        btns.pack(side="left", padx=6, anchor="n")
        ttk.Button(btns, text="Přidat složku…", command=self._add_exclusion).pack(fill="x")
        ttk.Button(btns, text="Odebrat", command=self._remove_exclusion).pack(fill="x", pady=4)
        for e in self.settings.get("exclusions"):
            self.excl_list.insert("end", e)

    def _build_log_tab(self, nb) -> None:
        tab = ttk.Frame(nb, padding=10)
        nb.add(tab, text="Protokol")
        self.log_text = tk.Text(tab, height=20, state="disabled", wrap="none", font=("Consolas", 9))
        sb = ttk.Scrollbar(tab, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=sb.set)
        self.log_text.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

    def _append_log(self, line: str) -> None:
        self.log_text.configure(state="normal")
        self.log_text.insert("end", line + "\n")
        if int(self.log_text.index("end-1c").split(".")[0]) > 2000:
            self.log_text.delete("1.0", "500.0")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    # ---------------------------------------------------------------- stav
    def _refresh_status(self) -> None:
        count = self.engine.sigdb.count()
        last = self.engine.sigdb.get_meta("last_update") or "nikdy"
        rt = self.engine.realtime.running
        if not rt:
            color, title = ORANGE, "Ochrana v reálném čase je vypnutá"
        elif count < 1000:
            color, title = ORANGE, "Databáze signatur není aktuální – spusťte aktualizaci"
        else:
            color, title = GREEN, "Počítač je chráněn"
        for w in (self.header, self.status_title, self.status_sub):
            w.configure(bg=color)
        self.status_title.configure(text=title)
        self.status_sub.configure(text=f"Signatur v databázi: {count:,}".replace(",", " ")
                                       + f"   •   Poslední aktualizace: {last}"
                                       + f"   •   Sledovaných složek: {len(self.engine.realtime.watched)}")
        self.db_info.configure(text=f"Signatur v databázi: {count:,}".replace(",", " ")
                                    + f"     Poslední aktualizace: {last}")
        yara_state = (f"aktivní ({len(self.engine.yara.rule_files)} souborů pravidel)"
                      if self.engine.yara.available else f"nedostupná – {self.engine.yara.error}")
        self.engines_info.configure(text=(
            f"YARA: {yara_state}\n"
            f"Vlastní pravidla vkládejte do: {user_rules_dir()}\n"
            f"Microsoft Defender: {'dostupný' if defender.available() else 'nenalezen'}"
        ))
        self._update_tray_icon(color)

    # ---------------------------------------------------------------- sken
    def _set_scanning(self, scanning: bool) -> None:
        for b in self.scan_buttons:
            b.configure(state="disabled" if scanning else "normal")
        self.stop_btn.configure(state="normal" if scanning else "disabled")
        if scanning:
            self.scan_progress.start(12)
        else:
            self.scan_progress.stop()

    def quick_scan(self):
        self.start_scan(quick_scan_targets(), "Rychlý sken")

    def full_scan(self):
        self.start_scan(full_scan_targets(), "Úplný sken")

    def scan_folder(self):
        folder = filedialog.askdirectory(title="Vyberte složku ke skenování")
        if folder:
            self.start_scan([folder], "Sken složky")

    def scan_files(self):
        files = filedialog.askopenfilenames(title="Vyberte soubory ke skenování")
        if files:
            self.start_scan(list(files), "Sken souborů")

    def start_scan(self, targets: list[str], label: str) -> None:
        if self._scan_thread and self._scan_thread.is_alive():
            return
        self.show_window()
        self.notebook.select(0)
        self._scan_cancel.clear()
        self._set_scanning(True)
        self.scan_status.configure(text=f"{label} probíhá…")
        log.info("%s: %s", label, ", ".join(targets))

        def progress(n, path):
            self.post(self._scan_progress, n, path)

        def threat(result):
            self.post(self._add_scan_result, result)

        def run():
            try:
                summary = self.engine.scanner.scan_paths(targets, progress, threat, self._scan_cancel)
            except Exception as exc:
                log.exception("Sken selhal")
                summary = ScanSummary()
                summary.cancelled = True
                self.post(messagebox.showerror, APP_NAME, f"Sken selhal: {exc}")
            self.post(self._scan_done, label, summary)

        self._scan_thread = threading.Thread(target=run, daemon=True)
        self._scan_thread.start()

    def _scan_progress(self, n: int, path: str) -> None:
        self.scan_status.configure(text=f"Zkontrolováno souborů: {n}   •   Nalezeno hrozeb: {len(self._scan_results)}")
        self.scan_file_lbl.configure(text=path[-130:])

    def _add_scan_result(self, r: ScanResult) -> None:
        iid = self.scan_tree.insert("", "end", values=(r.path, VERDICT_LABELS[r.verdict], r.description),
                                    tags=(r.verdict,))
        self._scan_results[iid] = r

    def _scan_done(self, label: str, s: ScanSummary) -> None:
        self._set_scanning(False)
        self.scan_file_lbl.configure(text="")
        state = "přerušen" if s.cancelled else "dokončen"
        text = (f"{label} {state}. Zkontrolováno {s.files_scanned} souborů za {s.duration:.0f} s, "
                f"nalezeno hrozeb: {len(s.threats)}.")
        self.scan_status.configure(text=text)
        log.info(text)
        if s.threats:
            self.notify("Nalezeny hrozby", f"{label}: nalezeno {len(s.threats)} hrozeb.")
            if self.root.state() != "withdrawn":
                messagebox.showwarning(APP_NAME, text + "\n\nVyberte položky a přesuňte je do karantény.")
        elif not s.cancelled:
            self.notify(APP_NAME, f"{label} dokončen – nic nebylo nalezeno.")

    def _clear_scan(self) -> None:
        self.scan_tree.delete(*self.scan_tree.get_children())
        self._scan_results.clear()

    def quarantine_selected(self) -> None:
        sel = [i for i in self.scan_tree.selection() if i in self._scan_results]
        if not sel:
            messagebox.showinfo(APP_NAME, "Nejdřív vyberte soubory v seznamu.")
            return
        moved, failed = 0, []
        for iid in sel:
            r = self._scan_results.pop(iid)
            try:
                self.engine.quarantine.add(r.path, r.description, r.sha256)
                self.scan_tree.item(iid, values=(r.path, "V karanténě", r.description), tags=("done",))
                moved += 1
                log.info("Do karantény: %s", r.path)
            except OSError as exc:
                self._scan_results[iid] = r
                failed.append(f"{r.path}: {exc.strerror or exc}")
        self._refresh_quarantine()
        msg = f"Přesunuto do karantény: {moved}"
        if failed:
            msg += "\n\nNepodařilo se:\n" + "\n".join(failed[:10])
        messagebox.showinfo(APP_NAME, msg)

    def _open_selected(self, tree, mapping) -> None:
        for iid in tree.selection()[:1]:
            item = mapping.get(iid)
            path = item.path if isinstance(item, ScanResult) else tree.item(iid, "values")[0 if tree is self.scan_tree else 1]
            winutil.open_location(path)

    # ---------------------------------------------------------- reálný čas
    def _start_realtime(self) -> None:
        if not self.engine.realtime.available:
            log.error("Ochrana v reálném čase není dostupná (chybí watchdog).")
            return
        try:
            self.engine.realtime.start(self.settings.get("watch_folders"))
        except Exception as exc:
            log.error("Ochranu v reálném čase se nepodařilo spustit: %s", exc)

    def _toggle_realtime(self) -> None:
        enabled = self.rt_var.get()
        self.settings.set("realtime_enabled", enabled)
        if enabled:
            self._start_realtime()
        else:
            self.engine.realtime.stop()
        self._refresh_status()

    def _restart_realtime(self) -> None:
        folders = list(self.watch_list.get(0, "end"))
        self.settings.set("watch_folders", folders)
        if self.engine.realtime.running:
            self._start_realtime()
        self._refresh_status()

    def _add_watch(self) -> None:
        folder = filedialog.askdirectory(title="Vyberte složku ke sledování")
        if folder and folder not in self.watch_list.get(0, "end"):
            self.watch_list.insert("end", folder)
            self._restart_realtime()

    def _remove_watch(self) -> None:
        for idx in reversed(self.watch_list.curselection()):
            self.watch_list.delete(idx)
        self._restart_realtime()

    def _on_realtime_event(self, ev: RealtimeEvent) -> None:
        r = ev.result
        action = {"quarantined": "Karanténa", "detected": "Jen nahlášeno",
                  "quarantine_failed": "Karanténa selhala"}[ev.action]
        self.rt_tree.insert("", 0, values=(time.strftime("%H:%M:%S"), r.path, action, r.description),
                            tags=(r.verdict,))
        if ev.action == "quarantined":
            self.notify("Hrozba zablokována", f"{r.path}\nbyl přesunut do karantény.")
            self._refresh_quarantine()
        else:
            self.notify("Podezřelý soubor" if r.verdict == "suspicious" else "Nalezena hrozba",
                        f"{r.path}\n{r.description}")
            if self._tray is None:
                messagebox.showwarning(APP_NAME, f"{r.path}\n\n{r.description}")

    # ------------------------------------------------------------- karanténa
    def _refresh_quarantine(self) -> None:
        self.q_tree.delete(*self.q_tree.get_children())
        for item in self.engine.quarantine.list():
            self.q_tree.insert("", "end", iid=item["id"],
                               values=(item.get("date", ""), item.get("original_path", ""), item.get("detection", "")))

    def _restore_quarantine(self) -> None:
        sel = self.q_tree.selection()
        if not sel:
            return
        if not messagebox.askyesno(APP_NAME, "Opravdu obnovit vybrané soubory? Mohou být nebezpečné."):
            return
        for iid in sel:
            try:
                dest = self.engine.quarantine.restore(iid)
                log.info("Obnoveno z karantény: %s", dest)
            except Exception as exc:
                messagebox.showerror(APP_NAME, f"Obnovení selhalo: {exc}")
        self._refresh_quarantine()

    def _delete_quarantine(self) -> None:
        sel = self.q_tree.selection()
        if sel and messagebox.askyesno(APP_NAME, f"Natrvalo smazat {len(sel)} souborů?"):
            for iid in sel:
                self.engine.quarantine.delete(iid)
            log.info("Smazáno z karantény: %d položek", len(sel))
            self._refresh_quarantine()

    # ------------------------------------------------------------ aktualizace
    def _maybe_auto_update(self) -> None:
        last = self.engine.sigdb.get_meta("last_update")
        due = True
        if last:
            try:
                due = time.time() - time.mktime(time.strptime(last, "%Y-%m-%d %H:%M:%S")) > AUTO_UPDATE_HOURS * 3600
            except ValueError:
                pass
        if due and self.settings.get("auto_update"):
            self.update_signatures(False, silent=True)
        self.root.after(60 * 60 * 1000, self._maybe_auto_update)

    def update_signatures(self, full: bool, silent: bool = False) -> None:
        if self._updating:
            return
        self._updating = True
        self.upd_btn.configure(state="disabled")
        self.upd_full_btn.configure(state="disabled")
        from .updater import update_signatures

        def run():
            try:
                added = update_signatures(self.engine.sigdb, full=full,
                                          auth_key=self.settings.get("abusech_auth_key"),
                                          progress=lambda m: self.post(self.upd_status.configure, {"text": m}))
                self.post(self._update_done, f"Hotovo – přidáno {added} nových signatur.", None, silent)
            except Exception as exc:
                log.error("Aktualizace selhala: %s", exc)
                self.post(self._update_done, None, str(exc), silent)

        threading.Thread(target=run, daemon=True).start()

    def _update_done(self, ok: str | None, err: str | None, silent: bool) -> None:
        self._updating = False
        self.upd_btn.configure(state="normal")
        self.upd_full_btn.configure(state="normal")
        if ok:
            self.upd_status.configure(text=ok)
        else:
            hint = ""
            if err and ("401" in err or "403" in err):
                hint = "\nServer vyžaduje Auth-Key – získáte ho zdarma na auth.abuse.ch."
            self.upd_status.configure(text=f"Aktualizace selhala: {err}{hint}")
            if not silent:
                messagebox.showerror(APP_NAME, f"Aktualizace selhala:\n{err}{hint}")
        self._refresh_status()

    def _reload_rules(self) -> None:
        self.engine.reload_rules()
        self._refresh_status()
        log.info("YARA pravidla znovu načtena (%d souborů)", len(self.engine.yara.rule_files))

    # -------------------------------------------------------------- nastavení
    def _save_size(self) -> None:
        try:
            value = max(1, int(self.size_var.get()))
        except (tk.TclError, ValueError):
            return
        self.settings.set("max_file_size_mb", value)

    def _toggle_autostart(self) -> None:
        try:
            winutil.set_autostart(self.autostart_var.get())
        except OSError as exc:
            messagebox.showerror(APP_NAME, f"Nelze změnit automatické spuštění: {exc}")

    def _add_exclusion(self) -> None:
        folder = filedialog.askdirectory(title="Vyberte složku, která se nebude kontrolovat")
        if folder and folder not in self.excl_list.get(0, "end"):
            self.excl_list.insert("end", folder)
            self.settings.set("exclusions", list(self.excl_list.get(0, "end")))

    def _remove_exclusion(self) -> None:
        for idx in reversed(self.excl_list.curselection()):
            self.excl_list.delete(idx)
        self.settings.set("exclusions", list(self.excl_list.get(0, "end")))

    # ------------------------------------------------------- oznamovací oblast
    def _start_tray(self) -> None:
        try:
            import pystray
        except Exception:
            log.info("pystray není k dispozici – ikona v oznamovací oblasti se nezobrazí.")
            return
        menu = pystray.Menu(
            pystray.MenuItem("Otevřít Antivir", lambda *_: self.post(self.show_window), default=True),
            pystray.MenuItem("Rychlý sken", lambda *_: self.post(self.quick_scan)),
            pystray.MenuItem("Aktualizovat signatury", lambda *_: self.post(self.update_signatures, False)),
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

    def notify(self, title: str, message: str) -> None:
        if self._tray is not None:
            try:
                self._tray.notify(message, title)
            except Exception:
                pass

    def show_window(self) -> None:
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()

    def on_close(self) -> None:
        if self._tray is None:
            self.quit()
            return
        self.root.withdraw()
        if not self._tray_hint_shown:
            self._tray_hint_shown = True
            self.notify(APP_NAME, "Antivir běží dál v oznamovací oblasti a chrání počítač.")

    def quit(self) -> None:
        self._closing = True
        logging.getLogger().removeHandler(self._log_handler)
        self._scan_cancel.set()
        self.engine.realtime.stop()
        if self._tray is not None:
            try:
                self._tray.stop()
            except Exception:
                pass
        self.root.destroy()


def run_gui(minimized: bool = False) -> int:
    setup_logging()
    if not winutil.acquire_single_instance():
        root = tk.Tk()
        root.withdraw()
        messagebox.showinfo(APP_NAME, "Antivir už běží – najdete ho v oznamovací oblasti vedle hodin.")
        root.destroy()
        return 0
    if IS_WINDOWS:
        try:
            import ctypes

            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    root = tk.Tk()
    engine = Engine()
    App(root, engine, minimized=minimized)
    log.info("%s %s spuštěn", APP_NAME, __version__)
    root.mainloop()
    return 0
