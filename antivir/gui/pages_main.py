"""Stránky Přehled, Skenování a Karanténa."""

from __future__ import annotations

import logging
import os
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from .. import APP_NAME, autoruns, cleaner, history, processes, security_check, software_updater, winutil
from ..config import full_scan_targets, quick_scan_targets
from ..scanner import VERDICT_LABELS, ScanResult, ScanSummary
from .common import (BLUE, BORDER, CARD, FONT, GRAY, GREEN, ORANGE, RED, ActionDialog, Page, ScrollArea,
                     draw_activity_chart, draw_score_ring, make_tree, px)

log = logging.getLogger(__name__)


def add_exclusion(app, path: str) -> None:
    """Soubor do výjimek (sken ani ochrana v reálném čase ho už nebudou hlásit)."""
    items = list(app.settings.get("exclusions") or [])
    if path and path not in items:
        items.append(path)
        app.settings.set("exclusions", items)
        log.info("Přidáno do výjimek: %s", path)
    lb = getattr(app.pages.get("settings"), "excl_lb", None)
    if lb is not None and path not in lb.get(0, "end"):
        lb.insert("end", path)


def show_explanation(app, path: str, description: str, actions: list) -> None:
    """Okno „Proč to bylo označeno?“ s vysvětlením a doporučenou akcí.
    `actions` = [(popisek, funkce)] – první je doporučená u jistých a pravděpodobných nálezů."""
    from .. import explain

    ex = explain.explain(description)
    color = {explain.SURE: RED, explain.LIKELY: ORANGE}.get(ex.certainty, BLUE)
    recommended = 0 if actions else None
    ActionDialog(app.root, ex.title, f"{path}\n\n{ex.text}", actions + [("Zavřít", None)], color=color,
                 recommended=recommended, bell=False)

EVERY_DAY = ["každé pondělí", "každé úterý", "každou středu", "každý čtvrtek", "každý pátek",
             "každou sobotu", "každou neděli"]
SHIELDS = [
    ("realtime", "Souborový štít", "Kontroluje nové soubory"),
    ("ransomware", "Ochrana proti ransomwaru", "Hlídá dokumenty a fotky"),
    ("netshield", "Síťový štít", "Hlídá spojení se servery malwaru"),
    ("usb", "USB štít", "Zkontroluje připojené flash disky"),
    ("behavior", "Štít chování", "Zastaví podezřelé příkazy"),
    ("devices", "Kamera a mikrofon", "Upozorní na špehování"),
    ("sysguard", "Hlídač systému", "Spouštění, služby, hosts a DNS"),
    ("clipboard", "Ochrana schránky", "Podvržené účty a nebezpečné odkazy"),
]


def plural(n: int, one: str, few: str, many: str) -> str:
    """1 hrozba, 2 hrozby, 5 hrozeb."""
    return f"{n} {one if n == 1 else few if 2 <= n <= 4 else many}"


def score_tip(text: str) -> str:
    """„Skóre zabezpečení: 80/100 – nejvíc pomůže: X (+20), Y (+8)“ → „Nejvíc pomůže: X (+20), Y (+8)“."""
    _, sep, rest = text.partition(" – ")
    rest = rest.strip() if sep else text
    return rest[:1].upper() + rest[1:]


class OverviewPage(Page):
    def __init__(self, parent, app):
        super().__init__(parent, app)
        self._smart_running = False
        self._smart_cancel = threading.Event()
        # Obsah se posouvá, když se do okna nevejde (malá obrazovka, velké zvětšení).
        self.scroll = ScrollArea(self)
        self.scroll.pack(fill="both", expand=True)
        body = self.scroll.body

        # Stavová karta
        card = tk.Frame(body, bg=CARD, highlightthickness=1, highlightbackground=BORDER)
        card.pack(fill="x")
        self.status_canvas = tk.Canvas(card, width=px(86), height=px(86), bg=CARD, highlightthickness=0)
        self.status_canvas.pack(side="left", padx=20, pady=12)
        # Tlačítka se balí dřív než text, aby je dlouhý text nikdy neořízl.
        btns = tk.Frame(card, bg=CARD)
        btns.pack(side="right", padx=20)
        self.smart_btn = ttk.Button(btns, text="Inteligentní kontrola", style="Accent.TButton",
                                    command=self.smart_scan)
        self.smart_btn.pack(fill="x")
        ttk.Button(btns, text="Rychlý sken", command=lambda: app.pages["scan"].quick_scan()).pack(fill="x", pady=6)
        txt = tk.Frame(card, bg=CARD)
        txt.pack(side="left", fill="both", expand=True, pady=12)
        self.status_title = tk.Label(txt, text="", bg=CARD, font=(FONT, 20, "bold"), anchor="w")
        self.status_title.pack(fill="x")
        self.status_sub = tk.Label(txt, text="", bg=CARD, fg=GRAY, font=(FONT, 10), anchor="w", justify="left")
        self.status_sub.pack(fill="x")
        self.stats = tk.Label(txt, text="", bg=CARD, fg=GRAY, font=(FONT, 9), anchor="w", justify="left")
        self.stats.pack(fill="x", pady=(8, 0))
        txt.bind("<Configure>", lambda e: self.status_sub.configure(wraplength=max(e.width - 4, 100)))

        # Aktivita: skóre zabezpečení a zachycené hrozby za 30 dní
        row = ttk.Frame(body)
        row.pack(fill="x", pady=(10, 0))
        sc = tk.Frame(row, bg=CARD, highlightthickness=1, highlightbackground=BORDER, cursor="hand2")
        sc.pack(side="left", fill="y")
        self.score_ring = tk.Canvas(sc, width=px(68), height=px(68), bg=CARD, highlightthickness=0)
        self.score_ring.pack(side="left", padx=(14, 10), pady=10)
        sc_txt = tk.Frame(sc, bg=CARD)
        sc_txt.pack(side="left", fill="y", padx=(0, 16), pady=10)
        tk.Label(sc_txt, text="Skóre zabezpečení", bg=CARD, font=(FONT, 11, "bold"), anchor="w").pack(fill="x")
        self.score_lbl = tk.Label(sc_txt, text="", bg=CARD, fg=GRAY, font=(FONT, 9), anchor="w", justify="left",
                                  wraplength=190)  # px() doplní apply_scaling
        self.score_lbl.pack(fill="x", pady=(2, 0))
        tk.Label(sc_txt, text="Zobrazit kontrolu  ›", bg=CARD, fg=BLUE, font=(FONT, 9, "bold"),
                 anchor="w").pack(fill="x", side="bottom")
        for w in (sc, self.score_ring, sc_txt, *sc_txt.winfo_children()):
            w.bind("<Button-1>", lambda e: app.show_page("security"))

        ch = tk.Frame(row, bg=CARD, highlightthickness=1, highlightbackground=BORDER, cursor="hand2")
        ch.pack(side="left", fill="both", expand=True, padx=(10, 0))
        head = tk.Frame(ch, bg=CARD)
        head.pack(fill="x", padx=16, pady=(10, 0))
        tk.Label(head, text="Zachycené hrozby – 30 dní", bg=CARD, font=(FONT, 11, "bold")).pack(side="left")
        self.chart_sum = tk.Label(head, text="", bg=CARD, fg=GRAY, font=(FONT, 9))
        self.chart_sum.pack(side="right")
        self.chart = tk.Canvas(ch, height=px(52), bg=CARD, highlightthickness=0)
        self.chart.pack(fill="both", expand=True, padx=16, pady=(4, 10))
        self.chart.bind("<Configure>", lambda e: self._draw_chart())
        self._chart_days: list = []
        for w in (ch, head, self.chart, *head.winfo_children()):
            w.bind("<Button-1>", lambda e: self._open_events())

        # Inteligentní kontrola
        self.smart_frame = ttk.Frame(body)
        self.smart_frame.pack(fill="x", pady=(10, 0))
        self.smart_label = ttk.Label(self.smart_frame, text="Inteligentní kontrola prověří soubory, běžící "
                                     "procesy, programy po spuštění, nastavení zabezpečení Windows, zastaralé "
                                     "aplikace a nepotřebné soubory.", style="Sub.TLabel", wraplength=820)
        self.smart_label.pack(anchor="w")
        self.smart_progress = ttk.Progressbar(self.smart_frame, mode="determinate", maximum=6)
        self.smart_tree = make_tree(self.smart_frame, [("area", "Oblast", 260), ("result", "Výsledek", 560)],
                                    height=5, selectmode="browse")
        self.smart_tree.master.pack_forget()
        self.smart_tree.bind("<Double-1>", self._open_smart_row)
        self._smart_targets: dict[str, str] = {}

        # Štíty
        ttk.Label(body, text="Ochrana", font=(FONT, 13, "bold")).pack(anchor="w", pady=(10, 6))
        grid = ttk.Frame(body)
        grid.pack(fill="x")
        self.shield_vars: dict[str, tk.BooleanVar] = {}
        self.shield_state: dict[str, tk.Label] = {}
        for i, (key, title, desc) in enumerate(SHIELDS):
            c = tk.Frame(grid, bg=CARD, highlightthickness=1, highlightbackground=BORDER)
            c.grid(row=i // 3, column=i % 3, sticky="nsew", padx=(0, 10), pady=(0, 10))
            grid.columnconfigure(i % 3, weight=1, uniform="shield")
            tk.Label(c, text=title, bg=CARD, font=(FONT, 11, "bold"), anchor="w").pack(fill="x", padx=14, pady=(10, 0))
            tk.Label(c, text=desc, bg=CARD, fg=GRAY, font=(FONT, 9), anchor="w").pack(fill="x", padx=14)
            row = tk.Frame(c, bg=CARD)
            row.pack(fill="x", padx=14, pady=(6, 10))
            state = tk.Label(row, text="", bg=CARD, font=(FONT, 9, "bold"))
            state.pack(side="left")
            var = tk.BooleanVar(value=app.shield_running(key))
            ttk.Checkbutton(row, variable=var, style="Card.TCheckbutton",
                            command=lambda k=key, v=var: app.set_shield(k, v.get())).pack(side="right")
            self.shield_vars[key] = var
            self.shield_state[key] = state
        self.schedule_lbl = ttk.Label(body, text="", style="Sub.TLabel")
        self.schedule_lbl.pack(anchor="w", pady=(4, 0))

    def on_show(self):
        self.refresh()

    def refresh(self) -> None:
        color, title, sub = self.app.status()
        c = self.status_canvas
        c.delete("all")
        c.create_oval(px(6), px(6), px(80), px(80), fill=color, outline="")
        if color == GREEN:
            c.create_line(px(26), px(44), px(38), px(56), px(60), px(31), fill="white", width=px(8),
                          capstyle="round", joinstyle="round")
        else:
            c.create_line(px(43), px(22), px(43), px(48), fill="white", width=px(9), capstyle="round")
            c.create_oval(px(38), px(57), px(48), px(67), fill="white", outline="")
        self.status_title.configure(text=title, fg=color)
        self.status_sub.configure(text=sub)
        e, s = self.app.engine, self.app.settings
        count = e.sigdb.count()
        self.stats.configure(text=(
            f"Signatur virů: {count:,}".replace(",", " ")
            + f"   •   Poslední aktualizace: {e.sigdb.get_meta('last_update') or 'nikdy'}\n"
            + f"Poslední sken: {s.get('last_scan') or 'zatím neproběhl'}"
            + f"   •   Zablokovaných hrozeb celkem: {s.get('stats_blocked') or 0}"
        ))
        sc = s.get("security_score")
        if isinstance(sc, list) and len(sc) >= 2:
            value = int(sc[0])
            color = GREEN if value >= 85 else (ORANGE if value >= 60 else RED)
            draw_score_ring(self.score_ring, value, px(68), color)
            self.score_lbl.configure(text=score_tip(str(sc[1])), fg=GRAY)
        else:
            draw_score_ring(self.score_ring, None, px(68), GRAY)
            self.score_lbl.configure(text="Zatím nezjištěno – spusťte Inteligentní kontrolu.", fg=GRAY)
        self._update_chart_data()
        threats = sum(t for _, t, _ in self._chart_days)
        warns = sum(w for _, _, w in self._chart_days)
        parts = ([plural(threats, "hrozba", "hrozby", "hrozeb")] if threats else []) + \
                ([plural(warns, "upozornění", "upozornění", "upozornění")] if warns else [])
        self.chart_sum.configure(text="  •  ".join(parts) or "žádné – vše v pořádku",
                                 fg=RED if threats else (ORANGE if warns else GREEN))
        self._draw_chart()
        for key, _, _ in SHIELDS:
            running = self.app.shield_running(key)
            self.shield_vars[key].set(running)
            self.shield_state[key].configure(text="● Zapnuto" if running else "● Vypnuto",
                                             fg=GREEN if running else RED)
        mode = s.get("scheduled_scan")
        if mode == "daily":
            sched = f"denně v {s.get('scheduled_time')}"
        elif mode == "weekly":
            sched = f"{EVERY_DAY[int(s.get('scheduled_day')) % 7]} v {s.get('scheduled_time')}"
        else:
            sched = "vypnuto"
        postponed = getattr(self.app, "scan_postponed", None)
        if postponed and mode in ("daily", "weekly"):
            sched += f" – odloženo, {postponed} (šetrný režim)"
        self.schedule_lbl.configure(text=f"Plánované skenování: {sched} (změníte v Nastavení)")

    def _update_chart_data(self) -> None:
        """Počty po dnech – historie se čte znovu jen po změně souboru nebo dalším dni."""
        hist = self.app.history
        try:
            st = hist.path.stat()
            key = (st.st_mtime_ns, st.st_size, time.strftime("%Y%m%d"))
        except OSError:
            key = (0, 0, time.strftime("%Y%m%d"))
        if key != getattr(self, "_chart_key", None):
            self._chart_key = key
            self._chart_days = history.daily_counts(hist.recent(history.KEEP_LINES, since=time.time() - 31 * 86400))

    def _draw_chart(self) -> None:
        c = self.chart
        draw_activity_chart(c, self._chart_days, c.winfo_width(), c.winfo_height())

    def _open_events(self) -> None:
        page = self.app.pages["protection"]
        self.app.show_page("protection")
        page.show_events(days=30)

    # ------------------------------------------------------ inteligentní kontrola
    def smart_scan(self) -> None:
        if self._smart_running:
            return
        app = self.app
        if app.pages["scan"].is_scanning:
            messagebox.showinfo(APP_NAME, "Právě probíhá jiný sken. Počkejte na jeho dokončení.")
            return
        self._smart_running = True
        self._smart_cancel.clear()
        self.smart_btn.configure(state="disabled")
        self.smart_progress.configure(value=0)
        self.smart_tree.master.pack(fill="x")
        self.smart_progress.pack(fill="x", pady=6, before=self.smart_tree.master)
        self.smart_tree.delete(*self.smart_tree.get_children())
        self._smart_targets.clear()
        scan_page = app.pages["scan"]
        scan_page.clear()
        engine = app.engine

        def step(n, text):
            app.post(self.smart_progress.configure, {"value": n})
            app.post(self.smart_label.configure, {"text": text})

        def row(area, result, tag, target):
            def add():
                iid = self.smart_tree.insert("", "end", values=(area, result), tags=(tag,))
                self._smart_targets[iid] = target
            app.post(add)

        def work():
            step(0, "Kontroluji soubory v rizikových složkách…")
            summary = engine.scanner.scan_paths(
                quick_scan_targets(),
                lambda n, p: app.post(self.smart_label.configure,
                                      {"text": f"Kontroluji soubory… {n}  {p[-70:]}"}),
                lambda r: app.post(scan_page.add_result, r), self._smart_cancel)
            n = len(summary.threats)
            row("Soubory", f"{summary.files_scanned} zkontrolováno, hrozeb: {n}", "malware" if n else "ok", "scan")
            app.post(app.settings.set, "last_scan", time.strftime("%Y-%m-%d %H:%M"))

            step(1, "Kontroluji běžící procesy…")
            procs = processes.scan_processes(
                engine.scanner, lambda i, n, what: app.post(self.smart_label.configure, {
                    "text": f"Kontroluji běžící procesy… {i}/{n}  {what[-60:]}"}),
                cancel=self._smart_cancel, yara_engine=engine.yara if app.settings.get("scan_memory") else None)
            app.post(app.pages["system"].set_processes, procs)
            bad = [p for p in procs if p.is_threat]
            row("Běžící procesy", f"{len(procs)} procesů, podezřelých: {len(bad)}",
                "malware" if bad else "ok", "system")

            step(2, "Kontroluji programy spouštěné po startu…")
            entries = autoruns.list_all()
            autoruns.inspect(entries, engine.scanner)
            app.post(app.pages["system"].set_autoruns, entries)
            threats = [e for e in entries if e.is_threat]
            notes = [e for e in entries if e.notes and e.enabled]
            tag = "malware" if threats else ("warn" if notes else "ok")
            row("Programy po spuštění", f"{len(entries)} položek, hrozeb: {len(threats)}, "
                f"k prověření: {len(notes)}", tag, "system")

            step(3, "Hledám zastaralé aplikace…")
            try:
                updates = software_updater.list_updates()
                app.post(app.pages["tools"].set_updates, updates)
            except Exception:
                updates = None

            step(4, "Kontroluji nastavení zabezpečení Windows…")
            checks = security_check.run_all(updates)
            app.post(app.pages["security"].set_checks, checks)
            problems = [c for c in checks if c.status in ("bad", "warn")]
            row("Zabezpečení systému", f"problémů: {len(problems)}" +
                (" – " + ", ".join(c.title for c in problems[:4]) if problems else ""),
                "bad" if any(c.status == "bad" for c in problems) else ("warn" if problems else "ok"), "security")
            if updates is not None:
                row("Zastaralé aplikace", f"{len(updates)} aplikací lze aktualizovat",
                    "warn" if updates else "ok", "tools")
            step(5, "Hledám nepotřebné soubory…")
            try:
                cats = [c for c in cleaner.categories() if c.default and not c.admin and not c.special]
                junk = sum(r.size for r in cleaner.analyze(cats, cancel=self._smart_cancel))
                row("Nepotřebné soubory", f"lze uvolnit {cleaner.human_size(junk)}",
                    "warn" if junk > 500 * 1024 * 1024 else "ok", "cleaner")
            except Exception as exc:
                log.debug("Analýza nepotřebných souborů selhala: %s", exc)
            step(6, "Inteligentní kontrola dokončena. Dvojklikem na řádek zobrazíte podrobnosti.")
            return n + len(bad) + len(threats), len(problems)

        def done(result):
            self._smart_running = False
            self.smart_btn.configure(state="normal")
            threats, problems = result
            self.app.notify("Inteligentní kontrola dokončena",
                            f"Hrozeb: {threats}, problémů se zabezpečením: {problems}")
            self.refresh()

        def error(exc):
            self._smart_running = False
            self.smart_btn.configure(state="normal")
            self.smart_label.configure(text=f"Kontrola selhala: {exc}")

        app.run_bg(work, done, error)

    def _open_smart_row(self, _event=None):
        for iid in self.smart_tree.selection():
            target = self._smart_targets.get(iid)
            if target:
                self.app.show_page(target)


class ScanPage(Page):
    title = "Skenování"
    subtitle = "Rychlý sken prověří místa, kam se malware ukládá nejčastěji. Úplný sken projde všechny disky."

    def __init__(self, parent, app):
        super().__init__(parent, app)
        self._thread: threading.Thread | None = None
        self._cancel = threading.Event()
        self._results: dict[str, ScanResult] = {}
        self._pending: list[tuple[list[str], str, bool]] = []
        bar = ttk.Frame(self)
        bar.pack(fill="x")
        self.buttons = [
            ttk.Button(bar, text="Rychlý sken", style="Big.TButton", command=self.quick_scan),
            ttk.Button(bar, text="Úplný sken", style="Big.TButton", command=self.full_scan),
            ttk.Button(bar, text="Skenovat složku…", style="Big.TButton", command=self.scan_folder),
            ttk.Button(bar, text="Skenovat soubory…", style="Big.TButton", command=self.scan_files),
        ]
        for b in self.buttons:
            b.pack(side="left", padx=(0, 6))
        self.stop_btn = ttk.Button(bar, text="Zastavit", style="Big.TButton", command=self.cancel, state="disabled")
        self.stop_btn.pack(side="right")
        self.progress = ttk.Progressbar(self, mode="indeterminate")
        self.progress.pack(fill="x", pady=(12, 2))
        self.status = ttk.Label(self, text="Připraveno.")
        self.status.pack(fill="x")
        self.file_lbl = ttk.Label(self, text="", style="Sub.TLabel")
        self.file_lbl.pack(fill="x")
        self.tree = make_tree(self, [("path", "Soubor", 480), ("verdict", "Výsledek", 100), ("detail", "Detekce", 340)])
        actions = ttk.Frame(self)
        actions.pack(fill="x")
        ttk.Button(actions, text="Přesunout vybrané do karantény", command=self.quarantine_selected).pack(side="left")
        ttk.Button(actions, text="Proč?", command=self.explain_selected).pack(side="left", padx=(6, 0))
        ttk.Button(actions, text="Otevřít umístění", command=self._open).pack(side="left", padx=6)
        ttk.Button(actions, text="Ověřit na VirusTotal", command=self._vt).pack(side="left")
        ttk.Button(actions, text="Spustit izolovaně", command=self._sandbox).pack(side="left", padx=6)
        ttk.Button(actions, text="Vyčistit seznam", command=self.clear).pack(side="right")
        self.tree.bind("<Double-1>", lambda e: self.explain_selected())

    def explain_selected(self) -> None:
        """Vysvětlení vybraného nálezu a nabídka akcí (karanténa, VirusTotal, výjimka)."""
        from .. import explain

        sel = [i for i in self.tree.selection() if i in self._results]
        if not sel:
            messagebox.showinfo(APP_NAME, "Vyberte nález v seznamu.")
            return
        iid = sel[0]
        r = self._results[iid]

        def to_quarantine():
            self.tree.selection_set(iid)
            self.quarantine_selected()

        def vt():
            self.tree.selection_set(iid)
            self._vt()

        def exclude():
            add_exclusion(self.app, r.path)
            self._results.pop(iid, None)
            self.tree.item(iid, values=(r.path, "Výjimka", r.description), tags=("done",))

        quarantine = ("Přesunout do karantény", to_quarantine)
        check = ("Ověřit na VirusTotal", vt)
        trust = ("Důvěřuji – přidat do výjimek", exclude)
        certainty = explain.explain(r.description).certainty
        actions = [check, quarantine, trust] if certainty == explain.MAYBE else [quarantine, check, trust]
        show_explanation(self.app, r.path, r.description, actions)

    def _vt(self) -> None:
        sel = [i for i in self.tree.selection() if i in self._results]
        if not sel:
            messagebox.showinfo(APP_NAME, "Vyberte soubor v seznamu.")
            return
        if not self.app.vt.configured:
            messagebox.showinfo(APP_NAME, "Zadejte nejdřív bezplatný API klíč VirusTotal v Nastavení.")
            return
        for iid in sel[:4]:
            r = self._results[iid]

            def done(res, iid=iid, r=r):
                if isinstance(res, Exception):
                    self.status.configure(text=str(res))
                    return
                if self.tree.exists(iid):
                    vals = list(self.tree.item(iid, "values"))
                    vals[2] = f"{r.description}; {res.summary}"
                    self.tree.item(iid, values=vals)
                self.status.configure(text=f"{os.path.basename(r.path)}: {res.summary}")

            self.app.vt_check_file(r.path, r.sha256, done)
        self.status.configure(text="Ověřuji na VirusTotal (posílá se jen otisk souboru)…")

    @property
    def is_scanning(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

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

    def cancel(self):
        self._cancel.set()
        self._pending.clear()

    def _set_scanning(self, scanning: bool) -> None:
        for b in self.buttons:
            b.configure(state="disabled" if scanning else "normal")
        self.stop_btn.configure(state="normal" if scanning else "disabled")
        if scanning:
            self.progress.start(12)
        else:
            self.progress.stop()

    def start_scan(self, targets: list[str], label: str, show: bool = True, use_cache: bool = True) -> None:
        if self.is_scanning:
            self._pending.append((targets, label, use_cache))
            self.status.configure(text=f"{label} čeká ve frontě na dokončení probíhajícího skenu…")
            return
        if show:
            self.app.show_window()
            self.app.show_page("scan")
        self._cancel.clear()
        self._set_scanning(True)
        self.status.configure(text=f"{label} probíhá…")
        log.info("%s: %s", label, ", ".join(targets))
        app = self.app

        def run():
            try:
                summary = app.engine.scanner.scan_paths(
                    targets, lambda n, p: app.post(self._progress, n, p),
                    lambda r: app.post(self.add_result, r), self._cancel, use_cache=use_cache)
            except Exception as exc:
                log.exception("Sken selhal")
                summary = ScanSummary(cancelled=True)
                app.post(messagebox.showerror, APP_NAME, f"Sken selhal: {exc}")
            app.post(self._done, label, summary, show)

        self._thread = threading.Thread(target=run, daemon=True)
        self._thread.start()

    def _progress(self, n: int, path: str) -> None:
        self.status.configure(text=f"Zkontrolováno souborů: {n}   •   Nalezeno hrozeb: {len(self._results)}")
        self.file_lbl.configure(text=path[-140:])

    def add_result(self, r: ScanResult) -> None:
        iid = self.tree.insert("", "end", values=(r.path, VERDICT_LABELS[r.verdict], r.description), tags=(r.verdict,))
        self._results[iid] = r

    def _done(self, label: str, s: ScanSummary, show: bool) -> None:
        self._set_scanning(False)
        self.file_lbl.configure(text="")
        state = "přerušen" if s.cancelled else "dokončen"
        text = (f"{label} {state}. Zkontrolováno {s.files_scanned} souborů za {s.duration:.0f} s, "
                f"nalezeno hrozeb: {len(s.threats)}.")
        if s.cached:
            text += f" ({s.cached} nezměněných souborů ověřeno rychle podle otisku.)"
        self.status.configure(text=text)
        log.info(text)
        self.app.settings.set("last_scan", time.strftime("%Y-%m-%d %H:%M"))
        if s.threats:
            for r in s.threats:
                self.app.add_event("Sken", r.path, "Nalezeno", r.description, r.verdict)
            self.app.notify("Nalezeny hrozby", f"{label}: nalezeno {len(s.threats)} hrozeb.", important=True)
            if show and self.app.window_visible():
                messagebox.showwarning(APP_NAME, text + "\n\nVyberte položky a přesuňte je do karantény.")
            elif not show:
                self.app.show_window()
                self.app.show_page("scan")
        elif not s.cancelled:
            self.app.notify(APP_NAME, f"{label} dokončen – nic nebylo nalezeno.")
        self.app.pages["overview"].refresh()
        if self._pending:
            targets, lbl, cache = self._pending.pop(0)
            self.start_scan(targets, lbl, show=False, use_cache=cache)

    def clear(self) -> None:
        self.tree.delete(*self.tree.get_children())
        self._results.clear()

    def quarantine_selected(self) -> None:
        sel = [i for i in self.tree.selection() if i in self._results]
        if not sel:
            messagebox.showinfo(APP_NAME, "Nejdřív vyberte soubory v seznamu.")
            return
        moved, failed = 0, []
        for iid in sel:
            r = self._results.pop(iid)
            try:
                self.app.engine.quarantine.add(r.path, r.description, r.sha256)
                self.tree.item(iid, values=(r.path, "V karanténě", r.description), tags=("done",))
                moved += 1
                log.info("Do karantény: %s", r.path)
            except OSError as exc:
                self._results[iid] = r
                failed.append(f"{r.path}: {exc.strerror or exc}")
        self.app.pages["quarantine"].refresh()
        msg = f"Přesunuto do karantény: {moved}"
        if failed:
            msg += "\n\nNepodařilo se:\n" + "\n".join(failed[:10])
        messagebox.showinfo(APP_NAME, msg)

    def _open(self) -> None:
        for iid in self.tree.selection()[:1]:
            winutil.open_location(self.tree.item(iid, "values")[0])

    def _sandbox(self) -> None:
        sel = self.tree.selection()
        path = self.tree.item(sel[0], "values")[0] if sel else ""
        if not path or not os.path.isfile(path):
            messagebox.showinfo(APP_NAME, "Vyberte v seznamu soubor, který ještě existuje (není v karanténě).")
            return
        self.app.run_in_sandbox(path)


class QuarantinePage(Page):
    title = "Karanténa"
    subtitle = ("Soubory v karanténě jsou zakódované a nemohou se spustit. Obnovte je jen tehdy, "
                "pokud jste si jisti, že jsou bezpečné.")

    def __init__(self, parent, app):
        super().__init__(parent, app)
        self.tree = make_tree(self, [("date", "Datum", 140), ("path", "Původní umístění", 460),
                                     ("detail", "Detekce", 320)])
        actions = ttk.Frame(self)
        actions.pack(fill="x")
        ttk.Button(actions, text="Proč?", command=self.explain_selected).pack(side="left")
        ttk.Button(actions, text="Obnovit", command=self._restore).pack(side="left", padx=6)
        ttk.Button(actions, text="Obnovit a už nehlásit", command=lambda: self._restore(exclude=True)).pack(
            side="left")
        ttk.Button(actions, text="Smazat natrvalo", command=self._delete).pack(side="left", padx=6)
        ttk.Button(actions, text="Obnovit seznam", command=self.refresh).pack(side="right")
        self.tree.bind("<Double-1>", lambda e: self.explain_selected())
        self.refresh()

    def explain_selected(self) -> None:
        from .. import explain

        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo(APP_NAME, "Vyberte položku v seznamu.")
            return
        iid = sel[0]
        _date, path, detection = self.tree.item(iid, "values")[:3]

        def delete():
            self.tree.selection_set(iid)
            self._delete()

        def restore_exclude():
            self.tree.selection_set(iid)
            self._restore(exclude=True)

        ex = explain.explain(detection, in_quarantine=True)
        if ex.certainty == explain.SURE:
            actions = [("Smazat natrvalo", delete), ("Obnovit a už nehlásit", restore_exclude)]
        else:
            actions = [("Obnovit a už nehlásit", restore_exclude), ("Smazat natrvalo", delete)]
        color = {explain.SURE: RED, explain.LIKELY: ORANGE}.get(ex.certainty, BLUE)
        ActionDialog(self.app.root, ex.title, f"{path}\n\n{ex.text}", actions + [("Ponechat v karanténě", None)],
                     color=color, recommended=0 if ex.certainty == explain.SURE else None, bell=False)

    def on_show(self):
        self.refresh()

    def refresh(self) -> None:
        self.tree.delete(*self.tree.get_children())
        for item in self.app.engine.quarantine.list():
            self.tree.insert("", "end", iid=item["id"],
                             values=(item.get("date", ""), item.get("original_path", ""), item.get("detection", "")))

    def _restore(self, exclude: bool = False) -> None:
        sel = self.tree.selection()
        question = ("Obnovit vybrané soubory a přidat je do výjimek? Antivir je pak už nebude kontrolovat ani "
                    "hlásit – udělejte to jen u souborů, kterým opravdu důvěřujete." if exclude else
                    "Opravdu obnovit vybrané soubory? Mohou být nebezpečné.")
        if not sel or not messagebox.askyesno(APP_NAME, question):
            return
        for iid in sel:
            try:
                # Výjimku přidat ještě před obnovením – jinak by soubor hned zachytila ochrana v reálném čase.
                if exclude:
                    add_exclusion(self.app, self.tree.item(iid, "values")[1])
                dest = self.app.engine.quarantine.restore(iid)
                if exclude and dest != self.tree.item(iid, "values")[1]:
                    add_exclusion(self.app, dest)  # původní místo bylo obsazené – obnoveno pod jiným názvem
                log.info("Obnoveno z karantény: %s", dest)
            except Exception as exc:
                messagebox.showerror(APP_NAME, f"Obnovení selhalo: {exc}")
        self.refresh()

    def _delete(self) -> None:
        sel = self.tree.selection()
        if sel and messagebox.askyesno(APP_NAME, f"Natrvalo smazat {len(sel)} souborů?"):
            for iid in sel:
                self.app.engine.quarantine.delete(iid)
            log.info("Smazáno z karantény: %d položek", len(sel))
            self.refresh()

