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
from .common import (ACCENT, BG, BLUE, BORDER, CARD, FG, FONT, GRAY, GREEN, ORANGE, RED, ActionDialog, Page,
                     ScrollArea, draw_activity_chart, draw_score_ring, make_tree, px)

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

        # Souhrn „Zatímco jste byli pryč“ (zobrazí se jen po návratu, když se něco stalo)
        self.away = tk.Frame(body, bg=CARD, highlightthickness=1, highlightbackground=BORDER)
        self.away_bar = tk.Frame(self.away, bg=ORANGE, width=px(5))
        self.away_bar.pack(side="left", fill="y")
        away_btns = tk.Frame(self.away, bg=CARD)
        away_btns.pack(side="right", padx=14)
        ttk.Button(away_btns, text="Zobrazit události", command=self._away_open).pack(side="left")
        ttk.Button(away_btns, text="Zavřít", command=self.hide_away).pack(side="left", padx=(6, 0))
        away_txt = tk.Frame(self.away, bg=CARD)
        away_txt.pack(side="left", fill="both", expand=True, padx=14, pady=8)
        self.away_title = tk.Label(away_txt, text="", bg=CARD, fg=FG, font=(FONT, 11, "bold"), anchor="w")
        self.away_title.pack(fill="x")
        self.away_list = tk.Label(away_txt, text="", bg=CARD, fg=GRAY, font=(FONT, 9), anchor="w", justify="left")
        self.away_list.pack(fill="x")
        away_txt.bind("<Configure>", lambda e: self.away_list.configure(wraplength=max(e.width - 4, 100)))
        self._away_days: int | None = 7

        # Stavová karta
        card = tk.Frame(body, bg=CARD, highlightthickness=1, highlightbackground=BORDER)
        card.pack(fill="x")
        self.status_card = card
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

    # ------------------------------------------------ zatímco jste byli pryč
    def show_away(self, summary: dict, since: float) -> None:
        threats, warnings = summary["threats"], summary["warnings"]
        parts = []
        if threats:
            parts.append(plural(threats, "hrozbu", "hrozby", "hrozeb"))
        if warnings:
            parts.append(plural(warnings, "upozornění", "upozornění", "upozornění"))
        self.away_title.configure(text="Zatímco jste byli pryč, Antivir zachytil " + " a ".join(parts) + ".")
        lines = []
        for ev in summary["latest"]:
            when = time.strftime("%d.%m. %H:%M", time.localtime(ev.time))
            what = ev.obj or ev.text
            lines.append(f"{when}  {ev.source}: {what[:110]}")
        more = threats + warnings - len(lines)
        if more > 0:
            lines.append(f"… a {plural(more, 'další', 'další', 'dalších')}")
        self.away_list.configure(text="\n".join(lines))
        self.away_bar.configure(bg=RED if threats else ORANGE)
        days = (time.time() - since) / 86400
        self._away_days = 7 if days <= 6.5 else 30 if days <= 29.5 else None
        if not self.away.winfo_manager():
            self.away.pack(fill="x", pady=(0, 10), before=self.status_card)

    def hide_away(self) -> None:
        self.away.pack_forget()

    def _away_open(self) -> None:
        self.hide_away()
        self.app.show_page("protection")
        self.app.pages["protection"].show_events(days=self._away_days)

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


COUNT_LIMIT = 90  # nejdéle tolik sekund se před skenem počítají soubory (pak sken běží bez procent)


def format_duration(seconds: float) -> str:
    seconds = int(round(seconds))
    if seconds < 60:
        return f"{seconds} s"
    minutes, sec = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes} min {sec} s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours} h {minutes} min"


class ScanTile(tk.Frame):
    """Klikací dlaždice typu skenu (ikona, název, krátký popis)."""

    def __init__(self, parent, icon: str, title: str, desc: str, command):
        super().__init__(parent, bg=CARD, highlightthickness=1, highlightbackground=BORDER, cursor="hand2")
        self.command = command
        self.state = "normal"
        self._img = self._img_off = None
        try:
            from PIL import ImageTk

            from .common import icon_image

            on, off = icon_image(icon, px(24), ACCENT), icon_image(icon, px(24), GRAY)
            if on is not None and off is not None:
                self._img, self._img_off = ImageTk.PhotoImage(on, master=self), ImageTk.PhotoImage(off, master=self)
        except Exception:
            pass
        self.icon = tk.Label(self, image=self._img or "", bg=CARD)
        if self._img:
            self.icon.pack(anchor="w", padx=14, pady=(12, 0))
        self.title = tk.Label(self, text=title, bg=CARD, fg=FG, font=(FONT, 11, "bold"), anchor="w")
        self.title.pack(fill="x", padx=14, pady=(6 if self._img else 12, 0))
        self.desc = tk.Label(self, text=desc, bg=CARD, fg=GRAY, font=(FONT, 9), anchor="nw", justify="left",
                             wraplength=165)  # px() doplní apply_scaling
        self.desc.pack(fill="both", expand=True, padx=14, pady=(2, 12))
        for w in (self, self.icon, self.title, self.desc):
            w.bind("<Button-1>", self._click)
            w.bind("<Enter>", lambda e: self._hover(True))
            w.bind("<Leave>", lambda e: self._hover(False))

    def _click(self, _e=None) -> None:
        if self.state == "normal":
            self.command()

    def _hover(self, inside: bool) -> None:
        on = inside and self.state == "normal"
        self.configure(highlightbackground=ACCENT if on else BORDER)

    def set_state(self, state: str) -> None:
        self.state = state
        enabled = state == "normal"
        self.configure(cursor="hand2" if enabled else "arrow", highlightbackground=BORDER)
        self.title.configure(fg=FG if enabled else GRAY)
        if self._img:
            self.icon.configure(image=self._img if enabled else self._img_off)


class ScanPage(Page):
    title = "Skenování"
    subtitle = "Rychlý sken prověří místa, kam se malware ukládá nejčastěji. Úplný sken projde všechny disky."

    def __init__(self, parent, app):
        super().__init__(parent, app)
        self._thread: threading.Thread | None = None
        self._cancel = threading.Event()
        self._results: dict[str, ScanResult] = {}
        self._pending: list[tuple[list[str], str, bool]] = []
        self._token = 0          # číslo běžícího skenu (počítání souborů staršího skenu se zahodí)
        self._total: int | None = None
        self._started = 0.0
        self._done_files = 0
        self._label = ""
        self._spin = 0
        self._last_text = 0.0
        self._seen = [0]
        self._found = 0          # nálezy právě běžícího (nebo posledního) skenu

        tiles = tk.Frame(self, bg=BG)
        tiles.pack(fill="x")
        defs = [("\ue945", "Rychlý sken", "Místa, kam se malware ukládá nejčastěji. Pár minut.", self.quick_scan),
                ("\ueda2", "Úplný sken", "Všechny soubory na všech discích. Může trvat i hodiny.", self.full_scan),
                ("\ue838", "Skenovat složku…", "Vybraná složka, například Stažené soubory.", self.scan_folder),
                ("\ue8a5", "Skenovat soubory…", "Jeden nebo více vybraných souborů.", self.scan_files)]
        self.buttons = []
        for col, (icon, title, desc, cmd) in enumerate(defs):
            tile = ScanTile(tiles, icon, title, desc, cmd)
            tile.grid(row=0, column=col, sticky="nsew", padx=(0 if col == 0 else 8, 0))
            tiles.columnconfigure(col, weight=1, uniform="tile")
            self.buttons.append(tile)

        # Karta průběhu: kruh s procenty, počty, rychlost, odhad času, právě kontrolovaná složka
        card = tk.Frame(self, bg=CARD, highlightthickness=1, highlightbackground=BORDER)
        card.pack(fill="x", pady=(10, 0))
        self.ring_size = px(84)
        self.ring = tk.Canvas(card, width=self.ring_size, height=self.ring_size, bg=CARD, highlightthickness=0)
        self.ring.pack(side="left", padx=(16, 14), pady=12)
        self.stop_btn = ttk.Button(card, text="Zastavit", command=self.cancel, state="disabled")
        self.stop_btn.pack(side="right", padx=16)
        txt = tk.Frame(card, bg=CARD)
        txt.pack(side="left", fill="both", expand=True, pady=12)
        self.title_lbl = tk.Label(txt, text="Připraveno ke skenování", bg=CARD, fg=FG, font=(FONT, 14, "bold"),
                                  anchor="w")
        self.title_lbl.pack(fill="x")
        self.status = tk.Label(txt, text="Vyberte typ skenu nahoře.", bg=CARD, fg=GRAY, font=(FONT, 10),
                               anchor="w", justify="left")
        self.status.pack(fill="x", pady=(2, 0))
        self.file_lbl = tk.Label(txt, text="", bg=CARD, fg=GRAY, font=(FONT, 9), anchor="w")
        self.file_lbl.pack(fill="x")
        self.threat_lbl = tk.Label(txt, text="", bg=CARD, fg=GREEN, font=(FONT, 10, "bold"), anchor="w")
        self.threat_lbl.pack(fill="x", pady=(4, 0))
        txt.bind("<Configure>", lambda e: self.status.configure(wraplength=max(e.width - 4, 100)))
        self._draw_ring(None)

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

    # ------------------------------------------------------------ průběh
    def _draw_ring(self, percent: int | None, color: str = BLUE, text: str | None = None,
                   spinning: bool = False) -> None:
        c, size = self.ring, self.ring_size
        c.delete("all")
        w = max(4, size // 10)
        pad = w // 2 + 2
        c.create_oval(pad, pad, size - pad, size - pad, outline=BORDER, width=w)
        if spinning:
            c.create_arc(pad, pad, size - pad, size - pad, start=90 - self._spin, extent=-90, style="arc",
                         outline=color, width=w)
        elif percent:
            c.create_arc(pad, pad, size - pad, size - pad, start=90, extent=-359.9 * min(100, percent) / 100,
                         style="arc", outline=color, width=w)
        label = text if text is not None else ("" if percent is None else f"{percent} %")
        c.create_text(size // 2, size // 2, text=label, fill=color if label else GRAY,
                      font=(FONT, max(9, size // 6), "bold"))

    def _animate(self, token: int) -> None:
        """Točící se oblouk, dokud se nespočítá, kolik souborů sken projde."""
        if token != self._token or not self.is_scanning or self._total is not None:
            return
        self._spin = (self._spin + 15) % 360
        self._draw_ring(None, spinning=True, text="")
        self.after(60, lambda: self._animate(token))

    def _set_total(self, token: int, count: int) -> None:
        if token != self._token:
            return
        self._total = count
        self._started = time.monotonic()  # rychlost a odhad času počítat až od začátku kontroly
        self._update_progress()

    def _update_progress(self, path: str = "") -> None:
        from ..scanner import format_remaining, scan_progress, short_path

        n = self._done_files
        elapsed = time.monotonic() - self._started
        # Procenta a odhad času podle prošlých souborů (i těch, které se jako bezpečné typy nekontrolují).
        p = scan_progress(self._seen[0], self._total, elapsed)
        line = f"Zkontrolováno {n:,} souborů".replace(",", " ")
        if p.percent is not None:
            line += f" (prošlo {min(self._seen[0], self._total or 0):,} z {self._total:,})".replace(",", " ")
            self._draw_ring(p.percent)
        if elapsed > 0 and n / elapsed >= 1:
            line += f"   •   {n / elapsed:.0f} souborů/s"
        eta = format_remaining(p.remaining)
        if eta:
            line += f"   •   {eta}"
        self.status.configure(text=line)
        if path:
            self.file_lbl.configure(text="Složka: " + short_path(os.path.dirname(path), 90))

    def _show_threats(self, finished: bool = False) -> None:
        n = self._found
        if n:
            self.threat_lbl.configure(text=f"Nalezeno: {plural(n, 'hrozba', 'hrozby', 'hrozeb')}", fg=RED)
        else:
            self.threat_lbl.configure(text="Nic nebylo nalezeno" if finished else "Zatím nic nenalezeno", fg=GREEN)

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
        if self.is_scanning:
            self.stop_btn.configure(state="disabled")
            self.title_lbl.configure(text=f"{self._label} se zastavuje…")

    def _set_scanning(self, scanning: bool) -> None:
        for b in self.buttons:
            b.set_state("disabled" if scanning else "normal")
        self.stop_btn.configure(state="normal" if scanning else "disabled")

    def start_scan(self, targets: list[str], label: str, show: bool = True, use_cache: bool = True) -> None:
        if self.is_scanning:
            self._pending.append((targets, label, use_cache))
            self.status.configure(text=f"{label} čeká ve frontě na dokončení probíhajícího skenu…")
            return
        if show:
            self.app.show_window()
            self.app.show_page("scan")
        self._cancel.clear()
        self._token += 1
        token = self._token
        self._total = None
        self._done_files = 0
        self._seen = [0]         # prošlé soubory (počítá je sken ve svém vlákně)
        self._found = 0
        self._started = time.monotonic()
        self._label = label
        self._set_scanning(True)
        self.title_lbl.configure(text=f"{label} probíhá…")
        self.status.configure(text="Zjišťuji, kolik souborů je potřeba zkontrolovat…")
        self.file_lbl.configure(text="")
        self._show_threats()
        log.info("%s: %s", label, ", ".join(targets))
        app = self.app
        scanner = app.engine.scanner

        seen = self._seen

        def count():
            """Nejdřív spočítá soubory (jen názvy, bez čtení), aby šlo ukázat procenta a odhad času.
            Počítá se před skenem, ne souběžně: souběžné vlákno by sken kvůli zámku GIL zpomalilo
            o čtvrtinu. Projití názvů navíc načte složky do mezipaměti, takže sken je pak rychlejší."""
            deadline = time.monotonic() + COUNT_LIMIT
            try:
                n = scanner.count_files(targets, lambda: self._cancel.is_set() or time.monotonic() > deadline)
            except Exception as exc:
                log.debug("Počítání souborů: %s", exc)
                return
            if n is not None:
                app.post(self._set_total, token, n)

        def run():
            count()
            try:
                summary = app.engine.scanner.scan_paths(
                    targets, lambda n, p: app.post(self._progress, n, p),
                    lambda r: app.post(self.add_result, r), self._cancel, use_cache=use_cache, seen=seen)
            except Exception as exc:
                log.exception("Sken selhal")
                summary = ScanSummary(cancelled=True)
                app.post(messagebox.showerror, APP_NAME, f"Sken selhal: {exc}")
            app.post(self._done, label, summary, show)

        self._thread = threading.Thread(target=run, daemon=True)
        self._thread.start()
        self._animate(token)

    def _progress(self, n: int, path: str) -> None:
        self._done_files = n
        now = time.monotonic()
        if now - self._last_text >= 0.25:  # text stačí obnovovat 4× za sekundu
            self._last_text = now
            self._update_progress(path)

    def add_result(self, r: ScanResult) -> None:
        iid = self.tree.insert("", "end", values=(r.path, VERDICT_LABELS[r.verdict], r.description), tags=(r.verdict,))
        self._results[iid] = r
        if self.is_scanning:
            self._found += 1
            self._show_threats()

    def _done(self, label: str, s: ScanSummary, show: bool) -> None:
        self._token += 1  # zastaví počítání souborů a animaci
        self._set_scanning(False)
        self.file_lbl.configure(text="")
        state = "přerušen" if s.cancelled else "dokončen"
        text = (f"{label} {state}. Zkontrolováno {s.files_scanned} souborů za {format_duration(s.duration)}, "
                f"nalezeno hrozeb: {len(s.threats)}.")
        if s.cached:
            text += f" ({s.cached} nezměněných souborů ověřeno rychle podle otisku.)"
        found = len(s.threats)
        if s.cancelled:
            self.title_lbl.configure(text=f"{label} přerušen")
            self._draw_ring(None, ORANGE, "■")
        elif found:
            self.title_lbl.configure(text=f"{label} dokončen – {plural(found, 'hrozba', 'hrozby', 'hrozeb')}")
            self._draw_ring(100, RED, "!")
        else:
            self.title_lbl.configure(text=f"{label} dokončen – vše v pořádku")
            self._draw_ring(100, GREEN, "✔")
        self.status.configure(text=f"Zkontrolováno {s.files_scanned:,} souborů za {format_duration(s.duration)}"
                              .replace(",", " ") + (f", z toho {s.cached:,} nezměněných ověřeno rychle podle otisku."
                                                    .replace(",", " ") if s.cached else "."))
        self._found = found
        self._show_threats(finished=not s.cancelled)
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
        self._found = 0  # počet má odpovídat seznamu (nálezy zůstanou v historii událostí)
        if self.is_scanning:
            self._show_threats()
        else:
            self.threat_lbl.configure(text="")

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

