"""Stránky Kontrola zabezpečení a Procesy a spouštění."""

from __future__ import annotations

import logging
import tkinter as tk
from tkinter import messagebox, ttk

from .. import APP_NAME, autoruns, processes, security_check, winutil
from ..scanner import VERDICT_LABELS
from ..security_check import STATUS_ICONS
from .common import Page, make_tree

log = logging.getLogger(__name__)


class SecurityPage(Page):
    title = "Kontrola zabezpečení"
    subtitle = ("Prověří nastavení Windows, která ovlivňují bezpečnost: antivirus, firewall, aktualizace, "
                "UAC, vzdálenou plochu, Wi-Fi a zastaralé aplikace.")

    def __init__(self, parent, app):
        super().__init__(parent, app)
        self.checks: dict[str, security_check.Check] = {}
        bar = ttk.Frame(self)
        bar.pack(fill="x")
        self.run_btn = ttk.Button(bar, text="Spustit kontrolu", style="Big.TButton", command=self.run)
        self.run_btn.pack(side="left")
        self.status = ttk.Label(bar, text="")
        self.status.pack(side="left", padx=12)
        self.tree = make_tree(self, [("icon", "", 40), ("title", "Oblast", 240), ("detail", "Stav", 620)],
                              selectmode="browse")
        self.tree.column("icon", width=40, stretch=False, anchor="center")
        self.tree.bind("<<TreeviewSelect>>", self._select)
        self.tree.bind("<Double-1>", lambda e: self._fix())
        bottom = ttk.Frame(self)
        bottom.pack(fill="x")
        self.detail = ttk.Label(bottom, text="Vyberte položku.", wraplength=700, justify="left")
        self.detail.pack(side="left", fill="x", expand=True)
        self.fix_btn = ttk.Button(bottom, text="Opravit", style="Big.TButton", command=self._fix, state="disabled")
        self.fix_btn.pack(side="right")

    def run(self) -> None:
        self.run_btn.configure(state="disabled")
        self.status.configure(text="Probíhá kontrola… (může trvat i minutu)")
        updates = self.app.pages["tools"].updates

        def done(checks):
            self.run_btn.configure(state="normal")
            self.set_checks(checks)

        def error(exc):
            self.run_btn.configure(state="normal")
            self.status.configure(text=f"Kontrola selhala: {exc}")

        self.app.run_bg(lambda: security_check.run_all(updates), done, error)

    def set_checks(self, checks: list[security_check.Check]) -> None:
        self.app.set_security_score(checks)
        self.tree.delete(*self.tree.get_children())
        self.checks = {c.id: c for c in checks}
        for c in checks:
            self.tree.insert("", "end", iid=c.id, values=(STATUS_ICONS[c.status], c.title, c.detail), tags=(c.status,))
        problems = sum(1 for c in checks if c.status in ("bad", "warn"))
        self.status.configure(text=f"Nalezeno problémů: {problems}" if checks else
                              "Kontrola zabezpečení Windows je dostupná jen ve Windows.")

    def _select(self, _event=None):
        sel = self.tree.selection()
        c = self.checks.get(sel[0]) if sel else None
        if not c:
            return
        self.detail.configure(text=f"{c.title}: {c.detail}")
        self.fix_btn.configure(text=c.fix_label or "Opravit", state="normal" if c.fix_label else "disabled")

    def _fix(self):
        sel = self.tree.selection()
        c = self.checks.get(sel[0]) if sel else None
        if not c or not c.fix_label:
            return
        if c.id == "apps":
            self.app.show_page("tools")
            self.app.pages["tools"].nb.select(0)
            return
        if c.id == "hardening":
            self.app.show_page("defender")
            return
        if c.id == "bad_extensions":
            self.app.show_extensions()
            return
        if c.id == "vuln_drivers" and not messagebox.askyesno(
                APP_NAME, "Zakázat zneužitelné ovladače?\n\nProgram, který ovladač nainstaloval (např. starý "
                "nástroj na přetaktování nebo ladění hardwaru), pak nemusí fungovat. Změna se plně projeví po "
                "restartu počítače."):
            return
        self.fix_btn.configure(state="disabled")
        self.status.configure(text=f"Opravuji: {c.title}… (Windows se může zeptat na oprávnění správce)")

        def done(ok):
            self.status.configure(text="Hotovo." if ok else "Oprava se neprovedla (zrušeno nebo selhalo).")
            if ok:
                self.app.root.after(1500, self.run)
                if c.id in ("cfa", "defender_self") and self.app.engine.ransomware.running:
                    self.app.restart_shield("ransomware")  # teď už smí vytvořit návnady

        self.app.run_bg(lambda: security_check.fix(c.id), done)


class SystemPage(Page):
    title = "Procesy a spouštění"
    subtitle = ("Přehled běžících programů a programů, které se spouštějí automaticky se systémem. "
                "Malware se často skrývá právě tady.")

    def __init__(self, parent, app):
        super().__init__(parent, app)
        self.procs: dict[str, processes.ProcessInfo] = {}
        self.entries: dict[str, autoruns.AutorunEntry] = {}
        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True)
        self.nb = nb

        # ---------------------------------------------------------- procesy
        tab = ttk.Frame(nb, padding=10)
        nb.add(tab, text="Běžící procesy")
        bar = ttk.Frame(tab)
        bar.pack(fill="x")
        self.proc_btn = ttk.Button(bar, text="Zkontrolovat procesy", style="Big.TButton", command=self.scan_procs)
        self.proc_btn.pack(side="left")
        self.proc_status = ttk.Label(bar, text="")
        self.proc_status.pack(side="left", padx=10)
        self.only_sus = tk.BooleanVar(value=False)
        ttk.Checkbutton(bar, text="Jen podezřelé a nepodepsané", variable=self.only_sus,
                        command=self._fill_procs).pack(side="right")
        self.proc_tree = make_tree(tab, [("name", "Proces", 170), ("pid", "PID", 60), ("sig", "Podpis", 210),
                                         ("res", "Výsledek", 200), ("path", "Cesta", 400)])
        self.proc_tree.column("pid", width=60, stretch=False)
        acts = ttk.Frame(tab)
        acts.pack(fill="x")
        ttk.Button(acts, text="Ukončit proces", command=lambda: self._kill(False)).pack(side="left")
        ttk.Button(acts, text="Ukončit a dát do karantény", command=lambda: self._kill(True)).pack(side="left", padx=6)
        ttk.Button(acts, text="Otevřít umístění", command=self._open_proc).pack(side="right")
        ttk.Button(acts, text="Ověřit na VirusTotal", command=self._vt_proc).pack(side="right", padx=6)

        # --------------------------------------------------------- autostart
        tab = ttk.Frame(nb, padding=10)
        nb.add(tab, text="Po spuštění")
        bar = ttk.Frame(tab)
        bar.pack(fill="x")
        self.auto_btn = ttk.Button(bar, text="Načíst a zkontrolovat", style="Big.TButton", command=self.scan_autoruns)
        self.auto_btn.pack(side="left")
        self.auto_status = ttk.Label(bar, text="")
        self.auto_status.pack(side="left", padx=10)
        self.auto_tree = make_tree(tab, [("name", "Název", 180), ("kind", "Typ", 130), ("state", "Stav", 80),
                                         ("sig", "Podpis", 190), ("res", "Výsledek", 200), ("cmd", "Příkaz", 360)])
        acts = ttk.Frame(tab)
        acts.pack(fill="x")
        ttk.Button(acts, text="Vypnout", command=lambda: self._toggle(False)).pack(side="left")
        ttk.Button(acts, text="Zapnout", command=lambda: self._toggle(True)).pack(side="left", padx=6)
        ttk.Button(acts, text="Otevřít umístění", command=self._open_auto).pack(side="right")
        ttk.Label(tab, style="Sub.TLabel", wraplength=800, text=(
            "Vypnutím se program jen přestane spouštět automaticky – nic se nemaže a lze ho zase zapnout. "
            "Položky v HKLM a některé úlohy vyžadují oprávnění správce.")).pack(anchor="w", pady=(6, 0))

    # ----------------------------------------------------------- procesy
    def scan_procs(self) -> None:
        self.proc_btn.configure(state="disabled")
        app = self.app

        def progress(i, n, exe):
            app.post(self.proc_status.configure, {"text": f"Kontroluji {i}/{n}: {exe[-60:]}"})

        def done(procs):
            self.proc_btn.configure(state="normal")
            self.set_processes(procs)

        yara = app.engine.yara if app.settings.get("scan_memory") else None
        self.app.run_bg(lambda: processes.scan_processes(app.engine.scanner, progress, yara_engine=yara), done,
                        lambda exc: self.proc_btn.configure(state="normal"))

    def set_processes(self, procs: list[processes.ProcessInfo]) -> None:
        self._proc_list = procs
        bad = sum(1 for p in procs if p.is_threat)
        self.proc_status.configure(text=f"Procesů: {len(procs)}, podezřelých: {bad}")
        self._fill_procs()

    def _fill_procs(self) -> None:
        procs = getattr(self, "_proc_list", [])
        self.proc_tree.delete(*self.proc_tree.get_children())
        self.procs.clear()

        def rank(p):
            return (0 if p.is_threat else 1, 0 if p.signature in ("nepodepsáno",) or "⚠" in p.signature else 1,
                    p.name.lower())

        for p in sorted(procs, key=rank):
            unsigned = p.signature == "nepodepsáno" or "⚠" in p.signature
            if self.only_sus.get() and not (p.is_threat or unsigned):
                continue
            if p.is_threat:
                verdict = p.result.verdict if p.result is not None and p.result.is_threat else "suspicious"
                res, tag = f"{VERDICT_LABELS[verdict]}: {p.description}", verdict
            else:
                res, tag = (VERDICT_LABELS[p.result.verdict] if p.result else ""), ("warn" if unsigned else "")
            iid = self.proc_tree.insert("", "end", values=(p.name, p.pid, p.signature, res, p.exe), tags=(tag,))
            self.procs[iid] = p

    def _kill(self, quarantine: bool) -> None:
        sel = [self.procs[i] for i in self.proc_tree.selection() if i in self.procs]
        if not sel:
            return
        names = "\n".join(f"{p.name} (PID {p.pid})" for p in sel)
        q = "\na přesunout jejich soubory do karantény" if quarantine else ""
        if not messagebox.askyesno(APP_NAME, f"Ukončit tyto procesy{q}?\n\n{names}\n\n"
                                             "Neuložená práce v nich bude ztracena."):
            return
        for p in sel:
            processes.terminate(p.pid)
            if quarantine:
                try:
                    self.app.engine.quarantine.add(p.exe, "ručně z přehledu procesů")
                except OSError as exc:
                    messagebox.showerror(APP_NAME, f"{p.exe}: {exc}")
        self.app.pages["quarantine"].refresh()
        self.scan_procs()

    def _vt_proc(self) -> None:
        sel = [i for i in self.proc_tree.selection() if i in self.procs]
        if not sel:
            messagebox.showinfo(APP_NAME, "Vyberte proces v seznamu.")
            return
        if not self.app.vt.configured:
            messagebox.showinfo(APP_NAME, "Zadejte nejdřív bezplatný API klíč VirusTotal v Nastavení.")
            return
        p = self.procs[sel[0]]
        if not p.exe:
            return
        iid = sel[0]

        def done(res):
            if isinstance(res, Exception):
                messagebox.showerror(APP_NAME, str(res))
                return
            if self.proc_tree.exists(iid):
                vals = list(self.proc_tree.item(iid, "values"))
                vals[3] = res.summary
                tag = {"malware": "malware", "suspicious": "suspicious", "clean": "ok"}.get(res.verdict, "")
                self.proc_tree.item(iid, values=vals, tags=(tag,))
            if res.verdict == "malware":
                messagebox.showwarning(APP_NAME, f"{p.name}\n{p.exe}\n\n{res.summary}\n\nDoporučujeme proces "
                                       "ukončit a dát do karantény.")

        self.app.vt_check_file(p.exe, p.result.sha256 if p.result else None, done)

    def _open_proc(self) -> None:
        for i in self.proc_tree.selection()[:1]:
            winutil.open_location(self.procs[i].exe)

    # ------------------------------------------------------------ autostart
    def scan_autoruns(self) -> None:
        self.auto_btn.configure(state="disabled")
        self.auto_status.configure(text="Načítám…")
        scanner = self.app.engine.scanner

        def work():
            entries = autoruns.list_all()
            autoruns.inspect(entries, scanner)
            return entries

        def done(entries):
            self.auto_btn.configure(state="normal")
            self.set_autoruns(entries)

        self.app.run_bg(work, done, lambda exc: self.auto_btn.configure(state="normal"))

    def set_autoruns(self, entries: list[autoruns.AutorunEntry]) -> None:
        self.auto_tree.delete(*self.auto_tree.get_children())
        self.entries.clear()
        threats = sum(1 for e in entries if e.is_threat)
        self.auto_status.configure(text=f"Položek: {len(entries)}, hrozeb: {threats}")
        for e in sorted(entries, key=lambda x: (not x.is_threat, not x.notes, x.name.lower())):
            res = ""
            if e.result is not None and e.result.is_threat:
                res = f"{VERDICT_LABELS[e.result.verdict]}: {e.result.description}"
            elif e.notes:
                res = ", ".join(e.notes)
            elif e.result is not None:
                res = VERDICT_LABELS[e.result.verdict]
            tag = e.result.verdict if e.is_threat else ("warn" if e.notes and e.enabled else
                                                        ("disabled" if not e.enabled else ""))
            iid = self.auto_tree.insert("", "end", values=(
                e.name, autoruns.KIND_LABELS.get(e.kind, e.kind), "Zapnuto" if e.enabled else "Vypnuto",
                e.signature, res, e.command), tags=(tag,))
            self.entries[iid] = e

    def _toggle(self, enable: bool) -> None:
        sel = [(i, self.entries[i]) for i in self.auto_tree.selection() if i in self.entries]
        if not sel:
            return

        def work():
            results = []
            for iid, e in sel:
                if e.enabled == enable:
                    continue
                ok = autoruns.enable(e) if enable else autoruns.disable(e)
                results.append((iid, e, ok))
            return results

        def done(results):
            failed = [e.name for _, e, ok in results if not ok]
            for iid, e, ok in results:
                if ok:
                    vals = list(self.auto_tree.item(iid, "values"))
                    vals[2] = "Zapnuto" if e.enabled else "Vypnuto"
                    self.auto_tree.item(iid, values=vals, tags=("" if e.enabled else "disabled",))
            if failed:
                messagebox.showwarning(APP_NAME, "Nepodařilo se změnit:\n" + "\n".join(failed))

        self.app.run_bg(work, done)

    def _open_auto(self) -> None:
        for i in self.auto_tree.selection()[:1]:
            e = self.entries[i]
            if e.path:
                winutil.open_location(e.path)
