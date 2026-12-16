"""Stránka Čištění PC."""

from __future__ import annotations

import os
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from .. import APP_NAME, cleaner, winutil
from .common import GRAY, GREEN, RED, Page, make_tree

hs = cleaner.human_size


class CleanerPage(Page):
    title = "Čištění PC"
    subtitle = ("Uvolní místo na disku a odstraní stopy prohlížení. Maže se jen mezipaměť a dočasné soubory, "
                "které programy vytvoří znovu; velké a duplicitní soubory se přesouvají do Koše.")

    def __init__(self, parent, app):
        super().__init__(parent, app)
        self.results: dict[str, cleaner.JunkResult] = {}
        self.cats = {c.id: c for c in cleaner.categories()}
        chosen = app.settings.get("maintenance_categories") or [c.id for c in self.cats.values()
                                                                if c.default and not c.admin]
        self.selected: set[str] = {c.id for c in self.cats.values() if c.default}
        self.maint_selected = set(chosen)
        self.cancel_ev = threading.Event()
        self.programs: list[cleaner.InstalledProgram] = []
        self.dupes: list[tuple[int, list[str]]] = []

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, pady=(4, 0))
        self._build_junk(nb)
        self._build_files(nb)
        self._build_programs(nb)
        self._build_shortcuts(nb)
        self._build_disks(nb)

    # ======================================================= nepotřebné soubory
    def _build_junk(self, nb):
        tab = ttk.Frame(nb, padding=12)
        nb.add(tab, text="Nepotřebné soubory")
        bar = ttk.Frame(tab)
        bar.pack(fill="x")
        self.an_btn = ttk.Button(bar, text="Analyzovat", style="Big.TButton", command=self.analyze)
        self.an_btn.pack(side="left")
        self.clean_btn = ttk.Button(bar, text="Vyčistit vybrané", style="Accent.TButton", command=self.clean,
                                    state="disabled")
        self.clean_btn.pack(side="left", padx=6)
        self.junk_status = ttk.Label(bar, text="Kliknutím na řádek kategorii vyberete nebo zrušíte.")
        self.junk_status.pack(side="left", padx=10)
        self.junk_tree = make_tree(tab, [("sel", "", 36), ("name", "Kategorie", 320), ("group", "Skupina", 100),
                                         ("size", "Velikost", 100), ("note", "Popis", 380)], selectmode="none")
        self.junk_tree.column("sel", anchor="center", stretch=False)
        self.junk_tree.bind("<Button-1>", self._toggle_cat)
        self._fill_junk()
        row = ttk.Frame(tab)
        row.pack(fill="x")
        self.maint_var = tk.BooleanVar(value=bool(self.app.settings.get("maintenance_enabled")))
        ttk.Checkbutton(row, text="Automatická údržba jednou týdně (vybrané kategorie bez oprávnění správce)",
                        variable=self.maint_var, command=self._save_maint).pack(side="left")
        last = self.app.settings.get("last_maintenance")
        self.maint_info = ttk.Label(row, style="Sub.TLabel", text=(
            "Naposledy: " + time.strftime("%d.%m.%Y", time.localtime(last)) if last else ""))
        self.maint_info.pack(side="left", padx=10)

    def _fill_junk(self):
        t = self.junk_tree
        t.delete(*t.get_children())
        order = {"Systém": 0, "Prohlížeče": 1, "Aplikace": 2, "Soukromí": 3}
        for c in sorted(self.cats.values(), key=lambda c: order.get(c.group, 9)):
            res = self.results.get(c.id)
            if self.results and res is None:
                continue
            size = "" if res is None else (hs(res.size) + (" (odhad)" if res.estimate else ""))
            note = c.description
            if res is not None and res.running:
                note = f"Běží {', '.join(res.running)} – zavřete ho pro úplné vyčištění. " + note
            tag = "warn" if c.group == "Soukromí" else ("info" if c.admin else "")
            t.insert("", "end", iid=c.id, values=("☑" if c.id in self.selected else "☐", c.name, c.group, size, note),
                     tags=(tag,))

    def _toggle_cat(self, event):
        iid = self.junk_tree.identify_row(event.y)
        if not iid:
            return
        if iid in self.selected:
            self.selected.discard(iid)
        else:
            self.selected.add(iid)
        self.junk_tree.set(iid, "sel", "☑" if iid in self.selected else "☐")
        self._update_total()

    def _update_total(self):
        if not self.results:
            return
        total = sum(r.size for k, r in self.results.items() if k in self.selected)
        self.junk_status.configure(text=f"Vybráno k vyčištění: {hs(total)}", foreground=GREEN if total else "")

    def analyze(self):
        self.an_btn.configure(state="disabled")
        self.clean_btn.configure(state="disabled")
        self.junk_status.configure(text="Analyzuji…", foreground=GRAY)

        def progress(name):
            self.app.post(lambda: self.junk_status.configure(text=f"Analyzuji: {name}"))

        def done(results):
            self.results = {r.category.id: r for r in results}
            self.an_btn.configure(state="normal")
            self.clean_btn.configure(state="normal")
            self._fill_junk()
            self._update_total()

        self.app.run_bg(lambda: cleaner.analyze(list(self.cats.values()), progress), done,
                        lambda exc: (self.an_btn.configure(state="normal"),
                                     self.junk_status.configure(text=f"Chyba: {exc}", foreground=RED)))

    def clean(self):
        chosen = [r for k, r in self.results.items() if k in self.selected]
        if not chosen:
            messagebox.showinfo(APP_NAME, "Vyberte kategorie k vyčištění.")
            return
        warn = [r.category.name for r in chosen if r.category.group == "Soukromí" or r.category.special == "recyclebin"]
        msg = f"Vyčistit {len(chosen)} kategorií ({hs(sum(r.size for r in chosen))})?"
        if warn:
            msg += "\n\nPozor, nevratně se smaže:\n  • " + "\n  • ".join(warn)
        if any(r.category.admin for r in chosen):
            msg += "\n\nSystémové položky vyžadují potvrzení oprávnění správce."
        if not messagebox.askyesno(APP_NAME, msg):
            return
        self.clean_btn.configure(state="disabled")
        self.an_btn.configure(state="disabled")
        self.junk_status.configure(text="Čistím…", foreground=GRAY)

        def done(result):
            freed, count, notes = result
            self.app.settings.set("last_cleaned_bytes", freed)
            text = f"Hotovo – uvolněno {hs(freed)} ({count} souborů)."
            if notes:
                text += " " + " ".join(notes)
            self.app.add_history("info", "Čištění PC", text)
            self.results = {}
            self._fill_junk()
            self.an_btn.configure(state="normal")
            self.junk_status.configure(text=text, foreground=GREEN)

        self.app.run_bg(lambda: cleaner.clean(chosen), done,
                        lambda exc: self.junk_status.configure(text=f"Chyba: {exc}", foreground=RED))

    def _save_maint(self):
        s = self.app.settings
        s.set("maintenance_enabled", self.maint_var.get())
        s.set("maintenance_categories", sorted(c for c in self.selected if not self.cats[c].admin
                                               and self.cats[c].special != "recyclebin"))
        if self.maint_var.get():
            names = ", ".join(self.cats[c].name for c in s.get("maintenance_categories"))
            messagebox.showinfo(APP_NAME, f"Automatická údržba bude jednou týdně čistit:\n{names}\n\n"
                                "(seznam se bere z aktuálně vybraných kategorií)")

    # ======================================================== velké/duplicitní
    def _build_files(self, nb):
        tab = ttk.Frame(nb, padding=12)
        nb.add(tab, text="Velké a duplicitní soubory")
        row = ttk.Frame(tab)
        row.pack(fill="x")
        ttk.Label(row, text="Složka:").pack(side="left")
        self.folder = tk.StringVar(value=os.path.expanduser("~"))
        ttk.Entry(row, textvariable=self.folder, width=50).pack(side="left", padx=4)
        ttk.Button(row, text="…", width=3, command=self._pick_folder).pack(side="left")
        ttk.Label(row, text="  Velké od (MB):").pack(side="left")
        self.min_mb = tk.IntVar(value=200)
        ttk.Spinbox(row, from_=10, to=100000, width=7, textvariable=self.min_mb).pack(side="left", padx=4)
        row = ttk.Frame(tab)
        row.pack(fill="x", pady=6)
        self.big_btn = ttk.Button(row, text="Najít velké soubory", command=self._find_big)
        self.big_btn.pack(side="left")
        self.dup_btn = ttk.Button(row, text="Najít duplicity", command=self._find_dupes)
        self.dup_btn.pack(side="left", padx=6)
        ttk.Button(row, text="Zastavit", command=self.cancel_ev.set).pack(side="left")
        self.files_status = ttk.Label(row, text="")
        self.files_status.pack(side="left", padx=10)
        self.files_tree = ttk.Treeview(tab, columns=("size", "date"), height=12)
        self.files_tree.heading("#0", text="Soubor")
        self.files_tree.heading("size", text="Velikost")
        self.files_tree.heading("date", text="Změněno")
        self.files_tree.column("#0", width=600)
        self.files_tree.column("size", width=100, anchor="e")
        self.files_tree.column("date", width=120)
        self.files_tree.pack(fill="both", expand=True)
        self.files_tree.bind("<Double-1>", lambda e: self._open_selected())
        row = ttk.Frame(tab)
        row.pack(fill="x", pady=6)
        ttk.Button(row, text="Vybrat duplicity (ponechat první z každé skupiny)",
                   command=self._select_dupes).pack(side="left")
        ttk.Button(row, text="Přesunout vybrané do Koše", command=self._trash_selected).pack(side="left", padx=6)
        ttk.Button(row, text="Otevřít umístění", command=self._open_selected).pack(side="left")

    def _pick_folder(self):
        d = filedialog.askdirectory(initialdir=self.folder.get())
        if d:
            self.folder.set(d)

    def _files_busy(self, busy: bool, text: str = ""):
        state = "disabled" if busy else "normal"
        self.big_btn.configure(state=state)
        self.dup_btn.configure(state=state)
        self.files_status.configure(text=text)

    def _find_big(self):
        root = self.folder.get()
        try:
            min_mb = max(1, int(self.min_mb.get()))
        except (tk.TclError, ValueError):
            min_mb = 200
        self.cancel_ev.clear()
        self._files_busy(True, "Hledám…")

        def done(items):
            self._files_busy(False, f"Nalezeno: {len(items)} souborů, celkem {hs(sum(i[1] for i in items))}")
            t = self.files_tree
            t.delete(*t.get_children())
            for path, size, mtime in items:
                t.insert("", "end", iid=path, text=path,
                         values=(hs(size), time.strftime("%d.%m.%Y", time.localtime(mtime))))

        self.app.run_bg(lambda: cleaner.find_large_files(root, min_mb, cancel=self.cancel_ev), done)

    def _find_dupes(self):
        root = self.folder.get()
        self.cancel_ev.clear()
        self._files_busy(True, "Hledám duplicity (porovnávám obsah)…")

        def done(groups):
            self.dupes = groups
            waste = sum(size * (len(p) - 1) for size, p in groups)
            self._files_busy(False, f"Skupin duplicit: {len(groups)} – lze uvolnit {hs(waste)}")
            t = self.files_tree
            t.delete(*t.get_children())
            for n, (size, paths) in enumerate(groups):
                gid = f"group{n}"
                t.insert("", "end", iid=gid, text=f"{len(paths)}× stejný soubor ({hs(size)})", open=True,
                         values=(hs(size * (len(paths) - 1)), ""))
                for p in paths:
                    try:
                        mtime = time.strftime("%d.%m.%Y", time.localtime(os.path.getmtime(p)))
                    except OSError:
                        mtime = ""
                    t.insert(gid, "end", iid=p, text=p, values=(hs(size), mtime))

        self.app.run_bg(lambda: cleaner.find_duplicates(root, cancel=self.cancel_ev), done)

    def _select_dupes(self):
        t = self.files_tree
        sel = []
        for gid in t.get_children():
            kids = t.get_children(gid)
            sel += list(kids[1:])
        t.selection_set(sel)

    def _selected_files(self) -> list[str]:
        return [i for i in self.files_tree.selection() if not i.startswith("group") and os.path.isfile(i)]

    def _trash_selected(self):
        paths = self._selected_files()
        if not paths:
            messagebox.showinfo(APP_NAME, "Vyberte soubory.")
            return
        for gid in self.files_tree.get_children():
            kids = self.files_tree.get_children(gid)
            if kids and all(k in paths for k in kids):
                messagebox.showwarning(APP_NAME, "Ve skupině duplicit jsou vybrány všechny kopie – "
                                       "alespoň jedna musí zůstat.")
                return
        if not messagebox.askyesno(APP_NAME, f"Přesunout {len(paths)} souborů do Koše?"):
            return

        def done(result):
            n, errors = result
            for p in paths:
                if not os.path.exists(p) and self.files_tree.exists(p):
                    self.files_tree.delete(p)
            self.files_status.configure(text=f"Do Koše přesunuto: {n}" + (f", chyby: {len(errors)}" if errors else ""))

        self.app.run_bg(lambda: cleaner.to_recycle_bin(paths), done,
                        lambda exc: messagebox.showerror(APP_NAME, str(exc)))

    def _open_selected(self):
        paths = self._selected_files()
        if paths:
            winutil.open_location(paths[0])

    # ================================================================ programy
    def _build_programs(self, nb):
        tab = ttk.Frame(nb, padding=12)
        nb.add(tab, text="Odinstalace programů")
        ttk.Label(tab, style="Sub.TLabel", wraplength=820, text=(
            "Červeně jsou označeny známé nechtěné programy (adware, „optimalizátory“, panely nástrojů). "
            "Odinstalace spustí původní odinstalátor programu.")).pack(anchor="w")
        bar = ttk.Frame(tab)
        bar.pack(fill="x", pady=6)
        ttk.Button(bar, text="Načíst programy", command=self._load_programs).pack(side="left")
        self.only_pup = tk.BooleanVar(value=False)
        ttk.Checkbutton(bar, text="Jen nechtěné", variable=self.only_pup,
                        command=self._fill_programs).pack(side="left", padx=10)
        self.prog_status = ttk.Label(bar, text="")
        self.prog_status.pack(side="left", padx=10)
        self.prog_tree = make_tree(tab, [("name", "Program", 330), ("pub", "Vydavatel", 200), ("ver", "Verze", 100),
                                         ("date", "Nainstalováno", 100), ("size", "Velikost", 80)],
                                   selectmode="browse")
        ttk.Button(tab, text="Odinstalovat vybraný", command=self._uninstall).pack(anchor="w")

    def _load_programs(self):
        self.prog_status.configure(text="Načítám…")

        def done(progs):
            self.programs = progs
            self._fill_programs()

        self.app.run_bg(cleaner.list_programs, done)

    def _fill_programs(self):
        t = self.prog_tree
        t.delete(*t.get_children())
        shown = [p for p in self.programs if p.pup or not self.only_pup.get()]
        for i, p in enumerate(self.programs):
            if p in shown:
                t.insert("", "end", iid=str(i), values=(p.name, p.publisher, p.version, p.install_date,
                                                        f"{p.size_mb:.0f} MB" if p.size_mb else ""),
                         tags=("malware",) if p.pup else ())
        pups = sum(1 for p in self.programs if p.pup)
        self.prog_status.configure(text=f"Programů: {len(self.programs)}, nechtěných: {pups}",
                                   foreground=RED if pups else "")

    def _uninstall(self):
        sel = self.prog_tree.selection()
        if not sel:
            return
        prog = self.programs[int(sel[0])]
        if messagebox.askyesno(APP_NAME, f"Spustit odinstalaci programu {prog.name}?"):
            if cleaner.uninstall(prog) is None:
                messagebox.showerror(APP_NAME, "Odinstalaci se nepodařilo spustit.")
            else:
                self.prog_status.configure(text="Odinstalace běží v samostatném okně. Poté klikněte na "
                                                "„Načíst programy“.", foreground=GRAY)

    # ================================================================ zástupci
    def _build_shortcuts(self, nb):
        tab = ttk.Frame(nb, padding=12)
        nb.add(tab, text="Nefunkční zástupci")
        ttk.Label(tab, style="Sub.TLabel", wraplength=820, text=(
            "Zástupci na ploše a v nabídce Start, jejichž program už neexistuje (typicky po odinstalaci).")
                  ).pack(anchor="w")
        bar = ttk.Frame(tab)
        bar.pack(fill="x", pady=6)
        ttk.Button(bar, text="Najít", command=self._find_links).pack(side="left")
        self.link_status = ttk.Label(bar, text="")
        self.link_status.pack(side="left", padx=10)
        self.link_tree = make_tree(tab, [("link", "Zástupce", 450), ("target", "Chybějící cíl", 420)])
        ttk.Button(tab, text="Přesunout vybrané do Koše", command=self._trash_links).pack(anchor="w")

    def _find_links(self):
        self.link_status.configure(text="Hledám…")

        def done(items):
            t = self.link_tree
            t.delete(*t.get_children())
            for link, target in items:
                t.insert("", "end", iid=link, values=(link, target))
            self.link_status.configure(text=f"Nefunkčních zástupců: {len(items)}")

        self.app.run_bg(cleaner.find_broken_shortcuts, done)

    def _trash_links(self):
        sel = list(self.link_tree.selection())
        if sel and messagebox.askyesno(APP_NAME, f"Přesunout {len(sel)} zástupců do Koše?"):
            def done(result):
                for p in sel:
                    if not os.path.exists(p):
                        self.link_tree.delete(p)
                if result[1]:
                    messagebox.showwarning(APP_NAME, "Některé zástupce nelze smazat (např. ve společné nabídce "
                                           "Start jsou potřeba práva správce).\n\n" + "\n".join(result[1][:5]))
            self.app.run_bg(lambda: cleaner.to_recycle_bin(sel), done)

    # =================================================================== disky
    def _build_disks(self, nb):
        tab = ttk.Frame(nb, padding=12)
        nb.add(tab, text="Stav disků")
        ttk.Button(tab, text="Zkontrolovat disky", command=self.check_disks).pack(anchor="w")
        self.disk_tree = make_tree(tab, [("name", "Disk / svazek", 330), ("type", "Typ", 100),
                                         ("state", "Stav", 160), ("space", "Volné místo", 260)])
        ttk.Label(tab, style="Sub.TLabel", wraplength=820, text=(
            "Stav disků hlásí samotný disk (S.M.A.R.T.). „Varování“ nebo „Nezdravý“ znamená riziko ztráty dat – "
            "ihned si zálohujte důležité soubory.")).pack(anchor="w")

    def check_disks(self):
        def done(data):
            t = self.disk_tree
            t.delete(*t.get_children())
            warn = int(self.app.settings.get("disk_warn_percent") or 10)
            for d in data.get("disks", []):
                health = d.get("health") or "?"
                label = {"Healthy": "v pořádku", "Warning": "VAROVÁNÍ", "Unhealthy": "NEZDRAVÝ"}.get(health, health)
                tag = "ok" if health == "Healthy" else ("malware" if health == "Unhealthy" else "warn")
                t.insert("", "end", values=(d.get("name"), d.get("media"), label, hs(d.get("size") or 0)), tags=(tag,))
                if health in ("Warning", "Unhealthy"):
                    self.app.add_history("threat", "Stav disků", f"Disk {d.get('name')} hlásí stav {label}")
            for v in data.get("volumes", []):
                size, free = v.get("size") or 0, v.get("free") or 0
                pct = free * 100 / size if size else 0
                tag = "warn" if pct < warn else "ok"
                t.insert("", "end", values=(f"{v.get('letter')}: {v.get('label') or ''}", "svazek",
                                            v.get("health") or "", f"{hs(free)} z {hs(size)} ({pct:.0f} %)"),
                         tags=(tag,))
            if not data.get("disks") and not data.get("volumes"):
                t.insert("", "end", values=("Informace o discích nejsou k dispozici", "", "", ""))

        self.app.run_bg(cleaner.disk_health, done)

    # ------------------------------------------------------------------ údržba
    def run_maintenance(self, done_cb=None):
        """Automatická údržba: tiché čištění vybraných kategorií bez práv správce."""
        ids = [i for i in (self.app.settings.get("maintenance_categories") or []) if i in self.cats
               and not self.cats[i].admin and self.cats[i].special != "recyclebin"]
        cats = [self.cats[i] for i in ids]

        def work():
            results = cleaner.analyze(cats)
            return cleaner.clean([r for r in results if not r.running])

        def done(result):
            freed, count, _ = result
            self.app.settings.set("last_maintenance", time.time())
            self.maint_info.configure(text="Naposledy: " + time.strftime("%d.%m.%Y"))
            self.app.add_history("info", "Čištění PC", f"Automatická údržba uvolnila {hs(freed)}")
            if done_cb:
                done_cb(freed)

        self.app.run_bg(work, done)

