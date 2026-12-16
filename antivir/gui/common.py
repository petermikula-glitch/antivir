"""Společné prvky rozhraní: barvy, styly, tabulky, dialogy, základ stránky."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk
from typing import TYPE_CHECKING, Callable

from ..config import IS_WINDOWS

if TYPE_CHECKING:
    from .app import App

def windows_prefers_dark() -> bool:
    """Nastavení Windows „Zvolte režim aplikace: Tmavý“."""
    if not IS_WINDOWS:
        return False
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize") as k:
            return winreg.QueryValueEx(k, "AppsUseLightTheme")[0] == 0
    except OSError:
        return False


def resolve_theme(choice: str | None, system_dark: bool) -> str:
    return choice if choice in ("light", "dark") else ("dark" if system_dark else "light")


def _configured_theme() -> str:
    """Vzhled se volí při spuštění (barvy se načítají do stránek jako konstanty)."""
    import json
    import os

    choice = os.environ.get("ANTIVIR_THEME")
    if not choice:
        try:
            from ..config import data_dir

            choice = json.loads((data_dir() / "settings.json").read_text(encoding="utf-8")).get("theme")
        except (OSError, ValueError, AttributeError):
            choice = None
    return resolve_theme(choice, windows_prefers_dark() if choice not in ("light", "dark") else False)


THEME = _configured_theme()
DARK = THEME == "dark"

if DARK:
    GREEN, ORANGE, RED, BLUE = "#3fb766", "#e8963f", "#ef5b50", "#6b9bff"
    GRAY = "#9aa3b2"
    FG = "#e6e9ef"
    BG = "#181c24"
    CARD = "#222833"
    FIELD = "#1f252f"
    BUTTON = "#2d3542"
    BORDER = "#343c4a"
    SELECT = "#2f5fb8"
    SIDEBAR = "#10141b"
    SIDEBAR_ACTIVE = "#232b38"
else:
    GREEN, ORANGE, RED, BLUE = "#2e9d4f", "#d9822b", "#c0392b", "#2f6fdf"
    GRAY = "#6b7280"
    FG = "#1f2328"
    BG = "#f4f6f9"
    CARD = "#ffffff"
    FIELD = "#ffffff"
    BUTTON = "#e9ecf1"
    BORDER = "#e3e7ee"
    SELECT = "#2f6fdf"
    SIDEBAR = "#1e2533"
    SIDEBAR_ACTIVE = "#2c3648"
SIDEBAR_FG = "#c9d1e0"
FONT = "Segoe UI" if IS_WINDOWS else "DejaVu Sans"


_SCALE = 1.0


def px(value: float) -> int:
    """Převod rozměru v pixelech (navrženo pro 100 % = 96 DPI) na skutečné pixely obrazovky."""
    return int(round(value * _SCALE))


def init_scaling(root: tk.Misc) -> float:
    """Zjistí měřítko zobrazení Windows (125 %, 150 %, 175 %…). Písmo se škáluje samo,
    rozměry v pixelech (řádky tabulek, šířky sloupců, zalamování textu) je nutné přepočítat."""
    global _SCALE
    try:
        _SCALE = max(1.0, min(4.0, float(root.tk.call("tk", "scaling")) / (96 / 72)))
    except (tk.TclError, ValueError):
        _SCALE = 1.0
    return _SCALE


def apply_scaling(widget: tk.Misc) -> None:
    """Jednorázově přepočítá zalamování textu a šířky sloupců tabulek všech vytvořených prvků."""
    if _SCALE == 1.0:
        return
    stack = [widget]
    while stack:
        w = stack.pop()
        stack.extend(w.winfo_children())
        try:
            wrap = int(str(w.cget("wraplength")) or 0)
            if wrap > 0:
                w.configure(wraplength=px(wrap))
        except (tk.TclError, ValueError):
            pass
        if isinstance(w, ttk.Treeview):
            for cid in ("#0", *w["columns"]):
                try:
                    w.column(cid, width=px(int(w.column(cid, "width"))),
                             minwidth=px(int(w.column(cid, "minwidth"))))
                except (tk.TclError, ValueError):
                    pass


def dark_title_bar(window: tk.Misc) -> None:
    """Tmavý titulek okna ve Windows 10/11 (DWMWA_USE_IMMERSIVE_DARK_MODE)."""
    if not (IS_WINDOWS and DARK):
        return
    try:
        import ctypes

        window.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(window.winfo_id())
        value = ctypes.c_int(1)
        for attr in (20, 19):  # 19 = starší sestavení Windows 10
            if ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(value),
                                                          ctypes.sizeof(value)) == 0:
                break
    except Exception:
        pass


def _dark_styles(root: tk.Tk, style: ttk.Style) -> None:
    # Prvky tk (Text, Listbox, Canvas, Label…) berou barvy z databáze voleb.
    for pattern, value in (("*Background", BG), ("*Foreground", FG), ("*selectBackground", SELECT),
                           ("*selectForeground", "#ffffff"), ("*insertBackground", FG),
                           ("*highlightBackground", BG), ("*highlightColor", BORDER),
                           ("*Text.Background", FIELD), ("*Listbox.Background", FIELD),
                           ("*TCombobox*Listbox.Background", FIELD), ("*TCombobox*Listbox.Foreground", FG),
                           ("*Menu.Background", CARD), ("*Menu.Foreground", FG)):
        root.option_add(pattern, value)
    style.configure(".", background=BG, foreground=FG, fieldbackground=FIELD, bordercolor=BORDER,
                    lightcolor=BORDER, darkcolor=BORDER, troughcolor=FIELD, selectbackground=SELECT,
                    selectforeground="#ffffff", insertcolor=FG, arrowcolor=FG)
    style.configure("TButton", background=BUTTON, foreground=FG, bordercolor=BORDER, focuscolor=BUTTON)
    style.map("TButton", background=[("disabled", BG), ("pressed", SELECT), ("active", "#3a4456")],
              foreground=[("disabled", GRAY)])
    for name in ("TEntry", "TCombobox", "TSpinbox"):
        style.configure(name, fieldbackground=FIELD, foreground=FG, background=BUTTON, arrowcolor=FG)
        style.map(name, fieldbackground=[("readonly", FIELD), ("disabled", BG)],
                  foreground=[("disabled", GRAY)], selectbackground=[("focus", SELECT)])
    style.configure("TCheckbutton", indicatorbackground=FIELD, indicatorforeground=FG)
    style.map("TCheckbutton", background=[("active", BG)], indicatorbackground=[("selected", SELECT)])
    style.configure("TRadiobutton", indicatorbackground=FIELD)
    style.map("TRadiobutton", background=[("active", BG)], indicatorbackground=[("selected", SELECT)])
    style.configure("Treeview", background=FIELD, fieldbackground=FIELD, foreground=FG, bordercolor=BORDER)
    style.map("Treeview", background=[("selected", SELECT)], foreground=[("selected", "#ffffff")])
    style.configure("Treeview.Heading", background=CARD, foreground=FG, bordercolor=BORDER, relief="flat")
    style.map("Treeview.Heading", background=[("active", BUTTON)])
    style.configure("TNotebook", background=BG, bordercolor=BORDER)
    style.configure("TNotebook.Tab", background=BUTTON, foreground=GRAY, bordercolor=BORDER, padding=(10, 4))
    style.map("TNotebook.Tab", background=[("selected", CARD)], foreground=[("selected", FG)])
    # Motiv clam kreslí zakázané prvky (i posuvník, když není co posouvat) světle – přebarvit.
    style.map(".", background=[("disabled", BG), ("active", BUTTON)], foreground=[("disabled", GRAY)])
    style.configure("TScrollbar", background=BUTTON, troughcolor=BG, bordercolor=BG, arrowcolor=GRAY)
    style.map("TScrollbar", background=[("disabled", BG), ("pressed", SELECT), ("active", "#3a4456")])
    style.configure("TProgressbar", background=GREEN, troughcolor=FIELD)
    style.configure("TLabelframe", bordercolor=BORDER)


def setup_styles(root: tk.Tk) -> ttk.Style:
    init_scaling(root)
    style = ttk.Style(root)
    if IS_WINDOWS and "vista" in style.theme_names() and not DARK:
        style.theme_use("vista")
    elif "clam" in style.theme_names():
        style.theme_use("clam")
    root.configure(bg=BG)
    if DARK:
        _dark_styles(root, style)
        dark_title_bar(root)
    for name in ("TFrame", "TLabel", "TCheckbutton", "TRadiobutton", "TLabelframe", "TLabelframe.Label"):
        style.configure(name, background=BG)
    style.configure("TLabel", font=(FONT, 10))
    style.configure("TCheckbutton", font=(FONT, 10))
    style.configure("Card.TFrame", background=CARD)
    style.configure("Card.TLabel", background=CARD, foreground=FG)
    style.configure("Card.TCheckbutton", background=CARD)
    style.configure("Title.TLabel", font=(FONT, 18, "bold"))
    style.configure("TLabel", foreground=FG)
    style.configure("Sub.TLabel", font=(FONT, 10), foreground=GRAY)
    style.configure("CardTitle.TLabel", font=(FONT, 11, "bold"), background=CARD)
    style.configure("CardSub.TLabel", font=(FONT, 9), foreground=GRAY, background=CARD)
    style.configure("Big.TButton", font=(FONT, 10), padding=(14, 8))
    style.configure("Accent.TButton", font=(FONT, 11, "bold"), padding=(20, 10))
    from tkinter import font as tkfont

    try:
        line = tkfont.Font(root=root, font=(FONT, 9)).metrics("linespace")
    except tk.TclError:
        line = 16
    style.configure("Treeview", rowheight=max(px(24), line + px(8)), font=(FONT, 9))
    style.configure("Treeview.Heading", font=(FONT, 9, "bold"))
    style.configure("TNotebook", background=BG)
    return style


def make_tree(parent, columns: list[tuple[str, str, int]], height: int | None = None,
              selectmode: str = "extended") -> ttk.Treeview:
    frame = ttk.Frame(parent)
    frame.pack(fill="both", expand=True, pady=6)
    tree = ttk.Treeview(frame, columns=[c[0] for c in columns], show="headings",
                        selectmode=selectmode, height=height or 4)
    for cid, title, width in columns:
        tree.heading(cid, text=title)
        tree.column(cid, width=width, anchor="w", stretch=True)
    sb = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=sb.set)
    tree.pack(side="left", fill="both", expand=True)
    sb.pack(side="right", fill="y")
    tree.tag_configure("malware", foreground=RED)
    tree.tag_configure("bad", foreground=RED)
    tree.tag_configure("suspicious", foreground=ORANGE)
    tree.tag_configure("warn", foreground=ORANGE)
    tree.tag_configure("ok", foreground=GREEN)
    tree.tag_configure("info", foreground=BLUE)
    tree.tag_configure("done", foreground=GRAY)
    tree.tag_configure("disabled", foreground=GRAY)
    return tree


def folder_list(parent, items: list[str], on_change: Callable[[list[str]], None],
                add_title: str = "Vyberte složku", add_file: bool = False, height: int = 5) -> tk.Listbox:
    """Seznam složek (nebo souborů) s tlačítky Přidat / Odebrat."""
    from tkinter import filedialog

    row = ttk.Frame(parent)
    row.pack(fill="x", pady=(2, 8))
    lb = tk.Listbox(row, height=height, font=(FONT, 9), relief="solid", borderwidth=1, bg=FIELD, fg=FG)
    lb.pack(side="left", fill="x", expand=True)
    for i in items:
        lb.insert("end", i)
    btns = ttk.Frame(row)
    btns.pack(side="left", padx=6, anchor="n")

    def add():
        if add_file:
            path = filedialog.askopenfilename(title=add_title, filetypes=[("Programy", "*.exe"), ("Vše", "*.*")])
        else:
            path = filedialog.askdirectory(title=add_title)
        if path and path not in lb.get(0, "end"):
            lb.insert("end", path)
            on_change(list(lb.get(0, "end")))

    def remove():
        for idx in reversed(lb.curselection()):
            lb.delete(idx)
        on_change(list(lb.get(0, "end")))

    ttk.Button(btns, text="Přidat…", command=add).pack(fill="x")
    ttk.Button(btns, text="Odebrat", command=remove).pack(fill="x", pady=4)
    return lb


class Page(ttk.Frame):
    title = ""
    subtitle = ""

    def __init__(self, parent, app: "App"):
        super().__init__(parent, padding=(24, 18))
        self.app = app
        if self.title:
            ttk.Label(self, text=self.title, style="Title.TLabel").pack(anchor="w")
        if self.subtitle:
            ttk.Label(self, text=self.subtitle, style="Sub.TLabel", wraplength=820).pack(anchor="w", pady=(2, 10))

    def on_show(self) -> None:
        pass


class ActionDialog:
    """Výrazné okno s poplachem a tlačítky akcí (zobrazí se i při skrytém hlavním okně)."""

    def __init__(self, root: tk.Tk, title: str, message: str,
                 buttons: list[tuple[str, Callable[[], None] | None]], color: str = RED):
        top = tk.Toplevel(root)
        self.top = top
        self._handled = False
        top.title(title)
        top.configure(bg=CARD)
        dark_title_bar(top)
        top.resizable(False, False)
        top.attributes("-topmost", True)
        head = tk.Frame(top, bg=color)
        head.pack(fill="x")
        tk.Label(head, text=title, bg=color, fg="white", font=(FONT, 14, "bold"),
                 anchor="w").pack(fill="x", padx=16, pady=10)
        tk.Label(top, text=message, bg=CARD, fg=FG, justify="left", wraplength=px(520),
                 font=(FONT, 10), anchor="w").pack(fill="x", padx=16, pady=14)
        row = tk.Frame(top, bg=CARD)
        row.pack(fill="x", padx=16, pady=(0, 14))
        for label, cb in buttons:
            ttk.Button(row, text=label, command=lambda c=cb: self._click(c),
                       style="Big.TButton").pack(side="left", padx=(0, 6))
        top.protocol("WM_DELETE_WINDOW", lambda: self._click(buttons[-1][1] if buttons else None))
        top.update_idletasks()
        sw, sh = top.winfo_screenwidth(), top.winfo_screenheight()
        w, h = top.winfo_reqwidth(), top.winfo_reqheight()
        top.geometry(f"+{(sw - w) // 2}+{(sh - h) // 3}")
        top.lift()
        top.focus_force()
        try:
            top.bell()
        except tk.TclError:
            pass

    def _click(self, cb):
        # Stejnou akci nabízí i oznámení Windows – provést jen jednou (druhé kliknutí by např. znovu
        # přesouvalo do karantény už odstraněný soubor).
        if self._handled:
            return
        self._handled = True
        try:
            self.top.destroy()
        except tk.TclError:
            pass
        if cb:
            cb()
