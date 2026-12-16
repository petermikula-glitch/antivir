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
    HOVER = "#3a4456"
    ACCENT, ACCENT_HOVER, ACCENT_PRESSED = "#4c8dff", "#6aa0ff", "#3b78e7"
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
    HOVER = "#dde3ec"
    ACCENT, ACCENT_HOVER, ACCENT_PRESSED = "#2f6fdf", "#4a83e8", "#255bc0"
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


def _palette_styles(root: tk.Tk, style: ttk.Style) -> None:
    """Plochý vzhled (motiv clam) v barvách zvoleného světlého nebo tmavého režimu."""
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
    style.configure("TButton", background=BUTTON, foreground=FG, bordercolor=BORDER, lightcolor=BUTTON,
                    darkcolor=BUTTON, focuscolor=BUTTON, padding=(12, 5), relief="flat")
    style.map("TButton", background=[("disabled", BG), ("pressed", BORDER), ("active", HOVER)],
              lightcolor=[("pressed", BORDER), ("active", HOVER)], darkcolor=[("pressed", BORDER), ("active", HOVER)],
              foreground=[("disabled", GRAY)])
    for name in ("TEntry", "TCombobox", "TSpinbox"):
        style.configure(name, fieldbackground=FIELD, foreground=FG, background=BUTTON, arrowcolor=FG,
                        bordercolor=BORDER, lightcolor=FIELD, darkcolor=FIELD, padding=4)
        style.map(name, fieldbackground=[("readonly", FIELD), ("disabled", BG)],
                  foreground=[("disabled", GRAY)], selectbackground=[("focus", SELECT)],
                  bordercolor=[("focus", ACCENT)], lightcolor=[("focus", ACCENT)])
    style.configure("TCheckbutton", indicatorbackground=FIELD, indicatorforeground=FG)
    style.map("TCheckbutton", background=[("active", BG)], indicatorbackground=[("selected", SELECT)])
    style.configure("TRadiobutton", indicatorbackground=FIELD)
    style.map("TRadiobutton", background=[("active", BG)], indicatorbackground=[("selected", SELECT)])
    style.configure("Treeview", background=FIELD, fieldbackground=FIELD, foreground=FG, bordercolor=BORDER)
    style.map("Treeview", background=[("selected", SELECT)], foreground=[("selected", "#ffffff")])
    style.configure("Treeview.Heading", background=CARD, foreground=FG, bordercolor=BORDER, relief="flat")
    style.map("Treeview.Heading", background=[("active", BUTTON)])
    style.configure("TNotebook", background=BG, bordercolor=BORDER, lightcolor=CARD, darkcolor=CARD,
                    tabmargins=(0, 0, 0, 0))
    style.configure("TNotebook.Tab", background=BG, foreground=GRAY, bordercolor=BORDER, lightcolor=BG,
                    darkcolor=BG, padding=(12, 6))
    style.map("TNotebook.Tab", background=[("selected", CARD), ("active", HOVER)],
              foreground=[("selected", FG)], lightcolor=[("selected", ACCENT)])
    style.configure("TFrame", background=BG)
    # Motiv clam kreslí zakázané prvky (i posuvník, když není co posouvat) světle – přebarvit.
    style.map(".", background=[("disabled", BG), ("active", BUTTON)], foreground=[("disabled", GRAY)])
    style.configure("TScrollbar", background=BUTTON, troughcolor=BG, bordercolor=BG, arrowcolor=GRAY)
    style.map("TScrollbar", background=[("disabled", BG), ("pressed", SELECT), ("active", HOVER)])
    style.configure("TProgressbar", background=ACCENT, troughcolor=BUTTON, bordercolor=BUTTON, lightcolor=ACCENT,
                    darkcolor=ACCENT)
    style.configure("TLabelframe", bordercolor=BORDER)
    # Zvýrazněná tlačítka (hlavní akce, doporučená volba v poplachu).
    for name, font in (("Accent.TButton", (FONT, 11, "bold")), ("Recommended.TButton", (FONT, 10, "bold"))):
        style.configure(name, background=ACCENT, foreground="#ffffff", bordercolor=ACCENT, lightcolor=ACCENT,
                        darkcolor=ACCENT, focuscolor=ACCENT, font=font)
        style.map(name, background=[("disabled", BUTTON), ("pressed", ACCENT_PRESSED), ("active", ACCENT_HOVER)],
                  lightcolor=[("pressed", ACCENT_PRESSED), ("active", ACCENT_HOVER)],
                  darkcolor=[("pressed", ACCENT_PRESSED), ("active", ACCENT_HOVER)],
                  bordercolor=[("pressed", ACCENT_PRESSED), ("active", ACCENT_HOVER)],
                  foreground=[("disabled", GRAY)])
    _switch_style(root, style)


def _switch_images(size: tuple[int, int]) -> dict:
    """Obrázky přepínače ve stylu Windows 11 (vyhlazené – kreslí se ve 4× větším rozlišení)."""
    from PIL import Image, ImageDraw

    w, h = size
    gap = max(6, h // 2)  # mezera mezi přepínačem a textem (průhledná část obrázku)
    k = 4
    out = {}
    for name, fill, outline, knob, on in (
            ("off", None, GRAY, GRAY, False), ("off_hover", None, FG, FG, False),
            ("off_dis", None, BORDER, BORDER, False), ("on", ACCENT, ACCENT, "#ffffff", True),
            ("on_hover", ACCENT_HOVER, ACCENT_HOVER, "#ffffff", True), ("on_dis", BORDER, BORDER, CARD, True)):
        img = Image.new("RGBA", ((w + gap) * k, h * k), (0, 0, 0, 0))
        d = ImageDraw.Draw(img)
        line = max(k, int(round(1.5 * k * _SCALE)))
        d.rounded_rectangle((line // 2, line // 2, w * k - 1 - line // 2, h * k - 1 - line // 2), radius=h * k // 2,
                            fill=fill, outline=outline, width=line)
        r = int(h * k * (0.3 if on else 0.24))
        cx = w * k - h * k // 2 if on else h * k // 2
        cy = h * k // 2
        d.ellipse((cx - r, cy - r, cx + r, cy + r), fill=knob)
        out[name] = img.resize((w + gap, h), Image.LANCZOS)
    return out


def _switch_style(root: tk.Tk, style: ttk.Style) -> None:
    """Všechna zaškrtávací pole se vykreslí jako přepínače (zapnuto/vypnuto) ve stylu Windows 11."""
    try:
        from PIL import ImageTk

        imgs = {k: ImageTk.PhotoImage(v, master=root) for k, v in _switch_images((px(40), px(20))).items()}
        style.element_create("Switch.indicator", "image", imgs["off"],
                             ("disabled", "selected", imgs["on_dis"]), ("disabled", imgs["off_dis"]),
                             ("active", "selected", imgs["on_hover"]), ("selected", imgs["on"]),
                             ("active", imgs["off_hover"]), sticky="")
        style.layout("TCheckbutton", [("Checkbutton.padding", {"sticky": "nswe", "children": [
            ("Switch.indicator", {"side": "left", "sticky": ""}),
            ("Checkbutton.focus", {"side": "left", "sticky": "w", "children": [
                ("Checkbutton.label", {"sticky": "nswe"})]})]})])
        style.configure("TCheckbutton", padding=(0, 3))
        root._switch_images = imgs  # odkaz, jinak by obrázky smazal garbage collector
    except Exception:  # bez Pillow zůstanou běžná zaškrtávací pole
        pass


def setup_styles(root: tk.Tk) -> ttk.Style:
    init_scaling(root)
    style = ttk.Style(root)
    if "clam" in style.theme_names():
        style.theme_use("clam")
    root.configure(bg=BG)
    _palette_styles(root, style)
    if DARK:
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
    style.configure("TButton", font=(FONT, 10))
    style.configure("Big.TButton", font=(FONT, 10), padding=(14, 8))
    style.configure("Accent.TButton", padding=(20, 10))
    style.configure("Recommended.TButton", padding=(14, 8))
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
    lb = tk.Listbox(row, height=height, font=(FONT, 9), relief="flat", borderwidth=0, bg=FIELD, fg=FG,
                    highlightthickness=1, highlightbackground=BORDER, highlightcolor=ACCENT)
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


class ScrollArea(ttk.Frame):
    """Svisle posouvatelný obsah (`body`); posuvník se ukáže, jen když se obsah do okna nevejde."""

    def __init__(self, parent):
        super().__init__(parent)
        self.canvas = tk.Canvas(self, bg=BG, highlightthickness=0, borderwidth=0)
        self.bar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.body = ttk.Frame(self.canvas)
        self._win = self.canvas.create_window(0, 0, window=self.body, anchor="nw")
        self.canvas.configure(yscrollcommand=self.bar.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.body.bind("<Configure>", lambda e: self._update())
        self.canvas.bind("<Configure>", self._resize)
        self.bind_all("<MouseWheel>", self._wheel, add="+")

    def _resize(self, event) -> None:
        self.canvas.itemconfigure(self._win, width=event.width)
        self._update()

    def needs_scroll(self) -> bool:
        return self.body.winfo_reqheight() > self.canvas.winfo_height() + 1

    def _update(self) -> None:
        self.canvas.configure(scrollregion=(0, 0, self.canvas.winfo_width(), self.body.winfo_reqheight()))
        need = self.needs_scroll()
        if need and not self.bar.winfo_ismapped():
            self.bar.pack(side="right", fill="y", before=self.canvas)
        elif not need and self.bar.winfo_ismapped():
            self.bar.pack_forget()
            self.canvas.yview_moveto(0)

    def _wheel(self, event) -> None:
        if not self.bar.winfo_ismapped():
            return
        try:
            under = self.winfo_containing(event.x_root, event.y_root)
        except (tk.TclError, KeyError):
            return
        if under is None or not str(under).startswith(str(self)):
            return
        if isinstance(under, (ttk.Treeview, tk.Text, tk.Listbox)):
            return  # tabulky a seznamy se posouvají samy
        step = -1 if event.delta > 0 else 1
        self.canvas.yview_scroll(step * max(1, abs(event.delta) // 120) * 3, "units")


def draw_score_ring(canvas: tk.Canvas, value: int | None, size: int, color: str) -> None:
    """Kruhový ukazatel skóre zabezpečení 0–100 (None = zatím nezjištěno)."""
    canvas.delete("all")
    w = max(4, size // 9)
    pad = w // 2 + 2
    canvas.create_oval(pad, pad, size - pad, size - pad, outline=BORDER, width=w)
    if value is not None and value > 0:
        extent = -359.9 * max(0, min(100, value)) / 100
        canvas.create_arc(pad, pad, size - pad, size - pad, start=90, extent=extent, style="arc",
                          outline=color, width=w)
    canvas.create_text(size // 2, size // 2, text="?" if value is None else str(value),
                       fill=color if value is not None else GRAY, font=(FONT, max(10, size // 5), "bold"))


def draw_activity_chart(canvas: tk.Canvas, days: list[tuple[str, int, int]], width: int, height: int) -> None:
    """Sloupcový graf zachycených hrozeb (červeně) a upozornění (oranžově) po dnech."""
    canvas.delete("all")
    if not days or width < 40:
        return
    label_h = px(14)
    chart_h = height - label_h
    gap = max(1, px(2))
    bar_w = max(2, (width - gap * (len(days) - 1)) / len(days))
    top = max(1, max(t + w for _, t, w in days))
    for i, (_day, threats, warns) in enumerate(days):
        x0 = i * (bar_w + gap)
        x1 = x0 + bar_w
        y = chart_h
        if threats + warns == 0:
            canvas.create_rectangle(x0, chart_h - px(2), x1, chart_h, fill=BORDER, outline="")
            continue
        for count, color in ((threats, RED), (warns, ORANGE)):
            if count:
                h = max(px(3), (chart_h - px(4)) * count / top)
                canvas.create_rectangle(x0, y - h, x1, y, fill=color, outline="")
                y -= h
    font = (FONT, 8)
    canvas.create_text(0, height, text=days[0][0], anchor="sw", fill=GRAY, font=font)
    canvas.create_text(width, height, text="dnes", anchor="se", fill=GRAY, font=font)


class ActionDialog:
    """Výrazné okno s poplachem a tlačítky akcí (zobrazí se i při skrytém hlavním okně)."""

    def __init__(self, root: tk.Tk, title: str, message: str,
                 buttons: list[tuple[str, Callable[[], None] | None]], color: str = RED,
                 recommended: int | None = 0, bell: bool = True):
        """`recommended` = index doporučeného tlačítka (zvýrazní se a spustí klávesou Enter), None = žádné."""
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
        if recommended is not None and 0 <= recommended < len(buttons) and buttons[recommended][1] is not None:
            tk.Label(top, text=f"Doporučujeme: {buttons[recommended][0]}", bg=CARD, fg=ACCENT, anchor="w",
                     font=(FONT, 9, "bold")).pack(fill="x", padx=16, pady=(0, 6))
        else:
            recommended = None
        row = tk.Frame(top, bg=CARD)
        row.pack(fill="x", padx=16, pady=(0, 14))
        for i, (label, cb) in enumerate(buttons):
            btn = ttk.Button(row, text=label, command=lambda c=cb: self._click(c),
                             style="Recommended.TButton" if i == recommended else "Big.TButton")
            btn.pack(side="left", padx=(0, 6))
            if i == recommended:
                top.bind("<Return>", lambda e, c=cb: self._click(c))
                btn.focus_set()
        top.protocol("WM_DELETE_WINDOW", lambda: self._click(buttons[-1][1] if buttons else None))
        top.update_idletasks()
        sw, sh = top.winfo_screenwidth(), top.winfo_screenheight()
        w, h = top.winfo_reqwidth(), top.winfo_reqheight()
        top.geometry(f"+{(sw - w) // 2}+{(sh - h) // 3}")
        top.lift()
        top.focus_force()
        if bell:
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


# ------------------------------------------------------------ ikony menu
# Znaky písma ikon Windows (Segoe Fluent Icons ve Windows 11, Segoe MDL2 Assets ve Windows 10).
NAV_ICONS = {"overview": "\ue80f", "scan": "\ue721", "protection": "\uea18", "defender": "\uebe8",
             "security": "\ue8d7", "browser": "\ue774", "system": "\ue9f5", "cleaner": "\uea99",
             "quarantine": "\ue72e", "tools": "\ue90f", "update": "\ue895", "settings": "\ue713",
             "log": "\ue81c"}


def icon_font_path() -> str | None:
    import os

    fonts = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Fonts")
    for name in ("SegoeIcons.ttf", "segmdl2.ttf"):
        path = os.path.join(fonts, name)
        if os.path.isfile(path):
            return path
    return None


def icon_image(char: str, size: int, color: str, font_path: str | None = None):
    """Ikona z písma Windows jako obrázek Pillow (None, když písmo chybí)."""
    path = font_path or icon_font_path()
    if not path:
        return None
    try:
        from PIL import Image, ImageDraw, ImageFont

        font = ImageFont.truetype(path, size)
        img = Image.new("RGBA", (size + 2, size + 2), (0, 0, 0, 0))
        ImageDraw.Draw(img).text((1, 1), char, font=font, fill=color)
        return img if img.getbbox() else None
    except Exception:
        return None
