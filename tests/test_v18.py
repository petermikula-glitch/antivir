"""Verze 1.8: rychlé podpisy, zranitelné ovladače, vysvětlení nálezů, doporučené akce, vzhled."""

import ctypes
import os
import shutil
import sys

import pytest

win = pytest.mark.skipif(sys.platform != "win32", reason="jen Windows")


# ------------------------------------------------------------ podpisy
def test_status_codes():
    from antivir import authenticode as a

    assert a.status_from_code(0) == "Valid"
    assert a.status_from_code(-2146762496) == "NotSigned"        # TRUST_E_NOSIGNATURE (záporné LONG)
    assert a.status_from_code(0x80096010) == "HashMismatch"
    assert a.status_from_code(0x800B0109) == "NotTrusted"
    assert a.status_from_code(0x12345) == "UnknownError"


def _system_files():
    system = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    names = ["ntoskrnl.exe", "kernel32.dll", "notepad.exe", "cmd.exe", "svchost.exe", "calc.exe", "user32.dll",
             "msiexec.exe", "wininet.dll", "drivers\\tcpip.sys"]
    return [os.path.join(system, n) for n in names if os.path.isfile(os.path.join(system, n))]


@win
def test_native_matches_powershell(tmp_path):
    from antivir import scanner, winutil

    unsigned = tmp_path / "nepodepsany.exe"
    unsigned.write_bytes(b"MZ" + b"\0" * 4096)
    tampered = tmp_path / "upraveny.exe"
    shutil.copy(sys.executable, tampered)
    data = bytearray(tampered.read_bytes())
    data[len(data) // 3] ^= 0xFF  # změna uprostřed podepsaného souboru
    tampered.write_bytes(bytes(data))
    files = _system_files() + [sys.executable, str(unsigned), str(tampered)]
    native = winutil.get_signatures(files)
    ps = winutil.get_signatures(files, native=False)
    for f in files:
        key = os.path.normcase(os.path.abspath(f))
        n, p = native.get(key), ps.get(key)
        print(f, n, p)
        assert n is not None and p is not None, f
        if f == str(unsigned):
            # neplatný program: PowerShell hlásí UnknownError, nativní ověření (správně) NotSigned
            assert n[0] == "NotSigned" and p[0] in ("NotSigned", "UnknownError"), f
            continue
        assert n[0] == p[0], f
        if n[0] == "Valid":
            # PowerShell dává přednost podpisu z katalogu, nativní ověření vloženému podpisu – u souborů
            # Windows se tak liší jen jméno certifikátu Microsoftu („Microsoft Windows“ / „… Publisher“).
            microsoft = [any(t.lower() in (x or "").lower() for t in scanner.TRUSTED_SIGNERS) for x in (n[1], p[1])]
            assert n[1] == p[1] or microsoft == [True, True], f
    assert native[os.path.normcase(str(unsigned))][0] == "NotSigned"
    assert native[os.path.normcase(str(tampered))][0] == "HashMismatch"


@win
def test_catalog_signed_file():
    """Aspoň jeden systémový soubor je podepsán jen katalogem – ten musí vyjít jako platný."""
    import msvcrt

    from antivir import authenticode as a

    catalog_only = []
    for f in _system_files():
        with open(f, "rb") as fh:
            fi = a.WINTRUST_FILE_INFO()
            fi.cbStruct = ctypes.sizeof(fi)
            fi.pcwszFilePath = f
            fi.hFile = a.wintypes.HANDLE(msvcrt.get_osfhandle(fh.fileno()))
            code, _ = a._verify(ctypes.pointer(fi), a.WTD_CHOICE_FILE)
        if a.status_from_code(code) == "NotSigned":
            catalog_only.append(f)
    print("jen katalog:", catalog_only)
    if not catalog_only:
        pytest.skip("žádný soubor podepsaný jen katalogem")
    for f in catalog_only:
        status, signer = a.verify_file(f)
        assert status == "Valid" and "Microsoft" in signer, (f, status, signer)


@win
def test_native_is_fast():
    import time

    from antivir import winutil

    files = _system_files()
    start = time.monotonic()
    winutil.get_signatures(files)
    assert time.monotonic() - start < 5


# ------------------------------------------------- zneužitelné ovladače
SAMPLE = [
    {"Id": "1", "Category": "vulnerable driver", "Tags": ["RTCore64.sys"],
     "KnownVulnerableSamples": [{"Filename": "RTCore64.sys", "SHA256": "A" * 64, "MD5": "b" * 32,
                                 "Authentihash": {"SHA256": "c" * 64, "MD5": "d" * 32}}]},
    {"Id": "2", "Category": "malicious", "Tags": ["zlo.sys"],
     "KnownVulnerableSamples": [{"OriginalFilename": "zlo.sys", "SHA256": "e" * 64},
                                {"Filename": "", "SHA256": "neplatny"}]},
    {"Id": "3", "Category": "vulnerable driver", "KnownVulnerableSamples": None},
]


def test_parse_loldrivers():
    from antivir import drivers

    h = drivers.parse(SAMPLE)
    assert h["a" * 64] == ["vulnerable", "RTCore64.sys"]
    assert h["c" * 64] == ["vulnerable", "RTCore64.sys"]  # i otisk Authenticode
    assert h["e" * 64] == ["malicious", "zlo.sys"]
    assert len(h) == 3
    assert drivers.parse({"drivers": SAMPLE}) == h
    assert drivers.parse("nesmysl") == {}


def test_driver_list_update_and_lookup(tmp_path):
    import io
    import json

    from antivir import drivers

    big = SAMPLE + [{"Category": "vulnerable driver",
                     "KnownVulnerableSamples": [{"Filename": f"d{i}.sys", "SHA256": f"{i:064x}"}]}
                    for i in range(200)]

    class Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    dl = drivers.DriverList(tmp_path / "d.json")
    assert dl.due() and len(dl) == 0
    n = dl.update(opener=lambda req, timeout=0: Resp(json.dumps(big).encode()))
    assert n == 203 and not dl.due()
    again = drivers.DriverList(tmp_path / "d.json")
    assert again.lookup("A" * 64) == ("vulnerable", "RTCore64.sys")
    with pytest.raises(ValueError):  # podezřele malý seznam se nepoužije
        dl.update(opener=lambda req, timeout=0: Resp(json.dumps(SAMPLE).encode()))
    assert len(dl) == 203


def test_scanner_flags_vulnerable_driver_even_if_signed(tmp_path, monkeypatch):
    import hashlib

    monkeypatch.setenv("ANTIVIR_HOME", str(tmp_path / "home"))
    from antivir import drivers
    from antivir.config import Settings
    from antivir.engine import Engine

    data = b"MZ" + b"ovladac" * 100
    f = tmp_path / "RTCore64.sys"
    f.write_bytes(data)
    eng = Engine(Settings(tmp_path / "home" / "settings.json"))
    eng.drivers.hashes = {hashlib.sha256(data).hexdigest(): ["vulnerable", "RTCore64.sys"]}
    eng.scanner._signature_checker = lambda paths: {
        __import__("os").path.normcase(str(f)): ("Valid", "Microsoft Windows Hardware Compatibility Publisher")}
    eng.settings.set("trust_microsoft_signed", True)
    r = eng.scanner.scan_file(str(f))
    assert r.verdict == "suspicious" and "Zranitelný ovladač" in r.description
    eng.drivers.hashes = {hashlib.sha256(data).hexdigest(): ["malicious", "zlo.sys"]}
    assert eng.scanner.scan_file(str(f)).verdict == "malware"
    assert isinstance(eng.drivers, drivers.DriverList)


def test_check_installed_and_security_check(tmp_path):
    import hashlib

    from antivir import drivers, security_check

    good, bad = tmp_path / "ok.sys", tmp_path / "rt.sys"
    good.write_bytes(b"dobry")
    bad.write_bytes(b"zranitelny")
    dl = drivers.DriverList(tmp_path / "d.json")
    dl.hashes = {hashlib.sha256(b"zranitelny").hexdigest(): ["vulnerable", "RTCore64.sys"]}
    hits = drivers.check_installed(dl, {"OkSvc": str(good), "RTCore64": str(bad)})
    assert [(h.service, h.name) for h in hits] == [("RTCore64", "RTCore64.sys")]
    checks = {c.id: c for c in security_check.evaluate({"vuln_drivers": [
        {"name": "RTCore64.sys", "path": str(bad), "service": "RTCore64", "category": "vulnerable"}]})}
    assert checks["vuln_drivers"].status == security_check.BAD
    assert checks["vuln_drivers"].fix_label
    ok = {c.id: c for c in security_check.evaluate({"vuln_drivers": []})}
    assert ok["vuln_drivers"].status == security_check.OK
    assert "vuln_drivers" not in {c.id for c in security_check.evaluate({"vuln_drivers": None})}
    assert "sc.exe config 'RTCore64' start= disabled" in drivers.disable_script("RTCore64")


# ------------------------------------------------------------ vysvětlení nálezu
def test_explain_certainty_and_text():
    from antivir.explain import LIKELY, MAYBE, SURE, explain

    e = explain("signatura: Win.Trojan.Agent; heuristika: zabalený soubor")
    assert e.certainty == SURE and e.title == "Soubor je škodlivý"
    assert len(e.reasons) == 2 and "abuse.ch" in e.reasons[0]
    assert e.text.startswith("Proč:") and "• " in e.text and "Doporučujeme" in e.text

    e = explain("yara: Lumma_Stealer (v archivu: setup.exe)")
    assert e.certainty == LIKELY and "„setup.exe“" in e.reasons[0]
    assert "přesunout do karantény" in e.advice

    e = explain("heuristika: dvojitá přípona")
    assert e.certainty == MAYBE and "VirusTotal" in e.advice

    e = explain("ovladače: Zranitelný ovladač zneužívaný k vypnutí antiviru (RTCore64.sys)")
    assert e.certainty == LIKELY and "LOLDrivers" in e.reasons[0]
    assert explain("ovladače: Škodlivý ovladač jádra (x.sys)").certainty == SURE

    assert explain("").title == "Bez nálezu"
    assert explain("něco neznámého").reasons == ["něco neznámého"]


def test_explain_in_quarantine():
    from antivir.explain import explain

    sure = explain("signatura: X", in_quarantine=True)
    assert "smazat natrvalo" in sure.advice and "přesunout" not in sure.advice
    likely = explain("yara: Y", in_quarantine=True)
    assert "ponechat v karanténě" in likely.advice and "Obnovit a už nehlásit" in likely.advice
    maybe = explain("heuristika: Z", in_quarantine=True)
    assert maybe.title == "Soubor je podezřelý" and "Obnovit a už nehlásit" in maybe.advice


# ------------------------------------------------------------ vzhled
def test_switch_images():
    pytest.importorskip("PIL")
    pytest.importorskip("tkinter")
    from antivir.gui import common

    imgs = common._switch_images((40, 20))
    assert set(imgs) == {"off", "off_hover", "off_dis", "on", "on_hover", "on_dis"}
    for img in imgs.values():
        assert img.size == (40 + 10, 20) and img.mode == "RGBA"
        # vpravo je průhledná mezera před textem
        assert img.getpixel((45, 10))[3] == 0
    on, off = imgs["on"], imgs["off"]
    # u zapnutého je jezdec vpravo (bílý), u vypnutého vlevo
    assert on.getpixel((30, 10))[:3] == (255, 255, 255)
    assert off.getpixel((30, 10))[3] < 50


def _tk_root():
    tk = pytest.importorskip("tkinter")
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("bez displeje")
    root.withdraw()
    return root


def test_action_dialog_recommended():
    root = _tk_root()
    try:
        from tkinter import ttk

        from antivir.gui import common

        common.setup_styles(root)
        done = []
        d = common.ActionDialog(root, "Titulek", "Zpráva", [("Karanténa", lambda: done.append("q")),
                                                            ("Ignorovat", None)], recommended=0, bell=False)
        buttons = [w for w in d.top.winfo_children() for w in w.winfo_children() if isinstance(w, ttk.Button)]
        assert [b.cget("style") for b in buttons] == ["Recommended.TButton", "Big.TButton"]
        labels = [w.cget("text") for w in d.top.winfo_children() if w.winfo_class() == "Label"]
        assert "Doporučujeme: Karanténa" in labels
        d.top.event_generate("<Return>")
        root.update()
        assert done == ["q"]
        # doporučené tlačítko bez akce se nezvýrazní
        d = common.ActionDialog(root, "T", "Z", [("Zavřít", None)], recommended=0, bell=False)
        labels = [w.cget("text") for w in d.top.winfo_children() if w.winfo_class() == "Label"]
        assert not any(t.startswith("Doporučujeme") for t in labels)
        d._click(None)
    finally:
        root.destroy()


@pytest.mark.skipif(sys.platform != "win32", reason="písmo ikon je jen ve Windows")
def test_nav_icons_exist_in_windows_font():
    pytest.importorskip("PIL")
    pytest.importorskip("tkinter")
    from antivir.gui import common

    path = common.icon_font_path()
    assert path, "písmo Segoe Fluent Icons / Segoe MDL2 Assets chybí"
    rendered = {}
    for key, char in common.NAV_ICONS.items():
        img = common.icon_image(char, 32, "#000000", path)
        assert img is not None, f"ikona {key} ({ord(char):X}) se nevykreslila"
        rendered[key] = img.tobytes()
    # chybějící znak by se vykreslil jako stejný náhradní obdélník
    assert len(set(rendered.values())) == len(rendered)
