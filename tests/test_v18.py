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
    from antivir import winutil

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
        assert n[0] == p[0], f
        if n[0] == "Valid":
            assert n[1] == p[1], f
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
