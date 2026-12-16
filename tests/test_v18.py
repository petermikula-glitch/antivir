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
    from antivir import authenticode, winutil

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


@win
def test_zz_diag_powershell():  # DOČASNÉ – diagnostika PowerShellu na CI
    from antivir import winutil

    f = _system_files()[0]
    out = []
    for param in ("FilePath", "LiteralPath"):
        rc, text = winutil.run_powershell(
            f"Get-AuthenticodeSignature -{param} @('{f}') | ForEach-Object {{ $_.Path + '|' + [string]$_.Status }}")
        out.append(f"{param}: rc={rc} out={text.strip()[:300]!r}")
    assert False, " ;; ".join(out)
