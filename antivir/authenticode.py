"""Ověření digitálního podpisu souboru přímo funkcí Windows WinVerifyTrust (bez PowerShellu).

Dřív se podpisy zjišťovaly spuštěním PowerShellu (Get-AuthenticodeSignature), což trvalo
1–3 s na každou dávku souborů. Přímé volání trvá milisekundy. Podporuje vložený podpis
i podpis v katalogu (tak je podepsána většina systémových souborů Windows) a vrací stejné
hodnoty jako PowerShell: ("Valid" | "NotSigned" | "HashMismatch" | "NotTrusted" | "UnknownError",
jméno vydavatele). Online kontrola odvolání certifikátu se nedělá (rychlost, práce offline).
"""

from __future__ import annotations

import ctypes
import os
from ctypes import wintypes

VALID, NOT_SIGNED, HASH_MISMATCH, NOT_TRUSTED, UNKNOWN = "Valid", "NotSigned", "HashMismatch", "NotTrusted", \
    "UnknownError"

_NOT_SIGNED_CODES = {0x800B0100, 0x800B0003, 0x800B0001, 0x800B0002}  # žádný podpis / neznámý typ souboru
_HASH_CODES = {0x80096010, 0x80096011, 0x8009200D}                     # obsah nesedí s podpisem
_TRUST_CODES = {0x800B0111, 0x800B010C, 0x800B0109, 0x800B010A, 0x800B0101, 0x800B010F, 0x800B0110,
                0x80096019, 0x800B0112}


def status_from_code(code: int) -> str:
    code &= 0xFFFFFFFF
    if code == 0:
        return VALID
    if code in _NOT_SIGNED_CODES:
        return NOT_SIGNED
    if code in _HASH_CODES:
        return HASH_MISMATCH
    if code in _TRUST_CODES:
        return NOT_TRUSTED
    return UNKNOWN


class GUID(ctypes.Structure):
    _fields_ = [("Data1", ctypes.c_ulong), ("Data2", ctypes.c_ushort), ("Data3", ctypes.c_ushort),
                ("Data4", ctypes.c_ubyte * 8)]

    @classmethod
    def parse(cls, text: str) -> "GUID":
        h = text.strip("{}").replace("-", "")
        return cls(int(h[0:8], 16), int(h[8:12], 16), int(h[12:16], 16),
                   (ctypes.c_ubyte * 8)(*bytes.fromhex(h[16:32])))


WINTRUST_ACTION_GENERIC_VERIFY_V2 = GUID.parse("{00AAC56B-CD44-11d0-8CC2-00C04FC295EE}")


class WINTRUST_FILE_INFO(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD), ("pcwszFilePath", wintypes.LPCWSTR),
                ("hFile", wintypes.HANDLE), ("pgKnownSubject", ctypes.POINTER(GUID))]


class WINTRUST_CATALOG_INFO(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD), ("dwCatalogVersion", wintypes.DWORD),
                ("pcwszCatalogFilePath", wintypes.LPCWSTR), ("pcwszMemberTag", wintypes.LPCWSTR),
                ("pcwszMemberFilePath", wintypes.LPCWSTR), ("hMemberFile", wintypes.HANDLE),
                ("pbCalculatedFileHash", ctypes.POINTER(ctypes.c_ubyte)), ("cbCalculatedFileHash", wintypes.DWORD),
                ("pcCatalogContext", ctypes.c_void_p), ("hCatAdmin", wintypes.HANDLE)]


class WINTRUST_DATA(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD), ("pPolicyCallbackData", ctypes.c_void_p),
                ("pSIPClientData", ctypes.c_void_p), ("dwUIChoice", wintypes.DWORD),
                ("fdwRevocationChecks", wintypes.DWORD), ("dwUnionChoice", wintypes.DWORD),
                ("pInfo", ctypes.c_void_p), ("dwStateAction", wintypes.DWORD), ("hWVTStateData", wintypes.HANDLE),
                ("pwszURLReference", wintypes.LPCWSTR), ("dwProvFlags", wintypes.DWORD),
                ("dwUIContext", wintypes.DWORD), ("pSignatureSettings", ctypes.c_void_p)]


class CATALOG_INFO(ctypes.Structure):
    _fields_ = [("cbStruct", wintypes.DWORD), ("wszCatalogFile", wintypes.WCHAR * 260)]


class _PROVIDER_CERT(ctypes.Structure):  # začátek struktury CRYPT_PROVIDER_CERT
    _fields_ = [("cbStruct", wintypes.DWORD), ("pCert", ctypes.c_void_p)]


WTD_UI_NONE, WTD_REVOKE_NONE = 2, 0
WTD_CHOICE_FILE, WTD_CHOICE_CATALOG = 1, 2
WTD_STATEACTION_VERIFY, WTD_STATEACTION_CLOSE = 1, 2
WTD_REVOCATION_CHECK_NONE, WTD_CACHE_ONLY_URL_RETRIEVAL = 0x10, 0x1000
CERT_NAME_SIMPLE_DISPLAY_TYPE = 4
INVALID_HANDLE_VALUE = wintypes.HANDLE(-1)

_api = None


def _load():
    """Načte a popíše funkce wintrust/crypt32 (jen jednou)."""
    global _api
    if _api is not None:
        return _api
    wt = ctypes.WinDLL("wintrust", use_last_error=True)
    c32 = ctypes.WinDLL("crypt32", use_last_error=True)
    wt.WinVerifyTrust.argtypes = [wintypes.HANDLE, ctypes.POINTER(GUID), ctypes.c_void_p]
    wt.WinVerifyTrust.restype = ctypes.c_long
    wt.WTHelperProvDataFromStateData.argtypes = [wintypes.HANDLE]
    wt.WTHelperProvDataFromStateData.restype = ctypes.c_void_p
    wt.WTHelperGetProvSignerFromChain.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    wt.WTHelperGetProvSignerFromChain.restype = ctypes.c_void_p
    wt.WTHelperGetProvCertFromChain.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    wt.WTHelperGetProvCertFromChain.restype = ctypes.POINTER(_PROVIDER_CERT)
    wt.CryptCATAdminAcquireContext2.argtypes = [ctypes.POINTER(wintypes.HANDLE), ctypes.POINTER(GUID),
                                                wintypes.LPCWSTR, ctypes.c_void_p, wintypes.DWORD]
    wt.CryptCATAdminAcquireContext2.restype = wintypes.BOOL
    wt.CryptCATAdminCalcHashFromFileHandle2.argtypes = [wintypes.HANDLE, wintypes.HANDLE,
                                                        ctypes.POINTER(wintypes.DWORD),
                                                        ctypes.POINTER(ctypes.c_ubyte), wintypes.DWORD]
    wt.CryptCATAdminCalcHashFromFileHandle2.restype = wintypes.BOOL
    wt.CryptCATAdminEnumCatalogFromHash.argtypes = [wintypes.HANDLE, ctypes.POINTER(ctypes.c_ubyte), wintypes.DWORD,
                                                    wintypes.DWORD, ctypes.c_void_p]
    wt.CryptCATAdminEnumCatalogFromHash.restype = wintypes.HANDLE
    wt.CryptCATCatalogInfoFromContext.argtypes = [wintypes.HANDLE, ctypes.POINTER(CATALOG_INFO), wintypes.DWORD]
    wt.CryptCATCatalogInfoFromContext.restype = wintypes.BOOL
    wt.CryptCATAdminReleaseCatalogContext.argtypes = [wintypes.HANDLE, wintypes.HANDLE, wintypes.DWORD]
    wt.CryptCATAdminReleaseCatalogContext.restype = wintypes.BOOL
    wt.CryptCATAdminReleaseContext.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    wt.CryptCATAdminReleaseContext.restype = wintypes.BOOL
    c32.CertGetNameStringW.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                       wintypes.LPWSTR, wintypes.DWORD]
    c32.CertGetNameStringW.restype = wintypes.DWORD
    _api = (wt, c32)
    return _api


def _verify(info_ptr, choice: int) -> tuple[int, str]:
    """WinVerifyTrust nad připraveným WINTRUST_FILE_INFO / WINTRUST_CATALOG_INFO → (kód, vydavatel)."""
    wt, c32 = _load()
    data = WINTRUST_DATA()
    data.cbStruct = ctypes.sizeof(WINTRUST_DATA)
    data.dwUIChoice = WTD_UI_NONE
    data.fdwRevocationChecks = WTD_REVOKE_NONE
    data.dwUnionChoice = choice
    data.pInfo = ctypes.cast(info_ptr, ctypes.c_void_p)
    data.dwStateAction = WTD_STATEACTION_VERIFY
    data.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL
    action = WINTRUST_ACTION_GENERIC_VERIFY_V2
    code = wt.WinVerifyTrust(INVALID_HANDLE_VALUE, ctypes.byref(action), ctypes.byref(data))
    signer = ""
    try:
        if data.hWVTStateData:
            prov = wt.WTHelperProvDataFromStateData(data.hWVTStateData)
            sgnr = wt.WTHelperGetProvSignerFromChain(prov, 0, False, 0) if prov else None
            cert = wt.WTHelperGetProvCertFromChain(sgnr, 0) if sgnr else None
            if cert and cert.contents.pCert:
                buf = ctypes.create_unicode_buffer(512)
                if c32.CertGetNameStringW(cert.contents.pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, buf, 512) > 1:
                    signer = buf.value
    finally:
        data.dwStateAction = WTD_STATEACTION_CLOSE
        wt.WinVerifyTrust(INVALID_HANDLE_VALUE, ctypes.byref(action), ctypes.byref(data))
    return code & 0xFFFFFFFF, signer


def _catalog(path: str, handle) -> tuple[int, str] | None:
    """Podpis v katalogu Windows (soubor sám podpis nemá). None = soubor v žádném katalogu není."""
    wt, _ = _load()
    for algorithm in ("SHA256", "SHA1"):
        admin = wintypes.HANDLE()
        if not wt.CryptCATAdminAcquireContext2(ctypes.byref(admin), None, algorithm, None, 0):
            continue
        try:
            size = wintypes.DWORD(64)
            digest = (ctypes.c_ubyte * 64)()
            if not wt.CryptCATAdminCalcHashFromFileHandle2(admin, handle, ctypes.byref(size), digest, 0):
                continue
            cat = wt.CryptCATAdminEnumCatalogFromHash(admin, digest, size, 0, None)
            if not cat:
                continue
            try:
                info = CATALOG_INFO()
                info.cbStruct = ctypes.sizeof(CATALOG_INFO)
                if not wt.CryptCATCatalogInfoFromContext(cat, ctypes.byref(info), 0):
                    continue
                tag = bytes(digest[:size.value]).hex().upper()
                ci = WINTRUST_CATALOG_INFO()
                ci.cbStruct = ctypes.sizeof(WINTRUST_CATALOG_INFO)
                ci.pcwszCatalogFilePath = info.wszCatalogFile
                ci.pcwszMemberTag = tag
                ci.pcwszMemberFilePath = path
                ci.hMemberFile = handle
                ci.pbCalculatedFileHash = ctypes.cast(digest, ctypes.POINTER(ctypes.c_ubyte))
                ci.cbCalculatedFileHash = size.value
                ci.hCatAdmin = admin
                return _verify(ctypes.pointer(ci), WTD_CHOICE_CATALOG)
            finally:
                wt.CryptCATAdminReleaseCatalogContext(admin, cat, 0)
        finally:
            wt.CryptCATAdminReleaseContext(admin, 0)
    return None


def verify_file(path: str) -> tuple[str, str]:
    """(stav, vydavatel) jako Get-AuthenticodeSignature. Vyvolá OSError, když soubor nejde otevřít."""
    import msvcrt

    path = os.path.abspath(path)
    with open(path, "rb") as fh:
        handle = wintypes.HANDLE(msvcrt.get_osfhandle(fh.fileno()))
        fi = WINTRUST_FILE_INFO()
        fi.cbStruct = ctypes.sizeof(WINTRUST_FILE_INFO)
        fi.pcwszFilePath = path
        fi.hFile = handle
        code, signer = _verify(ctypes.pointer(fi), WTD_CHOICE_FILE)
        status = status_from_code(code)
        if status == NOT_SIGNED:
            fh.seek(0)
            cat = _catalog(path, handle)
            if cat is not None:
                code, signer = cat
                status = status_from_code(code)
    return status, (signer if status != NOT_SIGNED else "")


def available() -> bool:
    if os.name != "nt":
        return False
    try:
        _load()
        return True
    except (OSError, AttributeError):
        return False
