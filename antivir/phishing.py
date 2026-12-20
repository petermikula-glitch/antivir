"""Podvodné přílohy SVG a HTML (phishing, „HTML smuggling“).

Obrázek SVG nebo stránka HTML v e-mailu se po otevření zobrazí v prohlížeči. Útočníci do nich
vkládají skript, který oběť přesměruje na falešné přihlášení (Microsoft 365, banka…), ukáže
formulář na heslo přímo v příloze, nebo „vyrobí“ a stáhne škodlivý soubor (HTML smuggling).

Pravidla jsou záměrně opatrná: obyčejný obrázek SVG skript neobsahuje, ale běžné webové stránky
skripty, přesměrování i formuláře mají – u HTML proto rozhoduje kombinace znaků, ne jeden znak.
Nález je vždy jen „podezřelý“ (rozhoduje uživatel).
"""

from __future__ import annotations

import re
from pathlib import PurePath

from .heuristics import SUSPICIOUS, Finding

SVG_EXT = {".svg"}
HTML_EXT = {".html", ".htm", ".shtml", ".xhtml", ".mht", ".mhtml"}
MAX_BYTES = 5 * 1024 * 1024
# Velké stránky (uložené weby, dokumentace) kontrolujeme jen na jednoznačné znaky.
SMALL_HTML = 1536 * 1024
ENGINE = "phishing"

_SVG_ROOT = re.compile(rb"^\s*(?:\xef\xbb\xbf)?(?:<\?xml[^>]*>\s*)?(?:<!--.*?-->\s*)*(?:<!DOCTYPE[^>]*>\s*)?<svg[\s>]",
                       re.I | re.S)
_HTML_ROOT = re.compile(rb"^\s*(?:\xef\xbb\xbf)?(?:<!--.*?-->\s*)*(?:<!DOCTYPE\s+html|<html[\s>]|<head[\s>]|<script[\s>])",
                        re.I | re.S)

_SCRIPT = re.compile(rb"<script[\s>]|\son(?:load|begin|end|click|mouseover|focus|error)\s*=", re.I)
_REDIRECT = re.compile(
    rb"(?:window|document|top|self|parent)\.location(?:\.href)?\s*=|location\.(?:replace|assign)\s*\(|"
    rb"location\.href\s*=|http-equiv\s*=\s*[\"']?refresh|window\.open\s*\(", re.I)
_OBFUSCATION = [
    (re.compile(rb"\batob\s*\(", re.I), "dekódování Base64"),
    (re.compile(rb"\beval\s*\(|\bnew\s+Function\s*\(", re.I), "spouštění skrytého kódu"),
    (re.compile(rb"\bunescape\s*\(|String\.fromCharCode\s*\(", re.I), "zakódovaný text"),
    (re.compile(rb"[A-Za-z0-9+/]{3000,}={0,2}|(?:\\x[0-9a-fA-F]{2}){300,}"), "dlouhý zakódovaný blok"),
]
_PASSWORD = re.compile(rb"<input[^>]+type\s*=\s*[\"']?password", re.I)
_EXFIL = re.compile(rb"\bfetch\s*\(|XMLHttpRequest|\$\.(?:ajax|post)\s*\(|sendBeacon\s*\(|"
                    rb"<form[^>]+action\s*=\s*[\"']?https?://", re.I)
_TELEGRAM = re.compile(rb"api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks", re.I)
# Soubor zabalený přímo ve stránce: odkaz data: na program/archiv se stažením…
_DATA_PAYLOAD = re.compile(rb"data:application/(?:x-msdownload|x-msdos-program|zip|x-zip-compressed|"
                           rb"x-7z-compressed|vnd\.rar|x-rar-compressed|x-iso9660-image|x-ms-shortcut|hta|"
                           rb"x-msi|java-archive)[;,]", re.I)
_DOWNLOAD = re.compile(rb"\sdownload\s*=|\.download\s*=|setAttribute\s*\(\s*[\"']download", re.I)
# …nebo skript, který dekóduje vložená data, vyrobí z nich Blob a sám ho stáhne.
_BLOB_DOWNLOAD = (re.compile(rb"new\s+Blob\s*\(", re.I), re.compile(rb"createObjectURL", re.I), _DOWNLOAD,
                  re.compile(rb"\batob\s*\(|Uint8Array\s*\(|charCodeAt", re.I))
_MS_SAVE = re.compile(rb"msSaveOrOpenBlob|navigator\.msSaveBlob", re.I)
# Vložený soubor podle začátku v base64: MZ (program), PK (zip), Rar!, 7z, OLE (msi, doc), LNK.
_DANGEROUS_B64 = (b"TVo", b"TVp", b"TVq", b"TVr", b"UEsDB", b"UmFyIR", b"N3q8ryc", b"0M8R4KGx", b"TAAAAAEUAg")
_DANGEROUS_LITERAL = re.compile(rb"[\"'`](?:TV[o-r][A-Za-z0-9+/]|UEsDB|UmFyIR|N3q8ryc|0M8R4KGx|TAAAAAEUAg)")
# Běžně vkládaná data: písma (TTF, OTF, WOFF, WOFF2), obrázky (PNG, JPEG, GIF, WebP, SVG), PDF, XML.
_BENIGN_B64 = (b"AAEAAA", b"T1RUTw", b"d09GRg", b"d09GMg", b"iVBORw0", b"/9j/", b"R0lGOD", b"UklGR", b"PHN2Zy",
               b"JVBERi", b"PD94bWwg")
_CHARCODE_ARRAY = re.compile(rb"(?:\b(?:77\s*,\s*90|80\s*,\s*75\s*,\s*3\s*,\s*4)\s*,\s*)(?:\d{1,3}\s*,\s*){500,}")
_FOREIGN_FORM = re.compile(rb"<foreignObject.*?<(?:form|iframe|input)", re.I | re.S)
_BRANDS = re.compile(
    rb"microsoft|office\s*365|outlook|onedrive|sharepoint|docusign|adobe|dropbox|wetransfer|paypal|"
    rb"netflix|apple\s*id|icloud|google|gmail|seznam|banka|banking|spo\xc5\x99itelna|\xc4\x8csob|"
    rb"raiffeisen|moneta|revolut|datov\xc3\xa1 schr\xc3\xa1nka|po\xc5\xa1ta|z\xc3\xa1silkovna|dhl|ppl", re.I)
_SAVED_PAGE = re.compile(rb"<!--\s*saved from url=", re.I)


def kind_of(path: str, data: bytes) -> str | None:
    """'svg', 'html' nebo None (podle přípony, u příloh s jinou příponou i podle obsahu)."""
    ext = PurePath(path).suffix.lower()
    head = data[:4096]
    if ext in SVG_EXT:
        return "svg"
    if ext in HTML_EXT:
        return "svg" if _SVG_ROOT.match(head) else "html"
    # Přílohy se schválně posílají s nevinnou příponou (.txt, bez přípony) – rozhodne obsah.
    if ext in ("", ".txt", ".dat", ".tmp", ".eml", ".xml"):
        if _SVG_ROOT.match(head):
            return "svg"
        if _HTML_ROOT.match(head):
            return "html"
    return None


def _text(data: bytes) -> bytes:
    sample = data[:MAX_BYTES]
    if sample[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            return sample.decode("utf-16", errors="ignore").encode("utf-8", errors="ignore")
        except Exception:
            return sample
    return sample


class _Doc:
    """Text souboru a jeho malá písmena – drahé regulární výrazy (bez ohledu na velikost písmen) se
    spouštějí, jen když text obsahuje některé z klíčových slov (rychlé i u několikamegabajtových souborů)."""

    def __init__(self, text: bytes):
        self.text = text
        self.low = text.lower()

    def find(self, pattern: re.Pattern, *needles: bytes):
        if needles and not any(n in self.low for n in needles):
            return None
        return pattern.search(self.text)


_OBF_NEEDLES = ((b"atob",), (b"eval", b"function"), (b"unescape", b"fromcharcode"), ())
_REDIRECT_NEEDLES = (b"location", b"refresh", b"window.open")


def _obfuscation(doc: _Doc) -> list[str]:
    return [label for (pattern, label), needles in zip(_OBFUSCATION, _OBF_NEEDLES) if doc.find(pattern, *needles)]


def _embedded_payload(doc: _Doc, min_len: int) -> bool:
    """Je ve stránce vložený zakódovaný soubor? Program/archiv (podle hlavičky) v řetězci libovolné délky,
    nebo dlouhý blok neznámých (třeba zašifrovaných) dat. Písma, obrázky a PDF (např. knihovna pdfmake
    s vloženým písmem) se nepočítají – webové aplikace je vkládají běžně."""
    if _DANGEROUS_LITERAL.search(doc.text):
        return True
    for m in re.finditer(rb"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{%d,}" % min_len, doc.text):
        run = m.group(0)
        if run.startswith(_DANGEROUS_B64):
            return True
        before = doc.text[max(0, m.start() - 48):m.start()].lower()
        if run.startswith(_BENIGN_B64) or b"data:image/" in before or b"data:font/" in before \
                or b"font" in before:
            continue
        return True
    return bool(_CHARCODE_ARRAY.search(doc.text))


def _smuggling(doc: _Doc) -> bool:
    """Stránka sama vyrobí a stáhne soubor. Odkaz data:application/(exe, zip…) ke stažení stačí; skript
    s Blob/createObjectURL umí i běžné aplikace (export CSV, PDF) – u něj musí být vložený i soubor."""
    if doc.find(_DATA_PAYLOAD, b"data:application/") and doc.find(_DOWNLOAD, b"download"):
        return True
    scripted = bool(doc.find(_MS_SAVE, b"mssave")) \
        or (all(n in doc.low for n in (b"blob", b"createobjecturl", b"download"))
            and all(p.search(doc.text) for p in _BLOB_DOWNLOAD))
    if not scripted:
        return False
    return _embedded_payload(doc, 60000 if len(doc.text) > SMALL_HTML else 4000)


def _password(doc: _Doc) -> bool:
    return bool(doc.find(_PASSWORD, b"password"))


def _telegram(doc: _Doc) -> bool:
    return bool(doc.find(_TELEGRAM, b"api.telegram.org", b"discord"))


def _exfil(doc: _Doc) -> bool:
    return bool(doc.find(_EXFIL, b"fetch", b"xmlhttprequest", b"$.", b"sendbeacon", b"action"))


def check_svg(doc: _Doc) -> list[str]:
    """Důvody, proč je obrázek SVG podvodný (prázdný seznam = v pořádku)."""
    scripted = bool(doc.find(_SCRIPT, b"<script", b" on"))
    reasons = []
    if doc.find(_FOREIGN_FORM, b"<foreignobject"):
        reasons.append("obrázek obsahuje vložený formulář nebo stránku")
    if scripted:
        if _smuggling(doc):
            reasons.append("skript v obrázku vytvoří a stáhne soubor (HTML smuggling)")
        if _telegram(doc):
            reasons.append("odesílá data na Telegram/Discord")
        if doc.find(_REDIRECT, *_REDIRECT_NEEDLES):
            reasons.append("skript v obrázku automaticky přesměruje na jinou stránku")
        if _password(doc):
            reasons.append("formulář na heslo")
        obf = _obfuscation(doc)
        if obf:
            reasons.append("skrytý kód v obrázku (" + ", ".join(obf[:2]) + ")")
    return reasons


def check_html(doc: _Doc) -> list[str]:
    """Důvody, proč je stránka HTML podvodná (prázdný seznam = v pořádku)."""
    reasons = []
    if _smuggling(doc):
        reasons.append("stránka sama vytvoří a stáhne soubor (HTML smuggling)")
    password = _password(doc)
    if _telegram(doc) and (password or _exfil(doc)):
        reasons.append("odesílá zadané údaje na Telegram/Discord")
    if reasons:
        return reasons + (["formulář na heslo"] if password else [])
    if len(doc.text) > SMALL_HTML or _SAVED_PAGE.search(doc.text[:4096]):
        return []
    if password and _exfil(doc):
        extra = []
        obf = _obfuscation(doc)
        if len(obf) >= 2:
            extra.append("skrytý kód (" + ", ".join(obf[:2]) + ")")
        brand = _BRANDS.search(doc.text)
        if brand and (obf or doc.find(_REDIRECT, *_REDIRECT_NEEDLES)):
            extra.append(f"napodobuje přihlášení ({brand.group(0).decode('utf-8', 'ignore').strip()})")
        if extra:
            return ["formulář na heslo odesílaný jinam"] + extra
    return []


_PACKAGE_DIRS = ("node_modules", "npm-cache", ".npm", "site-packages", ".cargo", "pnpm-store", ".yarn")


def in_package_cache(path: str) -> bool:
    """Soubory balíčků pro vývojáře (npm, pip…): nástroje a jejich testovací stránky, ne podvodné e-maily."""
    parts = {p.lower() for p in re.split(r"[\\/]", path)}
    return any(d in parts for d in _PACKAGE_DIRS)


def check_phishing(path: str, data: bytes) -> list[Finding]:
    if in_package_cache(path):
        return []
    kind = kind_of(path, data)
    if kind is None:
        return []
    doc = _Doc(_text(data))
    if kind == "svg":
        reasons = check_svg(doc)
        label = "Podvodný obrázek SVG"
    else:
        reasons = check_html(doc)
        label = "Podvodná stránka HTML"
    if not reasons:
        return []
    return [Finding(SUSPICIOUS, ENGINE, f"{label}: " + ", ".join(reasons[:3]))]
