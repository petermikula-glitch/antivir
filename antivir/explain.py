"""Srozumitelné vysvětlení nálezu: proč byl soubor označen a co s ním dělat.

Vstupem je text detekce (u skenu i v karanténě ve tvaru „engine: název; engine: název“),
takže vysvětlení funguje i pro starší položky karantény.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

SURE, LIKELY, MAYBE = "sure", "likely", "maybe"

_ARCHIVE = re.compile(r"\s*\(v archivu: (.+)\)\s*$")


@dataclass
class Explanation:
    title: str
    certainty: str                       # sure / likely / maybe
    reasons: list[str] = field(default_factory=list)
    advice: str = ""

    @property
    def text(self) -> str:
        parts = ["Proč:"] + [f"• {r}" for r in self.reasons] + ["", self.advice]
        return "\n".join(parts).strip()


def _split(description: str) -> list[tuple[str, str]]:
    """„signatura: X; yara: Y“ → [("signatura", "X"), ("yara", "Y")]."""
    out = []
    for part in (description or "").split("; "):
        part = part.strip()
        if not part:
            continue
        engine, sep, name = part.partition(": ")
        if not sep:
            engine, name = "", part
        out.append((engine.strip().lower(), name.strip()))
    return out


def _reason(engine: str, name: str) -> tuple[str, str]:
    """(jistota, věta) pro jeden nález."""
    inside = ""
    m = _ARCHIVE.search(name)
    if m:
        name, inside = name[:m.start()], f" Nalezeno uvnitř archivu v souboru „{m.group(1)}“."
    if engine == "signatura":
        return SURE, (f"Otisk souboru přesně odpovídá známému malwaru „{name}“ z databáze abuse.ch "
                      f"(MalwareBazaar, ThreatFox). Taková shoda je jistá.{inside}")
    if engine == "defender":
        return SURE, f"Soubor označil i Microsoft Defender jako „{name}“.{inside}"
    if engine == "ovladače":
        if name.lower().startswith("škodlivý"):
            return SURE, f"{name}: ovladač je na veřejném seznamu škodlivých ovladačů (LOLDrivers)."
        return LIKELY, (f"{name}. Ovladač sám malware není, ale útočníci ho nahrávají, aby z jádra Windows "
                        "vypnuli antivirus (seznam LOLDrivers). Pokud ho nepotřebuje váš hardware nebo "
                        "nainstalovaný program, odstraňte ho.")
    if engine == "makro":
        sure = "stahuje a spouští" in name
        return (SURE if sure else LIKELY), (f"Dokument obsahuje makro: {name}. Škodlivé dokumenty z e-mailu "
                                            f"jsou nejčastější způsob napadení – makra v nich nepovolujte.{inside}")
    if engine == "yara":
        return LIKELY, (f"Soubor obsahuje vzorce (řetězce a kód) typické pro „{name}“. Pravidla YARA poznají "
                        f"i nové varianty známého malwaru; výjimečně se trefí i do neškodného nástroje, "
                        f"který obsahuje podobný kód.{inside}")
    if engine == "phishing":
        return LIKELY, (f"{name}. Takové přílohy po otevření ukážou falešné přihlášení (Microsoft 365, banka, "
                        "dopravce…) nebo stáhnou malware. Obrázek ani dokument přitom skript nepotřebuje. "
                        "Přílohu neotvírejte, a pokud jste do ní už zadali heslo, hned ho změňte."
                        f"{inside}")
    if engine == "paměť":
        return LIKELY, (f"{name}. V paměti běžícího programu se našly vzorce malwaru – může jít o malware, "
                        "který žije jen v paměti, ale i o cizí data, která program zrovna zpracovává.")
    if engine == "heuristika":
        return MAYBE, (f"Soubor používá trik typický pro malware: {name}. Heuristika není jistota – "
                       f"neškodné soubory to dělají výjimečně také.{inside}")
    low = f"{engine}: {name}".lower()
    if low.startswith("virustotal"):
        return LIKELY, f"Výsledek služby VirusTotal (více antivirů): {name}."
    if low.startswith("ransomware"):
        return LIKELY, f"Program se choval jako ransomware: {name}."
    if low.startswith(("síťový štít", "ochrana hesel", "ochrana schránky", "hlídač systému")):
        return LIKELY, f"{engine.capitalize()}: {name}."
    if "past se zástupcem" in low:
        return LIKELY, f"{name}."
    return MAYBE, f"{engine.capitalize() + ': ' if engine else ''}{name}"


_ORDER = {SURE: 0, LIKELY: 1, MAYBE: 2}


def explain(description: str, in_quarantine: bool = False) -> Explanation:
    findings = _split(description)
    if not findings:
        return Explanation("Bez nálezu", MAYBE, [], "")
    reasons = [_reason(e, n) for e, n in findings]
    certainty = min((c for c, _ in reasons), key=_ORDER.get)
    if in_quarantine:
        title = {SURE: "Soubor je škodlivý", LIKELY: "Soubor je pravděpodobně nebezpečný"}.get(
            certainty, "Soubor je podezřelý")
        advice = {
            SURE: "Doporučujeme: soubor smazat natrvalo. Obnovte ho jen, pokud víte jistě, že jde o omyl.",
            LIKELY: "Doporučujeme: ponechat v karanténě. Pokud soubor znáte a důvěřujete mu, obnovte ho volbou "
                    "„Obnovit a už nehlásit“.",
        }.get(certainty, "Pokud soubor znáte a důvěřujete mu, obnovte ho volbou „Obnovit a už nehlásit“; jinak "
                         "ho ponechte v karanténě.")
        return Explanation(title, certainty, [r for _, r in reasons], advice)
    if certainty == SURE:
        title = "Soubor je škodlivý"
        advice = ("Doporučujeme: ponechat v karanténě (nebo do ní soubor přesunout) a pak smazat. "
                  "Obnovte ho jen, pokud víte jistě, že jde o omyl.")
    elif certainty == LIKELY:
        title = "Soubor je pravděpodobně nebezpečný"
        advice = ("Doporučujeme: přesunout do karantény. Nejste-li si jisti, ověřte soubor na VirusTotal. Pokud "
                  "program znáte a důvěřujete mu, můžete ho přidat do výjimek.")
    else:
        title = "Soubor je podezřelý"
        advice = ("Doporučujeme: ověřit soubor na VirusTotal. Pokud ho znáte (vlastní skript, program od známého "
                  "výrobce), přidejte ho do výjimek; jinak ho přesuňte do karantény.")
    return Explanation(title, certainty, [r for _, r in reasons], advice)
