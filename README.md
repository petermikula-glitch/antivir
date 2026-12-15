# Antivir

Jednoduchý antivirový program pro Windows s grafickým rozhraním v češtině.

> **Důležité:** Antivir je doplněk, ne náhrada. Nechte zapnutý **Microsoft Defender**
> (je ve Windows zdarma a je výrazně silnější, protože má cloudovou analýzu, sledování chování
> a ochranu jádra systému). Antivir se jako antivirus v Centru zabezpečení Windows neregistruje,
> takže Defender zůstane aktivní, a Antivir ho navíc využívá jako druhý názor.

## Co umí

| Funkce | Popis |
|---|---|
| **Signatury** | Porovnává otisky SHA-256 souborů s databází známého malwaru z [MalwareBazaar](https://bazaar.abuse.ch) (abuse.ch). Aktualizuje se automaticky každých 12 hodin. |
| **YARA pravidla** | Hledá vzory typické pro malware (např. Mimikatz, texty výkupného ransomwaru). Vlastní pravidla stačí vložit do `%LOCALAPPDATA%\Antivir\rules`. |
| **Heuristika** | Odhalí dvojité přípony (`faktura.pdf.exe`), skryté přípony (znak RTLO) a podezřelé skripty PowerShell/VBS/BAT (stahování a spouštění kódu, vypínání Defenderu, mazání záloh). |
| **Microsoft Defender** | Programy a skripty nově objevené v reálném čase nechá zkontrolovat i Defenderem (`MpCmdRun.exe`). |
| **Ochrana v reálném čase** | Sleduje složky Stažené soubory, Plocha a Po spuštění; nové soubory hned zkontroluje a škodlivé přesune do karantény. |
| **Archivy ZIP** | Kontroluje i soubory uvnitř ZIP archivů. |
| **Karanténa** | Nalezené soubory zakóduje, takže se nedají spustit. Lze je obnovit nebo smazat. |
| **Skenování** | Rychlý sken (rizikové složky), úplný sken (všechny disky), sken vybrané složky nebo souborů. |
| **Oznamovací oblast** | Běží na pozadí u hodin, upozorní na nalezené hrozby. |

## Instalace

1. Na GitHubu otevřete záložku **Actions** → poslední úspěšný běh **Sestavení pro Windows**
   → v části **Artifacts** stáhněte **Antivir-Windows** (případně ze záložky **Releases**, pokud
   bylo vydáno).
2. Rozbalte stažený ZIP a spusťte `Antivir-Setup-1.0.0.exe`.
3. Windows SmartScreen pravděpodobně zobrazí varování „Systém Windows ochránil váš počítač“ –
   program není digitálně podepsaný (certifikát stojí stovky eur ročně). Klikněte na
   **Další informace → Přesto spustit**.
4. Instalace nevyžaduje práva správce; program se nainstaluje do
   `%LOCALAPPDATA%\Programs\Antivir`.
5. Po prvním spuštění otevřete záložku **Aktualizace** a klikněte na **Úplná aktualizace**,
   aby se stáhla celá databáze signatur (jednorázově, několik minut).

Existuje i přenosná verze `Antivir-portable-*.zip` – stačí rozbalit a spustit `Antivir.exe`.

### Auth-Key pro abuse.ch

Pokud aktualizace hlásí chybu 401/403, server vyžaduje bezplatný klíč: zaregistrujte se na
[auth.abuse.ch](https://auth.abuse.ch), zkopírujte svůj **Auth-Key** a vložte ho v záložce
**Aktualizace**.

### Ověření funkce

Stáhněte si oficiální neškodný testovací soubor EICAR z [eicar.org](https://www.eicar.org/download-anti-malware-testfile/).
Antivir (i Defender) by ho měl okamžitě zachytit.

## Omezení (upřímně)

- Detekce podle otisků pozná jen **přesně známé** soubory; nový nebo upravený malware nepozná.
  Proto je důležitý Defender, který používá cloud a analýzu chování.
- Antivir neběží jako služba jádra systému, takže **nedokáže zabránit** spuštění souboru,
  jen ho po uložení na disk co nejrychleji zkontroluje a přesune do karantény.
- Heuristika může výjimečně označit i neškodný skript jako „podezřelý“ – takové soubory se
  automaticky do karantény nepřesouvají, rozhodnete sami.

## Pro vývojáře

```bash
pip install -r requirements.txt pytest
python -m pytest                # testy
python -m antivir               # grafické rozhraní
python -m antivir scan C:\Users\me\Downloads
python -m antivir scan --quick --quarantine
python -m antivir update --full
python -m antivir quarantine list
```

Sestavení instalátoru probíhá automaticky přes GitHub Actions (`.github/workflows/build.yml`):
PyInstaller vytvoří `Antivir.exe`, Inno Setup z něj udělá instalátor. Novou verzi vydáte na
GitHubu v **Releases → Draft a new release** (nový tag např. `v1.0.0`) → **Publish release**;
workflow pak instalátor sestaví a sám ho k vydání přiloží (trvá asi 5 minut).

### Struktura

```
antivir/
  scanner.py      skenovací jádro (signatury + YARA + heuristika + Defender, ZIP)
  signatures.py   databáze otisků v SQLite
  updater.py      stahování signatur z MalwareBazaar
  heuristics.py   heuristická pravidla
  yara_engine.py  YARA pravidla (rules/default.yar)
  defender.py     volání Microsoft Defenderu
  realtime.py     ochrana v reálném čase (watchdog)
  quarantine.py   karanténa
  gui.py          grafické rozhraní (tkinter + pystray)
  cli.py          příkazová řádka
installer/        skript Inno Setup
```
