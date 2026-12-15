# Antivir

Jednoduchý antivirový program pro Windows s grafickým rozhraním v češtině.

> **Důležité:** Antivir je doplněk, ne náhrada. Nechte zapnutý **Microsoft Defender**
> (je ve Windows zdarma a je výrazně silnější, protože má cloudovou analýzu, sledování chování
> a ochranu jádra systému). Antivir se jako antivirus v Centru zabezpečení Windows neregistruje,
> takže Defender zůstane aktivní, a Antivir ho navíc využívá jako druhý názor.

## Co umí

### Štíty (běží na pozadí)

| Štít | Popis |
|---|---|
| **Souborový štít** | Sleduje složky Stažené soubory, Plocha a Po spuštění; nové soubory hned zkontroluje a škodlivé přesune do karantény. |
| **Ochrana proti ransomwaru** | Hlídá Dokumenty, Obrázky, Plochu, Videa a Hudbu. Pozná hromadné šifrování a přejmenovávání souborů, „výkupné“ poznámky a manipulaci se skrytými návnadovými soubory. Podezřelý program okamžitě **pozastaví** a nabídne ukončení a karanténu. |
| **Síťový štít** | Hlídá síťová spojení všech programů. Upozorní na komunikaci se známými řídicími servery malwaru (Feodo Tracker, ThreatFox) a na navštívené nebezpečné domény (URLhaus). Nabídne program ukončit nebo adresu zablokovat ve Windows Firewallu. |
| **USB štít** | Po připojení flash disku nebo paměťové karty ho automaticky zkontroluje, včetně škodlivých souborů `autorun.inf`. |

### Detekce

| Metoda | Popis |
|---|---|
| **Signatury** | Otisky SHA-256 známého malwaru z [MalwareBazaar](https://bazaar.abuse.ch). Automatická aktualizace každých 12 hodin. |
| **YARA pravidla** | Vzory typické pro malware. Vlastní pravidla stačí vložit do `%LOCALAPPDATA%\Antivir\rules`. |
| **Heuristika** | Dvojité přípony (`faktura.pdf.exe`), skryté přípony (RTLO), podezřelé skripty PowerShell/VBS/BAT. |
| **Microsoft Defender** | Programy nalezené souborovým štítem ověří i Defenderem (druhý názor). |
| **Archivy ZIP** | Kontroluje i soubory uvnitř ZIP archivů. |

### Kontroly a nástroje

| Funkce | Popis |
|---|---|
| **Inteligentní kontrola** | Jedním kliknutím: soubory, běžící procesy, programy po spuštění, zabezpečení Windows a zastaralé aplikace. |
| **Kontrola zabezpečení** | Antivirus, firewall, aktualizace Windows a Defenderu, ochrana před falšováním, blokování nežádoucích aplikací, řízený přístup ke složkám, UAC, vzdálená plocha, SMBv1, zabezpečení Wi-Fi – s tlačítkem **Opravit**. |
| **Procesy a spouštění** | Seznam běžících procesů a programů spouštěných se systémem (registr, složka Po spuštění, naplánované úlohy) s kontrolou a digitálním podpisem. Programy lze ukončit, dát do karantény nebo vypnout jejich automatické spuštění. |
| **Aktualizace aplikací** | Najde zastaralé programy a aktualizuje je přes Správce balíčků Windows (winget). |
| **Skartovač souborů** | Bezpečné smazání: přepsání náhodnými daty před smazáním. |
| **Kontrola hesla** | Zjistí, jestli heslo uniklo (Have I Been Pwned). Heslo z počítače neodchází – posílá se jen 5 znaků jeho otisku. |
| **Plánované skenování** | Denně nebo týdně v nastavený čas. |
| **Režim nerušit** | Při hrách, filmech a prezentacích na celou obrazovku nezobrazuje běžná oznámení. |
| **Karanténa** | Zakódované soubory, které nejdou spustit; lze je obnovit nebo smazat. |

## Instalace

1. Na GitHubu otevřete záložku **Actions** → poslední úspěšný běh **Sestavení pro Windows**
   → v části **Artifacts** stáhněte **Antivir-Windows** (případně ze záložky **Releases**, pokud
   bylo vydáno).
2. Rozbalte stažený ZIP a spusťte `Antivir-Setup-<verze>.exe`.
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
- Antivir neběží jako ovladač jádra systému (ten Microsoft podepisuje jen velkým výrobcům
  antivirů), takže **nedokáže zabránit** spuštění souboru – jen ho po uložení na disk co nejrychleji
  zkontroluje a přesune do karantény. Ze stejného důvodu neumí kontrolovat šifrovaný webový
  provoz (HTTPS) ani e-maily jako Avast.
- Ochrana proti ransomwaru reaguje na šifrování až ve chvíli, kdy začne – několik souborů může
  být zasaženo dřív, než se program pozastaví. Zálohujte důležitá data na disk, který není trvale
  připojený.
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
  realtime.py     souborový štít (watchdog)
  ransomware.py   ochrana proti ransomwaru (návnady, detekce šifrování, pozastavení procesu)
  netshield.py    síťový štít (Feodo Tracker, ThreatFox, URLhaus)
  security_check.py kontrola zabezpečení Windows
  processes.py    kontrola běžících procesů
  autoruns.py     programy po spuštění
  software_updater.py aktualizace aplikací (winget)
  tools.py        skartovač, kontrola hesla, plánovač, USB štít
  quarantine.py   karanténa
  gui/            grafické rozhraní (tkinter + pystray)
  cli.py          příkazová řádka
installer/        skript Inno Setup
```
