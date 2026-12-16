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
| **Souborový štít** | Sleduje složky Stažené soubory, Plocha, Po spuštění a otevřené přílohy e-mailů (Outlook, Pošta); nové soubory hned zkontroluje a škodlivé přesune do karantény. Programy stažené z internetu (značka „Mark of the Web“) kontroluje přísněji: vždy i Defenderem, ověří podpis a případně VirusTotal. |
| **Ochrana proti ransomwaru** | Hlídá Dokumenty, Obrázky, Plochu, Videa a Hudbu. Pozná hromadné šifrování a přejmenovávání souborů, „výkupné“ poznámky a manipulaci se skrytými návnadovými soubory. Podezřelý program okamžitě **pozastaví** a nabídne ukončení a karanténu. |
| **Síťový štít** | Hlídá síťová spojení všech programů. Upozorní na komunikaci se známými řídicími servery malwaru (Feodo Tracker, ThreatFox) a na navštívené nebezpečné domény (URLhaus). Nabídne program ukončit nebo adresu zablokovat ve Windows Firewallu. |
| **USB štít** | Po připojení flash disku nebo paměťové karty ho automaticky zkontroluje, včetně škodlivých souborů `autorun.inf`. Pozná past se zástupci (skryté složky nahrazené zástupci, které spouštějí malware – např. Raspberry Robin) a disk opraví. |
| **Štít chování** | Sleduje nově spuštěné programy: dokument Office/PDF spouštějící PowerShell (škodlivé makro), zamaskovaný PowerShell stahující kód, zneužití certutil/mshta/regsvr32/rundll32/bitsadmin, mazání stínových kopií a záloh, vypínání Defenderu, krádež hesel z LSASS. Nejnebezpečnější programy hned pozastaví. |
| **Hlídač systému** | Okamžitě pozná, když se nový program zapíše do automatického spuštění (registr, složka Po spuštění), přibude služba nebo ovladač, naplánovaná úloha (kontrola každých 10 minut), nebo se změní soubor hosts, proxy či DNS servery. Neznámý program hned zkontroluje a nabídne vypnout jeho spuštění a karanténu. Hlídá také historii okna Spustit (příkazy vložené podle podvodných stránek) a nová rozšíření prohlížečů nebo rozšíření s novými oprávněními. |
| **Ochrana schránky** | Pozná, když malware hned po zkopírování podvrhne číslo účtu, IBAN nebo adresu kryptoměnové peněženky, nabídne vrátit původní obsah a program ukončit. Upozorní i na zkopírovaný nebezpečný odkaz a na příkaz, který podvodná stránka („ověřte, že nejste robot“) vložila do schránky (podvod ClickFix). Obsah schránky se nikam neodesílá. |
| **Ochrana hesel** | Neznámý program, který po spuštění otevře uložená hesla nebo cookies prohlížečů, peněženky kryptoměn či přihlášení do Telegramu, se pozastaví (součást štítu chování). Zachytí i krádež přihlášení přes ladicí přístup k prohlížeči. |
| **Kamera a mikrofon** | Upozorní, když kameru nebo mikrofon zapne neznámá aplikace (běžné prohlížeče a aplikace pro videohovory jen zaznamená), nabídne ji ukončit nebo zařízení zakázat všem aplikacím. Ukáže, které aplikace kameru a mikrofon kdy použily. |

### Detekce

| Metoda | Popis |
|---|---|
| **Signatury** | Otisky SHA-256 známého malwaru z [MalwareBazaar](https://bazaar.abuse.ch) a [ThreatFox](https://threatfox.abuse.ch). Automatická aktualizace každých 12 hodin; databáze s každou aktualizací roste. |
| **YARA pravidla** | Vzory typické pro malware, včetně přes 5 000 komunitních pravidel [YARA Forge](https://github.com/YARAHQ/yara-forge) (balíček „core“ s nízkou chybovostí, týdenní aktualizace). Vlastní pravidla stačí vložit do `%LOCALAPPDATA%\Antivir\rules`. |
| **VirusTotal** | S vaším bezplatným API klíčem ověří podezřelé soubory a procesy proti ~70 antivirům. Posílá se jen otisk SHA-256, nikdy soubor. Pokud soubor hlásí 5 a více antivirů, přesune se do karantény. |
| **Méně planých poplachů** | Podezření z heuristiky nebo YARA u souborů platně podepsaných Microsoftem se nehlásí. Podpisy se ověřují rychle přímo přes Windows (WinVerifyTrust, včetně katalogových podpisů). Aplikace z Microsoft Store se ověřují podle podpisu balíčku. |
| **Rychlé opakované skeny** | Nezměněné soubory se při dalším skenu nečtou – jejich otisk se jen porovná s aktuální databází. |
| **Heuristika** | Dvojité přípony (`faktura.pdf.exe`), skryté přípony (RTLO), podezřelé skripty PowerShell/VBS/BAT. |
| **Podvodné přílohy SVG a HTML** | Obrázek SVG nebo stránka HTML z e-mailu, která přesměruje na falešné přihlášení, ukáže formulář na heslo, posílá údaje na Telegram nebo sama „vyrobí“ a stáhne soubor (HTML smuggling). Pozná je i s nevinnou příponou (`.txt`) a uvnitř archivů. |
| **Microsoft Defender** | Programy nalezené souborovým štítem ověří i Defenderem (druhý názor). |
| **Archivy a obrazy disku** | Kontroluje i soubory uvnitř archivů ZIP, 7z a RAR (RAR pomocí `tar.exe` z Windows 10/11) a obrazů disku ISO/IMG, včetně vnořených archivů. Obraz disku se zástupcem nebo skriptem označí jako podezřelý. U archivů s heslem zkontroluje aspoň názvy souborů. |
| **Paměť procesů** | Při kontrole procesů prohledá pravidly YARA i paměť nepodepsaných programů – najde malware, který běží jen v paměti. |
| **Zneužitelné ovladače** | Otisky ovladačů, které útočníci nahrávají, aby z jádra vypnuli antivirus (seznam [LOLDrivers](https://www.loldrivers.io), týdenní aktualizace). Takový ovladač se označí i s platným podpisem; Kontrola zabezpečení ukáže nainstalované a umí je zakázat. |
| **Škodlivá rozšíření prohlížečů** | Nainstalovaná rozšíření Chrome, Edge a dalších prohlížečů porovná s veřejnou databází přes 9 000 škodlivých rozšíření ([chrome-mal-ids](https://github.com/The-Privacy-Commons-Institute/chrome-mal-ids), licence CC BY 4.0, týdenní aktualizace). Najde i rozšíření, které bylo dlouho neškodné a zezlovělo až aktualizací. |
| **Vysvětlení nálezu** | Tlačítko **Proč?** u výsledků skenu i v karanténě vysvětlí, co soubor označilo, jak jisté to je a co udělat. Z karantény lze soubor obnovit a rovnou přidat do výjimek. |
| **Makra v Office** | Rozebere makra VBA a Excel 4.0 v dokumentech Word, Excel a PowerPoint (oletools). Makro, které se samo spouští a stahuje nebo spouští programy, označí jako škodlivé; pozná i skrytý upravený kód (VBA stomping). |

### Microsoft Defender

| Funkce | Popis |
|---|---|
| **Zpřísnění jedním kliknutím** | Úroveň **Doporučená**: blokování nechtěných programů (PUA), síťová ochrana, vysoká cloudová ochrana a 13 pravidel ASR (makra Office, zamaskované skripty, krádež hesel z LSASS, nepodepsané programy z USB, zneužití ovladačů…). Úroveň **Maximální** navíc zapne chráněné složky, velmi vysokou cloudovou ochranu a blokování neznámých programů. Původní nastavení se uloží a jde vrátit. |
| **Pravidla ASR** | Každé pravidlo lze přepnout na Blokovat / Varovat / Jen zaznamenat / Vypnuto; zablokovaný legitimní program lze povolit. |
| **Skeny a historie** | Rychlý, úplný a offline sken Defenderem, aktualizace Defenderu, historie všech jeho detekcí. |

### Čištění PC

| Funkce | Popis |
|---|---|
| **Nepotřebné soubory** | Dočasné soubory, mezipaměť prohlížečů (Chrome, Edge, Brave, Vivaldi, Opera, Firefox) a aplikací, náhledy, výpisy chyb, shadery, stažené aktualizace Windows, Optimalizace doručení, Koš. Nejdřív analýza, pak čištění po potvrzení. |
| **Soukromí** | Historie prohlížení a cookies (záložky a uložená hesla zůstanou) – jen na vyžádání. |
| **Velké a duplicitní soubory** | Najde největší soubory a stejné soubory podle obsahu; maže se do Koše. |
| **Odinstalace programů** | Seznam nainstalovaných programů se zvýrazněním známých nechtěných programů (adware, „optimalizátory“). |
| **Nefunkční zástupci a stav disků** | Zástupci na neexistující programy; zdraví disků (S.M.A.R.T.) a volné místo. |
| **Automatická údržba** | Volitelně jednou týdně vyčistí vybrané kategorie. |

Záměrně chybí „čistič registru“ a „aktualizace ovladačů“ – Microsoft i nezávislé testy je považují
za zbytečné až rizikové.

### Kontroly a nástroje

| Funkce | Popis |
|---|---|
| **Inteligentní kontrola** | Jedním kliknutím: soubory, běžící procesy, programy po spuštění, zabezpečení Windows, zastaralé aplikace a nepotřebné soubory. |
| **Prohlížeče a síť** | Kontrola „únosu“: přesměrování v souboru hosts, proxy, podvržené DNS servery, rozšíření a domovské stránky vnucené zásadami, neobvyklý vyhledávač, upravení zástupci prohlížečů. Seznam rozšíření všech prohlížečů s hodnocením rizika; rozšíření z databáze škodlivých se zvýrazní a Antivir na ně upozorní. |
| **Domácí síť** | Najde zařízení ve vaší místní síti (router, telefony, tiskárny, kamery, NAS…) a upozorní na nebezpečně otevřené služby – Telnet, FTP, VNC, vzdálenou plochu, vzdálenou správu routeru TR-069. |
| **Bezpečné DNS** | Jedním kliknutím přepne DNS na Quad9 nebo Cloudflare, které blokují škodlivé a podvodné domény pro všechny programy. Ve Windows 11 se dotazy navíc šifrují (DNS over HTTPS). Původní nastavení jde vrátit. |
| **Izolované spuštění** | Nedůvěryhodný program spustí ve Windows Sandbox – jednorázovém odděleném Windows bez přístupu k vašim souborům a bez internetu; po zavření se vše smaže (Windows Pro/Enterprise/Education). |
| **Týdenní zpráva** | Jednou týdně přehled v prohlížeči: zachycené hrozby, upozornění, čištění, stav ochrany a doporučení. |
| **Skenovat Antivirem** | Položka v nabídce pravého tlačítka myši u souborů, složek a disků (ve Windows 11 pod „Zobrazit další možnosti“). |
| **Kontrola zabezpečení** | Antivirus, firewall, aktualizace Windows a Defenderu, ochrana před falšováním, blokování nežádoucích aplikací, řízený přístup ke složkám, UAC, vzdálená plocha, SMBv1, zabezpečení Wi-Fi, Secure Boot, TPM, BitLocker, integrita paměti, blokování zranitelných ovladačů, Smart App Control a zálohování dokumentů – s tlačítkem **Opravit**. |
| **Procesy a spouštění** | Seznam běžících procesů a programů spouštěných se systémem (registr, složka Po spuštění, naplánované úlohy) s kontrolou a digitálním podpisem. Programy lze ukončit, dát do karantény nebo vypnout jejich automatické spuštění. |
| **Aktualizace aplikací** | Najde zastaralé programy a aktualizuje je přes Správce balíčků Windows (winget); volitelně jednou týdně automaticky na pozadí. |
| **Skartovač souborů** | Bezpečné smazání: přepsání náhodnými daty před smazáním. |
| **Kontrola hesla** | Zjistí, jestli heslo uniklo (Have I Been Pwned). Heslo z počítače neodchází – posílá se jen 5 znaků jeho otisku. |
| **Plánované skenování** | Denně nebo týdně v nastavený čas. **Šetrný režim** počká s plánovaným skenem, až bude notebook na nabíječce a počítač se nebude používat; údržba a aktualizace aplikací na baterii neběží. |
| **Zpevnění proti ClickFix** | Skripty `.hta`, `.js`, `.vbs` a `.wsf` se po dvojkliku jen otevřou v Poznámkovém bloku (kontrola zabezpečení to umí jedním kliknutím) a volitelně lze vypnout okno Spustit (Win+R). Jen pro váš účet, bez práv správce, jde vrátit. |
| **Historie událostí** | Ochrana → Události: filtr hrozby/upozornění/informace, období, hledání a export do CSV (Excel). Graf zachycených hrozeb za 30 dní a skóre zabezpečení jsou i na Přehledu. |
| **Režim nerušit** | Při hrách, filmech a prezentacích na celou obrazovku nezobrazuje běžná oznámení. |
| **Oznámení Windows** | Nativní oznámení s tlačítky (Do karantény, Ukončit program, Nainstalovat…). |
| **Tmavý vzhled** | Podle nastavení Windows, nebo ručně v Nastavení. |
| **Skóre zabezpečení** | Na Přehledu číslo 0–100 podle kontroly zabezpečení s radou, co nejvíc pomůže (přepočítá se jednou denně). |
| **Průvodce nastavením** | Při prvním spuštění provede zadáním Auth-Key, klíče VirusTotal a doporučeného nastavení (znovu v Nastavení → Záloha a průvodce). |
| **Záloha nastavení** | Nastavení, výjimky a důvěryhodné programy do souboru JSON a zpět (např. po přeinstalaci Windows); klíče jen na přání. |
| **Samooprava** | Spadlý štít se znovu spustí; když Antivir něco ukončí, naplánovaná úloha ho do 5 minut spustí znovu a Antivir to ohlásí. Po spuštění a denně ověří, že nikdo nezměnil jeho soubory. |
| **Diagnostika** | Protokol → Uložit diagnostiku: protokol, historie a nastavení bez hesel a klíčů v jednom ZIP souboru. |
| **Karanténa** | Zakódované soubory, které nejdou spustit; lze je obnovit nebo smazat. |
| **Historie událostí** | Všechny zásahy štítů, výsledky čištění a varování se ukládají a zůstávají i po restartu. |
| **Automatické aktualizace programu** | Každých 12 hodin zkontroluje nové vydání na GitHubu, ověří instalátor kontrolním součtem SHA-256, tiše ho nainstaluje a Antivir znovu spustí. |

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

Existuje i přenosná verze `Antivir-portable-*.zip` – stačí rozbalit a spustit `Antivir.exe`
(ta se automaticky neaktualizuje, jen upozorní na novou verzi).

### Automatické aktualizace programu

Nainstalovaný Antivir si sám stahuje nové verze ze záložky **Releases** tohoto repozitáře
(Aktualizace → Aktualizace programu). Repozitář je **soukromý**, proto je potřeba jednou zadat
token GitHubu:

1. GitHub → **Settings → Developer settings → Personal access tokens → Fine-grained tokens →
   Generate new token**.
2. **Repository access**: Only select repositories → `antivir`; **Permissions → Contents: Read-only**
   (nic dalšího). Platnost nastavte třeba na rok.
3. Token vložte v Antiviru do pole **Token GitHubu** a klikněte na **Uložit** (uloží se zašifrovaně
   pomocí Windows DPAPI a posílá se jen na api.github.com).

Kdyby byl repozitář veřejný, token není potřeba.

### Auth-Key pro abuse.ch

Od podzimu 2026 abuse.ch poskytuje data (MalwareBazaar, ThreatFox, URLhaus) **jen s bezplatným
klíčem**; staré adresy bez klíče odpovídají chybou 410. Zaregistrujte se na
[auth.abuse.ch](https://auth.abuse.ch), zkopírujte svůj **Auth-Key** a vložte ho v
**Aktualizace → Databáze virů**. Bez klíče funguje jen seznam Feodo Tracker a pravidla YARA.
Antivir od verze 1.4.0 používá nové adresy exportů (`…-api.abuse.ch/v2/files/exports/<klíč>/…`).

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
- Štít chování zjišťuje nové procesy porovnáním seznamu procesů dvakrát za sekundu, takže velmi
  krátké procesy může minout (úplné sledování by vyžadovalo ovladač jádra nebo práva správce). Proto je důležité mít zapnutá
  pravidla ASR v Defenderu – ta blokují totéž přímo v jádře.
- Ochrana kamery a mikrofonu vychází ze záznamů Windows o použití zařízení (stejné, jaké ukazuje
  ikona v oznamovací oblasti); na jejich změnu reaguje okamžitě, ale nezabrání prvnímu snímku.
  Aplikace, které obcházejí systémové rozhraní (ovladače), neuvidí.
- Hlídač systému a ochrana schránky reagují až na provedenou změnu – zápis do registru nebo
  podvržení schránky nezabrání, jen ho hned ohlásí a nabídnou nápravu. Naplánované úlohy se
  kontrolují každých 10 minut.
- Ochrana hesel kontroluje otevřené soubory nových programů každé 2 sekundy; velmi rychlé
  zkopírování databáze hesel může proběhnout dřív. Programy v Program Files a ve Windows a
  platně podepsané programy se nehlídají. Proto i nadále platí: hesla ukládejte do správce hesel
  a zapněte dvoufázové ověření.
- Kontrolu vlastních souborů by malware s právy správce mohl obejít (podvrhnout i manifest).
- Archivy RAR se čtou nástrojem `tar.exe` z Windows 10 (1803+) a 11; novější formáty RAR, které
  neumí, se přeskočí.
- Kontrola domácí sítě jen zkouší připojení na běžné porty; nehledá zranitelnosti firmwaru.
  Používejte ji jen ve vlastní síti.
- Bezplatný klíč VirusTotal je jen pro osobní nekomerční použití (4 dotazy za minutu, 500 denně).
- Kontrola příloh SVG a HTML hledá typické triky; nově vymyšlený podvod nemusí poznat, a výjimečně
  může označit i neškodnou stránku (soubor se pak jen nahlásí, nepřesune).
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
PyInstaller vytvoří `Antivir.exe`, Inno Setup z něj udělá instalátor.

**Vydání nové verze:** zvyšte `__version__` v `antivir/__init__.py`, popište změny v
`RELEASE_NOTES.md` a změny slučte do větve `main` (pull requestem). Workflow po sloučení sám
vytvoří vydání `v<verze>` s instalátorem a kontrolními součty `.sha256` (trvá asi 5–8 minut).
Pokud vydání té verze už existuje, nic se nevydá. Nainstalované kopie si novou verzi do
12 hodin stáhnou samy. Ve vlastních větvích a pull requestech se jen testuje a sestavuje.

Ručně lze vydat i dál přes **Releases → Draft a new release** (tag musí odpovídat verzi, např.
`v1.4.0`) – workflow k vydání přiloží instalátor.

### Struktura

```
antivir/
  scanner.py      skenovací jádro (signatury + YARA + heuristika + makra + Defender, archivy)
  archives.py     čtení archivů ZIP, 7z, RAR a obrazů disku ISO/IMG
  macros.py       rozbor maker VBA/XLM v dokumentech Office (oletools)
  clipboard.py    ochrana schránky (podvržené účty a adresy, nebezpečné odkazy)
  sysguard.py     hlídač systému (spouštění, služby, úlohy, hosts, DNS, proxy)
  settings_backup.py záloha a obnovení nastavení
  clickfix.py     rozpoznání nebezpečných příkazů (podvod ClickFix), historie okna Spustit
  credguard.py    ochrana hesel a cookies prohlížečů před zloději hesel
  usbtrap.py      past se zástupci na flash discích (čtení souborů .lnk)
  selfprotect.py  samooprava: hlídací naplánovaná úloha, záznam o ukončení
  integrity.py    kontrola vlastních souborů (manifest SHA-256 z buildu)
  signatures.py   databáze otisků v SQLite
  updater.py      stahování signatur z MalwareBazaar
  heuristics.py   heuristická pravidla
  yara_engine.py  YARA pravidla (rules/default.yar)
  defender.py     volání Microsoft Defenderu
  defender_ctl.py zpřísnění Defenderu (ASR, síťová ochrana, cloud), skeny, historie detekcí
  cleaner.py      čištění PC, velké/duplicitní soubory, odinstalace, zástupci, stav disků
  selfupdate.py   automatické aktualizace programu z GitHub Releases
  history.py      trvalá historie událostí
  virustotal.py   ověření otisku na VirusTotal (API v3, hlídání limitů)
  yara_forge.py   stahování komunitních pravidel YARA Forge
  scancache.py    mezipaměť skenování
  behavior.py     štít chování (podezřelé příkazové řádky, makra Office)
  hijack.py       kontrola prohlížečů, hosts, proxy, DNS, rozšíření
  ipc.py          předání požadavku běžící instanci (nabídka Průzkumníka)
  privacy.py      ochrana kamery a mikrofonu (záznamy CapabilityAccessManager)
  sandbox.py      spuštění ve Windows Sandbox (.wsb)
  lan.py          kontrola domácí sítě
  securedns.py    bezpečné DNS (Quad9 / Cloudflare, DNS over HTTPS)
  report.py       týdenní zpráva o zabezpečení (HTML)
  realtime.py     souborový štít (watchdog)
  ransomware.py   ochrana proti ransomwaru (návnady, detekce šifrování, pozastavení procesu)
  netshield.py    síťový štít (Feodo Tracker, ThreatFox, URLhaus)
  security_check.py kontrola zabezpečení Windows
  drivers.py      seznam zneužitelných ovladačů (LOLDrivers) a kontrola nainstalovaných
  authenticode.py rychlé ověření podpisu přes WinVerifyTrust (ctypes)
  explain.py      srozumitelné vysvětlení nálezu („Proč?“)
  phishing.py     podvodné přílohy SVG a HTML (přesměrování, formuláře, HTML smuggling)
  hardening.py    zpevnění Windows (skripty v Poznámkovém bloku, okno Spustit, automatické přehrávání)
  extlist.py      databáze škodlivých rozšíření prohlížečů (chrome-mal-ids) a kontrola nainstalovaných
  power.py        šetrný režim (baterie, nečinnost počítače)
  motw.py         značka „Mark of the Web“ u stažených souborů
  toast.py        nativní oznámení Windows s tlačítky (adresa antivir:)
  diagnostics.py  diagnostický balíček bez hesel a klíčů
  processes.py    kontrola běžících procesů
  autoruns.py     programy po spuštění
  software_updater.py aktualizace aplikací (winget)
  tools.py        skartovač, kontrola hesla, plánovač, USB štít
  quarantine.py   karanténa
  gui/            grafické rozhraní (tkinter + pystray)
  cli.py          příkazová řádka
installer/        skript Inno Setup
```
