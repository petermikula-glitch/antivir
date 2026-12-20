## Antivir 2.0.9

Méně planých poplachů při úplném skenu:

- **Méně spolehlivá komunitní pravidla YARA** (automaticky generovaná pravidla Malpedie „…_Auto“, pravidla sandboxu CAPE a obecné indikátory „SUSP“, např. obfuskátor .NET Reactor) se u **platně podepsaných programů** a u souborů v **Program Files a systémových složkách Windows** už nehlásí. Hlásila se např. u ovladačů NVIDIA, doplňků Lenovo Vantage, programu Javelin3, knihovny Luminar Neo nebo ovladače čtečky otisků prstů. Spolehlivá pravidla, signatury, heuristika a Defender platí dál všude.
- **Zranitelné ovladače v záloze součástí Windows** (`C:\Windows\WinSxS`) se nehlásí. Windows je odtud nenačítá, smazat je nelze a chrání před nimi seznam blokovaných ovladačů Microsoftu.
- **Stránky HTML v balíčcích pro vývojáře** (`node_modules`, `npm-cache`, `site-packages`…) se nekontrolují jako podvodné stránky. Jsou to součásti nástrojů, ne podvodné e-maily.

## Antivir 2.0.8

- **Po aktualizaci už Antivir nehlásí „byl neočekávaně ukončen“.** Instalátor nové verze zavírá i starou verzi Antiviru, která se mezitím znovu spustila. Antivir to bral jako možný útok malwaru. Teď pozná, že předchozí běh byla jiná verze, a nic nehlásí.
- **Stažené soubory se hlásí jen jednou, i po restartu.** Staré soubory ve Stažených (např. dříve stažené archivy) se znovu kontrolují, kdykoli s nimi jiný program pracuje, a Antivir je po každém spuštění hlásil v historii znovu („neznámý nepodepsaný program“). Seznam ohlášených souborů si teď pamatuje 30 dní.

## Antivir 2.0.7

- **Microsoft Defender už nehlásí pravidla YARA Forge jako trojana.** Antivir ukládal stažená pravidla YARA Forge jako čitelný text (`%LOCALAPPDATA%\Antivir\rules_forge\yara-forge-core.yar`). Pravidla obsahují úryvky skutečného škodlivého kódu, podle kterých malware poznávají, a Defender proto soubor označil jako „Trojan:Script/Wacatac.B!ml“ a dal ho do karantény. Byl to planý poplach. Pravidla i jejich zkompilovaná mezipaměť se teď ukládají jen komprimované, ověřují se v paměti a starý textový soubor se při spuštění převede.

Pokud Defender soubor `yara-forge-core.yar` dal do karantény, nic neobnovujte – Antivir si po aktualizaci pravidla sám stáhne znovu při nejbližší aktualizaci databáze.

## Antivir 2.0.6

Oprava aktualizace Antiviru z programu.

- **Antivir se při aktualizaci opravdu ukončí.** Po zavření okna mohl proces Antiviru běžet dál bez okna, protože čekal na dokončení úloh na pozadí (např. rozečteného souboru při skenu). Instalátor pak čekal, až Antivir skončí, a aktualizace se nenainstalovala. Teď se Antivir nejpozději za 3 sekundy ukončí.
- **Instalátor už nečeká donekonečna.** Když Antivir ani po minutě neskončí, instalátor ho ukončí sám a aktualizaci dokončí.
- **Když se instalace nepovede**, spustí se znovu původní verze, aby počítač nezůstal bez ochrany. Antivir pak oznámí, proč se aktualizace nezdařila.
- **Když instalátor hned skončí** (např. ho zablokuje Windows nebo jiný antivirus), Antivir se nezavře a ukáže chybu.

Ochrana proti ransomwaru:

- **Méně oznámení „Přístup k chráněným složkám zablokován“.** Když Antivir nemohl zjistit, jestli je zapnutý řízený přístup ke složkám (běžný uživatel často nesmí číst nastavení Defenderu), zkoušel vytvářet návnady v Dokumentech a Defender to pokaždé oznámil. Teď si Antivir stav zapamatuje z Kontroly zabezpečení nebo z prvního zablokovaného zápisu a do chráněných složek bez povolení nezapisuje.

Pokud máte verzi 2.0.3 nebo starší, nainstalujte tuto verzi jednou ručně: stáhněte `Antivir-Setup-2.0.6.exe` níže a spusťte ho. Starší verze aktualizovaly přes skrytý skript PowerShellu, který mohl Microsoft Defender zablokovat.

## Antivir 2.0.5

Aktualizace aplikací (Nástroje → Aktualizace aplikací):

- **Nové tlačítko „S průvodcem instalátoru“.** Některé velké instalátory (např. Brother iPrint&Scan) se v tichém režimu zaseknou, protože čekají na odpověď, kterou bez okna nikdo nedá. S průvodcem ukážou své okno a instalaci dokončíte podle něj.
- **Vynechané aplikace** (tlačítko „Vynechat / zahrnout“) se už nepřeskakují jen při automatické aktualizaci, ale i při „Aktualizovat vše“.
- **Zaseknutý instalátor při automatické aktualizaci** se po 15 minutách ukončí i se všemi svými procesy. Dřív zůstal neviditelně běžet a blokoval další instalace. Aplikace se pak sama vynechá z automatiky a Antivir doporučí aktualizovat ji s průvodcem.

Skenování:

- **Tlačítko „Zastavit“ reaguje hned.** Sken dřív čekal, až se dočtou rozpracované soubory. U souborů z cloudu nebo síťového disku to mohlo trvat velmi dlouho, takže zastavení nereagovalo.
- **Soubory jen v cloudu se přeskakují** (OneDrive, iCloud, Dropbox – „k dispozici online“). Jejich přečtení by je celé stáhlo z internetu, takže úplný sken stahoval celý cloudový disk a byl velmi pomalý. Zkontrolují se, až se stáhnou a otevřou (souborový štít).
- „Vyčistit seznam“ během skenu vynuluje i počet nálezů, takže počet odpovídá seznamu. Nálezy zůstanou v historii událostí.

Méně planých poplachů při úplném skenu:

- **Webové aplikace s exportem souborů** (např. do PDF s vloženým písmem) se už nehlásí jako „Podvodná stránka HTML: HTML smuggling“. Hlásí se jen stránky, které mají v sobě vložený program, archiv nebo neznámá zakódovaná data.
- **Knihovny s tečkou v názvu** (`Aspose.Pdf.dll`, `Patagames.Pdf.dll`) a zástupce, které Windows sám vytváří ve složce Poslední soubory (`soubor.zip.lnk`), se už nehlásí jako „dvojitá přípona“.
- **Doplňky Office v Program Files** (Analytické nástroje, Řešitel) se už nehlásí jako podezřelá makra.

## Antivir 2.0.4

Microsoft Defender odstraňoval Antivir.exe jako hrozbu (**Behavior:Win32/Execution.A!ml** – „provádí příkazy zadané útočníkem“). Defender ho takto vyhodnotil podle chování programu. Antivir jako nepodepsaný a málo rozšířený program dělal několik věcí, které se běžně vyskytují u malwaru. Ty jsou teď odstraněné:

- **Žádné obcházení zásad PowerShellu.** Pomocné příkazy (stav Defenderu, brány firewall atd.) se dřív ukládaly jako dočasné skripty a spouštěly s `-ExecutionPolicy Bypass`. Teď se předávají přímo, bez dočasných souborů a bez obcházení zásad.
- **Příkazy s právy správce** se spouštějí přímo přes standardní dotaz Windows (UAC), ne skrytým PowerShellem, který spouští další PowerShell.
- **Aktualizace bez pomocného skriptu.** Instalaci dřív spouštěl skrytý skript, který ukončil Antivir a potichu spustil stažený program. Teď Antivir spustí instalátor přímo, jako běžné programy. Instalátor sám počká, až se Antivir ukončí. Po aktualizaci Antivir oznámí, jestli se povedla.
- **Žádné výjimky z ochrany Defenderu.** Verze 2.0.3 si při zpřísnění Defenderu zapisovala výjimku z pravidel ASR. To už nedělá: program, který sám sebe vyjímá z ochrany, vypadá jako malware. Pravidlo „Blokovat neznámé a nové programy“ teď Antivir nastavuje na **Varovat**, takže nový program jde po upozornění spustit. Kdo ho má na „Blokovat“, uvidí v Kontrole zabezpečení tlačítko **Přepnout na Varovat**.
- Do řízeného přístupu ke složkám se Antivir přidává jen na vaše výslovné přání (tlačítko **Povolit Antivir**). Bez toho nevytváří návnadové soubory v chráněných složkách.

**Jak nainstalovat, když Defender Antivir odstranil:**
1. V Zabezpečení Windows → Ochrana před viry a hrozbami → Spravovat nastavení → Vyloučení přidejte složku `%LOCALAPPDATA%\Programs\Antivir`.
2. Stáhněte `Antivir-Setup-2.0.4.exe` níže a spusťte ho.
3. Nahlaste planý poplach na https://www.microsoft.com/wdsi/filesubmission. Až ho Microsoft opraví, vyloučení zase odeberte.

## Antivir 2.0.3

Antivir a zpřísněný Microsoft Defender si už nepřekážejí.

- **Aktualizace při úrovni ochrany „Maximální“**: pravidlo Defenderu „Blokovat neznámé a nové programy“ blokovalo instalátor nové verze Antiviru, protože je pár hodin po vydání „neznámý“. Antivir si teď při zpřísnění Defenderu povolí svou složku a složku s aktualizacemi. Výjimka platí jen pro pravidla ASR, antivirová kontrola Defenderu dál běží. Instalátor se rozbaluje do složky s aktualizacemi a zástupce na ploše při aktualizaci nepřepisuje.
- **Řízený přístup ke složkám**: Defender hlásil „Neautorizované změny jsou blokovány … Antivir.exe“, protože Antivir zakládal návnadové soubory v Dokumentech a na Ploše. Dokud Antivir není mezi povolenými programy, nové návnady nevytváří ani nemaže a hlídá jen ty, které už existují. Když Antivir řízený přístup sám zapíná, rovnou se v něm povolí.
- Kdo už má Defender zpřísněný, uvidí v **Kontrole zabezpečení** položku „Zpřísněný Defender blokuje Antivir“ s tlačítkem **Povolit Antivir**. Stejné tlačítko je i na stránce Microsoft Defender → Pravidla ASR. Windows se zeptá na oprávnění správce.

Instalace: stáhněte `Antivir-Setup-2.0.3.exe` níže. Pokud ho Defender zablokuje, nastavte na stránce Microsoft Defender → Pravidla ASR pravidlo „Blokovat neznámé a nové programy (podle reputace)“ na „Varovat“, nebo nejdřív klikněte na „Povolit Antivir a jeho aktualizace“.

## Antivir 2.0.2

Oprava automatické aktualizace programu a aktualizace aplikací.

- Instalace aktualizace z programu se někdy vůbec nespustila: Antivir se zavřel, ale zůstala původní verze. Instalaci teď provádí samostatný pomocný skript, který Windows po ukončení Antiviru nezastaví. Počká, až Antivir opravdu skončí (jinak ho ukončí), a teprve pak spustí instalátor.
- Když instalace přesto selže (např. instalátor zablokuje Windows nebo jiný antivir), spustí se znovu původní verze, aby počítač nezůstal bez ochrany. Antivir po startu oznámí, proč se aktualizace nezdařila, a nabídne stránku s instalátorem. Podrobnosti jsou v souboru `update-install.log`.
- Po úspěšné aktualizaci Antivir oznámí, na jakou verzi se aktualizoval.
- **Aktualizace aplikací** (Nástroje → Aktualizace aplikací): tlačítko pro aktualizaci nalezených programů otevřelo okno s chybou „…winget.EXE is not recognized as an internal or external command“ a nic se neaktualizovalo. Příkaz pro winget se teď předává správně.

**Důležité:** opravený postup aktualizace funguje až od této verze. Pokud vám aktualizace z programu nefungovala, nainstalujte tuto verzi jednou ručně – stáhněte `Antivir-Setup-2.0.2.exe` níže a spusťte ho. Nainstaluje se přes stávající verzi; nastavení i karanténa zůstanou zachované.

## Antivir 2.0.1

Opravná verze.

- **Oprava pádu programu**: když se během kontroly souborů (sken nebo souborový štít) stáhla nová pravidla YARA Forge, Antivir mohl spadnout. Nová pravidla se teď nejdřív uloží a teprve pak se začnou používat.
- **Rychlejší úplný sken**: počet souborů pro procenta a odhad času se zjišťuje jen podle názvů a ještě před skenem. Dřív se soubory počítaly souběžně se skenem a každý se otevíral dvakrát, což sken zpomalovalo asi o čtvrtinu. Procenta se navíc ukážou hned na začátku.
- Souhrn „Zatímco jste byli pryč“ zmizí, když se od minulého návratu nic nového nestalo (dřív zůstal starý).

Instalace: stáhněte `Antivir-Setup-2.0.1.exe` níže. Nainstalované verze od 1.2.0 se aktualizují samy.

## Antivir 2.0.0

Ochrana prohlížeče, přehlednější skenování a rychlejší start.

**Škodlivá rozšíření prohlížečů**
- Antivir jednou týdně stáhne veřejnou databázi přes 9 000 škodlivých rozšíření Chrome a Edge ([chrome-mal-ids](https://github.com/The-Privacy-Commons-Institute/chrome-mal-ids) od The Privacy Commons Institute, licence CC BY 4.0) a porovná s ní rozšíření ve všech vašich prohlížečích a profilech.
- Najde i rozšíření, které bylo léta neškodné a zezlovělo až aktualizací (útočníci oblíbená rozšíření kupují) – na takové upozornění na nové rozšíření nestačí.
- Nález ohlásí oknem s tlačítkem **Otevřít správu rozšíření**, zapíše ho do historie a ukáže v **Kontrole zabezpečení**; v Prohlížeče a síť → Rozšíření prohlížečů je označený jako „škodlivé“ i s tím, co dělá (krade hesla, vnucuje reklamy…).

**Vypnutí automatického přehrávání**
- Kontrola zabezpečení nově zjistí, zda Windows po připojení flash disku nebo telefonu nabízí rovnou spustit jeho obsah, a jedním kliknutím to vypne (jen pro váš účet, vrátit jde v Nastavení → Rozšířená ochrana).

**Nová stránka Skenování**
- Velké dlaždice pro rychlý, úplný sken, složku a soubory.
- Kruhový ukazatel v procentech, počet zkontrolovaných souborů z celkového počtu, rychlost (souborů za sekundu), **odhad zbývajícího času** a právě kontrolovaná složka. Po skončení jasný výsledek: „vše v pořádku“, nebo kolik hrozeb se našlo.

**„Zatímco jste byli pryč“**
- Když otevřete okno Antiviru z oznamovací oblasti (nebo po startu počítače), Přehled krátce shrne hrozby a upozornění, které mezitím přišly, s tlačítkem na jejich podrobnosti.

**Rychlejší start**
- Okno se ukáže dřív: pravidla YARA se načítají na pozadí, štíty se spouštějí až po vykreslení okna a stránky se vytvářejí postupně, až když je potřeba. Doba startu se zapisuje do protokolu.

Instalace: stáhněte `Antivir-Setup-2.0.0.exe` níže. Nainstalované verze od 1.2.0 se aktualizují samy.

## Antivir 1.9.0

Zaměřeno na to, čím se Windows napadají v roce 2026 nejčastěji – podvodné přílohy a podvod ClickFix – a na přehlednost.

**Podvodné přílohy SVG a HTML**
- Obrázky SVG a stránky HTML v e-mailu jsou dnes jedna z nejčastějších podvodných příloh: po otevření přesměrují na falešné přihlášení (Microsoft 365, banka, dopravce), ukážou formulář na heslo, nebo samy „vyrobí“ a stáhnou škodlivý soubor (HTML smuggling).
- Antivir je pozná při skenování i souborovým štítem v přílohách a stažených souborech – i když mají nevinnou příponu (.txt) nebo jsou v archivu ZIP. U nálezu tlačítko **Proč?** vysvětlí, co v souboru je.

**Zpevnění proti podvodu ClickFix**
- Kontrola zabezpečení nabídne jedním kliknutím, aby se skripty .hta, .js, .vbs a .wsf po dvojkliku jen otevřely v Poznámkovém bloku místo spuštění (falešné „aktualizace Windows“ spouštějí malware právě přes ně).
- V Nastavení → Rozšířená ochrana lze vypnout okno Spustit (Win+R), do kterého ClickFix navádí vložit příkaz. Obojí platí jen pro váš účet a jde vrátit.

**Šetrný režim**
- Plánovaný sken počká, až bude notebook na nabíječce a počítač se 3 minuty nepoužívá (nejdéle den, resp. 2 hodiny). Údržba a aktualizace aplikací na baterii neběží. Vypíná se v Nastavení.

**Historie událostí**
- Ochrana → Události: filtr hrozby / upozornění / informace, období (dnes, 7 dní, 30 dní, vše), hledání a export do CSV pro Excel.

**Živější Přehled**
- Kruhový ukazatel skóre zabezpečení s radou, co pomůže nejvíc, a graf zachycených hrozeb a upozornění za posledních 30 dní (kliknutím otevřete historii).
- Na malé obrazovce nebo při velkém zvětšení se Přehled posouvá, nic se neořízne.

Instalace: stáhněte `Antivir-Setup-1.9.0.exe` níže. Nainstalované verze od 1.2.0 se aktualizují samy.

## Antivir 1.8.0

Rychlejší, srozumitelnější a hezčí – a s ochranou proti útokům přes zranitelné ovladače.

**Ochrana proti zneužitelným ovladačům (BYOVD)**
- Útočníci (hlavně ransomwarové skupiny) nahrávají legální, ale zranitelné ovladače, aby z jádra Windows vypnuli antivirus. Antivir teď zná otisky těchto ovladačů z veřejného seznamu [LOLDrivers](https://www.loldrivers.io) (aktualizace jednou týdně).
- Takový ovladač označí při skenování, i když je platně podepsaný.
- **Kontrola zabezpečení** ukáže nainstalované zneužitelné ovladače a tlačítkem **Opravit** je zakáže; hlídač systému nabídne zákaz i u nově nainstalované služby ovladače.

**„Proč to bylo označeno?“**
- U nálezu ve výsledcích skenu i v karanténě je tlačítko **Proč?** (nebo dvojklik): srozumitelně vysvětlí, co soubor označilo (signatura, YARA, heuristika, Defender…), jak jisté to je a co doporučujeme udělat.
- V karanténě nová volba **Obnovit a už nehlásit** – soubor vrátí a přidá do výjimek; ve výsledcích skenu volba **Důvěřuji – přidat do výjimek**.

**Doporučená akce v poplachu**
- Okno s poplachem zvýrazní doporučené tlačítko („Doporučujeme: …“) a spustí ho i klávesou Enter.

**Rychlejší ověřování podpisů**
- Digitální podpisy se ověřují přímo přes Windows (WinVerifyTrust, včetně podpisů v katalozích systému) místo pomalého PowerShellu – kontrola procesů, programů po spuštění a stažených souborů je výrazně rychlejší.

**Nový vzhled ve stylu Windows 11**
- Přepínače místo zaškrtávacích políček, plochá tlačítka s modrým zvýrazněním hlavní akce, ikony v nabídce vlevo (písmo ikon Windows), jednotný vzhled ve světlém i tmavém režimu.

Instalace: stáhněte `Antivir-Setup-1.8.0.exe` níže. Nainstalované verze od 1.2.0 se aktualizují samy.

## Antivir 1.7.1

Opravná verze po kompletní revizi 1.7.0.

**Opravy**
- **Výjimky** z Nastavení teď platí i pro ochranu v reálném čase (dřív ji respektovalo jen ruční skenování, takže soubor ve výjimce mohl skončit v karanténě).
- **Ochrana v reálném čase** už nepřestane fungovat po neočekávané chybě u jednoho souboru. Kdyby se přesto zastavila, samooprava to pozná a spustí ji znovu (dřív stav ukazoval „zapnuto“).
- Hlídač systému a USB štít po chybě běží dál; ochrana proti ransomwaru správně hlásí, když přestane běžet.
- **Ransomware**: kopírování naskenovaných dokumentů TIFF, souborů Photoshopu (PSD) a výkresů AutoCADu (DWG) už nevyvolá planý poplach.
- Po ukončení škodlivého programu se jeho soubor spolehlivě přesune do karantény (Antivir počká, až program skončí).
- Tlačítko akce v poplachu a ve stejném oznámení Windows se provede jen jednou.
- Jeden poškozený soubor už neukončí celé skenování, velký archiv RAR nezdrží kontrolu déle než 2 minuty.
- Ověření podpisu funguje i u souborů s hranatými závorkami v názvu.
- Chyby okna programu se zapisují do protokolu (snazší hledání problémů).

Instalace: stáhněte `Antivir-Setup-1.7.1.exe` níže. Nainstalované verze od 1.2.0 se aktualizují samy.

## Antivir 1.7.0

Zaměřeno na to, čím se počítače s Windows v roce 2026 napadají nejčastěji: podvod ClickFix a zloději hesel.

**Proti podvodu ClickFix („falešná CAPTCHA“)**
- Když podvodná stránka vloží do schránky příkaz, který stahuje a spouští program, Antivir hned varuje a nabídne schránku vymazat.
- Příkaz vložený do okna Spustit (Win+R) štít chování pozná a proces zastaví; hlídač systému navíc sleduje historii okna Spustit a umí spuštěné příkazy ukončit.

**Ochrana hesel v prohlížečích**
- Neznámý program, který po spuštění sáhne na uložená hesla, cookies, peněženky kryptoměn nebo přihlášení do Telegramu, se pozastaví.
- Zachytí i krádež přihlášení přes ladicí přístup k prohlížeči (Chrome, Edge, Brave…).

**Další ochrana**
- **Rozšíření prohlížečů**: upozornění na nové rozšíření a na rozšíření, které při aktualizaci získalo nová oprávnění.
- **Flash disky**: pozná past se zástupci (skryté složky nahrazené zástupci, které spouštějí malware), zástupce dá do karantény a složky znovu zobrazí.
- **Paměť procesů**: při kontrole procesů se pravidly YARA prohledá i paměť nepodepsaných programů (malware, který běží jen v paměti).

**Samooprava**
- Spadlý štít se sám znovu spustí.
- Když Antivir něco ukončí, naplánovaná úloha ho do 5 minut znovu spustí a Antivir to ohlásí.
- Kontrola vlastních souborů: Antivir po spuštění a denně ověří, že nikdo nezměnil jeho soubory ani nepřidal cizí knihovnu.

Vše lze vypnout v Nastavení → Rozšířená ochrana.

Instalace: stáhněte `Antivir-Setup-1.7.0.exe` níže. Nainstalované verze od 1.2.0 se aktualizují samy.

## Antivir 1.6.0

**Lepší detekce**
- **Archivy 7z a RAR a obrazy disku ISO/IMG** se kontrolují stejně jako ZIP, včetně vnořených archivů. Obraz disku se zástupcem nebo skriptem (oblíbený trik podvodných e-mailů) se označí jako podezřelý. U archivů s heslem se zkontrolují aspoň názvy souborů. RAR se čte nástrojem `tar.exe` z Windows 10/11.
- **Makra v dokumentech Office**: rozbor maker VBA a Excel 4.0. Makro, které se samo spustí a stahuje nebo spouští programy, se označí jako škodlivé; pozná i skrytý upravený kód (VBA stomping).
- **Ochrana schránky** (nový štít): pozná, když malware po zkopírování podvrhne číslo účtu, IBAN nebo adresu kryptoměnové peněženky, nabídne vrátit původní obsah a program ukončit. Upozorní i na zkopírovaný nebezpečný odkaz.

**Ochrana na pozadí**
- **Hlídač systému** (nový štít): okamžitě hlásí nový program v automatickém spuštění, novou službu nebo ovladač, změnu souboru hosts, zapnutí proxy a změnu DNS serverů; naplánované úlohy kontroluje každých 10 minut. Neznámý program hned zkontroluje a nabídne vypnout jeho spuštění a dát ho do karantény.

**Pohodlí**
- **Průvodce prvním spuštěním**: Auth-Key pro databázi virů, klíč VirusTotal a doporučené nastavení.
- **Skóre zabezpečení 0–100** na Přehledu s radou, co nejvíc pomůže.
- **Záloha a obnovení nastavení** (Nastavení → Záloha a průvodce).
- Oprava: souborový štít v aplikaci nově opravdu hlídá i přílohy e-mailů (ve verzi 1.5.0 se tyto složky omylem vynechaly).

Instalace: stáhněte `Antivir-Setup-1.6.0.exe` níže. Nainstalované verze od 1.2.0 se aktualizují samy.

## Antivir 1.5.0

**Méně planých poplachů a lepší detekce**
- Aplikace z Microsoft Store a součásti Windows (Nahimic, Widgety…) se už nehlásí jako „nepodepsané“ – ověřují se podle podpisu celého balíčku.
- Databáze virů se navíc plní otisky aktuálního malwaru z **ThreatFoxu**.
- **Programy stažené z internetu** (značka Windows „Mark of the Web“) se kontrolují přísněji: vždy i Defenderem, ověří se digitální podpis a s klíčem VirusTotal i hodnocení ~70 antivirů. Neznámé nepodepsané programy se označí v historii.

**Víc ochrany**
- **Rozšířená kontrola zabezpečení**: Secure Boot, čip TPM, šifrování disku BitLocker, integrita paměti, blokování zranitelných ovladačů, inteligentní řízení aplikací (Smart App Control) a zálohování dokumentů (OneDrive, Historie souborů).
- **Přílohy e-mailů**: souborový štít hlídá i složky, kam Outlook a Pošta ukládají otevřené přílohy.
- **Automatické aktualizace aplikací**: volitelně jednou týdně tiše na pozadí (Nástroje → Aktualizace aplikací); vybrané aplikace lze vynechat.

**Rychlost a pohodlí**
- **Rychlejší úplný sken** – kontroluje více souborů najednou.
- Šetrnější štíty: kamera a mikrofon reagují na události Windows místo neustálého dotazování, štít chování čte podrobnosti jen u programů, kterých se pravidla týkají (a nové procesy zachytí rychleji).
- **Nativní oznámení Windows s tlačítky** (např. „Do karantény“, „Ukončit program“, „Nainstalovat“).
- **Tmavý vzhled** podle nastavení Windows (nebo ručně v Nastavení).
- **Uložit diagnostiku** (Protokol) – protokol a nastavení bez hesel a klíčů v jednom souboru pro řešení potíží.

Instalace: stáhněte `Antivir-Setup-1.5.0.exe` níže. Nainstalované verze od 1.2.0 se aktualizují samy.

## Opravy ve verzi 1.4.1
- Stahování seznamu URLhaus: certifikáty serverů se ověřují přes Windows (dříve chyba CERTIFICATE_VERIFY_FAILED).
- Pravidla YARA Forge se znovu stahují (dříve chyba „22, Invalid argument“).
- Vlastní soubor pravidel Antiviru se už nehlásí jako „HackTool_Mimikatz“ (planý poplach).
- Aktualizace aplikací: správně se čtou názvy a verze s mezerami i aplikace z Microsoft Store.
- Zobrazení při zvětšeném měřítku Windows (125–200 %).
