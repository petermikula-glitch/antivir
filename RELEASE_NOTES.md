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
