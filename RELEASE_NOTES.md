## Antivir 1.4.1

**Opravy (verze 1.4.1)**
- Stahování seznamu URLhaus: certifikáty serverů se ověřují přes Windows (dříve chyba CERTIFICATE_VERIFY_FAILED).
- Pravidla YARA Forge se znovu stahují (dříve chyba „22, Invalid argument“); stahování se při výpadku spojení opakuje.
- Vlastní soubor pravidel Antiviru se už nehlásí jako „HackTool_Mimikatz“ (planý poplach).
- Aktualizace aplikací: správně se čtou názvy a verze s mezerami i aplikace z Microsoft Store.
- Zobrazení při zvětšeném měřítku Windows (125–200 %): řádky tabulek, sloupce, boční menu a tlačítka.

## Novinky ve verzi 1.4.0

**Nové funkce**
- **Kamera a mikrofon** – upozornění, když je zapne neznámá aplikace; aplikaci lze ukončit nebo zařízení zakázat všem aplikacím.
- **Domácí síť** – vyhledá zařízení v místní síti a upozorní na nebezpečně otevřené služby (Telnet, FTP, VNC, vzdálená správa routeru).
- **Bezpečné DNS** – jedním kliknutím Quad9 nebo Cloudflare s blokováním škodlivých domén, ve Windows 11 šifrovaně (DNS over HTTPS).
- **Izolované spuštění** – podezřelý program se spustí ve Windows Sandbox (Windows Pro/Enterprise/Education).
- **Týdenní zpráva** o zabezpečení v prohlížeči.

**Opravy**
- Aktualizace databáze virů funguje s novými exporty abuse.ch – je potřeba bezplatný **Auth-Key** z auth.abuse.ch (Aktualizace → Databáze virů).
- Kontrola zabezpečení už nespadne na neplatném datu poslední aktualizace Windows.

**Z verze 1.3.0:** štít chování, komunitní pravidla YARA Forge, ověření na VirusTotal, kontrola prohlížečů a rozšíření, „Skenovat Antivirem“ v nabídce pravého tlačítka myši.

Instalace: stáhněte `Antivir-Setup-1.4.1.exe` níže. Nainstalované verze od 1.2.0 se aktualizují samy.
