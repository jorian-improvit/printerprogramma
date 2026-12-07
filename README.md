# Bonnetjes scannen

Een klein programma om bonnetjes te scannen op een HP-printer en ze meteen in de goede map te zetten. Je kiest eerst de map, drukt op **Scannen**, en de scan komt als PDF in die map terecht.

Het programma praat via het netwerk met de printer (eSCL/AirScan), dus je hebt geen HP-software nodig. Het werkt met de meeste HP-printers die via wifi of netwerk kunnen scannen, en ook met veel printers van andere merken.

## Downloaden voor Windows

1. Ga naar [Releases](../../releases/latest) en download **Bonnetjes scannen.exe**.
2. Dubbelklik het bestand. De eerste keer kan Windows waarschuwen dat de app onbekend is (het programma is niet ondertekend). Klik dan op **Meer informatie** en daarna **Toch uitvoeren**.
3. Het programma opent in een eigen venster. Laat Windows Firewall het programma toe op een privénetwerk als daarom gevraagd wordt, anders kan het de printer niet vinden.

Zet het bestand bijvoorbeeld in een eigen map en maak er een snelkoppeling van op je bureaublad of in het startmenu.

## Downloaden voor Mac

Voor Macs met Apple Silicon (M1 of nieuwer).

1. Ga naar [Releases](../../releases/latest) en download **Bonnetjes-scannen-mac.zip**.
2. Pak de zip uit en sleep **Bonnetjes scannen** naar je map Programma's.
3. De app is niet door Apple ondertekend. De eerste keer meldt macOS daarom dat de app niet geopend kan worden. Klik op **Gereed**, ga naar **Systeeminstellingen › Privacy en beveiliging**, scroll naar beneden en klik bij Bonnetjes scannen op **Open toch**. Daarna opent de app gewoon met een dubbelklik.
4. Vraagt macOS of de app apparaten op je lokale netwerk mag zoeken, klik dan op **Sta toe**. Anders kan de app de printer niet vinden. Heb je het per ongeluk geweigerd, zet het dan aan bij **Systeeminstellingen › Privacy en beveiliging › Lokaal netwerk**.

Je instellingen staan in `~/Library/Application Support/Bonnetjes scannen/config.json`.

## Gebruik

- **Instellingen** (rechtsboven): kies de standaardprinter of vul het IP-adres zelf in, en kies hoe de datum standaard in de bestandsnaam komt: `2026-12-05`, `20261205` of `261205`. Staat er maar één printer op het netwerk, dan wordt die automatisch gekozen.
- **Mappen**: voeg via **Map toevoegen** de mappen toe waar bonnetjes naartoe moeten. Klik een map aan of druk op het cijfer ervoor.
- **Instellingen per map** (potloodje bij een map): geef een map een eigen printer en een eigen datumnotatie. Kies je **Geen datum**, dan vul je bij het scannen een titel in en wordt die de bestandsnaam, bijvoorbeeld `Albert Heijn.pdf`. Laat je het op **Standaard** staan, dan geldt wat bij **Instellingen** staat.
- **Formaat**: met **Alleen de bon** krijg je een PDF van alleen het bonnetje, zonder witte A4 eromheen. Op de glasplaat maakt de printer daarvoor eerst een snelle voorscan om de bon te vinden. Bij de invoer bovenop stopt de printer zelf bij de onderkant van het papier. Met **Hele pagina** krijg je het volledige scanformaat.
- **Scannen**: kies of het bonnetje op de glasplaat of in de invoer ligt, vul de datum van de bon en eventueel een omschrijving in en druk op **Scannen** (of Enter). Het bestand heet dan bijvoorbeeld `2026-12-05 Gamma.pdf`.
- Verkeerde map gekozen? Kies na de scan **Toch naar een andere map…**.

Sluit je het venster, dan stopt het programma. Het venster gebruikt het browseronderdeel dat in Windows 10 en 11 zit (WebView2). Ontbreekt dat, dan opent het programma in je browser en stopt het een paar minuten nadat je die pagina sluit. Je instellingen staan in `%APPDATA%\Bonnetjes scannen\config.json`.

## Zelf draaien (Mac of Windows met Python)

```bash
python3 server.py
```

Alleen de Python-standaardbibliotheek is nodig (Python 3.8 of nieuwer). Met `pip install pywebview` opent het in een eigen venster in plaats van in de browser.

## Een nieuwe versie uitbrengen

Bij elke push naar `main` bouwt GitHub Actions de Windows-exe. Die staat dan als artefact bij de workflow-run. Een release met downloadbare exe maak je met een versietag:

```bash
git tag v1.1.0 && git push origin v1.1.0
```
