# Nakijkhulp voor itslearning

Browserextensie (Manifest V3, Edge en Chrome) die docenten helpt bij het nakijken in itslearning.

![Voorbeeld van het paneel](docs/nakijkhulp_v48_voorbeeld.png)

*Gesimuleerd voorbeeld met verzonnen namen.*

## Wat doet hij?

- Overzicht van na te kijken inleveringen, per student of per opdracht
- Concepten filteren: alleen definitief ingeleverd werk telt mee
- Signalering als een student na je beoordeling een nieuwe versie inlevert
- Wachttijd per inlevering (groen 0–6 dagen, geel 7–13, rood 14+, uitroepteken na 14 dagen) en een teller "te laat"
- Sorteren op volgorde van het overzicht of op langst wachtend
- Vorige/volgende-balk op de opdrachtpagina
- Leest per opdracht het inleveroverzicht en werkt dat elk kwartier op de achtergrond bij
- Lijst van gehaalde modules om te registreren, met back-up van je vinkjes

## Installeren (ontwikkelversie)

1. Download of clone deze repository.
2. Ga in Edge naar `edge://extensions` (Chrome: `chrome://extensions`) en zet **Ontwikkelaarsmodus** aan.
3. Kies **Uitgepakte extensie laden** en selecteer deze map.

Firefox wordt op dit moment niet ondersteund.

Zie [`HANDLEIDING.html`](HANDLEIDING.html) voor het gebruik. Vragen of fouten? Gebruik [Issues](https://github.com/sebastius/nakijkhulp/issues).

## Privacy

De extensie werkt alleen op `*.itslearning.com`. Gegevens, waaronder studentnamen uit de inleveroverzichten, blijven lokaal in de browser (`chrome.storage.local`) en worden nergens anders naartoe gestuurd.
