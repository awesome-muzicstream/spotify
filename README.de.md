[English](README.md) | **Deutsch**

# Spotify-Quelle für MuzicStream

Eine Quelle für [MuzicStream](https://github.com/eierman324/MuzicStream), die Spotifys Katalog in den Player bringt und mit deinem eigenen Spotify-Premium-Konto auch abspielt. Der ganze Code steht in einer Datei, [`spotify.rs`](spotify.rs).

- **Ohne Konto:** Startseite, Suche, Alben, Künstler, Playlists und Link-Import, gelesen aus Spotifys öffentlichen Webseiten (den Embed-Seiten und dem anonymen Token des Web-Players). Das Manifest sagt dann `"play": false`: Die Quelle liefert nur Daten, der Player spielt die Songs über seine anderen Quellen ab (gefunden mit `lookup`).
- **Mit deinem eigenen Premium-Konto angemeldet (nur Windows):** Sie spielt auch ab. Die Quelle startet Spotifys offizielles [Web Playback SDK](https://developer.spotify.com/documentation/web-playback-sdk) in einem versteckten Microsoft Edge, nimmt nur den Ton dieses Edge auf und liefert ihn als unkomprimiertes WAV (48 kHz, 16 Bit), damit Equalizer und Effekte des Players darauf wirken.

Jeder Spotify-Song behält seinen `origin` `https://open.spotify.com/track/<id>`, damit in MuzicStream gespeicherte Songs dieselben Songs bleiben. ISRCs kommen aus Deezers öffentlicher API, wenn Spotifys Seiten keine haben.

**Nur zum privaten Selbsthosten.** Es gibt keine öffentliche Instanz, und es soll auch keine geben. Spotifys Webseiten auszulesen und seinen Player zu automatisieren verstößt gegen Spotifys Nutzungsbedingungen; ein Konto, mit dem abgespielt wird, kann gesperrt werden. Wer diese Quelle betreibt, hält Spotifys Bedingungen auf eigenes Risiko ein.

## Was sie bietet

| Funktion | Woher die Daten kommen |
|---|---|
| `home` | Startseite des Web-Players ohne Konto: Trend-Songs, beliebte Künstler, Alben, Radios und Charts (nicht personalisiert; die Region richtet sich nach deiner IP) |
| `search` | Suche des Web-Players (anonymes Token) |
| `album`, `artist` | Web-Player (ganzes Album, Top-Songs, Veröffentlichungen, ähnliche Künstler); Embed-Seite, wenn das scheitert |
| `playlist` | Embed-Seite (die ersten 100 Songs; längere Playlists sind als `truncated` markiert) |
| `lookup` | Spotify-Links werden allein aus dem Link beantwortet; alles andere wird per ISRC, dann nach Titel und Künstler gesucht |
| `import` | Links von Spotify, Deezer, YouTube / YouTube Music, Apple Music und SoundCloud (Playlist, Album oder Song, bis 500 Songs). Songs anderer Dienste behalten ihren eigenen Link als `origin`; der Player findet sie mit `lookup`. |
| `track`, `stream` | Nur angemeldet (Windows) |

Spotify kann seine Webseiten jederzeit ändern; dann funktionieren Teile des Katalogs nicht mehr, bis der Code angepasst ist. Anfragen an Spotify schicken einen Browser-User-Agent, weil der Web-Player Suche und ganze Album-/Künstlerseiten sonst mit `403` beantwortet.

## Bauen und starten

Mit [Rust](https://rustup.rs):

```sh
cargo run --release
```

Die Quelle hört auf Port 8091 (`PORT`). Trag `http://127.0.0.1:8091` in MuzicStream unter „Quellen“ ein (über einen HTTPS-Tunnel oder Proxy, wenn der Player nicht auf demselben Rechner läuft), oder starte sie in der Desktop-App unter „Quellen hosten“. `cargo test` führt die Tests aus (Fixtures in `tests/fixtures/`).

### Anmelden zum Abspielen (optional, Windows)

1. Im [Spotify Developer Dashboard](https://developer.spotify.com/dashboard) eine App anlegen: Redirect-URI `http://127.0.0.1:8091/login`, APIs „Web API“ und „Web Playback SDK“.
2. **Auf dem Rechner, auf dem die Quelle läuft**, `http://127.0.0.1:<PORT>/login` öffnen, die Client-ID der App eintragen und mit deinem Premium-Konto anmelden. Die Anmeldung kommt immer über Port 8091 zurück, egal auf welchem Port die Quelle läuft. Sie geht nur von diesem Rechner aus.
3. Zum Abmelden `DATA_DIR` löschen.

Abspielen geschieht in Echtzeit: ein Song gleichzeitig, Spulen startet den Song an der neuen Stelle neu. Komplett abgespielte Songs, ohne Pause, Skip oder Spulen in einer anderen Spotify-App, werden als WAV aufbewahrt (die letzten 10), für Downloads.

## Einstellungen

Umgebungsvariablen:

| Variable | Standard | Bedeutung |
|---|---|---|
| `PORT` | `8091` | Port der Quelle |
| `HOST` | `0.0.0.0` | Schnittstelle (die Desktop-App setzt `127.0.0.1`) |
| `DATA_DIR` | `./spotify-data` | Anmeldung, Edge-Profil und Aufnahmen. Enthält deine Spotify-Anmeldung: privat halten. |
| `SOURCE_NAME` | `Spotify` | Anzeigename im Player |
| `SOURCE_SHORT` | `SPOT` | Kurzname (Badge) |
| `SOURCE_CONTACT` | – | Kontakt im Manifest |
| `SOURCE_PASSWORD` | – | Passwort der Quelle (der Player schickt es als Bearer-Token); Audio-Links sind dann signiert |
| `SIGNING_SECRET` | zufällig pro Start | Schlüssel für signierte Audio-Links |
| `PUBLIC_URL` | aus der Anfrage | Öffentliche HTTPS-Adresse hinter Proxy oder Tunnel |

## Aufbau des Codes

`spotify.rs` hat drei Teile: das Manifest, den Katalog (der eigene Code dieser Quelle) und nach der Zeile `// ==== SHARED ====` den gemeinsamen Teil. Der gemeinsame Teil ist eine Kopie von `sources/commons/commons.rs` aus dem [MuzicStream-Repository](https://github.com/eierman324/MuzicStream) und in jeder Quelle gleich: hier nicht bearbeiten, sondern von dort aktualisieren (alles von `// ==== SHARED ====` bis zum Ende kopieren und die gemeinsamen Abhängigkeiten in `Cargo.toml` an `sources/commons/Cargo.toml` angleichen).

## Danksagung

Token und Suche des Web-Players folgen [idonthavespotify](https://github.com/sjdonado/idonthavespotify) von Juan Rodriguez Donado (MIT), ebenso die Idee des Link-Imports. Siehe [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
