**English** | [Deutsch](README.de.md)

# Spotify source for MuzicStream

A source for [MuzicStream](https://github.com/eierman324/MuzicStream) that brings Spotify's catalog into the player, and with your own Spotify Premium account also plays it. All code is in one file, [`spotify.rs`](spotify.rs).

- **Without an account:** start page, search, albums, artists, playlists and link import, read from Spotify's public web pages (the embed pages and the web player's anonymous token). The manifest then says `"play": false`: the source only provides data, and the player plays the songs through its other sources (found with `lookup`).
- **With your own Premium account logged in (Windows only):** it also plays. The source runs Spotify's official [Web Playback SDK](https://developer.spotify.com/documentation/web-playback-sdk) in a hidden Microsoft Edge, captures only that Edge's audio and serves it as uncompressed WAV (48 kHz, 16-bit), so the player's equalizer and effects work on it.

Every Spotify track keeps its `origin` `https://open.spotify.com/track/<id>`, so songs saved in MuzicStream stay the same songs. ISRCs come from Deezer's public API when Spotify's pages do not have them.

**Private self-hosting only.** There is no public instance and there should not be one. Reading Spotify's web pages and automating its player is against Spotify's terms of use; an account used for playback can be banned. Whoever runs this source respects Spotify's terms at their own risk.

## What it offers

| Feature | Source of the data |
|---|---|
| `home` | The web player's start page without an account: trending songs, popular artists, albums, radios and charts (not personalized; the region follows your IP) |
| `search` | Web player search (anonymous token) |
| `album`, `artist` | Web player (full album, top songs, releases, related artists); embed page if that fails |
| `playlist` | Embed page (the first 100 songs; longer playlists are marked `truncated`) |
| `lookup` | Spotify links are answered from the link alone; anything else is searched by ISRC, then by title and artist |
| `import` | Links of Spotify, Deezer, YouTube / YouTube Music, Apple Music and SoundCloud (playlist, album or song, up to 500 songs). Songs of other services keep their own link as `origin`; the player finds them with `lookup`. |
| `track`, `stream` | Only when logged in (Windows) |

Spotify can change its web pages at any time; then parts of the catalog stop working until the code is updated. Requests to Spotify use a browser User-Agent, because the web player answers search and full album/artist pages with `403` otherwise.

## Build and run

With [Rust](https://rustup.rs):

```sh
cargo run --release
```

The source listens on port 8091 (`PORT`). Add `http://127.0.0.1:8091` in MuzicStream under "Sources" (through an HTTPS tunnel or proxy when the player is not on the same computer), or start it from the desktop app's "Host sources". `cargo test` runs the tests (fixtures in `tests/fixtures/`).

### Logging in for playback (optional, Windows)

1. In the [Spotify Developer Dashboard](https://developer.spotify.com/dashboard), create an app: redirect URI `http://127.0.0.1:8091/login`, APIs "Web API" and "Web Playback SDK".
2. **On the computer running the source**, open `http://127.0.0.1:<PORT>/login`, enter the app's Client ID and log in with your Premium account. The login always returns through port 8091, whatever port the source runs on. It only works from that computer.
3. To log out, delete `DATA_DIR`.

Playback is real time: one song at a time, seeking restarts the song at the new point. Songs played from start to end, without pausing, skipping or seeking in another Spotify app, are kept as WAV (the last 10) for downloads.

## Settings

Environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `8091` | Port of the source |
| `HOST` | `0.0.0.0` | Interface to listen on (the desktop app sets `127.0.0.1`) |
| `DATA_DIR` | `./spotify-data` | Login, Edge profile and recordings. Contains your Spotify login: keep it private. |
| `SOURCE_NAME` | `Spotify` | Display name in the player |
| `SOURCE_SHORT` | `SPOT` | Short name (badge) |
| `SOURCE_CONTACT` | – | Contact shown in the manifest |
| `SOURCE_PASSWORD` | – | Password for the source (the player sends it as a bearer token); audio links are then signed |
| `SIGNING_SECRET` | random per start | Key for signed audio links |
| `PUBLIC_URL` | from the request | Public HTTPS address behind a proxy or tunnel |

## Code layout

`spotify.rs` has three parts: the manifest, the catalog (this source's own code) and, after the line `// ==== SHARED ====`, the shared part. The shared part is a copy of `sources/commons/commons.rs` from the [MuzicStream repository](https://github.com/eierman324/MuzicStream) and is identical in every source: do not edit it here, update it from there (copy everything from `// ==== SHARED ====` to the end, and align the shared dependencies in `Cargo.toml` with `sources/commons/Cargo.toml`).

## Credits

The web player token and search follow [idonthavespotify](https://github.com/sjdonado/idonthavespotify) by Juan Rodriguez Donado (MIT), as does the idea of the link import. See [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
