//! MuzicStream source "Spotify": Spotify's catalog without an account, and with your own Premium account also playback.
//! Catalog: start page, search, albums, artists, playlists, lookup and link import, read from Spotify's public web pages
//! (embed pages and the web player's anonymous token, the approach of idonthavespotify, MIT). ISRCs come from
//! Deezer's public API. Link import also reads Deezer, YouTube (Music), Apple Music and SoundCloud links.
//! Playback (only when logged in, Windows only): the source runs Spotify's official Web Playback SDK in a hidden
//! Edge window (very quiet, so nothing is heard), captures that window's audio (Windows process loopback) and
//! serves it as an uncompressed WAV stream, so the player's equalizer and effects work on it. Not logged in, the
//! manifest says `"play": false` and the source only provides data.
//! Runs on: Windows, Linux, macOS (catalog); playback Windows only (desktop app, `cargo run`). Standard: docs/SOURCE-API.md.
//!
//! Settings: PORT (default 8091), DATA_DIR (login and browser profile, default ./spotify-data) and the
//! shared ones. Log in at http://127.0.0.1:PORT/login on the computer running this source, with the
//! Client ID of your own app from the Spotify Developer Dashboard.
//! Audio comes in real time: one song at a time, seeking restarts the song at that point.
//! Reading Spotify's web pages and automating its player is against Spotify's terms and can get an account
//! banned. Run it at your own risk, privately, for yourself only: do not offer it to others.

// ==== 1. MANIFEST ====

pub mod manifest {
    pub const NAME: &str = "Spotify";
    pub const SHORT: &str = "SPOT";
    pub const DESCRIPTION: &str = "Spotify's catalog (search, albums, artists, playlists, link import) without an account; with your own Premium account logged in at /login it also plays (Windows only).";
    /// `track` and `stream` are not listed: the router always offers them; they answer only when logged in.
    pub const FEATURES: &[&str] = &["search", "home", "album", "artist", "playlist", "lookup", "import"];
    /// (codec, bitrate in kbps): uncompressed 48 kHz 16-bit stereo, captured from Spotify's player
    pub const FORMATS: &[(&str, Option<u32>)] = &[("pcm", Some(1536))];
    /// Whether this source can run as a Cloudflare Worker.
    pub const CLOUDFLARE: bool = false;
    /// Whether this source serves files from a folder the operator picks. It reads the folder from `FOLDER`.
    pub const FOLDER: bool = false;
    /// Environment variables this source reads in addition to the shared ones.
    pub const VARS: &[&str] = &["DATA_DIR"];
    /// Default port when started on its own.
    pub const PORT: u16 = 8091;
    /// Page to set the source up on, opened from the desktop app's settings (optional constant).
    pub const SETUP: &str = "/login";
}

// ==== 2. CATALOG ====

pub mod catalog {
    use crate::shared::*;
    use base64::Engine;
    use serde_json::{Value, json};
    use std::path::PathBuf;
    use std::sync::Mutex;

    const SCOPES: &str = "streaming user-read-email user-read-private user-modify-playback-state user-read-playback-state";
    /// Validity of signed audio links.
    const STREAM_TTL: u64 = 6 * 3600;
    /// Volume of the hidden player: inaudible, and the capture scales it back up (Windows mixes in float, nothing is lost).
    pub(crate) const VOLUME: f32 = 0.0001;
    const RATE: u64 = 48_000;
    /// Bytes per second of the WAV stream (16-bit stereo).
    const BPS: u64 = RATE * 4;
    const WAV_HEADER: u64 = 44;

    // ---------- Settings and login ----------

    fn data_dir() -> PathBuf {
        std::env::var("DATA_DIR").ok().filter(|d| !d.is_empty()).map_or_else(|| PathBuf::from("spotify-data"), PathBuf::from)
    }

    pub(crate) fn base() -> String {
        let port = std::env::var("PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(crate::manifest::PORT);
        format!("http://127.0.0.1:{port}")
    }

    /// Spotify only sends the browser back to the address registered in the app, so the login always
    /// returns to this port, whatever port the source runs on (the desktop app picks its own).
    const LOGIN_PORT: u16 = 8091;

    fn redirect_uri() -> String {
        format!("http://127.0.0.1:{LOGIN_PORT}/login")
    }

    /// Answers on LOGIN_PORT as well (once), if the source runs on another port.
    fn listen_for_login() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            tokio::spawn(async {
                if let Ok(l) = tokio::net::TcpListener::bind(("127.0.0.1", LOGIN_PORT)).await {
                    let _ = crate::shared::serve(l, Env::from_process()).await;
                }
            });
        });
    }

    fn not_set_up() -> Error {
        Error::new(503, format!("Spotify is not set up: open {}/login on the computer running this source", base()))
    }

    pub(crate) fn spotify_err(e: impl std::fmt::Display) -> Error {
        Error::upstream(format!("Spotify: {e}"))
    }

    /// `{ client_id, refresh_token }` in DATA_DIR/config.json.
    fn config() -> Value {
        std::fs::read(data_dir().join("config.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_else(|| json!({}))
    }

    fn save_config(c: &Value) -> Result<()> {
        let path = data_dir().join("config.json");
        std::fs::create_dir_all(data_dir()).and_then(|_| std::fs::write(&path, c.to_string())).map_err(|e| Error::new(500, format!("saving {}: {e}", path.display())))
    }

    fn set_up() -> bool {
        config()["refresh_token"].is_string()
    }

    struct Token {
        access: String,
        expires: u64,
    }
    static TOKEN: Mutex<Option<Token>> = Mutex::new(None);
    /// PKCE verifiers of logins in progress, by state.
    static PENDING: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

    fn b64(bytes: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    fn random() -> String {
        let mut buf = [0u8; 32];
        getrandom::fill(&mut buf).expect("random numbers");
        b64(&buf)
    }

    fn challenge(verifier: &str) -> String {
        use sha2::Digest;
        b64(&sha2::Sha256::digest(verifier.as_bytes()))
    }

    /// POSTs a form to Spotify's token endpoint, keeps the tokens and returns the access token.
    async fn token_request(form: &[(&str, &str)]) -> Result<String> {
        let body = form.iter().map(|(k, v)| format!("{k}={}", enc(v))).collect::<Vec<_>>().join("&");
        let r = web::http()
            .post("https://accounts.spotify.com/api/token")
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .map_err(spotify_err)?;
        let status = r.status();
        let v: Value = serde_json::from_slice(&r.bytes().await.map_err(spotify_err)?).unwrap_or_default();
        let access = match v["access_token"].as_str() {
            Some(a) if status.is_success() => a.to_string(),
            _ if status.as_u16() == 400 => return Err(not_set_up()),
            _ => return Err(spotify_err(format!("login {status}: {}", v["error_description"].as_str().unwrap_or("")))),
        };
        if let Some(refresh) = v["refresh_token"].as_str() {
            let mut c = config();
            c["refresh_token"] = refresh.into();
            save_config(&c)?;
        }
        let expires = now() + v["expires_in"].as_u64().unwrap_or(3600).saturating_sub(60);
        *TOKEN.lock().unwrap() = Some(Token { access: access.clone(), expires });
        Ok(access)
    }

    pub(crate) async fn access_token() -> Result<String> {
        if let Some(t) = TOKEN.lock().unwrap().as_ref().filter(|t| t.expires > now()) {
            return Ok(t.access.clone());
        }
        let c = config();
        let (Some(id), Some(refresh)) = (c["client_id"].as_str(), c["refresh_token"].as_str()) else { return Err(not_set_up()) };
        token_request(&[("grant_type", "refresh_token"), ("refresh_token", refresh), ("client_id", id)]).await
    }

    /// Only from this computer: through a tunnel, someone else could swap in their account or take the token.
    fn local(cx: &Ctx) -> bool {
        let host = cx.req.header("host").unwrap_or("");
        let host = host.rsplit_once(':').map_or(host, |(h, p)| if p.chars().all(|c| c.is_ascii_digit()) { h } else { host });
        matches!(host, "127.0.0.1" | "localhost" | "[::1]") && cx.req.header("x-forwarded-for").is_none() && cx.req.header("cf-connecting-ip").is_none()
    }

    fn esc(s: &str) -> String {
        s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
    }

    fn page(body: &str) -> Resp {
        Resp::html(format!(
            "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Spotify – MuzicStream</title>\
<style>body{{margin:0;min-height:100vh;display:grid;place-items:center;background:#192332;color:#e7eef6;font:17px/1.5 system-ui,sans-serif}}\
main{{max-width:600px;padding:32px;background:#243650;border-radius:13.5px;margin:16px}}h1{{color:#1ed760;font-size:24px;margin:0 0 8px}}\
a.b,button{{display:inline-block;background:#1ed760;color:#000;padding:10px 20px;border:0;border-radius:99px;text-decoration:none;font:600 16px system-ui,sans-serif;cursor:pointer}}\
input{{width:100%;box-sizing:border-box;padding:10px;border-radius:8px;border:1px solid #4a5d78;background:#121a26;color:#e7eef6;font:16px monospace;margin:8px 0}}\
p,li{{color:#c8d2df}}code{{background:#121a26;padding:2px 6px;border-radius:5px}}</style></head>\
<body><main><h1>Spotify</h1>{body}</main></body></html>"
        ))
    }

    fn setup_page(note: &str) -> Resp {
        let c = config();
        let id = c["client_id"].as_str().unwrap_or("");
        let state = if set_up() { "<p>✅ Logged in. You can play Spotify songs in MuzicStream.</p>" } else { "<p>Needs Spotify Premium. One-time setup:</p>" };
        page(&format!(
            "{note}{state}<ol><li>Open the <a href=\"https://developer.spotify.com/dashboard\" target=\"_blank\" style=\"color:#1ed760\">Spotify Developer Dashboard</a> and create an app.</li>\
<li>Redirect URI: <code>{}</code>, API: <b>Web Playback SDK</b> and <b>Web API</b>.</li><li>Copy its Client ID here and log in.</li></ol>\
<form action=\"/login\"><input name=\"client_id\" placeholder=\"Client ID\" value=\"{}\" pattern=\"[0-9a-fA-F]{{32}}\" required><button>Log in with Spotify</button></form>",
            esc(&redirect_uri()),
            esc(id)
        ))
    }

    /// `GET /login`: setup page, start of the OAuth login (with `client_id`) and where Spotify sends the browser back to.
    async fn login(cx: &Ctx<'_>) -> Result<Resp> {
        if !local(cx) {
            return Err(Error::new(403, format!("set up on the computer running this source: {}", redirect_uri())));
        }
        if let Some(err) = cx.req.param("error") {
            return Ok(setup_page(&format!("<p>Login cancelled ({}).</p>", esc(&err))));
        }
        listen_for_login();
        if let Some(id) = cx.req.param("client_id") {
            let id = id.trim().to_lowercase();
            if id.len() != 32 || !id.chars().all(|c| c.is_ascii_hexdigit()) {
                return Ok(setup_page("<p>That is not a Client ID (32 characters 0-9, a-f).</p>"));
            }
            let mut c = config();
            if c["client_id"].as_str() != Some(id.as_str()) {
                c = json!({ "client_id": id });
            }
            save_config(&c)?;
            let (state, verifier) = (random(), random());
            let url = format!(
                "https://accounts.spotify.com/authorize?response_type=code&client_id={id}&redirect_uri={}&scope={}&state={state}&code_challenge_method=S256&code_challenge={}",
                enc(&redirect_uri()),
                enc(SCOPES),
                challenge(&verifier)
            );
            let mut pending = PENDING.lock().unwrap();
            pending.push((state, verifier));
            let excess = pending.len().saturating_sub(10);
            pending.drain(..excess);
            return Ok(Resp::new(302).header("Location", &url));
        }
        let Some(code) = cx.req.param("code") else { return Ok(setup_page("")) };
        let state = cx.req.param("state").unwrap_or_default();
        let verifier = {
            let mut pending = PENDING.lock().unwrap();
            let i = pending.iter().position(|(s, _)| *s == state).ok_or_else(|| Error::bad_request("unknown login, start again at /login"))?;
            pending.remove(i).1
        };
        let id = config()["client_id"].as_str().unwrap_or_default().to_string();
        token_request(&[("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", &redirect_uri()), ("client_id", &id), ("code_verifier", &verifier)]).await?;
        #[cfg(windows)]
        player::restart();
        Ok(setup_page("<p>✅ Login worked.</p>"))
    }

    // ---------- Spotify links ----------

    const KINDS: &[&str] = &["track", "album", "artist", "playlist"];

    /// `(kind, id)` of an open.spotify.com link or a `spotify:` URI, `None` for anything else.
    /// Only such IDs ever reach Spotify.
    pub(crate) fn parse_spotify(input: &str) -> Option<(String, String)> {
        let s = input.trim();
        if let Some(rest) = s.strip_prefix("spotify:") {
            let (kind, id) = rest.split_once(':')?;
            return (KINDS.contains(&kind) && valid_id(id)).then(|| (kind.to_string(), id.to_string()));
        }
        let lower = s.to_ascii_lowercase();
        let skip = ["https://", "http://"].iter().find(|p| lower.starts_with(*p)).map_or(0, |p| p.len());
        if !lower[skip..].starts_with("open.spotify.com/") {
            return None;
        }
        let rest = &s[skip + "open.spotify.com/".len()..];
        let intl = |seg: &str| {
            let seg = seg.to_ascii_lowercase();
            let Some(code) = seg.strip_prefix("intl-") else { return false };
            let two = |p: &str| p.len() == 2 && p.chars().all(|c| c.is_ascii_lowercase());
            code.split_once('-').map_or(two(code), |(a, b)| two(a) && two(b))
        };
        let rest = rest.split_once('/').filter(|(seg, _)| intl(seg)).map_or(rest, |(_, after)| after);
        let (kind, after) = rest.split_once('/')?;
        let kind = kind.to_ascii_lowercase();
        let id = after.get(..22)?;
        let tail = &after[22..];
        (KINDS.contains(&kind.as_str()) && valid_id(id) && (tail.is_empty() || tail.starts_with(['/', '?', '#']))).then(|| (kind, id.to_string()))
    }

    /// Track ID of an open.spotify.com track link or a spotify:track: URI.
    fn track_id(link: &str) -> Option<String> {
        parse_spotify(link).filter(|(k, _)| k == "track").map(|(_, id)| id)
    }

    pub(crate) fn spotify_link(kind: &str, id: &str) -> String {
        format!("https://open.spotify.com/{kind}/{id}")
    }

    fn valid_id(id: &str) -> bool {
        id.len() == 22 && id.chars().all(|c| c.is_ascii_alphanumeric())
    }

    // ---------- WAV ----------

    /// Header of a 48 kHz 16-bit stereo WAV with `data` bytes of audio.
    fn wav_header(data: u64) -> Vec<u8> {
        let data = data.min(u32::MAX as u64 - 36) as u32;
        let mut h = Vec::with_capacity(44);
        h.extend(b"RIFF");
        h.extend((36 + data).to_le_bytes());
        h.extend(b"WAVEfmt ");
        h.extend(16u32.to_le_bytes());
        h.extend(1u16.to_le_bytes());
        h.extend(2u16.to_le_bytes());
        h.extend((RATE as u32).to_le_bytes());
        h.extend((BPS as u32).to_le_bytes());
        h.extend(4u16.to_le_bytes());
        h.extend(16u16.to_le_bytes());
        h.extend(b"data");
        h.extend(data.to_le_bytes());
        h
    }

    /// Requested range (start, inclusive end) of a `Range: bytes=a-b` header.
    fn range(header: Option<&str>) -> Option<(u64, Option<u64>)> {
        let (a, b) = header?.trim().strip_prefix("bytes=")?.split_once('-')?;
        Some((a.parse().ok()?, b.parse().ok()))
    }

    // ---------- Catalog functions ----------

    /// Logged in to Spotify (and on Windows, where the hidden player runs): then this source plays.
    fn playing() -> bool {
        cfg!(windows) && set_up()
    }

    pub fn manifest_extra(_cx: &Ctx) -> Value {
        if playing() {
            return Value::Null;
        }
        let how = if cfg!(windows) { format!(" To play with your own Premium account, log in at {}/login on the computer running this source.", base()) } else { String::new() };
        json!({ "play": false, "description": format!("Spotify's catalog (search, albums, artists, playlists, link import), without an account.{how}") })
    }

    /// `/login` (setup), `/player…` (the hidden player page), `/audio/{id}` (signed audio) and
    /// `/events/{id}` (signed: what is done in other Spotify apps), before the password check.
    pub async fn extra(cx: &Ctx<'_>) -> Option<Result<Resp>> {
        let seg = cx.req.segments();
        match seg.first().map(String::as_str) {
            Some("login") => Some(login(cx).await),
            #[cfg(windows)]
            Some("player") if local(cx) => Some(player::route(cx, seg.get(1).map(String::as_str)).await),
            Some("audio") if seg.len() > 1 => {
                if !check_signature(cx, &seg[1]) {
                    return Some(Err(Error::new(403, "link expired or invalid")));
                }
                Some(audio(cx, &seg[1]).await)
            }
            #[cfg(windows)]
            Some("events") if seg.len() > 1 => {
                if !check_signature(cx, &seg[1]) {
                    return Some(Err(Error::new(403, "link expired or invalid")));
                }
                let after = cx.req.header("last-event-id").and_then(|v| v.trim().parse().ok());
                Some(Ok(player::events(&seg[1], after).await))
            }
            _ => None,
        }
    }

    pub async fn search(_cx: &Ctx<'_>, q: &str) -> Result<Value> {
        let q = q.to_string();
        memo(&format!("spotify:search:{q}"), 3600, || async move { Ok(web::map_search(&web::search_raw(&q, 20).await?)) }).await
    }

    pub async fn suggest(_cx: &Ctx<'_>, _q: &str) -> Result<Value> {
        Err(Error::unsupported())
    }

    /// The web player's start page for visitors without an account (also when logged in).
    pub async fn home(_cx: &Ctx<'_>) -> Result<Value> {
        memo("spotify:home", 1800, || async { web::home().await }).await
    }

    fn formats() -> Vec<Value> {
        crate::manifest::FORMATS.iter().map(|(c, b)| json!({ "codec": c, "bitrate": b, "mime": "audio/wav" })).collect()
    }

    /// The song's metadata and the formats (the player compares qualities with them). Only when logged in.
    pub async fn track(_cx: &Ctx<'_>, id: &str) -> Result<Value> {
        if !playing() {
            return Err(Error::unsupported());
        }
        if !valid_id(id) {
            return Err(Error::bad_request("invalid id"));
        }
        // Playing must not depend on the catalog: without metadata the bare ID will do
        let mut track = web::meta("track", id).await.unwrap_or_else(|_| json!({ "id": id, "type": "track" }));
        if track["isrc"].is_null()
            && let Some(isrc) = deezer::isrc(&track).await
        {
            track["isrc"] = isrc.into();
        }
        Ok(json!({ "track": track, "formats": formats() }))
    }

    pub async fn stream(cx: &Ctx<'_>, id: &str, _format: usize) -> Result<Value> {
        if !playing() {
            return Err(Error::new(404, format!("not logged in to Spotify: this source only plays after login at {}/login (Windows)", base())));
        }
        if !valid_id(id) {
            return Err(Error::bad_request("invalid id"));
        }
        let q = signed_query(cx, id, STREAM_TTL);
        // One ticket per stream: a stream another player cut off stays refused (see `player::revoked`)
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let ticket = format!("{}-{}", now(), NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
        let q = format!("{q}{}t={ticket}", if q.is_empty() { "?" } else { "&" });
        let url = format!("{}/audio/{id}{q}", cx.base_url());
        let events = format!("{}/events/{id}{q}", cx.base_url());
        Ok(json!({ "url": url, "codec": "pcm", "bitrate": 1536, "mime": "audio/wav", "expires": now() + STREAM_TTL, "exclusive": true, "events": events }))
    }

    async fn page_of(kind: &str, id: &str) -> Result<Value> {
        if !valid_id(id) {
            return Err(Error::bad_request("invalid id"));
        }
        web::meta(kind, id).await
    }

    pub async fn album(_cx: &Ctx<'_>, id: &str) -> Result<Value> {
        page_of("album", id).await
    }

    pub async fn artist(_cx: &Ctx<'_>, id: &str) -> Result<Value> {
        page_of("artist", id).await
    }

    pub async fn playlist(_cx: &Ctx<'_>, id: &str) -> Result<Value> {
        page_of("playlist", id).await
    }

    pub async fn radio(_cx: &Ctx<'_>, _id: &str) -> Result<Value> {
        Err(Error::unsupported())
    }

    pub async fn lyrics(_cx: &Ctx<'_>, _want: &Value, _n: usize) -> Result<Value> {
        Err(Error::unsupported())
    }

    pub async fn import(_cx: &Ctx<'_>, link: &str) -> Result<Value> {
        import::read(link).await
    }

    /// A song with a Spotify link: the wanted fields back, with the Spotify ID (no request to Spotify).
    /// Any other: found on Spotify by ISRC, then by title and artist (best hit by title, artist and duration).
    pub async fn lookup(_cx: &Ctx<'_>, want: &Value) -> Result<Option<Value>> {
        if let Some(id) = want["link"].as_str().and_then(track_id) {
            let mut t = want.clone();
            t["origin"] = spotify_link("track", &id).into();
            t["id"] = id.clone().into();
            t["type"] = "track".into();
            // `wantCover`: the player shows this song and has no cover yet (one request, only for songs on screen)
            if want["wantCover"] == true
                && t["cover"].is_null()
                && let Ok(found) = import::read(&spotify_link("track", &id)).await
                && let Some(c) = found["cover"].as_str().or(found["tracks"][0]["cover"].as_str())
            {
                t["cover"] = c.into();
            }
            if let Some(o) = t.as_object_mut() {
                o.remove("wantCover");
                o.remove("link");
                o.retain(|_, v| !v.is_null());
            }
            return Ok(Some(t));
        }
        let mut want = want.clone();
        // Only a link: read title and artist from the service it points to
        if want["title"].as_str().unwrap_or("").is_empty()
            && let Some(link) = want["link"].as_str().map(String::from)
        {
            let Ok(found) = import::read(&link).await else { return Ok(None) };
            let song = &found["tracks"][0];
            for k in ["title", "artists", "duration", "isrc"] {
                if !song[k].is_null() && song[k] != 0 {
                    want[k] = song[k].clone();
                }
            }
        }
        let want = &want;
        let title = want["title"].as_str().unwrap_or("");
        let artist = primary_artist(want);
        let dur = want["duration"].as_f64();
        // The ISRC already says it is the same recording: a matching title is enough
        if let Some(isrc) = want["isrc"].as_str().filter(|i| i.len() == 12 && i.chars().all(|c| c.is_ascii_alphanumeric())) {
            let hits = web::map_search(&web::search_raw(&format!("isrc:{isrc}"), 5).await?);
            if let Some(mut hit) = web::best(&hits["tracks"], title, "", dur, 1) {
                hit["isrc"] = isrc.to_uppercase().into();
                return Ok(Some(hit));
            }
        }
        let q: String = format!("{} {}", norm(title), norm(&artist)).trim().chars().take(200).collect();
        if q.is_empty() {
            return Ok(None);
        }
        let hits = web::map_search(&web::search_raw(&q, 10).await?);
        let Some(mut hit) = web::best(&hits["tracks"], title, &artist, dur, 3) else { return Ok(None) };
        if let Some(isrc) = deezer::isrc(&hit).await {
            hit["isrc"] = isrc.into();
        }
        Ok(Some(hit))
    }

    // ---------- Audio ----------

    /// `GET /audio/{id}`: plays the song in the hidden player from the requested byte on and streams the captured audio.
    /// The WAV has a fixed byte rate, so a byte offset is a position in the song: seeking is a new range request.
    async fn audio(cx: &Ctx<'_>, id: &str) -> Result<Resp> {
        if !valid_id(id) {
            return Err(Error::bad_request("invalid id"));
        }
        let wanted = range(cx.req.header("range"));
        let start = wanted.map_or(0, |r| r.0);
        let resp = Resp::new(if wanted.is_some() { 206 } else { 200 }).header("Content-Type", "audio/wav").header("Accept-Ranges", "bytes").header("Cache-Control", "no-store");
        // Recorded before: from the file, with no need for Spotify
        if let Ok(file) = std::fs::read(recording::path(id)) {
            return Ok(from_file(resp, file, wanted));
        }
        // No range: a download, not a player. It gets the recording of the song playing now, or plays it if nothing else plays
        if cx.req.header("range").is_none() && cx.req.method != "HEAD" {
            if recording::wait(id).await == Some(true)
                && let Ok(file) = std::fs::read(recording::path(id))
            {
                return Ok(from_file(resp, file, wanted));
            }
            if busy() {
                return Err(Error::new(409, "Spotify plays one song at a time: download this song while it plays from the start (it is recorded), or when nothing else plays"));
            }
        }
        // Probes ("fastest source", HEAD) only need the header: answer without playing anything
        if cx.req.method == "HEAD" || wanted.is_some_and(|(_, e)| e.is_some_and(|e| e < WAV_HEADER)) {
            let end = wanted.and_then(|r| r.1).unwrap_or(WAV_HEADER - 1).min(WAV_HEADER - 1);
            let h = wav_header(u32::MAX as u64);
            let part = h.get(start as usize..=end as usize).unwrap_or_default().to_vec();
            return Ok(resp.header("Content-Range", &format!("bytes {start}-{end}/*")).bytes(part));
        }
        let ticket = cx.req.param("t").unwrap_or_default();
        if player_revoked(&ticket) {
            // Cut off by another player: its media stack asks again on its own, which must not take the source back
            return Err(Error::new(409, "taken: another player plays this source now"));
        }
        play(resp, id, start, wanted, ticket).await
    }

    /// Serves (a range of) a recorded file.
    fn from_file(resp: Resp, file: Vec<u8>, wanted: Option<(u64, Option<u64>)>) -> Resp {
        let total = file.len() as u64;
        let Some((start, end)) = wanted else { return resp.bytes(file) };
        let end = end.unwrap_or(total.saturating_sub(1)).min(total.saturating_sub(1));
        if start >= total || start > end {
            return Resp::new(416).header("Content-Range", &format!("bytes */{total}"));
        }
        resp.header("Content-Range", &format!("bytes {start}-{end}/{total}")).bytes(file[start as usize..=end as usize].to_vec())
    }

    /// Is a song of this source playing for someone right now?
    fn player_revoked(ticket: &str) -> bool {
        #[cfg(windows)]
        return player::revoked(ticket);
        #[cfg(not(windows))]
        {
            let _ = ticket;
            false
        }
    }

    fn busy() -> bool {
        #[cfg(windows)]
        return player::busy();
        #[cfg(not(windows))]
        false
    }

    /// Songs that played from start to end, kept losslessly as WAV files for downloads (and replays).
    #[cfg_attr(not(windows), allow(dead_code))]
    mod recording {
        use super::*;
        use tokio::sync::watch;

        /// How many recordings are kept (about 40 MB each).
        const KEEP: usize = 10;

        fn dir() -> PathBuf {
            data_dir().join("recordings")
        }

        pub fn path(id: &str) -> PathBuf {
            dir().join(format!("{id}.wav"))
        }

        /// The recording in progress: song and whether it got saved (`None` while recording).
        static CURRENT: Mutex<Option<(String, watch::Receiver<Option<bool>>)>> = Mutex::new(None);

        pub struct Recorder {
            id: String,
            want: usize,
            pcm: Vec<u8>,
            done: watch::Sender<Option<bool>>,
        }

        /// Starts recording song `id`, played from its start.
        pub fn start(id: &str, duration_ms: u64) -> Recorder {
            let (done, rx) = watch::channel(None);
            *CURRENT.lock().unwrap() = Some((id.to_string(), rx));
            let want = (duration_ms * RATE / 1000 * 4) as usize;
            Recorder { id: id.to_string(), want, pcm: Vec::with_capacity(want), done }
        }

        impl Recorder {
            pub fn push(&mut self, pcm: &[u8]) {
                let n = (self.want - self.pcm.len()).min(pcm.len());
                self.pcm.extend_from_slice(&pcm[..n]);
            }

            /// Saves the song if it was recorded to its end and `clean`.
            pub fn finish(self, clean: bool) {
                let ok = clean && self.pcm.len() == self.want && save(&self.id, &self.pcm).is_ok();
                let _ = self.done.send(Some(ok));
            }
        }

        fn save(id: &str, pcm: &[u8]) -> std::io::Result<()> {
            std::fs::create_dir_all(dir())?;
            let tmp = dir().join(format!("{id}.part"));
            let mut file = wav_header(pcm.len() as u64);
            file.extend_from_slice(pcm);
            std::fs::write(&tmp, file)?;
            std::fs::rename(&tmp, path(id))?;
            // Only the newest ones stay
            let mut all: Vec<(std::time::SystemTime, PathBuf)> = std::fs::read_dir(dir())?
                .flatten()
                .filter(|e| e.path().extension().is_some_and(|x| x == "wav"))
                .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
                .collect();
            all.sort_by(|a, b| b.0.cmp(&a.0));
            for (_, p) in all.into_iter().skip(KEEP) {
                let _ = std::fs::remove_file(p);
            }
            Ok(())
        }

        /// If song `id` is being recorded: waits until it ends, `Some(true)` if it got saved.
        pub async fn wait(id: &str) -> Option<bool> {
            let mut rx = CURRENT.lock().unwrap().as_ref().filter(|(i, _)| i == id).map(|(_, rx)| rx.clone())?;
            rx.wait_for(|v| v.is_some()).await.ok().and_then(|v| *v)
        }
    }

    #[cfg(not(windows))]
    async fn play(_resp: Resp, _id: &str, _start: u64, _wanted: Option<(u64, Option<u64>)>, _ticket: String) -> Result<Resp> {
        Err(Error::new(501, "this source runs on Windows only"))
    }

    /// Audio held back before the first bytes go out: 0.5 s. It delays every start by as much.
    // shortcut: small lead against hiccups, raise it if playback stutters
    #[cfg(windows)]
    const PREBUFFER: usize = (BPS / 2) as usize;

    #[cfg(windows)]
    async fn play(resp: Resp, id: &str, start: u64, wanted: Option<(u64, Option<u64>)>, ticket: String) -> Result<Resp> {
        // Frame the playback starts at; bytes before `start` in that frame are dropped
        let frame = start.saturating_sub(WAV_HEADER) / 4;
        let position_ms = frame * 1000 / RATE;
        let session = player::play(id, position_ms, ticket).await?;
        let total = WAV_HEADER + session.duration_ms * RATE / 1000 * 4;
        if start >= total {
            session.stop();
            return Ok(Resp::new(416).header("Content-Range", &format!("bytes */{total}")));
        }
        let end = wanted.and_then(|r| r.1).unwrap_or(total - 1).min(total - 1);
        let mut resp = resp.header("Content-Length", &(end - start + 1).to_string());
        if wanted.is_some() {
            resp = resp.header("Content-Range", &format!("bytes {start}-{end}/{total}"));
        }
        let header = wav_header(total - WAV_HEADER);
        let mut first = header.get(start as usize..).unwrap_or_default().to_vec();
        let skip = (start.max(WAV_HEADER) - WAV_HEADER - frame * 4) as usize;
        let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<Vec<u8>>>(16);
        let left = end - start + 1;
        // Played from the start to the end: record it
        let mut rec = (frame == 0 && end == total - 1).then(|| recording::start(id, session.duration_ms));
        std::thread::spawn(move || {
            let mut left = left;
            let mut skip = skip;
            let send = |mut chunk: Vec<u8>, left: &mut u64| -> bool {
                chunk.truncate((*left).min(chunk.len() as u64) as usize);
                *left -= chunk.len() as u64;
                tx.blocking_send(Ok(chunk)).is_ok()
            };
            if !first.is_empty() && !send(std::mem::take(&mut first), &mut left) {
                return session.stop();
            }
            // The first audio goes out at once, so the player keeps it as a lead against hiccups
            let mut held = Vec::new();
            let mut primed = false;
            session.capture(|mut pcm: Vec<u8>| {
                if let Some(r) = rec.as_mut() {
                    r.push(&pcm);
                }
                if left == 0 {
                    return false;
                }
                let s = skip.min(pcm.len());
                pcm.drain(..s);
                skip -= s;
                if !primed {
                    held.extend_from_slice(&pcm);
                    if held.len() < PREBUFFER {
                        return true;
                    }
                    primed = true;
                    pcm = std::mem::take(&mut held);
                }
                send(pcm, &mut left) && left > 0
            });
            if !held.is_empty() {
                send(held, &mut left);
            }
            // Paused, skipped or sought in another Spotify app: the audio has gaps or jumps, so nothing is kept
            if let Some(r) = rec {
                r.finish(!session.disturbed());
            }
            session.stop();
        });
        let chunks = futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|c| (c, rx)) });
        let mut resp = resp;
        resp.body = Body::Stream(axum::body::Body::from_stream(chunks));
        Ok(resp)
    }

    // ---------- The hidden player (Windows) ----------

    #[cfg(windows)]
    mod player {
        use super::*;
        use std::process::{Child, Command};
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::{Duration, Instant};
        use tokio::sync::watch;

        /// What the player page reported last.
        #[derive(Clone, Default, Debug)]
        pub struct State {
            pub device: Option<String>,
            pub track: Option<String>,
            pub duration_ms: u64,
            pub paused: bool,
            pub position_ms: u64,
            /// Songs before the current one in the player's list (it plays the song twice: a skip in another app moves on).
            pub prev: u64,
            pub error: Option<String>,
            /// When this report arrived.
            pub at: Option<Instant>,
        }

        fn state() -> &'static watch::Sender<State> {
            static S: std::sync::OnceLock<watch::Sender<State>> = std::sync::OnceLock::new();
            S.get_or_init(|| watch::channel(State::default()).0)
        }

        /// Edge, kept in a job object so it ends with this source.
        struct Browser {
            child: Child,
            _job: windows::Win32::Foundation::HANDLE,
        }
        unsafe impl Send for Browser {}
        static BROWSER: Mutex<Option<Browser>> = Mutex::new(None);
        /// Playback generation: a newer request stops the capture of older ones.
        static GENERATION: AtomicU64 = AtomicU64::new(0);

        fn edge_path() -> Option<PathBuf> {
            ["ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"]
                .iter()
                .filter_map(|v| std::env::var(v).ok())
                .map(|d| PathBuf::from(d).join(r"Microsoft\Edge\Application\msedge.exe"))
                .find(|p| p.is_file())
        }

        fn kill_on_close(child: &Child) -> windows::core::Result<windows::Win32::Foundation::HANDLE> {
            use std::os::windows::io::AsRawHandle;
            use windows::Win32::Foundation::HANDLE;
            use windows::Win32::System::JobObjects::*;
            unsafe {
                let job = CreateJobObjectW(None, windows::core::PCWSTR::null())?;
                let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                SetInformationJobObject(job, JobObjectExtendedLimitInformation, &info as *const _ as *const _, std::mem::size_of_val(&info) as u32)?;
                AssignProcessToJobObject(job, HANDLE(child.as_raw_handle()))?;
                Ok(job)
            }
        }

        /// Starts Edge with the player page if it is not running. Returns its process ID.
        fn ensure_browser() -> Result<u32> {
            let mut b = BROWSER.lock().unwrap();
            if let Some(br) = b.as_mut() {
                if br.child.try_wait().ok().flatten().is_none() {
                    return Ok(br.child.id());
                }
            }
            let edge = edge_path().ok_or_else(|| Error::new(500, "Microsoft Edge not found: it plays Spotify for this source"))?;
            let profile = data_dir().join("edge");
            // Edge restarts itself when started with a compatibility layer (env __COMPAT_LAYER, e.g. set by an
            // installer); the started process then exits at once, and every song opened another visible window.
            let child = Command::new(edge)
                .env_remove("__COMPAT_LAYER")
                .arg("--edge-skip-compat-layer-relaunch")
                .arg(format!("--user-data-dir={}", profile.display()))
                .arg(format!("--app={}/player", base()))
                .args([
                    "--no-first-run",
                    "--no-default-browser-check",
                    "--disable-extensions",
                    "--disable-sync",
                    "--disable-features=msImplicitSignin,msEdgeAutoSignIn,msShowFirstRunExperience,Translate,msEdgeShoppingAssistant,AudioServiceOutOfProcess,OptimizationHints,MediaRouter",
                    "--enable-features=NetworkServiceInProcess2",
                    "--in-process-gpu",
                    "--autoplay-policy=no-user-gesture-required",
                    // Keeps playing hidden; fewer processes and no GPU for less memory
                    "--disable-background-timer-throttling",
                    "--disable-renderer-backgrounding",
                    "--disable-backgrounding-occluded-windows",
                    "--disable-gpu",
                    "--renderer-process-limit=1",
                    "--disable-site-isolation-trials",
                    "--window-position=-32000,-32000",
                    "--window-size=320,240",
                ])
                .spawn()
                .map_err(|e| Error::new(500, format!("starting Edge: {e}")))?;
            let job = kill_on_close(&child).map_err(|e| Error::new(500, format!("Edge job: {e}")))?;
            let pid = child.id();
            // Take the window off the taskbar as soon as Edge creates it
            std::thread::spawn(move || {
                for _ in 0..150 {
                    hide_windows(pid);
                    std::thread::sleep(Duration::from_millis(100));
                }
            });
            state().send_replace(State::default());
            *b = Some(Browser { child, _job: job });
            Ok(pid)
        }

        /// Takes every visible top-level window of process `pid` off the taskbar and Alt+Tab.
        fn hide_windows(pid: u32) {
            use windows::Win32::Foundation::{HWND, LPARAM};
            use windows::Win32::UI::WindowsAndMessaging::*;
            use windows::core::BOOL;
            unsafe extern "system" fn each(hwnd: HWND, pid: LPARAM) -> BOOL {
                let mut owner = 0u32;
                unsafe {
                    GetWindowThreadProcessId(hwnd, Some(&mut owner));
                    let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
                    if owner == pid.0 as u32 && IsWindowVisible(hwnd).as_bool() && ex & WS_EX_TOOLWINDOW.0 as isize == 0 {
                        // A hidden window makes Edge go silent; a tool window stays "visible" but has no taskbar button
                        let _ = ShowWindow(hwnd, SW_HIDE);
                        SetWindowLongPtrW(hwnd, GWL_EXSTYLE, (ex | WS_EX_TOOLWINDOW.0 as isize) & !(WS_EX_APPWINDOW.0 as isize));
                        let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
                    }
                }
                true.into()
            }
            unsafe {
                let _ = EnumWindows(Some(each), LPARAM(pid as isize));
            }
        }

        /// Closes Edge, e.g. after a new login; the next song starts it again.
        pub fn restart() {
            if let Some(mut b) = BROWSER.lock().unwrap().take() {
                let _ = b.child.kill();
            }
            *TOKEN.lock().unwrap() = None;
        }

        /// Waits until `ok` holds for the page's state, up to `secs`.
        async fn wait_for(secs: u64, ok: impl Fn(&State) -> bool) -> Option<State> {
            let mut rx = state().subscribe();
            let r = tokio::time::timeout(Duration::from_secs(secs), rx.wait_for(|s| ok(s))).await;
            r.ok().and_then(|r| r.ok()).map(|s| s.clone())
        }

        async fn web_api(method: reqwest::Method, path: &str, body: Option<Value>) -> Result<u16> {
            let token = access_token().await?;
            let mut r = web::http().request(method, format!("https://api.spotify.com/v1/me/player/{path}")).bearer_auth(token);
            r = match body {
                Some(b) => r.header("Content-Type", "application/json").body(b.to_string()),
                None => r.header("Content-Length", "0"),
            };
            let r = r.send().await.map_err(spotify_err)?;
            let status = r.status().as_u16();
            if !(200..300).contains(&status) && status != 404 {
                let v: Value = serde_json::from_slice(&r.bytes().await.unwrap_or_default()).unwrap_or_default();
                return Err(spotify_err(format!("{status} {}", v["error"]["message"].as_str().unwrap_or(""))));
            }
            Ok(status)
        }

        /// One song playing in the hidden player.
        pub struct Session {
            pub duration_ms: u64,
            generation: u64,
            device: String,
            capture: Option<wasapi::AudioClient>,
        }
        unsafe impl Send for Session {}

        /// Starts `id` at `position_ms` in the hidden player; capturing starts before, so nothing is missed.
        pub async fn play(id: &str, position_ms: u64, ticket: String) -> Result<Session> {
            let generation = GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
            let before = ACTIVE.lock().unwrap().take();
            // Another song ends the one playing: tell its player, so it pauses instead of failing or skipping
            if let Some(old) = before.filter(|a| a.id != id) {
                if !old.ticket.is_empty() {
                    let mut r = REVOKED.lock().unwrap();
                    r.push_back(old.ticket);
                    if r.len() > 32 {
                        r.pop_front();
                    }
                }
                announce(&old.id, vec![Remote::Taken]);
            }
            let pid = ensure_browser()?;
            let ready = wait_for(40, |s| s.device.is_some() || s.error.is_some()).await.ok_or_else(|| Error::upstream("Spotify player did not start in Edge"))?;
            if let Some(e) = ready.error.filter(|_| ready.device.is_none()) {
                return Err(spotify_err(e));
            }
            let device = ready.device.unwrap_or_default();
            // COM objects of the multithreaded apartment may move between threads
            struct Client(wasapi::AudioClient);
            unsafe impl Send for Client {}
            let capture = tokio::task::spawn_blocking(move || capture_client(pid).map(Client)).await.map_err(|e| Error::new(500, e.to_string()))??;
            let sent = Instant::now();
            let uri = format!("spotify:track:{id}");
            let body = json!({ "uris": [&uri, &uri], "position_ms": position_ms });
            if web_api(reqwest::Method::PUT, &format!("play?device_id={device}"), Some(body.clone())).await? == 404 {
                // The device got lost: start Edge again once
                restart();
                return Err(Error::upstream("Spotify player was gone, try again"));
            }
            let playing = wait_for(15, |s| s.at.is_some_and(|t| t > sent) && !s.paused && s.duration_ms > 0)
                .await
                .ok_or_else(|| Error::upstream("Spotify did not start the song (Premium needed?)"))?;
            if GENERATION.load(Ordering::SeqCst) == generation {
                *ACTIVE.lock().unwrap() = Some(Active { id: id.to_string(), last: playing.clone(), ticket });
            }
            Ok(Session { duration_ms: playing.duration_ms, generation, device, capture: Some(capture.0) })
        }

        /// A song plays for someone (from `play` until `Session::stop`).
        pub fn busy() -> bool {
            ACTIVE.lock().unwrap().is_some()
        }

        // ---------- Control from other Spotify apps ----------

        /// What another Spotify app did to the song playing here.
        #[derive(Clone, Debug, PartialEq)]
        pub enum Remote {
            Pause,
            Play,
            Next,
            Seek(u64),
            /// Another player started a song here, so this one's stream ended.
            Taken,
        }

        /// The song this source plays right now and the player's last report about it.
        struct Active {
            id: String,
            last: State,
            /// The stream's ticket (`t` in its URL).
            ticket: String,
        }

        /// Tickets of streams another player cut off.
        static REVOKED: Mutex<std::collections::VecDeque<String>> = Mutex::new(std::collections::VecDeque::new());

        pub fn revoked(ticket: &str) -> bool {
            !ticket.is_empty() && REVOKED.lock().unwrap().iter().any(|t| t == ticket)
        }
        static ACTIVE: Mutex<Option<Active>> = Mutex::new(None);

        /// The last remote actions, numbered, so a client that reconnects gets what it missed: (last number, (number, song, action)).
        static LOG: Mutex<(u64, std::collections::VecDeque<(u64, String, Remote)>)> = Mutex::new((0, std::collections::VecDeque::new()));

        /// Wakes the waiting `/events` requests.
        fn remote_tx() -> &'static tokio::sync::broadcast::Sender<()> {
            static TX: std::sync::OnceLock<tokio::sync::broadcast::Sender<()>> = std::sync::OnceLock::new();
            TX.get_or_init(|| tokio::sync::broadcast::channel(16).0)
        }

        /// Compares a report with the last one: changes this source did not make came from another app.
        fn remote_control(now: &State) {
            let mut active = ACTIVE.lock().unwrap();
            let Some(a) = active.as_mut() else { return };
            let ms = a.last.at.map_or(0, |t| t.elapsed().as_millis() as u64);
            let events = changes(&a.last, now, ms);
            if disturbs(&a.last, &events, ms) {
                DISTURBED.store(GENERATION.load(Ordering::SeqCst), Ordering::SeqCst);
            }
            a.last = now.clone();
            announce(&a.id, events);
        }

        /// Hands actions for song `id` to the waiting `/events` requests.
        fn announce(id: &str, events: Vec<Remote>) {
            if events.is_empty() {
                return;
            }
            let mut log = LOG.lock().unwrap();
            for e in events {
                log.0 += 1;
                let n = log.0;
                log.1.push_back((n, id.to_string(), e));
                if log.1.len() > 32 {
                    log.1.pop_front();
                }
            }
            let _ = remote_tx().send(());
        }

        /// Playback generation last touched from another app.
        static DISTURBED: AtomicU64 = AtomicU64::new(0);

        /// Do these actions spoil a recording? Not around the song's end, where the player moves on by itself.
        pub(super) fn disturbs(before: &State, events: &[Remote], ms: u64) -> bool {
            let expected = before.position_ms + if before.paused { 0 } else { ms };
            !events.is_empty() && before.prev == 0 && expected + 3000 < before.duration_ms
        }

        /// Remote actions between two reports `ms` apart.
        pub(super) fn changes(before: &State, now: &State, ms: u64) -> Vec<Remote> {
            let expected = before.position_ms + if before.paused { 0 } else { ms };
            if now.prev > before.prev {
                // Moved on to the second copy: a skip, unless the song simply ended
                return if expected + 3000 < before.duration_ms { vec![Remote::Next] } else { vec![] };
            }
            let mut out = Vec::new();
            if now.paused != before.paused {
                out.push(if now.paused { Remote::Pause } else { Remote::Play });
            }
            if now.position_ms.abs_diff(expected) > 2500 {
                out.push(Remote::Seek(now.position_ms));
            }
            out
        }

        /// `GET /events/{id}`: server-sent events for song `id`, `{"type": "pause" | "play" | "next" | "seek" | "taken", "position": s}`.
        /// Each answer ends after the first actions or 20 s and the client reconnects with `Last-Event-ID`:
        /// Cloudflare quick tunnels do not pass on a stream that stays open.
        pub async fn events(id: &str, after: Option<u64>) -> Resp {
            let mut rx = remote_tx().subscribe();
            let after = after.unwrap_or_else(|| LOG.lock().unwrap().0);
            let pending = || {
                let log = LOG.lock().unwrap();
                let list: Vec<Remote> = log.1.iter().filter(|(n, i, _)| *n > after && i == id).map(|(_, _, e)| e.clone()).collect();
                (log.0, list)
            };
            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            let (last, list) = loop {
                let (last, list) = pending();
                if !list.is_empty() || tokio::time::timeout_at(deadline, rx.recv()).await.is_err() {
                    break (last, list);
                }
            };
            let mut body = String::from("retry: 200

");
            for e in list {
                let v = match e {
                    Remote::Pause => json!({ "type": "pause" }),
                    Remote::Play => json!({ "type": "play" }),
                    Remote::Next => json!({ "type": "next" }),
                    Remote::Seek(ms) => json!({ "type": "seek", "position": ms as f64 / 1000.0 }),
                    Remote::Taken => json!({ "type": "taken" }),
                };
                body += &format!("data: {v}

");
            }
            body += &format!("id: {last}

");
            let mut resp = Resp::new(200).header("Content-Type", "text/event-stream").header("Cache-Control", "no-store");
            resp.body = Body::Bytes(body.into_bytes());
            resp
        }

        fn capture_client(pid: u32) -> Result<wasapi::AudioClient> {
            use wasapi::*;
            let _ = initialize_mta();
            let fail = |e: WasapiError| Error::new(500, format!("audio capture: {e}"));
            let mut client = AudioClient::new_application_loopback_client(pid, true).map_err(fail)?;
            let format = WaveFormat::new(32, 32, SampleType::Float, RATE as usize, 2, None);
            client.initialize_client(&format, Direction::Capture, StreamMode::EventsShared { autoconvert: true, buffer_duration_hns: 0 }, None).map_err(fail)?;
            Ok(client)
        }

        impl Session {
            fn current(&self) -> bool {
                GENERATION.load(Ordering::SeqCst) == self.generation
            }

            /// Hands captured 16-bit PCM to `out` in real time until `out` returns false, a newer song
            /// starts or the song ends. Gaps (Edge sends nothing while silent) are filled with silence.
            pub fn capture(&self, mut out: impl FnMut(Vec<u8>) -> bool) {
                let _ = wasapi::initialize_mta();
                let Some(client) = &self.capture else { return };
                let (Ok(event), Ok(cap)) = (client.set_get_eventhandle(), client.get_audiocaptureclient()) else { return };
                if client.start_stream().is_err() {
                    return;
                }
                let gain = 1.0 / VOLUME;
                let mut queue = std::collections::VecDeque::new();
                let mut last = Instant::now();
                let mut started = false;
                while self.current() {
                    let mut pcm = Vec::new();
                    if event.wait_for_event(100).is_ok() {
                        while cap.get_next_packet_size().ok().flatten().unwrap_or(0) > 0 {
                            if cap.read_from_device_to_deque(&mut queue).is_err() {
                                break;
                            }
                        }
                        let raw: Vec<u8> = queue.drain(..queue.len() / 8 * 8).collect();
                        pcm.reserve(raw.len() / 2);
                        for f in raw.chunks_exact(4) {
                            let v = (f32::from_le_bytes([f[0], f[1], f[2], f[3]]) * gain * 32767.0).clamp(-32768.0, 32767.0) as i16;
                            pcm.extend(v.to_le_bytes());
                        }
                        started |= !pcm.is_empty();
                        last = Instant::now();
                    } else if state().borrow().paused {
                        // Paused in another app: the stream waits too
                        last = Instant::now();
                    } else if started {
                        // Silence or a stall: keep the stream in real time
                        let frames = (last.elapsed().as_micros() as u64 * RATE / 1_000_000) as usize;
                        pcm = vec![0; frames * 4];
                        last = Instant::now();
                    }
                    if !pcm.is_empty() && !out(pcm) {
                        break;
                    }
                }
                let _ = client.stop_stream();
            }

            /// Was this song paused, skipped or sought from another Spotify app?
            pub fn disturbed(&self) -> bool {
                DISTURBED.load(Ordering::SeqCst) == self.generation
            }

            /// Pauses the song, unless a newer one already took over.
            pub fn stop(mut self) {
                self.capture = None;
                if !self.current() {
                    return;
                }
                *ACTIVE.lock().unwrap() = None;
                let device = self.device.clone();
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    rt.spawn(async move { web_api(reqwest::Method::PUT, &format!("pause?device_id={device}"), None).await });
                } else {
                    std::thread::spawn(move || {
                        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build();
                        if let Ok(rt) = rt {
                            let _ = rt.block_on(web_api(reqwest::Method::PUT, &format!("pause?device_id={device}"), None));
                        }
                    });
                }
            }
        }

        /// `/player` (the page), `/player/token` and `/player/state` (its reports). Only from this computer.
        pub async fn route(cx: &Ctx<'_>, sub: Option<&str>) -> Result<Resp> {
            match sub {
                None => Ok(Resp::html(PAGE.replace("{VOLUME}", &VOLUME.to_string()))),
                Some("token") => Ok(Resp::new(200).header("Content-Type", "text/plain").header("Cache-Control", "no-store").bytes(access_token().await?.into_bytes())),
                Some("state") => {
                    let v = cx.req.json();
                    let s = |k: &str| v[k].as_str().map(String::from);
                    state().send_modify(|st| {
                        if v.get("device").is_some() {
                            st.device = s("device");
                        }
                        if v.get("error").is_some() {
                            st.error = s("error");
                        }
                        if v.get("paused").is_some() {
                            st.track = s("track");
                            st.duration_ms = v["duration"].as_u64().unwrap_or(0);
                            st.paused = v["paused"].as_bool().unwrap_or(true);
                            st.position_ms = v["position"].as_u64().unwrap_or(0);
                            st.prev = v["prev"].as_u64().unwrap_or(0);
                        }
                        st.at = Some(Instant::now());
                    });
                    if v.get("paused").is_some() {
                        remote_control(&state().borrow());
                    }
                    Ok(Resp::new(204))
                }
                _ => Err(Error::not_found("page")),
            }
        }

        const PAGE: &str = r#"<!doctype html><html><head><meta charset="utf-8"><title>MuzicStream Spotify player</title></head>
<body style="background:#000;color:#888;font:12px sans-serif">MuzicStream Spotify player. Keep this window open.
<script>
const post = (o) => fetch("/player/state", { method: "POST", body: JSON.stringify(o) });
window.onSpotifyWebPlaybackSDKReady = () => {
  const player = new Spotify.Player({
    name: "MuzicStream",
    getOAuthToken: (cb) => fetch("/player/token").then((r) => r.ok ? r.text() : Promise.reject(r.status)).then(cb, (e) => post({ error: "token " + e })),
    volume: {VOLUME},
  });
  player.addListener("ready", ({ device_id }) => post({ device: device_id, error: null }));
  player.addListener("not_ready", () => post({ device: null }));
  for (const e of ["initialization_error", "authentication_error", "account_error", "playback_error"])
    player.addListener(e, ({ message }) => post({ error: e + ": " + message }));
  player.addListener("player_state_changed", (s) => {
    if (!s) return;
    const t = s.track_window.current_track;
    post({ track: t ? (t.linked_from && t.linked_from.id) || t.id : null, duration: s.duration, paused: s.paused, position: s.position, prev: s.track_window.previous_tracks.length });
  });
  player.connect();
};
</script><script src="https://sdk.scdn.co/spotify-player.js"></script></body></html>"#;
    }

    // ---------- Catalog: Spotify's public web pages ----------

    /// Spotify's catalog without an account: embed pages (open.spotify.com/embed/…) and the web player's
    /// anonymous token for search, full albums and artists. Token and search as in idonthavespotify
    /// (https://github.com/sjdonado/idonthavespotify, MIT, Copyright (c) 2024 Juan Rodriguez Donado):
    /// not Spotify's official API, Spotify can change or block it at any time.
    pub(crate) mod web {
        use super::*;
        use std::time::Duration;

        // Spotify answers search and the web player queries with 403 without a browser User-Agent (as in idonthavespotify).
        const UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";
        const BASE_URL: &str = "https://open.spotify.com";
        const API_URL: &str = "https://api-partner.spotify.com/pathfinder/v2";
        const SEARCH_DESKTOP_HASH: &str = "75bbf6bfcfdf85b8fc828417bfad92b7cd66bf7f556d85670f4da8292373ebec";
        // Not from idonthavespotify: hashes of the persisted queries in the web player's JS bundle
        // (`"getAlbum","query","<hash>"`); they change when Spotify changes the query.
        const GET_ALBUM_HASH: &str = "0b6ce3511e1b02e4a40fa95440f992acbe85080eb308af9194322d708fc1914f";
        const ARTIST_OVERVIEW_HASH: &str = "eafb1620d783ece118e72fbfede2b0064483e029d3c1aafafa1c2de0e25a89e7";
        const HOME_HASH: &str = "b15801631eddd11480e2ffff75f2e7e68678c3f2fa4e9893829ee6b7dff1ff0b";
        const GET_TRACK_HASH: &str = "e7b1bf4e95cb3d733d48b442f93006e9712fd504e8b88d7a82e6e3bac9306a6b";
        /// Most songs an embed page lists; longer playlists are cut.
        pub const EMBED_LIMIT: usize = 100;

        /// HTTP client of this source, with a browser User-Agent.
        pub(crate) fn http() -> &'static reqwest::Client {
            static C: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
            C.get_or_init(|| reqwest::Client::builder().user_agent(UA).timeout(Duration::from_secs(15)).build().expect("HTTP client"))
        }

        /// Text of `url`; 404 becomes "not found".
        pub async fn get(url: &str, headers: &[(&str, &str)]) -> Result<String> {
            let host = url.split('/').nth(2).unwrap_or("");
            let fail = |e: reqwest::Error| Error::upstream(format!("{host}: {e}"));
            let mut rb = http().get(url).header("Accept-Language", "en");
            for (k, v) in headers {
                rb = rb.header(*k, *v);
            }
            let r = rb.send().await.map_err(fail)?;
            match r.status().as_u16() {
                404 => Err(Error::not_found("page")),
                s if !(200..300).contains(&s) => Err(Error::upstream(format!("{host}: HTTP {s}"))),
                _ => r.text().await.map_err(fail),
            }
        }

        pub async fn get_json(url: &str, headers: &[(&str, &str)]) -> Result<Value> {
            let text = get(url, headers).await?;
            serde_json::from_str(&text).map_err(|e| Error::upstream(format!("{}: {e}", url.split('/').nth(2).unwrap_or(""))))
        }

        /// The text between `start` and the next `end` after it.
        pub fn between<'a>(s: &'a str, start: &str, end: &str) -> Option<&'a str> {
            let from = s.find(start)? + start.len();
            let len = s[from..].find(end)?;
            Some(&s[from..from + len])
        }

        // ---------- Token of the web player ----------

        static TOKEN: tokio::sync::Mutex<Option<(String, u64)>> = tokio::sync::Mutex::const_new(None);

        /// Token of the web player; renewed when less than 5 minutes are left.
        async fn token() -> Result<String> {
            let mut t = TOKEN.lock().await;
            if let Some((value, _)) = t.as_ref().filter(|(_, until)| *until > now() + 300) {
                return Ok(value.clone());
            }
            let (value, until) = fetch_token().await?;
            *t = Some((value.clone(), until));
            Ok(value)
        }

        async fn fetch_token() -> Result<(String, u64)> {
            let server_time = get_json(&format!("{BASE_URL}/api/server-time"), &[]).await?["serverTime"].as_u64().ok_or_else(|| Error::upstream("Spotify: no server time"))?;
            let html = get(BASE_URL, &[]).await?;
            let js = player_js(&html).ok_or_else(|| Error::upstream("Spotify: web player JS bundle not found"))?;
            let source = get(&js, &[]).await?;
            let (secret, version) = secrets(&source).into_iter().max_by_key(|(_, v)| *v).ok_or_else(|| Error::upstream("Spotify: TOTP secret not found"))?;
            let url = format!(
                "{BASE_URL}/api/token?reason=init&productType=web-player&totp={}&totpServer={}&totpVer={version}",
                totp(now(), &secret),
                totp(server_time, &secret)
            );
            let referer = format!("{BASE_URL}/");
            let data = get_json(&url, &[("Accept", "application/json"), ("Referer", &referer), ("Origin", BASE_URL)]).await?;
            let token = data["accessToken"].as_str().ok_or_else(|| Error::upstream("Spotify: no access token"))?;
            let until = data["accessTokenExpirationTimestampMs"].as_u64().map_or(now() + 600, |ms| ms / 1000);
            Ok((token.to_string(), until))
        }

        /// URL of the desktop web player's script (`https://…/web-player.<hex>.js`): linked in the desktop page; the
        /// mobile page (which Spotify serves to unknown User-Agents) lists it in `__CDN_FILE_URLS__` (base64 JSON).
        pub fn player_js(html: &str) -> Option<String> {
            use base64::Engine;
            let desktop = |u: &str| {
                u.starts_with("https://")
                    && !u.contains(' ')
                    && u.rsplit_once('/').and_then(|(_, n)| n.strip_prefix("web-player.")?.strip_suffix(".js")).is_some_and(|h| !h.is_empty() && h.chars().all(|c| c.is_ascii_hexdigit()))
            };
            if let Some(u) = html.split('"').find(|u| desktop(u)) {
                return Some(u.to_string());
            }
            let start = html.find("<script id=\"__CDN_FILE_URLS__\"")?;
            let b64 = between(&html[start..], ">", "</script>")?.trim();
            let map: Value = serde_json::from_slice(&base64::engine::general_purpose::STANDARD.decode(b64).ok()?).ok()?;
            map["build/web-player/web-player.js"].as_str().filter(|u| desktop(u)).map(String::from)
        }

        /// Every `{secret: "…", version: N}` in the web player's script (JavaScript string escapes undone).
        pub fn secrets(js: &str) -> Vec<(String, u64)> {
            let mut out = Vec::new();
            let mut rest = js;
            while let Some(i) = rest.find('{') {
                rest = &rest[i + 1..];
                let r = rest.trim_start();
                let Some(r) = r.strip_prefix("secret") else { continue };
                let Some(r) = r.trim_start().strip_prefix(':') else { continue };
                let r = r.trim_start();
                let Some(q) = r.chars().next().filter(|c| *c == '"' || *c == '\'') else { continue };
                let (mut secret, mut end) = (String::new(), None);
                let mut chars = r[1..].char_indices();
                while let Some((i, c)) = chars.next() {
                    match c {
                        '\\' => secret.extend(chars.next().map(|(_, e)| e)),
                        c if c == q => {
                            end = Some(1 + i + 1);
                            break;
                        }
                        c => secret.push(c),
                    }
                }
                let Some(end) = end else { continue };
                let Some(r) = r[end..].trim_start().strip_prefix(',') else { continue };
                let Some(r) = r.trim_start().strip_prefix("version") else { continue };
                let Some(r) = r.trim_start().strip_prefix(':') else { continue };
                let r = r.trim_start();
                let digits: String = r.chars().take_while(char::is_ascii_digit).collect();
                if !secret.is_empty() && !digits.is_empty() && r[digits.len()..].trim_start().starts_with('}') {
                    out.push((secret, digits.parse().unwrap_or(0)));
                }
            }
            out
        }

        /// One-time code of the web player (TOTP, HMAC-SHA1, 30 s, 6 digits) with idonthavespotify's key quirk:
        /// the key is the UTF-8 of the transformed characters' decimal numbers joined.
        pub fn totp(server_time: u64, secret: &str) -> String {
            use hmac::{Hmac, Mac};
            let key: String = secret.chars().enumerate().map(|(i, c)| ((c as u32) ^ ((i as u32 % 33) + 9)).to_string()).collect();
            let mut mac = Hmac::<sha1::Sha1>::new_from_slice(key.as_bytes()).expect("HMAC accepts any key length");
            mac.update(&(server_time / 30).to_be_bytes());
            let h = mac.finalize().into_bytes();
            let o = (h[h.len() - 1] & 0xf) as usize;
            let code = ((h[o] as u32 & 0x7f) << 24) | ((h[o + 1] as u32) << 16) | ((h[o + 2] as u32) << 8) | h[o + 3] as u32;
            format!("{:06}", code % 1_000_000)
        }

        /// Raw `data` of a persisted query of the web player (pathfinder GraphQL, POSTed like the web player does).
        async fn pathfinder(operation: &str, hash: &str, variables: Value) -> Result<Value> {
            let body = json!({ "variables": variables, "operationName": operation, "extensions": { "persistedQuery": { "version": 1, "sha256Hash": hash } } });
            let fail = |e: reqwest::Error| Error::upstream(format!("Spotify pathfinder: {e}"));
            let r = http()
                .post(format!("{API_URL}/query"))
                .bearer_auth(token().await?)
                .header("app-platform", "WebPlayer")
                .header("Accept", "application/json")
                .header("Content-Type", "application/json;charset=UTF-8")
                .body(body.to_string())
                .send()
                .await
                .map_err(fail)?;
            let status = r.status().as_u16();
            if !(200..300).contains(&status) {
                return Err(Error::upstream(format!("Spotify pathfinder {operation}: HTTP {status}")));
            }
            let mut v: Value = serde_json::from_slice(&r.bytes().await.map_err(fail)?).map_err(|e| Error::upstream(format!("Spotify pathfinder: {e}")))?;
            Ok(v["data"].take())
        }

        /// Raw answer of the web player's search (`data.searchV2`).
        pub async fn search_raw(q: &str, limit: u32) -> Result<Value> {
            let mut data = pathfinder("searchDesktop", SEARCH_DESKTOP_HASH, json!({ "searchTerm": q, "offset": 0, "limit": limit, "numberOfTopResults": 5 })).await?;
            let s = if data["searchV2"].is_object() { data["searchV2"].take() } else { data["search"].take() };
            if s.is_object() { Ok(s) } else { Err(Error::upstream("Spotify: no search results in the answer")) }
        }

        pub async fn home() -> Result<Value> {
            let data = pathfinder("home", HOME_HASH, json!({ "timeZone": "UTC", "sp_t": "", "facet": "", "sectionItemsLimit": 20, "homeEndUserIntegration": "INTEGRATION_WEB_PLAYER" })).await?;
            let sections = parse_home(&data);
            // An error, so an empty page is not cached
            if sections.is_empty() { Err(Error::upstream("Spotify: no start page in the answer")) } else { Ok(Value::Array(sections)) }
        }

        /// Sections of the web player's `home`; its entries have the shapes of the search's.
        pub fn parse_home(data: &Value) -> Vec<Value> {
            items(&data["home"]["sectionContainer"]["sections"])
                .filter_map(|s| {
                    let entries: Vec<Value> = items(&s["sectionItems"])
                        .map(|i| {
                            let mut d = i["content"]["data"].clone();
                            if d["albumOfTrack"].is_object() {
                                d["album"] = d["albumOfTrack"].clone();
                            }
                            d
                        })
                        .collect();
                    let list = json!({ "items": entries });
                    let mut found = map_search(&json!({ "tracks": list, "albums": list, "artists": list, "playlists": list }));
                    let all: Vec<Value> = ["tracks", "albums", "artists", "playlists"].iter().flat_map(|k| found[*k].as_array_mut().map(std::mem::take).unwrap_or_default()).collect();
                    let title = s["data"]["title"]["transformedLabel"].as_str().filter(|t| !t.is_empty())?;
                    (!all.is_empty()).then(|| json!({ "title": title, "items": all }))
                })
                .collect()
        }

        // ---------- Pages ----------

        /// Album (`{album, tracks}`), artist (`{artist, sections}`), playlist (`{playlist, tracks, truncated}`) or track,
        /// cached for an hour. Albums, artists and tracks from the web player, the embed page when that fails.
        /// (Tracks too: importing hundreds of copied song links gets the embed pages answered with 429.)
        pub async fn meta(kind: &str, id: &str) -> Result<Value> {
            let (kind, id) = (kind.to_string(), id.to_string());
            memo(&format!("spotify:{kind}:{id}"), 3600, || async move {
                if kind != "playlist" {
                    let page = if kind == "track" {
                        pathfinder("getTrack", GET_TRACK_HASH, json!({ "uri": format!("spotify:track:{id}") })).await.and_then(|d| parse_track(&d["trackUnion"]))
                    } else if kind == "album" {
                        pathfinder("getAlbum", GET_ALBUM_HASH, json!({ "uri": format!("spotify:album:{id}"), "locale": "", "offset": 0, "limit": 300 }))
                            .await
                            .and_then(|d| parse_album(&id, &d["albumUnion"]))
                    } else {
                        pathfinder("queryArtistOverview", ARTIST_OVERVIEW_HASH, json!({ "uri": format!("spotify:artist:{id}"), "locale": "", "includePrerelease": true }))
                            .await
                            .and_then(|d| parse_artist(&id, &d["artistUnion"]))
                    };
                    match page {
                        Ok(Some(p)) => return Ok(p),
                        Err(e) if e.status == 404 => return Err(e),
                        Err(e) => eprintln!("Spotify {kind} {id}: {}, trying the embed page", e.message),
                        Ok(None) => {}
                    }
                }
                let html = get(&format!("{BASE_URL}/embed/{kind}/{id}"), &[]).await.map_err(|e| if e.status == 404 { Error::not_found(&kind) } else { e })?;
                parse_embed(&kind, &id, &html)
            })
            .await
        }

        type Img = (String, i64);

        /// URL of the biggest image of `[{url, maxWidth | width}]`.
        pub fn biggest(images: &Value) -> Option<String> {
            let mut best: Option<Img> = None;
            for i in images.as_array().into_iter().flatten() {
                let Some(url) = i["url"].as_str() else { continue };
                let w = i["maxWidth"].as_i64().or(i["width"].as_i64()).unwrap_or(0);
                if best.as_ref().is_none_or(|(_, bw)| w > *bw) {
                    best = Some((url.to_string(), w));
                }
            }
            best.map(|(u, _)| u)
        }

        fn year(iso: &Value) -> Option<i64> {
            iso.as_str()?.get(..4)?.parse().ok()
        }

        fn secs(ms: &Value) -> u64 {
            ms.as_f64().filter(|m| *m > 0.0).map_or(0, |m| (m / 1000.0).round() as u64)
        }

        /// ID of a `spotify:kind:id` URI of that kind.
        fn uri_id(uri: &Value, kind: &str) -> Option<String> {
            parse_spotify(uri.as_str()?).filter(|(k, _)| k == kind).map(|(_, id)| id)
        }

        fn strip(mut v: Value) -> Value {
            if let Some(o) = v.as_object_mut() {
                o.retain(|_, x| !x.is_null());
            }
            v
        }

        /// A track in the standard's format; `origin` is its open.spotify.com link (the song's identity in MuzicStream).
        pub fn track(id: &str, title: &str, artists: Vec<Value>, album: Option<Value>, ms: &Value, cover: Option<String>, explicit: bool) -> Value {
            strip(json!({ "id": id, "type": "track", "title": title, "artists": artists, "album": album, "duration": Some(secs(ms)).filter(|s| *s > 0),
                "cover": cover, "explicit": explicit, "origin": spotify_link("track", id) }))
        }

        /// The entity on an embed page (`props.pageProps.state.data.entity`, searched for in case it moves).
        fn find_entity(o: &Value, depth: u32) -> Option<&Value> {
            if depth > 8 {
                return None;
            }
            match o {
                Value::Object(m) if m.get("name").is_some_and(Value::is_string) && m.get("uri").is_some_and(Value::is_string) && m.get("type").is_some_and(Value::is_string) => Some(o),
                Value::Object(m) => m.values().find_map(|v| find_entity(v, depth + 1)),
                Value::Array(a) => a.iter().find_map(|v| find_entity(v, depth + 1)),
                _ => None,
            }
        }

        pub fn parse_embed(kind: &str, id: &str, html: &str) -> Result<Value> {
            let start = html.find("<script id=\"__NEXT_DATA__\"").ok_or_else(|| Error::upstream("Spotify: embed page without data"))?;
            let data = between(&html[start..], ">", "</script>").ok_or_else(|| Error::upstream("Spotify: embed page without data"))?;
            let data: Value = serde_json::from_str(data).map_err(|e| Error::upstream(format!("Spotify embed: {e}")))?;
            // Spotify answers unknown IDs with 200 and a page without the entity
            let e = find_entity(&data, 0).filter(|e| e["type"] == kind).ok_or_else(|| Error::not_found(kind))?;
            let name = e["name"].as_str().unwrap_or("");
            let cover = biggest(&e["visualIdentity"]["image"]).or_else(|| biggest(&e["coverArt"]["sources"]));
            // List entries have the artists only as one text (`subtitle`), without links.
            // shortcut: one artist entry with the whole text; split once the player needs single artists here.
            let list = |album: Option<Value>, cover: Option<String>| -> Vec<Value> {
                e["trackList"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|t| {
                        let id = uri_id(&t["uri"], "track")?;
                        let title = t["title"].as_str().filter(|s| !s.is_empty())?;
                        let artists = t["subtitle"].as_str().filter(|s| !s.is_empty()).map(|s| vec![json!({ "name": s })]).unwrap_or_default();
                        Some(track(&id, title, artists, album.clone(), &t["duration"], cover.clone(), t["isExplicit"].as_bool().unwrap_or(false)))
                    })
                    .collect()
            };
            Ok(match kind {
                "track" => {
                    let artists = e["artists"].as_array().into_iter().flatten().filter_map(|a| Some(strip(json!({ "id": uri_id(&a["uri"], "artist"), "name": a["name"].as_str()? })))).collect();
                    track(id, name, artists, None, &e["duration"], cover, e["isExplicit"].as_bool().unwrap_or(false))
                }
                "album" => {
                    let artists: Vec<Value> = e["subtitle"].as_str().filter(|s| !s.is_empty()).map(|s| vec![json!({ "name": s })]).unwrap_or_default();
                    let album = strip(json!({ "id": id, "type": "album", "title": name, "artists": artists, "cover": cover, "year": year(&e["releaseDate"]["isoString"]) }));
                    json!({ "album": album, "tracks": list(Some(json!({ "id": id, "title": name })), cover) })
                }
                "artist" => {
                    let tracks = list(None, None);
                    json!({ "artist": strip(json!({ "id": id, "type": "artist", "name": name, "cover": cover })), "sections": [{ "title": "Popular", "items": tracks }] })
                }
                _ => {
                    let tracks = list(None, None);
                    let truncated = tracks.len() >= EMBED_LIMIT;
                    let playlist = strip(json!({ "id": id, "type": "playlist", "title": name, "subtitle": e["subtitle"].as_str().filter(|s| !s.is_empty()), "cover": cover }));
                    json!({ "playlist": playlist, "tracks": tracks, "truncated": truncated })
                }
            })
        }

        fn items(list: &Value) -> impl Iterator<Item = &Value> {
            list["items"].as_array().into_iter().flatten()
        }

        /// Artists of the web player (`{items: [{uri, profile: {name}}]}`).
        fn named(list: &Value) -> Vec<Value> {
            items(list).filter_map(|a| Some(strip(json!({ "id": uri_id(&a["uri"], "artist"), "name": a["profile"]["name"].as_str()? })))).collect()
        }

        /// A track of the web player (search, album, artist).
        fn web_track(t: &Value, album: Option<Value>, cover: Option<String>) -> Option<Value> {
            let id = uri_id(&t["uri"], "track")?;
            let title = t["name"].as_str().filter(|s| !s.is_empty())?;
            let album = album.or_else(|| Some(strip(json!({ "id": uri_id(&t["album"]["uri"], "album"), "title": t["album"]["name"].as_str()? }))));
            let cover = cover.or_else(|| biggest(&t["album"]["coverArt"]["sources"]).or_else(|| biggest(&t["albumOfTrack"]["coverArt"]["sources"])));
            Some(track(&id, title, named(&t["artists"]), album, &t["duration"]["totalMilliseconds"], cover, t["contentRating"]["label"] == "EXPLICIT"))
        }

        fn tracks(list: &Value, album: Option<Value>, cover: Option<String>) -> Vec<Value> {
            items(list).filter_map(|i| web_track(if i["track"].is_object() { &i["track"] } else { i }, album.clone(), cover.clone())).collect()
        }

        /// Answer is `{__typename: "NotFound"}` for unknown IDs; `None` when the shape is unknown (then the embed page is used).
        fn union<'a>(u: &'a Value, typename: &str) -> Result<Option<&'a Value>> {
            if u["__typename"] == "NotFound" {
                return Err(Error::not_found(&typename.to_lowercase()));
            }
            Ok((u["__typename"] == typename && (u["name"].is_string() || u["profile"]["name"].is_string())).then_some(u))
        }

        /// Track from the web player's `getTrack` (`data.trackUnion`).
        pub fn parse_track(u: &Value) -> Result<Option<Value>> {
            let Some(u) = union(u, "Track")? else { return Ok(None) };
            let artists: Vec<Value> = items(&u["firstArtist"]).chain(items(&u["otherArtists"])).cloned().collect();
            let mut t = u.clone();
            t["artists"] = json!({ "items": artists });
            t["album"] = u["albumOfTrack"].clone();
            Ok(web_track(&t, None, None))
        }

        /// Album from the web player's `getAlbum` (`data.albumUnion`).
        pub fn parse_album(id: &str, u: &Value) -> Result<Option<Value>> {
            let Some(u) = union(u, "Album")? else { return Ok(None) };
            let title = u["name"].as_str().unwrap_or("");
            let cover = biggest(&u["coverArt"]["sources"]);
            let tracks = tracks(&u["tracksV2"], Some(json!({ "id": id, "title": title })), cover.clone());
            let album = strip(json!({ "id": id, "type": "album", "title": title, "artists": named(&u["artists"]), "cover": cover, "year": year(&u["date"]["isoString"]) }));
            Ok(Some(json!({ "album": album, "tracks": tracks })))
        }

        /// Artist from the web player's `queryArtistOverview` (`data.artistUnion`): popular songs, releases, related artists.
        pub fn parse_artist(id: &str, u: &Value) -> Result<Option<Value>> {
            let Some(u) = union(u, "Artist")? else { return Ok(None) };
            let d = &u["discography"];
            // Each release groups its editions; the first is the one the web player shows
            let releases: Vec<Value> = ["albums", "singles", "compilations"]
                .iter()
                .flat_map(|k| items(&d[*k]))
                .map(|i| if i["releases"]["items"][0].is_object() { &i["releases"]["items"][0] } else { i })
                .filter_map(|r| {
                    let id = uri_id(&r["uri"], "album")?;
                    Some(strip(json!({ "id": id, "type": "album", "title": r["name"].as_str()?, "cover": biggest(&r["coverArt"]["sources"]), "year": r["date"]["year"] })))
                })
                .collect();
            let related: Vec<Value> = items(&u["relatedContent"]["relatedArtists"])
                .filter_map(|a| Some(strip(json!({ "id": uri_id(&a["uri"], "artist")?, "type": "artist", "name": a["profile"]["name"].as_str()?, "cover": biggest(&a["visuals"]["avatarImage"]["sources"]) }))))
                .collect();
            let sections: Vec<Value> = [("Popular", tracks(&d["topTracks"], None, None)), ("Releases", releases), ("Fans also like", related)]
                .into_iter()
                .filter(|(_, items)| !items.is_empty())
                .map(|(title, items)| json!({ "title": title, "items": items }))
                .collect();
            let artist = strip(json!({ "id": id, "type": "artist", "name": u["profile"]["name"], "cover": biggest(&u["visuals"]["avatarImage"]["sources"]) }));
            Ok(Some(json!({ "artist": artist, "sections": sections })))
        }

        /// Search results of the web player in the standard's format. Items without a Spotify link are left out.
        pub fn map_search(s: &Value) -> Value {
            // Songs come as `{track}`, newer answers as `{item: {data}}`, artists and albums possibly as `{data}`
            let data = |keys: &[&str]| -> Vec<Value> {
                let list = keys.iter().map(|k| &s[*k]).find(|l| l["items"].is_array()).unwrap_or(&Value::Null);
                items(list)
                    .map(|i| [&i["track"], &i["item"]["data"], &i["data"]].into_iter().find(|v| v.is_object()).unwrap_or(i).clone())
                    .filter(|d| d["uri"].is_string() && (d["name"].is_string() || d["profile"]["name"].is_string()))
                    .collect()
            };
            let tracks: Vec<Value> = data(&["tracks", "tracksV2"]).iter().filter_map(|t| web_track(t, None, None)).collect();
            let albums: Vec<Value> = data(&["albums", "albumsV2"])
                .iter()
                .filter_map(|a| {
                    let id = uri_id(&a["uri"], "album")?;
                    Some(strip(json!({ "id": id, "type": "album", "title": a["name"], "artists": named(&a["artists"]), "cover": biggest(&a["coverArt"]["sources"]), "year": a["date"]["year"] })))
                })
                .collect();
            let artists: Vec<Value> = data(&["artists"])
                .iter()
                .filter_map(|a| Some(strip(json!({ "id": uri_id(&a["uri"], "artist")?, "type": "artist", "name": a["profile"]["name"].as_str()?, "cover": biggest(&a["visuals"]["avatarImage"]["sources"]) }))))
                .collect();
            let playlists: Vec<Value> = data(&["playlists"])
                .iter()
                .filter_map(|p| {
                    let owner = p["ownerV2"]["data"]["name"].as_str().or(p["owner"]["name"].as_str());
                    Some(strip(json!({ "id": uri_id(&p["uri"], "playlist")?, "type": "playlist", "title": p["name"].as_str()?, "subtitle": owner, "cover": biggest(&p["images"]["items"][0]["sources"]) })))
                })
                .collect();
            json!({ "tracks": tracks, "albums": albums, "artists": artists, "playlists": playlists })
        }

        // ---------- Matching (as the backend's match.ts) ----------

        /// How well a Spotify track fits a wanted song, 0 = not at all. The title must match (or one contains the
        /// other: "Artist - Title (Official Video)"), and one of the track's artists must appear in the wanted
        /// artist or title. Duration within 3 s (10 s) adds to it.
        pub fn score(t: &Value, title: &str, artist: &str, dur: Option<f64>) -> u32 {
            let (want, got) = (norm(title), norm(t["title"].as_str().unwrap_or("")));
            if want.is_empty() || got.is_empty() {
                return 0;
            }
            let title_score = if want == got {
                3
            } else if format!(" {want} ").contains(&format!(" {got} ")) || format!(" {got} ").contains(&format!(" {want} ")) {
                1
            } else {
                return 0;
            };
            let na = norm(artist);
            let place = format!(" {na} {want} ");
            let artist_ok = na.is_empty()
                || t["artists"].as_array().into_iter().flatten().any(|a| {
                    let n = norm(a["name"].as_str().unwrap_or(""));
                    !n.is_empty() && place.contains(&format!(" {n} "))
                });
            if !artist_ok {
                return 0;
            }
            let off = match (dur.filter(|d| *d > 0.0), t["duration"].as_f64().filter(|d| *d > 0.0)) {
                (Some(a), Some(b)) => Some((a - b).abs()),
                _ => None,
            };
            title_score + 2 + off.map_or(0, |o| if o <= 3.0 { 2 } else if o <= 10.0 { 1 } else { 0 })
        }

        /// Best track of `tracks`; `min` is the least score that counts.
        pub fn best(tracks: &Value, title: &str, artist: &str, dur: Option<f64>, min: u32) -> Option<Value> {
            let mut top: Option<(&Value, u32)> = None;
            for t in tracks.as_array().into_iter().flatten() {
                let s = score(t, title, artist, dur);
                if s >= min && top.is_none_or(|(_, ts)| s > ts) {
                    top = Some((t, s));
                }
            }
            top.map(|(t, _)| t.clone())
        }
    }

    // ---------- ISRC from Deezer ----------

    /// Deezer's public API (no key): the ISRC of a song, found by title, artist and duration.
    mod deezer {
        use super::*;

        /// Text for comparing titles and names: lower case, no accents, letters and digits only.
        fn squash(s: &str) -> String {
            use unicode_normalization::UnicodeNormalization;
            s.to_lowercase().nfkd().filter(|c| c.is_alphanumeric()).collect()
        }

        /// The hit for this song: same title and artist, closest duration (at most 3 s off when `dur` is known).
        pub fn pick<'a>(hits: &'a [Value], title: &str, artist: &str, dur: Option<f64>) -> Option<&'a Value> {
            let (t, a) = (squash(title), squash(artist));
            let ok = hits.iter().filter(|h| {
                let ha = squash(h["artist"]["name"].as_str().unwrap_or(""));
                squash(h["title"].as_str().unwrap_or("")) == t && (a.is_empty() || ha.contains(&a) || a.contains(&ha))
            });
            let Some(dur) = dur.filter(|d| *d > 0.0) else { return ok.into_iter().next() };
            let off = |h: &Value| (h["duration"].as_f64().unwrap_or(0.0) - dur).abs();
            ok.filter(|h| off(h) <= 3.0).min_by(|x, y| off(x).total_cmp(&off(y)))
        }

        async fn get(path: &str) -> Result<Value> {
            let d = web::get_json(&format!("https://api.deezer.com/{path}"), &[]).await?;
            match d["error"].is_null() {
                true => Ok(d),
                false => Err(Error::upstream(format!("Deezer: {}", d["error"]["message"].as_str().unwrap_or("error")))),
            }
        }

        async fn find(title: String, artist: String, dur: Option<f64>) -> Result<Value> {
            let q = |s: &str| format!("\"{}\"", s.replace('"', ""));
            // The exact search misses some songs that the plain one finds.
            for query in [format!("track:{} artist:{}", q(&title), q(&artist)), format!("{title} {artist}")] {
                let found = get(&format!("search?limit=10&q={}", enc(&query))).await?;
                let hits = found["data"].as_array().cloned().unwrap_or_default();
                let Some(hit) = pick(&hits, &title, &artist, dur) else { continue };
                // The hit is often on a compilation; the ISRC is the same
                let t = get(&format!("track/{}", hit["id"])).await?;
                return Ok(t["isrc"].as_str().filter(|s| !s.is_empty()).map_or(Value::Null, Value::from));
            }
            Ok(Value::Null)
        }

        /// ISRC of a Spotify track, cached for a week; `None` if Deezer does not know it or fails.
        pub async fn isrc(t: &Value) -> Option<String> {
            let title = t["title"].as_str().filter(|s| !s.is_empty())?.to_string();
            let artist = primary_artist(t);
            let dur = t["duration"].as_f64();
            let key = format!("deezer:isrc:{}", t["origin"].as_str().unwrap_or(&title));
            memo(&key, 7 * 86400, || find(title, artist, dur)).await.ok()?.as_str().map(String::from)
        }
    }

    // ---------- Link import ----------

    /// Songs of a playlist, album or song on Spotify, Deezer, YouTube (Music), Apple Music or SoundCloud.
    /// The idea is idonthavespotify's: read the service's public pages and APIs without a login. Only links of
    /// the hosts below are accepted, and every request goes to an address built here from the IDs in the link,
    /// never to the link itself. Songs of other services keep their own link as `origin` (and as ID): the
    /// player finds them on the sources that play with `lookup`.
    pub(crate) mod import {
        use super::*;

        /// Most songs of one list.
        pub const MAX_ITEMS: usize = 500;
        // Short links that only redirect to one of the hosts below
        const SHORT: &[&str] = &["link.deezer.com", "deezer.page.link", "on.soundcloud.com"];

        #[derive(Debug, PartialEq)]
        pub enum Ref {
            Spotify { kind: String, id: String },
            Deezer { kind: String, id: String },
            Youtube { playlist: bool, id: String },
            Apple { kind: String, id: String, country: String },
            Soundcloud { path: String },
            Tidal { id: String },
            Bandcamp { host: String, slug: String },
            Jiosaavn { token: String },
            Short { url: String },
        }

        fn segment(s: &str) -> bool {
            (1..=100).contains(&s.len()) && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        }

        fn digits(s: &str) -> bool {
            (1..=20).contains(&s.len()) && s.chars().all(|c| c.is_ascii_digit())
        }

        /// What a link points to, `None` for anything but the supported services.
        pub fn parse_link(input: &str) -> Option<Ref> {
            if let Some((kind, id)) = parse_spotify(input) {
                return Some(Ref::Spotify { kind, id });
            }
            let input = input.trim();
            let full = if input.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("http://")) || input.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://")) { input.to_string() } else { format!("https://{input}") };
            let u = reqwest::Url::parse(&full).ok()?;
            if !matches!(u.scheme(), "http" | "https") || !u.username().is_empty() || u.password().is_some() || u.port().is_some() {
                return None;
            }
            let host = u.host_str()?.to_lowercase();
            let host = host.strip_prefix("www.").or_else(|| host.strip_prefix("m.")).unwrap_or(&host).to_string();
            let parts: Vec<&str> = u.path().split('/').filter(|p| !p.is_empty()).collect();
            let param = |k: &str| u.query_pairs().find(|(n, _)| n == k).map(|(_, v)| v.into_owned());
            let at = |i: usize| parts.get(i).copied().unwrap_or("");
            if SHORT.contains(&host.as_str()) {
                return (!parts.is_empty() && parts.iter().all(|p| segment(p))).then(|| Ref::Short { url: format!("https://{host}/{}", parts.join("/")) });
            }
            match host.as_str() {
                "deezer.com" => {
                    // /[lang/](playlist|album|track)/<id>[/]
                    let path = u.path().strip_suffix('/').unwrap_or(u.path());
                    let segs: Vec<&str> = path.split('/').skip(1).collect();
                    let lang = |s: &str| {
                        let two = |p: &str| p.len() == 2 && p.chars().all(|c| c.is_ascii_lowercase());
                        s.split_once('-').map_or(two(s), |(a, b)| two(a) && two(b))
                    };
                    let segs = if segs.len() == 3 && lang(segs[0]) { &segs[1..] } else { &segs[..] };
                    match segs {
                        [kind @ ("playlist" | "album" | "track"), id] if digits(id) => Some(Ref::Deezer { kind: kind.to_string(), id: id.to_string() }),
                        _ => None,
                    }
                }
                "youtube.com" | "music.youtube.com" | "youtu.be" => {
                    let v = if host == "youtu.be" {
                        at(0).to_string()
                    } else if at(0) == "watch" {
                        param("v").unwrap_or_default()
                    } else if at(0) == "shorts" {
                        at(1).to_string()
                    } else {
                        String::new()
                    };
                    // Mixes (RD…) are made per viewer and have no playlist page
                    if let Some(list) = param("list").filter(|l| segment(l) && !l.starts_with("RD"))
                        && (at(0) == "playlist" || v.is_empty())
                    {
                        return Some(Ref::Youtube { playlist: true, id: list });
                    }
                    (v.len() == 11 && segment(&v)).then_some(Ref::Youtube { playlist: false, id: v })
                }
                "music.apple.com" if at(0).len() == 2 && at(0).chars().all(|c| c.is_ascii_lowercase()) => {
                    // /us/album/<slug>/<id>?i=<song id>, /us/song/<slug>/<id>, /us/playlist/<slug>/pl.<id> (the slug may be missing)
                    let country = at(0).to_string();
                    let id = parts.get(3).or(parts.get(2)).copied().unwrap_or("");
                    let kind = at(1);
                    if let Some(song) = param("i").filter(|s| kind == "album" && digits(s)) {
                        return Some(Ref::Apple { kind: "song".into(), id: song, country });
                    }
                    if matches!(kind, "album" | "song") && digits(id) {
                        return Some(Ref::Apple { kind: kind.into(), id: id.into(), country });
                    }
                    let pl = id.strip_prefix("pl.").is_some_and(|r| (1..=100).contains(&r.len()) && r.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
                    (kind == "playlist" && pl).then(|| Ref::Apple { kind: "playlist".into(), id: id.into(), country })
                }
                "soundcloud.com" if (parts.len() == 2 || (parts.len() == 3 && at(1) == "sets")) && parts.iter().all(|p| segment(p)) => {
                    (!["discover", "search", "you", "stream"].contains(&at(0))).then(|| Ref::Soundcloud { path: parts.join("/") })
                }
                // Songs only for the next three; /browse/track/<id> and /track/<id>
                "tidal.com" | "listen.tidal.com" => {
                    let i = usize::from(at(0) == "browse");
                    (at(i) == "track" && digits(at(i + 1))).then(|| Ref::Tidal { id: at(i + 1).into() })
                }
                h if h.strip_suffix(".bandcamp.com").is_some_and(segment) && at(0) == "track" && segment(at(1)) => {
                    Some(Ref::Bandcamp { host: h.into(), slug: at(1).into() })
                }
                "jiosaavn.com" if at(0) == "song" => {
                    let token = at(2);
                    // Tokens may contain `,` besides letters, digits, `_` and `-`
                    (!token.is_empty() && token.len() <= 40 && token.chars().all(|c| c.is_ascii_alphanumeric() || "_-,".contains(c))).then(|| Ref::Jiosaavn { token: token.into() })
                }
                _ => None,
            }
        }

        fn unescape(s: &str) -> String {
            s.replace("&quot;", "\"").replace("&#34;", "\"").replace("&#39;", "'").replace("&#x27;", "'").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
        }

        /// Content of a page's `og:<name>` meta tag.
        fn og(html: &str, name: &str) -> Option<String> {
            web::between(html, &format!("property=\"og:{name}\" content=\""), "\"").map(|v| unescape(v.trim())).filter(|v| !v.is_empty())
        }

        /// TIDAL's `og:title` is "Artist - Title".
        pub fn parse_tidal(html: &str, link: &str) -> Result<Value> {
            let full = og(html, "title").ok_or_else(|| Error::not_found("songs"))?;
            let (artist, title) = full.split_once(" - ").unwrap_or(("", &full));
            Ok(list(title, og(html, "image"), vec![item(title, artist, None, None, None, Some(link))], false))
        }

        /// Bandcamp's `og:title` is "Title, by Artist".
        pub fn parse_bandcamp(html: &str, link: &str) -> Result<Value> {
            let full = og(html, "title").ok_or_else(|| Error::not_found("songs"))?;
            let (title, artist) = full.rsplit_once(", by ").unwrap_or((&full, ""));
            Ok(list(title, og(html, "image"), vec![item(title, artist, None, None, None, Some(link))], false))
        }

        /// Answer of JioSaavn's `webapi.get` for one song.
        pub fn parse_jiosaavn(data: &Value, link: &str) -> Result<Value> {
            let song = std::iter::once(data)
                .chain(data.as_object().into_iter().flat_map(|m| m.values()))
                .find(|v| v["song"].is_string())
                .ok_or_else(|| Error::not_found("songs"))?;
            let text = |k: &str| unescape(song[k].as_str().unwrap_or(""));
            let (title, artists) = (text("song"), text("primary_artists"));
            let dur = song["duration"].as_str().and_then(|d| d.parse().ok()).or(song["duration"].as_u64());
            let artist = artists.split(", ").next().unwrap_or("");
            Ok(list(&title, song["image"].as_str().map(String::from), vec![item(&title, artist, Some(&text("album")), dur, None, Some(link))], false))
        }

        /// A song of another service as a track; its own link is its ID and `origin`.
        pub fn item(title: &str, artist: &str, album: Option<&str>, dur: Option<u64>, isrc: Option<&str>, link: Option<&str>) -> Value {
            let link = link.filter(|l| l.starts_with("https://"));
            let mut t = json!({ "id": link.unwrap_or(title), "type": "track", "title": title, "artists": [{ "name": artist }], "duration": dur.unwrap_or(0) });
            if let Some(a) = album.filter(|a| !a.is_empty()) {
                t["album"] = json!({ "title": a });
            }
            if let Some(i) = isrc.filter(|i| !i.is_empty()) {
                t["isrc"] = i.into();
            }
            if let Some(l) = link {
                t["origin"] = l.into();
            }
            t
        }

        fn list(title: &str, cover: Option<String>, tracks: Vec<Value>, truncated: bool) -> Value {
            let mut v = json!({ "title": title, "tracks": tracks, "truncated": truncated });
            if let Some(c) = cover {
                v["cover"] = c.into();
            }
            v
        }

        /// `GET /import`: `{title, cover, tracks, truncated}`, 404 for links of other hosts or empty lists.
        pub async fn read(input: &str) -> Result<Value> {
            let mut r = parse_link(input).ok_or_else(|| Error::not_found("link"))?;
            if let Ref::Short { url } = &r {
                let c = reqwest::Client::builder().user_agent("MuzicStream-Source/1.0").redirect(reqwest::redirect::Policy::none()).build().map_err(|e| Error::new(500, e.to_string()))?;
                let res = c.get(url).send().await.map_err(|e| Error::upstream(format!("short link: {e}")))?;
                let location = res.headers().get("location").and_then(|l| l.to_str().ok()).unwrap_or("");
                // One redirect only, and it must lead to a supported link again
                r = parse_link(location).filter(|r| !matches!(r, Ref::Short { .. })).ok_or_else(|| Error::not_found("link"))?;
            }
            let mut out = match r {
                Ref::Spotify { kind, id } => spotify(&kind, &id).await?,
                Ref::Deezer { kind, id } => deezer(&kind, &id).await?,
                Ref::Youtube { playlist, id } => youtube(playlist, &id).await?,
                Ref::Apple { kind, id, country } => apple(&kind, &id, &country).await?,
                Ref::Soundcloud { path } => parse_soundcloud(&web::get(&format!("https://soundcloud.com/{path}"), &[]).await?)?,
                Ref::Tidal { id } => {
                    let link = format!("https://tidal.com/browse/track/{id}");
                    parse_tidal(&web::get(&link, &[]).await?, &link)?
                }
                Ref::Bandcamp { host, slug } => {
                    let link = format!("https://{host}/track/{slug}");
                    parse_bandcamp(&web::get(&link, &[]).await?, &link)?
                }
                Ref::Jiosaavn { token } => {
                    let d = web::get_json(&format!("https://www.jiosaavn.com/api.php?__call=webapi.get&token={}&type=song&cc=in&_marker=0&_format=json", enc(&token)), &[]).await?;
                    parse_jiosaavn(&d, input.trim())?
                }
                Ref::Short { .. } => unreachable!("resolved above"),
            };
            let tracks = out["tracks"].as_array_mut().ok_or_else(|| Error::not_found("songs"))?;
            if tracks.is_empty() {
                return Err(Error::not_found("songs"));
            }
            if tracks.len() > MAX_ITEMS {
                tracks.truncate(MAX_ITEMS);
                out["truncated"] = true.into();
            }
            Ok(out)
        }

        async fn spotify(kind: &str, id: &str) -> Result<Value> {
            let m = web::meta(kind, id).await?;
            Ok(match kind {
                "track" => list(m["title"].as_str().unwrap_or(""), m["cover"].as_str().map(String::from), vec![m.clone()], false),
                "artist" => list(m["artist"]["name"].as_str().unwrap_or(""), m["artist"]["cover"].as_str().map(String::from), m["sections"][0]["items"].as_array().cloned().unwrap_or_default(), false),
                _ => {
                    let head = &m[kind];
                    list(head["title"].as_str().unwrap_or(""), head["cover"].as_str().map(String::from), m["tracks"].as_array().cloned().unwrap_or_default(), m["truncated"] == true)
                }
            })
        }

        // api.deezer.com: public, with ISRCs
        async fn deezer(kind: &str, id: &str) -> Result<Value> {
            let head = web::get_json(&format!("https://api.deezer.com/{kind}/{id}"), &[]).await?;
            if !head["error"].is_null() {
                return Err(Error::not_found(kind));
            }
            let fallback_album = (kind == "album").then(|| head["title"].as_str().unwrap_or(""));
            let to_item = |t: &Value| {
                let album = t["album"]["title"].as_str().or(fallback_album);
                item(t["title"].as_str().unwrap_or(""), t["artist"]["name"].as_str().unwrap_or(""), album, t["duration"].as_u64().filter(|d| *d > 0), t["isrc"].as_str(), t["link"].as_str())
            };
            if kind == "track" {
                return Ok(list(head["title"].as_str().unwrap_or(""), head["album"]["cover_xl"].as_str().map(String::from), vec![to_item(&head)], false));
            }
            let mut tracks = Vec::new();
            let mut next = Some(format!("https://api.deezer.com/{kind}/{id}/tracks?limit=100"));
            while tracks.len() < MAX_ITEMS
                && let Some(url) = next.take()
            {
                let page = web::get_json(&url, &[]).await?;
                tracks.extend(page["data"].as_array().into_iter().flatten().map(to_item));
                next = page["next"].as_str().filter(|n| n.starts_with("https://api.deezer.com/")).map(String::from);
            }
            let cover = head["picture_xl"].as_str().or(head["cover_xl"].as_str()).map(String::from);
            Ok(list(head["title"].as_str().unwrap_or(""), cover, tracks, next.is_some()))
        }

        // Playlist page (first 100 videos, the rest loads in the browser) and oEmbed for one video
        async fn youtube(playlist: bool, id: &str) -> Result<Value> {
            if !playlist {
                let o = web::get_json(&format!("https://www.youtube.com/oembed?format=json&url={}", enc(&format!("https://www.youtube.com/watch?v={id}"))), &[]).await?;
                let title = o["title"].as_str().unwrap_or("");
                let t = video_item(title, o["author_name"].as_str().unwrap_or(""), id, None);
                return Ok(list(title, o["thumbnail_url"].as_str().map(String::from), vec![t], false));
            }
            let html = web::get(&format!("https://www.youtube.com/playlist?list={id}"), &[]).await?;
            let data = web::between(&html, "var ytInitialData = ", ";</script>").ok_or_else(|| Error::upstream("YouTube: playlist page without data"))?;
            Ok(parse_youtube_playlist(&serde_json::from_str(data).map_err(|e| Error::upstream(format!("YouTube: {e}")))?))
        }

        /// Video title and channel as a track: "Artist - Title" titles stay whole, `lookup` finds both parts in it.
        fn video_item(title: &str, channel: &str, id: &str, dur: Option<u64>) -> Value {
            let mut t = item(title, channel.strip_suffix(" - Topic").unwrap_or(channel), None, dur, None, Some(&format!("https://music.youtube.com/watch?v={id}")));
            t["ytId"] = id.into();
            t
        }

        /// "3:55" or "1:02:03" in seconds.
        fn clock(text: &str) -> Option<u64> {
            let parts: Vec<&str> = text.split(':').collect();
            let ok = (2..=3).contains(&parts.len()) && !parts[0].is_empty() && parts[0].chars().all(|c| c.is_ascii_digit()) && parts[1..].iter().all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_digit()));
            ok.then(|| parts.iter().fold(0, |s, p| s * 60 + p.parse::<u64>().unwrap_or(0)))
        }

        fn walk<'a>(o: &'a Value, visit: &mut dyn FnMut(&'a Value), depth: u32) {
            if depth > 40 {
                return;
            }
            match o {
                Value::Object(m) => {
                    visit(o);
                    m.values().for_each(|v| walk(v, visit, depth + 1));
                }
                Value::Array(a) => {
                    visit(o);
                    a.iter().for_each(|v| walk(v, visit, depth + 1));
                }
                _ => {}
            }
        }

        pub fn parse_youtube_playlist(data: &Value) -> Value {
            let mut tracks = Vec::new();
            walk(
                data,
                &mut |o| {
                    let v = &o["lockupViewModel"];
                    let Some(id) = v["contentId"].as_str().filter(|_| v["contentType"] == "LOCKUP_CONTENT_TYPE_VIDEO") else { return };
                    let m = &v["metadata"]["lockupMetadataViewModel"];
                    let channel = m["metadata"]["contentMetadataViewModel"]["metadataRows"][0]["metadataParts"][0]["text"]["content"].as_str().unwrap_or("");
                    let mut time = None;
                    walk(&v["contentImage"], &mut |x| time = time.or(x["thumbnailBadgeViewModel"]["text"].as_str()), 0);
                    if let Some(title) = m["title"]["content"].as_str() {
                        tracks.push(video_item(title, channel, id, time.and_then(clock)));
                    }
                },
                0,
            );
            let mut more = false;
            walk(&data["contents"], &mut |o| more |= o.get("continuationItemRenderer").is_some() || o.get("continuationItemViewModel").is_some(), 0);
            let cover = data["microformat"]["microformatDataRenderer"]["thumbnail"]["thumbnails"].as_array().and_then(|a| a.last()).and_then(|t| t["url"].as_str()).map(String::from);
            list(data["metadata"]["playlistMetadataRenderer"]["title"].as_str().unwrap_or("YouTube"), cover, tracks, more)
        }

        // Albums and songs from the iTunes lookup API, playlists from the page's data
        async fn apple(kind: &str, id: &str, country: &str) -> Result<Value> {
            if kind == "playlist" {
                return parse_apple_playlist(&web::get(&format!("https://music.apple.com/{country}/playlist/x/{id}"), &[]).await?);
            }
            let extra = if kind == "album" { "&entity=song&limit=200" } else { "" };
            let r = web::get_json(&format!("https://itunes.apple.com/lookup?id={id}&country={country}{extra}"), &[]).await?;
            let all = r["results"].as_array().cloned().unwrap_or_default();
            let songs: Vec<&Value> = all.iter().filter(|t| t["wrapperType"] == "track" && t["kind"] == "song").collect();
            let head = all.iter().find(|x| x["wrapperType"] == "collection").or(songs.first().copied()).ok_or_else(|| Error::not_found(kind))?;
            let tracks = songs
                .iter()
                .map(|t| {
                    let link = t["trackViewUrl"].as_str().map(|l| l.split("&uo=").next().unwrap_or(l));
                    let dur = t["trackTimeMillis"].as_f64().map(|ms| (ms / 1000.0).round() as u64);
                    item(t["trackName"].as_str().unwrap_or(""), t["artistName"].as_str().unwrap_or(""), t["collectionName"].as_str(), dur, None, link)
                })
                .collect();
            let title = head[if kind == "song" { "trackName" } else { "collectionName" }].as_str().unwrap_or("");
            Ok(list(title, head["artworkUrl100"].as_str().map(|u| u.replace("100x100", "600x600")), tracks, false))
        }

        pub fn parse_apple_playlist(html: &str) -> Result<Value> {
            let ld: Value = web::between(html, "<script id=schema:music-playlist type=\"application/ld+json\">", "</script>").and_then(|s| serde_json::from_str(s).ok()).unwrap_or_default();
            let data: Option<Value> = web::between(html, "<script type=\"application/json\" id=\"serialized-server-data\">", "</script>").and_then(|s| serde_json::from_str(s).ok());
            let (Some(data), Some(name)) = (data, ld["name"].as_str()) else { return Err(Error::upstream("Apple Music: playlist page without data")) };
            let mut tracks = Vec::new();
            walk(
                &data,
                &mut |o| {
                    if o["id"].as_str().is_some_and(|i| i.starts_with("track-lockup"))
                        && let Some(title) = o["title"].as_str()
                    {
                        let dur = o["duration"].as_f64().map(|ms| (ms / 1000.0).round() as u64);
                        tracks.push(item(title, o["artistName"].as_str().unwrap_or(""), o["tertiaryLinks"][0]["title"].as_str(), dur, None, o["contentDescriptor"]["url"].as_str()));
                    }
                },
                0,
            );
            let num = ld["numTracks"].as_u64().or(ld["numTracks"].as_str().and_then(|n| n.parse().ok())).unwrap_or(0);
            let truncated = num > tracks.len() as u64;
            Ok(list(name, web::between(html, "<meta property=\"og:image\" content=\"", "\"").map(String::from), tracks, truncated))
        }

        pub fn parse_soundcloud(html: &str) -> Result<Value> {
            let hydration: Value = web::between(html, "window.__sc_hydration = ", ";</script>").and_then(|s| serde_json::from_str(s).ok()).unwrap_or_default();
            let main = hydration.as_array().into_iter().flatten().find(|h| h["hydratable"] == "playlist" || h["hydratable"] == "sound").map(|h| &h["data"]).ok_or_else(|| Error::not_found("songs"))?;
            // shortcut: a set's page has full data only for its first ~5 tracks, the rest are bare IDs that need
            // SoundCloud's internal API (client_id); the list is marked truncated.
            let all: Vec<&Value> = if main["kind"] == "track" { vec![main] } else { main["tracks"].as_array().into_iter().flatten().collect() };
            let tracks: Vec<Value> = all
                .into_iter()
                .filter(|t| t["title"].is_string() && t["permalink_url"].is_string())
                .map(|t| {
                    let pm = &t["publisher_metadata"];
                    let ms = t["full_duration"].as_f64().filter(|d| *d > 0.0).or(t["duration"].as_f64());
                    let artist = pm["artist"].as_str().filter(|s| !s.is_empty()).or(t["user"]["username"].as_str()).unwrap_or("");
                    item(t["title"].as_str().unwrap_or(""), artist, pm["album_title"].as_str(), ms.map(|ms| (ms / 1000.0).round() as u64), pm["isrc"].as_str(), t["permalink_url"].as_str())
                })
                .collect();
            let truncated = main["kind"] == "playlist" && main["track_count"].as_u64().unwrap_or(0) > tracks.len() as u64;
            Ok(list(main["title"].as_str().unwrap_or(""), main["artwork_url"].as_str().map(|u| u.replace("-large.", "-t500x500.")), tracks, truncated))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        // ---------- Catalog (fixtures: real embed pages and web player answers, trimmed) ----------

        const RICK: &str = "0gxyHStUsqpMadRV0Di1Qt";

        fn page(fixture: &str) -> String {
            format!("<script id=\"__NEXT_DATA__\" type=\"application/json\">{fixture}</script>")
        }

        fn fixture(json: &str) -> Value {
            serde_json::from_str(json).unwrap()
        }

        #[test]
        fn only_spotify_links_are_accepted() {
            assert_eq!(parse_spotify("https://open.spotify.com/intl-de/track/4uLU6hMCjMI75M1A2tKUQC?si=x"), Some(("track".into(), "4uLU6hMCjMI75M1A2tKUQC".into())));
            assert_eq!(parse_spotify("spotify:album:6eUW0wxWtzkFdaEFsTJto6"), Some(("album".into(), "6eUW0wxWtzkFdaEFsTJto6".into())));
            assert_eq!(parse_spotify("open.spotify.com/playlist/37i9dQZF1DXcBWIGoYBM5M"), Some(("playlist".into(), "37i9dQZF1DXcBWIGoYBM5M".into())));
            for bad in ["https://evil.org/track/4uLU6hMCjMI75M1A2tKUQC", "https://open.spotify.com/track/../x", "https://open.spotify.com/episode/4uLU6hMCjMI75M1A2tKUQC", "https://open.spotify.com.evil.org/track/4uLU6hMCjMI75M1A2tKUQC", "https://open.spotify.com/track/4uLU6hMCjMI75M1A2tKUQCx"] {
                assert_eq!(parse_spotify(bad), None, "{bad}");
            }
        }

        #[test]
        fn embed_pages() {
            let t = web::parse_embed("track", "4uLU6hMCjMI75M1A2tKUQC", &page(include_str!("tests/fixtures/embed-track.json"))).unwrap();
            assert_eq!(t["title"], "Never Gonna Give You Up");
            assert_eq!(t["origin"], "https://open.spotify.com/track/4uLU6hMCjMI75M1A2tKUQC");
            assert_eq!(t["artists"], json!([{ "id": RICK, "name": "Rick Astley" }]));
            assert_eq!(t["duration"], 214);
            assert_eq!(t["explicit"], false);
            assert!(t["cover"].as_str().unwrap().contains("ab67616d0000b273"), "the 640 px cover");

            let a = web::parse_embed("album", "6eUW0wxWtzkFdaEFsTJto6", &page(include_str!("tests/fixtures/embed-album.json"))).unwrap();
            assert_eq!(a["album"]["title"], "Whenever You Need Somebody");
            let first = &a["tracks"][0];
            assert_eq!(first["origin"], "https://open.spotify.com/track/4PTG3Z6ehGkBFwjybzWkR8");
            assert_eq!(first["artists"], json!([{ "name": "Rick Astley" }]));
            assert_eq!(first["duration"], 214);
            assert_eq!(first["album"]["title"], "Whenever You Need Somebody");
            assert_eq!(first["cover"], a["album"]["cover"]);

            let ar = web::parse_embed("artist", RICK, &page(include_str!("tests/fixtures/embed-artist.json"))).unwrap();
            assert_eq!(ar["sections"][0]["items"].as_array().unwrap().len(), 3);
            let p = web::parse_embed("playlist", "37i9dQZF1DXcBWIGoYBM5M", &page(include_str!("tests/fixtures/embed-playlist.json"))).unwrap();
            assert_eq!(p["playlist"]["title"], "Today’s Top Hits");
            assert_eq!(p["playlist"]["subtitle"], "Spotify");
            assert_eq!(p["truncated"], false);

            assert_eq!(web::parse_embed("album", "4uLU6hMCjMI75M1A2tKUQC", &page(include_str!("tests/fixtures/embed-track.json"))).unwrap_err().status, 404);
            assert!(web::parse_embed("track", "x", "<html></html>").unwrap_err().message.contains("without data"));
        }

        #[test]
        fn album_and_artist_from_the_web_player() {
            let al = web::parse_album("6eUW0wxWtzkFdaEFsTJto6", &fixture(include_str!("tests/fixtures/pathfinder-album.json"))["data"]["albumUnion"]).unwrap().unwrap();
            assert_eq!(al["album"]["title"], "Whenever You Need Somebody");
            assert_eq!(al["album"]["artists"], json!([{ "id": RICK, "name": "Rick Astley" }]));
            assert_eq!(al["album"]["year"], 1987);
            let songs = al["tracks"].as_array().unwrap();
            assert_eq!(songs.len(), 2);
            assert_eq!(songs[0]["title"], "Never Gonna Give You Up");
            assert_eq!(songs[0]["album"], json!({ "id": "6eUW0wxWtzkFdaEFsTJto6", "title": "Whenever You Need Somebody" }));
            assert_eq!(songs[0]["duration"], 214);
            assert_eq!(songs[0]["cover"], al["album"]["cover"]);

            let ar = web::parse_artist(RICK, &fixture(include_str!("tests/fixtures/pathfinder-artist.json"))["data"]["artistUnion"]).unwrap().unwrap();
            assert_eq!(ar["artist"]["name"], "Rick Astley");
            let sections = ar["sections"].as_array().unwrap();
            assert_eq!(sections.iter().map(|s| s["title"].as_str().unwrap()).collect::<Vec<_>>(), ["Popular", "Releases", "Fans also like"]);
            assert_eq!(sections[0]["items"][0]["title"], "Never Gonna Give You Up - 2022 Remaster");
            assert_eq!(sections[0]["items"][0]["duration"], 214);
            let releases = sections[1]["items"].as_array().unwrap();
            assert_eq!(releases.iter().map(|r| r["year"].clone()).collect::<Vec<_>>(), [json!(2026), json!(2026)]);
            assert_eq!(releases[0]["id"], "2WlZ6L68eq4Wy7QUSI2ffK");
            assert_eq!(sections[2]["items"][0]["name"], "Culture Club");
            assert_eq!(sections[2]["items"][0]["id"], "6kz53iCdBSqhQCZ21CoLcc");

            // Unknown ID: 404; unknown shape: None, then the embed page is used
            assert_eq!(web::parse_album("x", &json!({ "__typename": "NotFound" })).unwrap_err().status, 404);
            assert_eq!(web::parse_artist("x", &json!({})).unwrap(), None);
        }

        #[test]
        fn search_answer() {
            let cover = |w: u32| json!({ "url": format!("https://i.scdn.co/image/c{w}"), "width": w, "height": w });
            let r = web::map_search(&json!({
                "tracks": { "items": [
                    { "track": {
                        "uri": "spotify:track:4PTG3Z6ehGkBFwjybzWkR8", "name": "Never Gonna Give You Up",
                        "album": { "uri": "spotify:album:6eUW0wxWtzkFdaEFsTJto6", "name": "Whenever You Need Somebody", "coverArt": { "sources": [cover(300), cover(64), cover(640)] } },
                        "artists": { "items": [{ "uri": format!("spotify:artist:{RICK}"), "profile": { "name": "Rick Astley" } }] },
                        "contentRating": { "label": "NONE" }, "duration": { "totalMilliseconds": 213573 } } },
                    { "track": { "__typename": "NotFound" } }
                ] },
                "playlists": { "items": [{ "name": "Rick Astley | Greatest Hits", "uri": "spotify:playlist:19RcUUR4b9oxhcREqD8Xoq", "images": { "items": [{ "sources": [{ "url": "https://i.scdn.co/image/p", "width": null }] }] }, "owner": { "name": "someone" } }] }
            }));
            assert_eq!(
                r["tracks"],
                json!([{ "id": "4PTG3Z6ehGkBFwjybzWkR8", "type": "track", "title": "Never Gonna Give You Up", "artists": [{ "id": RICK, "name": "Rick Astley" }],
                    "album": { "id": "6eUW0wxWtzkFdaEFsTJto6", "title": "Whenever You Need Somebody" }, "duration": 214, "cover": "https://i.scdn.co/image/c640",
                    "explicit": false, "origin": "https://open.spotify.com/track/4PTG3Z6ehGkBFwjybzWkR8" }])
            );
            assert_eq!(r["playlists"], json!([{ "id": "19RcUUR4b9oxhcREqD8Xoq", "type": "playlist", "title": "Rick Astley | Greatest Hits", "subtitle": "someone", "cover": "https://i.scdn.co/image/p" }]));
            assert_eq!(r["albums"], json!([]));
            // Newer answers: `tracksV2.items[].item.data`
            let v2 = web::map_search(&json!({ "tracksV2": { "items": [{ "item": { "data": { "uri": "spotify:track:4PTG3Z6ehGkBFwjybzWkR8", "name": "X", "duration": { "totalMilliseconds": 1000 } } } }] } }));
            assert_eq!(v2["tracks"][0]["title"], "X");
        }

        #[test]
        fn track_from_the_web_player() {
            let t = web::parse_track(&fixture(include_str!("tests/fixtures/pathfinder-track.json"))).unwrap().unwrap();
            assert_eq!(t["title"], "poster boy");
            assert_eq!(t["artists"].as_array().unwrap().iter().map(|a| a["name"].as_str().unwrap()).collect::<Vec<_>>(), ["2hollis", "Second"]);
            assert_eq!(t["album"], json!({ "id": "2cwwBz019F7hQwggBShXCv", "title": "2" }));
            assert_eq!(t["duration"], 121);
            assert_eq!(t["explicit"], true);
            assert!(t["cover"].as_str().unwrap().contains("ab67616d0000b273"));
            assert_eq!(web::parse_track(&json!({ "__typename": "NotFound" })).unwrap_err().status, 404);
        }

        #[test]
        fn start_page() {
            let section = |title: &str, data: Value| json!({ "data": { "title": { "transformedLabel": title } }, "sectionItems": { "items": [{ "content": { "data": data } }] } });
            let sections = web::parse_home(&json!({ "home": { "sectionContainer": { "sections": { "items": [
                section("Trending songs", json!({ "uri": "spotify:track:4PTG3Z6ehGkBFwjybzWkR8", "name": "X",
                    "albumOfTrack": { "uri": "spotify:album:6eUW0wxWtzkFdaEFsTJto6", "name": "A", "coverArt": { "sources": [{ "url": "https://i.scdn.co/image/c", "width": 640 }] } } })),
                section("Popular artists", json!({ "uri": format!("spotify:artist:{RICK}"), "profile": { "name": "Rick Astley" } })),
                section("Nothing usable", json!({ "__typename": "NotFound" }))
            ] } } } }));
            assert_eq!(sections.len(), 2);
            let song = &sections[0]["items"][0];
            assert_eq!(song["album"], json!({ "id": "6eUW0wxWtzkFdaEFsTJto6", "title": "A" }));
            assert_eq!(song["cover"], "https://i.scdn.co/image/c");
            assert_eq!(song["duration"], Value::Null);
            assert_eq!(sections[1]["items"][0]["type"], "artist");
        }

        #[test]
        fn token_parts() {
            // Same code within one 30 s window, a new one after it
            let code = web::totp(1_700_000_010, "abc");
            assert!(code.len() == 6 && code.chars().all(|c| c.is_ascii_digit()));
            assert_eq!(code, web::totp(1_700_000_039, "abc"));
            assert_ne!(code, web::totp(1_700_000_040, "abc"));
            let html = r#"<script src="https://open.spotifycdn.com/cdn/build/web-player/vendor~web-player.1a2b.js"></script><script src="https://open.spotifycdn.com/cdn/build/web-player/web-player.0f9e8d.js"></script>"#;
            assert_eq!(web::player_js(html).as_deref(), Some("https://open.spotifycdn.com/cdn/build/web-player/web-player.0f9e8d.js"));
            // The mobile page lists the desktop script only in its file map
            use base64::Engine;
            let map = base64::engine::general_purpose::STANDARD.encode(r#"{"build/web-player/web-player.js":"https://open.spotifycdn.com/cdn/build/web-player/web-player.f7838139.js"}"#);
            let mobile = format!(r#"<script src="https://open.spotifycdn.com/cdn/build/mobile-web-player/mobile-web-player.1a501df2.js"></script><script id="__CDN_FILE_URLS__" type="text/plain">{map}</script>"#);
            assert_eq!(web::player_js(&mobile).as_deref(), Some("https://open.spotifycdn.com/cdn/build/web-player/web-player.f7838139.js"));
            assert_eq!(
                web::secrets(r#"x=[{secret:"a1",version:3},{ secret : 'b2' , version : 12 },{secret:"c",v:1},{secret:'O\\Uz?[@"\'W',version:60}]"#),
                [("a1".to_string(), 3), ("b2".to_string(), 12), ("O\\Uz?[@\"'W".to_string(), 60)]
            );
        }

        #[test]
        fn deezer_hit_same_title_closest_duration() {
            let h = |id: u32, title: &str, duration: u32, artist: &str| json!({ "id": id, "title": title, "duration": duration, "artist": { "name": artist } });
            let r = "Rick Astley";
            let hits = [h(1, "Never Gonna Give You Up", 211, r), h(2, "Never Gonna Give You Up (Cake Mix)", 347, r), h(3, "Never Gonna Give You Up", 213, r), h(4, "Never Gonna Give You Up", 213, "Someone")];
            assert_eq!(deezer::pick(&hits, "Never Gonna Give You Up", r, Some(214.0)).unwrap()["id"], 3);
            assert_eq!(deezer::pick(&hits, "Never Gonna Give You Up", r, None).unwrap()["id"], 1);
            assert!(deezer::pick(&hits, "Never Gonna Give You Up", r, Some(300.0)).is_none());
            assert_eq!(deezer::pick(&[h(5, "Café del Mar - Remastered", 200, r)], "Cafe Del Mar (Remastered)", "rick astley", Some(201.0)).unwrap()["id"], 5);
        }

        #[test]
        fn matching_title_artist_duration() {
            let s = |id: &str, title: &str, dur: u32| json!({ "id": id, "title": title, "artists": [{ "name": "Rick Astley" }], "duration": dur });
            let studio = s("studio", "Never Gonna Give You Up", 214);
            let live = s("live", "Never Gonna Give You Up - Live", 260);
            let video = "Rick Astley - Never Gonna Give You Up (Official Video) (4K Remaster)";
            assert_eq!(web::score(&studio, video, "Rick Astley", None), 3);
            assert_eq!(web::score(&studio, video, "Someone", None), 3, "the artist is in the title");
            assert_eq!(web::score(&studio, "Never Gonna Give You Up", "Someone Else", None), 0);
            assert_eq!(web::score(&studio, "Together Forever", "Rick Astley", None), 0);
            let both = json!([live, studio]);
            assert_eq!(web::best(&both, "Never Gonna Give You Up", "Rick Astley", Some(213.0), 3).unwrap()["id"], "studio");
            assert_eq!(web::best(&both, "Never Gonna Give You Up (Live)", "Rick Astley", None, 3).unwrap()["id"], "live");
            assert!(web::best(&json!([studio]), "Something", "Rick Astley", None, 3).is_none());
        }

        #[test]
        fn tidal_bandcamp_jiosaavn() {
            use import::{Ref, parse_bandcamp, parse_jiosaavn, parse_link, parse_tidal};
            assert_eq!(parse_link("https://tidal.com/browse/track/1550546"), Some(Ref::Tidal { id: "1550546".into() }));
            assert_eq!(parse_link("https://tidal.com/track/1550546/u"), Some(Ref::Tidal { id: "1550546".into() }));
            assert_eq!(parse_link("https://c418.bandcamp.com/track/sweden"), Some(Ref::Bandcamp { host: "c418.bandcamp.com".into(), slug: "sweden".into() }));
            assert_eq!(parse_link("https://www.jiosaavn.com/song/tum-hi-ho/EToxUyFpcwQ"), Some(Ref::Jiosaavn { token: "EToxUyFpcwQ".into() }));
            assert_eq!(parse_link("https://evil.com.bandcamp.com.example/track/x"), None);
            let t = parse_tidal(r#"<meta property="og:title" content="Daft Punk - One More Time">"#, "https://tidal.com/browse/track/1").unwrap();
            assert_eq!((&t["tracks"][0]["title"], &t["tracks"][0]["artists"][0]["name"]), (&json!("One More Time"), &json!("Daft Punk")));
            let b = parse_bandcamp(r#"<meta property="og:title" content="Sweden, by C418">"#, "https://c418.bandcamp.com/track/sweden").unwrap();
            assert_eq!((&b["tracks"][0]["title"], &b["tracks"][0]["artists"][0]["name"]), (&json!("Sweden"), &json!("C418")));
            let j = parse_jiosaavn(&json!({ "abc": { "song": "Tum Hi Ho", "primary_artists": "Mithoon, Arijit Singh", "duration": "262" } }), "https://www.jiosaavn.com/song/a/b").unwrap();
            assert_eq!((&j["tracks"][0]["artists"][0]["name"], &j["tracks"][0]["duration"]), (&json!("Mithoon"), &json!(262)));
        }

        #[test]
        fn import_links_only_the_supported_services() {
            use import::{Ref, parse_link};
            let s = |v: &str| v.to_string();
            let ok = [
                ("https://www.deezer.com/en/playlist/908622995", Ref::Deezer { kind: s("playlist"), id: s("908622995") }),
                ("deezer.com/album/302127", Ref::Deezer { kind: s("album"), id: s("302127") }),
                ("https://music.youtube.com/playlist?list=PLFgquLnL59alCl_2TQvOiD5Vgm1hCaGSI", Ref::Youtube { playlist: true, id: s("PLFgquLnL59alCl_2TQvOiD5Vgm1hCaGSI") }),
                ("https://www.youtube.com/watch?v=dQw4w9WgXcQ&list=PLx", Ref::Youtube { playlist: false, id: s("dQw4w9WgXcQ") }),
                ("https://youtu.be/dQw4w9WgXcQ", Ref::Youtube { playlist: false, id: s("dQw4w9WgXcQ") }),
                ("https://music.apple.com/us/album/x/1773292758?i=1773293184", Ref::Apple { kind: s("song"), id: s("1773293184"), country: s("us") }),
                ("https://music.apple.com/de/playlist/todays-hits/pl.f4d106fed2bd41149aaacabb233eb5eb", Ref::Apple { kind: s("playlist"), id: s("pl.f4d106fed2bd41149aaacabb233eb5eb"), country: s("de") }),
                ("https://soundcloud.com/rick-astley-official/sets/the-best", Ref::Soundcloud { path: s("rick-astley-official/sets/the-best") }),
                ("https://link.deezer.com/s/abc", Ref::Short { url: s("https://link.deezer.com/s/abc") }),
                ("https://open.spotify.com/playlist/37i9dQZF1DXcBWIGoYBM5M", Ref::Spotify { kind: s("playlist"), id: s("37i9dQZF1DXcBWIGoYBM5M") }),
            ];
            for (link, want) in ok {
                assert_eq!(parse_link(link), Some(want), "{link}");
            }
            for bad in [
                "https://evil.org/playlist/1",
                "https://deezer.com.evil.org/track/1",
                "https://www.deezer.com/track/1/../../x",
                "https://music.apple.com/us/album/x/1@evil.org",
                "https://www.youtube.com/watch?v=short",
                "https://www.youtube.com/watch?list=RDdQw4w9WgXcQ",
                "https://soundcloud.com/a/b/c/d",
                "https://user:pw@soundcloud.com/a/b",
                "ftp://deezer.com/track/1",
            ] {
                assert_eq!(parse_link(bad), None, "{bad}");
            }
        }

        #[test]
        fn import_pages_of_other_services() {
            let lockup = |id: &str, title: &str, channel: &str, time: &str| {
                json!({ "lockupViewModel": { "contentId": id, "contentType": "LOCKUP_CONTENT_TYPE_VIDEO",
                    "contentImage": { "thumbnailViewModel": { "overlays": [{ "thumbnailBottomOverlayViewModel": { "badges": [{ "thumbnailBadgeViewModel": { "text": time } }] } }] } },
                    "metadata": { "lockupMetadataViewModel": { "title": { "content": title }, "metadata": { "contentMetadataViewModel": { "metadataRows": [{ "metadataParts": [{ "text": { "content": channel } }] }] } } } } } })
            };
            let yt = import::parse_youtube_playlist(&json!({ "metadata": { "playlistMetadataRenderer": { "title": "Mix" } },
                "contents": { "list": [lockup("dQw4w9WgXcQ", "Never Gonna Give You Up", "Rick Astley - Topic", "3:33"), { "continuationItemViewModel": {} }] } }));
            assert_eq!(
                yt,
                json!({ "title": "Mix", "tracks": [{ "id": "https://music.youtube.com/watch?v=dQw4w9WgXcQ", "type": "track", "title": "Never Gonna Give You Up", "artists": [{ "name": "Rick Astley" }],
                    "duration": 213, "origin": "https://music.youtube.com/watch?v=dQw4w9WgXcQ", "ytId": "dQw4w9WgXcQ" }], "truncated": true })
            );

            let server = json!({ "data": [{ "sections": [{ "items": [{ "id": "track-lockup - pl.1 - 1", "title": "BbY WOW", "artistName": "KAROL G", "duration": 225835, "tertiaryLinks": [{ "title": "Album" }], "contentDescriptor": { "url": "https://music.apple.com/us/song/1" } }] }] }] });
            let am = import::parse_apple_playlist(&format!(
                "<script id=schema:music-playlist type=\"application/ld+json\">{{\"name\":\"Today’s Hits\",\"numTracks\":2,\"author\":{{\"name\":\"Apple Music Hits\"}}}}</script><script type=\"application/json\" id=\"serialized-server-data\">{server}</script>"
            ))
            .unwrap();
            assert_eq!(am["title"], "Today’s Hits");
            assert_eq!(am["truncated"], true);
            assert_eq!(am["tracks"][0]["artists"][0]["name"], "KAROL G");
            assert_eq!(am["tracks"][0]["album"]["title"], "Album");
            assert_eq!(am["tracks"][0]["duration"], 226);
            assert_eq!(am["tracks"][0]["origin"], "https://music.apple.com/us/song/1");

            let set = json!({ "kind": "playlist", "title": "Best Of", "track_count": 13, "user": { "username": "Rick Astley" }, "tracks": [
                { "kind": "track", "title": "Never Gonna Give You Up", "permalink_url": "https://soundcloud.com/r/n", "duration": 30000, "full_duration": 213603, "user": { "username": "rick" }, "publisher_metadata": { "artist": "Rick Astley", "isrc": "GBARL9300135" } },
                { "id": 2, "kind": "track" } ] });
            let sc = import::parse_soundcloud(&format!("<script>window.__sc_hydration = {};</script>", json!([{ "hydratable": "playlist", "data": set }]))).unwrap();
            assert_eq!(sc["title"], "Best Of");
            assert_eq!(sc["truncated"], true);
            let t = &sc["tracks"][0];
            assert_eq!((t["title"].as_str(), t["artists"][0]["name"].as_str(), t["duration"].as_u64(), t["isrc"].as_str()), (Some("Never Gonna Give You Up"), Some("Rick Astley"), Some(214), Some("GBARL9300135")));
            assert_eq!(sc["tracks"].as_array().unwrap().len(), 1);
        }

        #[test]
        fn not_logged_in_plays_nothing() {
            // DATA_DIR without a login: data only
            unsafe { std::env::set_var("DATA_DIR", std::env::temp_dir().join("muzic-spotify-test-none")) };
            let env = Env::new(Default::default());
            let req = Req::default();
            let cx = Ctx { env: &env, req: &req };
            assert_eq!(manifest_extra(&cx)["play"], false);
        }

        #[test]
        fn reads_spotify_links() {
            assert_eq!(track_id("https://open.spotify.com/track/69kOkLUCkxIZYexIgSG8rq").as_deref(), Some("69kOkLUCkxIZYexIgSG8rq"));
            assert_eq!(track_id("https://open.spotify.com/intl-de/track/69kOkLUCkxIZYexIgSG8rq?si=x").as_deref(), Some("69kOkLUCkxIZYexIgSG8rq"));
            assert_eq!(track_id("spotify:track:69kOkLUCkxIZYexIgSG8rq").as_deref(), Some("69kOkLUCkxIZYexIgSG8rq"));
            assert_eq!(track_id("https://open.spotify.com/album/4m2880jivSbbyEGAKfITCa").as_deref(), None);
            assert_eq!(track_id("https://music.youtube.com/watch?v=abc").as_deref(), None);
        }

        #[test]
        fn wav_header_and_ranges() {
            let h = wav_header(BPS * 10);
            assert_eq!(h.len() as u64, WAV_HEADER);
            assert_eq!(&h[..4], b"RIFF");
            assert_eq!(u32::from_le_bytes(h[40..44].try_into().unwrap()) as u64, BPS * 10);
            assert_eq!(range(Some("bytes=0-")), Some((0, None)));
            assert_eq!(range(Some("bytes=44-1043")), Some((44, Some(1043))));
            assert_eq!(range(Some("items=1-2")), None);
        }

        #[cfg(windows)]
        #[test]
        fn remote_actions() {
            use player::{Remote, State, changes};
            let st = |pos: u64, paused: bool, prev: u64| State { position_ms: pos, paused, prev, duration_ms: 200_000, ..Default::default() };
            assert_eq!(changes(&st(10_000, false, 0), &st(11_000, false, 0), 1000), vec![]);
            assert_eq!(changes(&st(10_000, false, 0), &st(11_000, true, 0), 1000), vec![Remote::Pause]);
            assert_eq!(changes(&st(11_000, true, 0), &st(11_000, false, 0), 30_000), vec![Remote::Play]);
            assert_eq!(changes(&st(10_000, false, 0), &st(90_000, false, 0), 1000), vec![Remote::Seek(90_000)]);
            assert_eq!(changes(&st(10_000, false, 0), &st(0, false, 1), 1000), vec![Remote::Next]);
            // The song ended on its own
            assert_eq!(changes(&st(199_000, false, 0), &st(0, false, 1), 1000), vec![]);
            // Recordings: spoiled in the middle of the song, not by what happens at its end
            assert!(player::disturbs(&st(10_000, false, 0), &[Remote::Pause], 1000));
            assert!(!player::disturbs(&st(199_000, false, 0), &[Remote::Pause], 1000));
            assert!(!player::disturbs(&st(0, false, 1), &[Remote::Pause], 1000));
            assert!(!player::disturbs(&st(10_000, false, 0), &[], 1000));
        }

        #[test]
        fn ranges_of_recordings() {
            let file: Vec<u8> = (0..100).collect();
            let r = from_file(Resp::new(206), file.clone(), Some((10, Some(19))));
            assert!(r.headers.iter().any(|(k, v)| k == "Content-Range" && v == "bytes 10-19/100"));
            assert_eq!(from_file(Resp::new(206), file.clone(), Some((100, None))).status, 416);
            assert_eq!(from_file(Resp::new(200), file, None).status, 200);
        }

        #[test]
        fn pkce_challenge_is_base64url_sha256() {
            assert_eq!(challenge("dBjftJeZ4CVP-mJ0moQ8ckWbtMB6aD6bE-W3Mg9cY_M"), "iEBygS7VvJqtSXKGnGmcZXI1Heuj17oK9h0aX_bgwYo");
        }

        #[test]
        fn only_local_setup() {
            let env = Env::new(Default::default());
            let req = |host: &str, extra: &[(&str, &str)]| Req { headers: [("host", host)].iter().chain(extra).map(|(k, v)| (k.to_string(), v.to_string())).collect(), ..Default::default() };
            for (r, ok) in [(req("127.0.0.1:8091", &[]), true), (req("localhost:8091", &[]), true), (req("x.trycloudflare.com", &[]), false), (req("127.0.0.1:8091", &[("cf-connecting-ip", "1.2.3.4")]), false)] {
                assert_eq!(local(&Ctx { env: &env, req: &r }), ok);
            }
        }
    }
}

// ==== SHARED ====
// Everything from here to the end of the file is identical in every source.
// Edit it in sources/commons/commons.rs, then run `node sources/sync-shared.mjs`.

pub mod shared {
    use serde_json::{Value, json};
    use std::collections::HashMap;
    use std::sync::Mutex;

    use crate::{catalog, manifest};

    // ---------- Errors ----------

    #[derive(Debug, Clone, PartialEq)]
    pub struct Error {
        pub status: u16,
        pub message: String,
    }

    impl Error {
        pub fn new(status: u16, message: impl Into<String>) -> Self {
            Error { status, message: message.into() }
        }
        pub fn not_found(what: &str) -> Self {
            Error::new(404, format!("{what} not found"))
        }
        pub fn bad_request(message: impl Into<String>) -> Self {
            Error::new(400, message)
        }
        pub fn upstream(message: impl Into<String>) -> Self {
            Error::new(502, message)
        }
        /// Endpoint or feature this source does not offer.
        pub fn unsupported() -> Self {
            Error::new(404, "unknown endpoint")
        }
    }

    impl std::fmt::Display for Error {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "{} {}", self.status, self.message)
        }
    }

    pub type Result<T> = std::result::Result<T, Error>;

    // ---------- Configuration ----------

    /// Environment variables every source understands.
    /// Every manifest says whether the source serves a folder; such a source reads it from `FOLDER`
    /// and cannot run as a Cloudflare Worker.
    const _: () = assert!(!(manifest::FOLDER && manifest::CLOUDFLARE), "a FOLDER source cannot run on Cloudflare");

    pub const SHARED_VARS: &[&str] = &["SOURCE_NAME", "SOURCE_SHORT", "SOURCE_CONTACT", "SOURCE_PASSWORD", "SIGNING_SECRET", "PUBLIC_URL"];

    #[derive(Debug, Clone, Default)]
    pub struct Env {
        vars: HashMap<String, String>,
    }

    impl Env {
        pub fn new(vars: HashMap<String, String>) -> Self {
            Env { vars }
        }
        /// A variable, `None` if unset or empty.
        pub fn var(&self, key: &str) -> Option<&str> {
            self.vars.get(key).map(String::as_str).filter(|v| !v.is_empty())
        }
        #[cfg(not(target_arch = "wasm32"))]
        pub fn from_process() -> Self {
            Env::new(std::env::vars().collect())
        }
    }

    // ---------- Request and response ----------

    #[derive(Debug, Clone, Default)]
    pub struct Req {
        /// Upper case, e.g. `GET`.
        pub method: String,
        pub path: String,
        /// Raw query string without `?`.
        pub query: String,
        /// Names in lower case.
        pub headers: Vec<(String, String)>,
        pub body: Vec<u8>,
        /// Scheme and host the request reached, e.g. `http://127.0.0.1:8080`.
        pub origin: String,
    }

    impl Req {
        pub fn header(&self, name: &str) -> Option<&str> {
            self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
        }
        pub fn param(&self, key: &str) -> Option<String> {
            self.query.split('&').filter_map(|p| p.split_once('=').or(Some((p, "")))).find(|(k, _)| pct_decode(k) == key).map(|(_, v)| pct_decode(&v.replace('+', " ")))
        }
        /// Decoded path segments without empty ones.
        pub fn segments(&self) -> Vec<String> {
            self.path.split('/').filter(|s| !s.is_empty()).map(pct_decode).collect()
        }
        /// Body as JSON, `{}` if empty or invalid.
        pub fn json(&self) -> Value {
            serde_json::from_slice(&self.body).unwrap_or_else(|_| json!({}))
        }
    }

    pub enum Body {
        Empty,
        Bytes(Vec<u8>),
        #[cfg(not(target_arch = "wasm32"))]
        Stream(axum::body::Body),
    }

    pub struct Resp {
        pub status: u16,
        pub headers: Vec<(String, String)>,
        pub body: Body,
    }

    const CORS: &[(&str, &str)] = &[
        ("Access-Control-Allow-Origin", "*"),
        ("Access-Control-Allow-Headers", "Authorization, Content-Type, Range"),
        ("Access-Control-Allow-Methods", "GET, HEAD, POST, OPTIONS"),
        ("Access-Control-Expose-Headers", "Content-Length, Content-Range, Accept-Ranges"),
        ("Access-Control-Max-Age", "86400"),
    ];

    impl Resp {
        /// Empty response with CORS headers.
        pub fn new(status: u16) -> Self {
            Resp { status, headers: CORS.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(), body: Body::Empty }
        }
        pub fn json(value: &Value) -> Self {
            Resp::json_status(200, value)
        }
        pub fn json_status(status: u16, value: &Value) -> Self {
            Resp::new(status)
                .header("Content-Type", "application/json; charset=utf-8")
                .header("Cache-Control", "no-store")
                .bytes(serde_json::to_vec(value).unwrap_or_default())
        }
        pub fn html(html: String) -> Self {
            Resp::new(200).header("Content-Type", "text/html; charset=utf-8").bytes(html.into_bytes())
        }
        pub fn error(e: &Error) -> Self {
            Resp::json_status(e.status, &json!({ "error": e.message }))
        }
        /// Sets a header, replacing one with the same name.
        pub fn header(mut self, name: &str, value: &str) -> Self {
            self.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
            self.headers.push((name.to_string(), value.to_string()));
            self
        }
        pub fn bytes(mut self, body: Vec<u8>) -> Self {
            self.body = Body::Bytes(body);
            self
        }
        /// Lets clients cache the response for `secs` seconds.
        pub fn max_age(self, secs: u64) -> Self {
            self.header("Cache-Control", &format!("public, max-age={secs}"))
        }
    }

    /// Everything a catalog function may need about the current request.
    pub struct Ctx<'a> {
        pub env: &'a Env,
        pub req: &'a Req,
    }

    impl Ctx<'_> {
        pub fn var(&self, key: &str) -> Option<&str> {
            self.env.var(key)
        }
        pub fn password(&self) -> Option<&str> {
            self.var("SOURCE_PASSWORD")
        }
        /// Public base URL of this source (behind a proxy or tunnel: its HTTPS address).
        pub fn base_url(&self) -> String {
            if let Some(url) = self.var("PUBLIC_URL") {
                return url.trim_end_matches('/').to_string();
            }
            let first = |name: &str| self.req.header(name).and_then(|v| v.split(',').next()).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
            // Cloudflare (also Quick Tunnels) sends the scheme but no X-Forwarded-Host: keep the Host then
            let proto = first("x-forwarded-proto").or_else(|| self.req.header("cf-visitor").filter(|v| v.contains("\"https\"")).map(|_| "https".into()));
            match (first("x-forwarded-host"), proto) {
                (Some(host), proto) => format!("{}://{host}", proto.unwrap_or_else(|| "https".into())),
                (None, Some(proto)) => {
                    let origin = self.req.origin.trim_end_matches('/');
                    origin.split_once("://").map_or_else(|| origin.to_string(), |(_, rest)| format!("{proto}://{rest}"))
                }
                (None, None) => self.req.origin.trim_end_matches('/').to_string(),
            }
        }
    }

    // ---------- Time ----------

    /// Seconds since the Unix epoch.
    pub fn now() -> u64 {
        #[cfg(target_arch = "wasm32")]
        {
            worker::Date::now().as_millis() / 1000
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
        }
    }

    // ---------- Password and signed links ----------

    /// Comparison in constant time.
    pub fn safe_eq(a: &str, b: &str) -> bool {
        a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }

    pub fn authorized(cx: &Ctx) -> bool {
        match cx.password() {
            None => true,
            Some(pw) => safe_eq(cx.req.header("authorization").unwrap_or("").strip_prefix("Bearer ").unwrap_or(""), pw),
        }
    }

    fn secret(cx: &Ctx) -> Vec<u8> {
        if let Some(s) = cx.var("SIGNING_SECRET") {
            return s.as_bytes().to_vec();
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            static RANDOM: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
            RANDOM
                .get_or_init(|| {
                    let mut b = [0u8; 32];
                    getrandom::fill(&mut b).expect("random secret");
                    b
                })
                .to_vec()
        }
        #[cfg(target_arch = "wasm32")]
        {
            format!("muzic-link:{}", cx.password().unwrap_or("")).into_bytes()
        }
    }

    pub fn sign(cx: &Ctx, subject: &str, exp: u64) -> String {
        use base64::Engine;
        use hmac::{Hmac, Mac};
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&secret(cx)).expect("HMAC accepts any key length");
        mac.update(format!("{subject}.{exp}").as_bytes());
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    }

    /// Query string (`?exp=…&sig=…`) for a link to `subject` valid for `ttl` seconds.
    /// Empty without a password: then links need no signature.
    pub fn signed_query(cx: &Ctx, subject: &str, ttl: u64) -> String {
        if cx.password().is_none() {
            return String::new();
        }
        let exp = now() + ttl;
        format!("?exp={exp}&sig={}", sign(cx, subject, exp))
    }

    /// Checks `exp` and `sig` of the current request for `subject`. Always true without a password.
    pub fn check_signature(cx: &Ctx, subject: &str) -> bool {
        if cx.password().is_none() {
            return true;
        }
        let exp = cx.req.param("exp").and_then(|e| e.parse::<u64>().ok()).unwrap_or(0);
        exp >= now() && safe_eq(&sign(cx, subject, exp), &cx.req.param("sig").unwrap_or_default())
    }

    // ---------- Cache ----------

    static CACHE: Mutex<Vec<(String, u64, Value)>> = Mutex::new(Vec::new());
    const CACHE_SIZE: usize = 1000;

    /// Result of `produce` for `key`, kept in memory for `ttl` seconds.
    pub async fn memo<F, Fut>(key: &str, ttl: u64, produce: F) -> Result<Value>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<Value>>,
    {
        let t = now();
        if let Some((_, _, v)) = CACHE.lock().unwrap().iter().find(|(k, exp, _)| k == key && *exp > t) {
            return Ok(v.clone());
        }
        let value = produce().await?;
        let mut cache = CACHE.lock().unwrap();
        cache.retain(|(k, exp, _)| k != key && *exp > t);
        if cache.len() >= CACHE_SIZE {
            cache.remove(0);
        }
        cache.push((key.to_string(), t + ttl, value.clone()));
        Ok(value)
    }

    // ---------- Upstream requests ----------

    pub const USER_AGENT: &str = "MuzicStream-Source/1.0 (+https://github.com/eierman324/MuzicStream)";

    fn host_of(url: &str) -> &str {
        url.split("://").nth(1).and_then(|r| r.split('/').next()).unwrap_or(url)
    }

    /// GET JSON from an upstream API, cached for an hour.
    pub async fn get_json(url: &str) -> Result<Value> {
        memo(url, 3600, || fetch_json("GET", url, &[], None)).await
    }

    /// POST JSON to an upstream API (not cached).
    pub async fn post_json(url: &str, headers: &[(&str, &str)], body: &Value) -> Result<Value> {
        fetch_json("POST", url, headers, Some(body)).await
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn client() -> &'static reqwest::Client {
        static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
        CLIENT.get_or_init(|| reqwest::Client::builder().user_agent(USER_AGENT).build().expect("HTTP client"))
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn fetch_json(method: &str, url: &str, headers: &[(&str, &str)], body: Option<&Value>) -> Result<Value> {
        let fail = |e: reqwest::Error| Error::upstream(format!("upstream {}: {e}", host_of(url)));
        let mut rb = if method == "POST" { client().post(url) } else { client().get(url) };
        rb = rb.header("Accept", "application/json");
        for (k, v) in headers {
            rb = rb.header(*k, *v);
        }
        if let Some(b) = body {
            rb = rb.header("Content-Type", "application/json").body(serde_json::to_vec(b).unwrap_or_default());
        }
        let res = rb.send().await.map_err(fail)?;
        if !res.status().is_success() {
            return Err(Error::upstream(format!("upstream {}: {}", res.status().as_u16(), host_of(url))));
        }
        let bytes = res.bytes().await.map_err(fail)?;
        serde_json::from_slice(&bytes).map_err(|e| Error::upstream(format!("upstream {}: {e}", host_of(url))))
    }

    #[cfg(target_arch = "wasm32")]
    async fn fetch_json(method: &str, url: &str, headers: &[(&str, &str)], body: Option<&Value>) -> Result<Value> {
        let fail = |e: worker::Error| Error::upstream(format!("upstream {}: {e}", host_of(url)));
        let h = worker::Headers::new();
        h.set("User-Agent", USER_AGENT).map_err(fail)?;
        h.set("Accept", "application/json").map_err(fail)?;
        for (k, v) in headers {
            h.set(k, v).map_err(fail)?;
        }
        let mut init = worker::RequestInit::new();
        if let Some(b) = body {
            h.set("Content-Type", "application/json").map_err(fail)?;
            init.with_method(worker::Method::Post).with_body(Some(serde_json::to_string(b).unwrap_or_default().into()));
        } else {
            init.with_method(worker::Method::Get).with_cf_properties(worker::CfProperties { cache_ttl: Some(3600), cache_everything: Some(true), ..Default::default() });
        }
        init.with_headers(h);
        let req = worker::Request::new_with_init(url, &init).map_err(fail)?;
        let mut res = worker::Fetch::Request(req).send().await.map_err(fail)?;
        if !(200..300).contains(&res.status_code()) {
            return Err(Error::upstream(format!("upstream {}: {}", res.status_code(), host_of(url))));
        }
        let _ = method;
        res.json::<Value>().await.map_err(fail)
    }

    // ---------- Text ----------

    /// Like JavaScript's `encodeURIComponent`.
    pub fn enc(s: &str) -> String {
        s.bytes()
            .map(|b| if b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
            .collect()
    }

    /// Percent-decoding; invalid sequences stay as they are.
    pub fn pct_decode(s: &str) -> String {
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            let hex = |c: u8| (c as char).to_digit(16);
            if b[i] == b'%' && i + 2 < b.len() {
                if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                    out.push((h * 16 + l) as u8);
                    i += 3;
                    continue;
                }
            }
            out.push(b[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    /// HTML snippet (e.g. Commons metadata) to plain text.
    pub fn plain(html: &str) -> String {
        let mut s = String::with_capacity(html.len());
        let mut in_tag = false;
        for c in html.chars() {
            match c {
                '<' => in_tag = true,
                '>' if in_tag => {
                    in_tag = false;
                    s.push(' ');
                }
                _ if !in_tag => s.push(c),
                _ => {}
            }
        }
        if in_tag {
            // A lone "<" is text, not a tag.
            return collapse(&html.replace("&amp;", "&"));
        }
        let s = s.replace("&amp;", "&").replace("&quot;", "\"").replace("&#039;", "'").replace("&#39;", "'").replace("&nbsp;", " ");
        collapse(&s)
    }

    /// Collapses whitespace to single spaces and trims.
    pub fn collapse(s: &str) -> String {
        s.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    /// "123.4", "2:03" or "1:02:03" in seconds.
    pub fn seconds(v: &str) -> Option<u64> {
        let v = v.trim();
        if v.is_empty() {
            return None;
        }
        let mut acc = 0.0f64;
        for part in v.split(':') {
            acc = acc * 60.0 + part.trim().parse::<f64>().ok()?;
        }
        acc.is_finite().then(|| acc.round() as u64)
    }

    /// Public domain (incl. PD mark) or CC0 only. Anything else, including a missing license, is not free.
    pub fn is_free(license: &str) -> bool {
        let s = license.trim().to_lowercase();
        s.contains("creativecommons.org/publicdomain/zero/")
            || s.contains("creativecommons.org/publicdomain/mark/")
            || ["cc0", "cc-zero", "public domain", "pd-"].iter().any(|p| s.starts_with(p))
            || s == "pd"
    }

    /// Codec name of the standard for a MIME type, `None` if the standard does not know it.
    pub fn codec_of(mime: &str) -> Option<&'static str> {
        Some(match mime.to_lowercase().as_str() {
            "audio/mpeg" | "audio/mp3" => "mp3",
            "audio/ogg" | "application/ogg" => "vorbis",
            "audio/opus" => "opus",
            "audio/flac" | "audio/x-flac" => "flac",
            "audio/mp4" | "audio/aac" => "aac",
            _ => return None,
        })
    }

    // ---------- Matching (docs/SOURCE-API.md, section 7; same rules as web/match.js) ----------

    const DROP: &[&str] = &["feat", "ft", "with", "official", "video", "audio", "lyric", "lyrics", "visualiser", "visualizer", "hd", "4k", "remaster", "remastered"];
    const KEEP: &[&str] = &["live", "remix", "mix", "edit", "acoustic", "instrumental", "version", "sped up", "slowed", "cover", "karaoke"];

    /// Whether `s` contains one of `words` as a whole word (ASCII word boundaries like JavaScript's `\b`).
    fn has_word(s: &str, words: &[&str]) -> bool {
        let is_word = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        words.iter().any(|w| {
            s.match_indices(w).any(|(i, _)| !is_word(s[..i].chars().next_back()) && !is_word(s[i + w.len()..].chars().next()))
        })
    }

    /// Normalizes titles and artist names for comparison.
    pub fn norm(text: &str) -> String {
        use unicode_normalization::UnicodeNormalization;
        let s: String = text.to_lowercase().nfkd().filter(|c| !('\u{0300}'..='\u{036f}').contains(c)).collect();
        // Bracketed additions: keep versions, drop fluff, otherwise keep the content.
        let mut out = String::with_capacity(s.len());
        let mut rest = s.as_str();
        while let Some(open) = rest.find(['(', '[']) {
            out.push_str(&rest[..open]);
            let after = &rest[open + 1..];
            match after.find([')', ']']) {
                Some(close) => {
                    let inner = &after[..close];
                    if has_word(inner, KEEP) || !has_word(inner, DROP) {
                        out.push_str(&format!(" {inner} "));
                    } else {
                        out.push(' ');
                    }
                    rest = &after[close + 1..];
                }
                None => {
                    out.push_str(&rest[open..open + 1]);
                    rest = after;
                }
            }
        }
        out.push_str(rest);
        // " feat. …" up to the end goes.
        let cut = out.char_indices().filter(|(_, c)| c.is_whitespace()).map(|(i, c)| (i, i + c.len_utf8())).find(|&(_, after)| {
            let tail = &out[after..];
            ["featuring", "feat.", "feat", "ft.", "ft"].iter().any(|w| tail.starts_with(w) && tail[w.len()..].chars().next().is_some_and(char::is_whitespace))
        });
        if let Some((i, _)) = cut {
            out.truncate(i);
        }
        let out = out.replace('&', " and ");
        let out: String = out.chars().map(|c| if c.is_alphanumeric() || c == ' ' { c } else { ' ' }).collect();
        collapse(&out)
    }

    /// Name of the first artist of a track object (`artists` as objects or strings, or `artist`).
    pub fn primary_artist(t: &Value) -> String {
        let a = &t["artists"][0];
        a["name"].as_str().or(a.as_str()).or(t["artist"].as_str()).unwrap_or("").to_string()
    }

    /// Are `a` and `b` the same song?
    pub fn same_track(a: &Value, b: &Value) -> bool {
        let s = |v: &Value, k: &str| v[k].as_str().filter(|s| !s.is_empty()).map(str::to_string);
        if let (Some(x), Some(y)) = (s(a, "isrc"), s(b, "isrc")) {
            return x.eq_ignore_ascii_case(&y);
        }
        if let (Some(x), Some(y)) = (s(a, "ytId"), s(b, "ytId")) {
            return x == y;
        }
        if norm(a["title"].as_str().unwrap_or("")) != norm(b["title"].as_str().unwrap_or("")) {
            return false;
        }
        if norm(&primary_artist(a)) != norm(&primary_artist(b)) {
            return false;
        }
        match (a["duration"].as_f64().filter(|d| *d > 0.0), b["duration"].as_f64().filter(|d| *d > 0.0)) {
            (Some(x), Some(y)) => (x - y).abs() <= 3.0,
            _ => true,
        }
    }

    // ---------- Routing ----------

    fn has(feature: &str) -> bool {
        manifest::FEATURES.contains(&feature)
    }

    fn manifest_json(cx: &Ctx) -> Value {
        let extra = catalog::manifest_extra(cx);
        let pick = |var: &str, key: &str, default: &str| -> Value {
            cx.var(var).map(Value::from).or_else(|| extra[key].as_str().map(Value::from)).unwrap_or_else(|| if default.is_empty() { Value::Null } else { default.into() })
        };
        let formats: Vec<Value> = manifest::FORMATS
            .iter()
            .map(|(codec, bitrate)| match bitrate {
                Some(b) => json!({ "codec": codec, "bitrate": b }),
                None => json!({ "codec": codec }),
            })
            .collect();
        let mut m = json!({
            "muzic": 1,
            "name": pick("SOURCE_NAME", "name", manifest::NAME),
            "short": pick("SOURCE_SHORT", "short", manifest::SHORT),
            "description": pick("", "description", manifest::DESCRIPTION),
            "auth": if cx.password().is_some() { "password" } else { "none" },
            "features": manifest::FEATURES,
            // `false`: the source only provides data (docs/SOURCE-API.md, section 4); may change at run time
            "play": extra["play"],
            "formats": formats,
            "contact": pick("SOURCE_CONTACT", "contact", ""),
            // Playlists come as CSV files; the player offers this in its "+" menu (docs/SOURCE-API.md, `importFile`)
            "importFile": {
                "label": "Import from Spotify",
                "help": "https://exportify.net",
                "hint": "Export your playlists as CSV with Exportify (sign in there with Spotify, then “Export All” or pick playlists), unpack the ZIP and choose the CSV files here. Each file becomes a playlist; songs are looked up only when they are shown.",
            },
        });
        if let Some(o) = m.as_object_mut() {
            o.retain(|_, v| !v.is_null() && v.as_array().is_none_or(|a| !a.is_empty()));
        }
        m
    }

    fn info_page(cx: &Ctx) -> String {
        let m = manifest_json(cx);
        let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
        let name = esc(m["name"].as_str().unwrap_or(""));
        format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>{name} – MuzicStream source</title><style>body{{margin:0;min-height:100vh;display:grid;place-items:center;background:#192332;color:#e7eef6;font:18px/1.5 system-ui,sans-serif}}\
main{{max-width:560px;padding:32px;background:#243650;border-radius:13.5px;margin:16px}}h1{{color:#f0484e;font-size:24px;margin:0 0 8px}}\
code{{background:#121a26;padding:3px 8px;border-radius:6px;word-break:break-all}}p{{color:#c8d2df}}</style></head>\
<body><main><h1>{name}</h1><p>This is a <b>MuzicStream source</b>, not a website to browse.</p>\
<p>Add this address in MuzicStream under “Sources”:</p><p><code>{}</code></p>{}</main></body></html>",
            esc(&cx.base_url()),
            if cx.password().is_some() { "<p>This source is password protected.</p>" } else { "" }
        )
    }

    /// Answers one request according to docs/SOURCE-API.md.
    pub async fn handle(req: Req, env: &Env) -> Resp {
        if req.method == "OPTIONS" {
            return Resp::new(204);
        }
        if !matches!(req.method.as_str(), "GET" | "HEAD" | "POST") {
            return Resp::error(&Error::new(405, "method not allowed"));
        }
        let cx = Ctx { env, req: &req };
        match route(&cx).await {
            Ok(r) => r,
            Err(e) => {
                if e.status >= 500 {
                    eprintln!("{} {}: {}", req.method, req.path, e.message);
                }
                Resp::error(&e)
            }
        }
    }

    async fn route(cx: &Ctx<'_>) -> Result<Resp> {
        let path = cx.req.path.trim_end_matches('/');
        if path.is_empty() {
            return Ok(Resp::html(info_page(cx)));
        }
        if path == "/muzic.json" {
            return Ok(Resp::json(&manifest_json(cx)).max_age(300));
        }
        if let Some(r) = catalog::extra(cx).await {
            return r;
        }
        if !authorized(cx) {
            return Err(Error::new(401, "password missing or wrong"));
        }
        let seg = cx.req.segments();
        let id = seg.get(1).map(String::as_str).unwrap_or("");
        let post = cx.req.method == "POST";
        let need_post = || if post { Ok(()) } else { Err(Error::new(405, "use POST")) };
        let first = seg.first().map(String::as_str).unwrap_or("");
        if !has(first) && !matches!(first, "track" | "stream") {
            return Err(Error::unsupported());
        }
        let value = match first {
            "search" => {
                let q: String = cx.req.param("q").unwrap_or_default().trim().chars().take(200).collect();
                if q.is_empty() { json!({ "tracks": [], "albums": [], "artists": [], "playlists": [] }) } else { catalog::search(cx, &q).await? }
            }
            "suggest" => {
                let q: String = cx.req.param("q").unwrap_or_default().trim().chars().take(100).collect();
                return Ok(Resp::json(&json!({ "suggestions": catalog::suggest(cx, &q).await? })).max_age(3600));
            }
            "home" => return Ok(Resp::json(&json!({ "sections": catalog::home(cx).await? })).max_age(300)),
            "track" => catalog::track(cx, id).await?,
            "stream" => {
                need_post()?;
                let format = cx.req.json()["format"].as_u64().unwrap_or(0) as usize;
                catalog::stream(cx, id, format).await?
            }
            "album" => catalog::album(cx, id).await?,
            "artist" => catalog::artist(cx, id).await?,
            "playlist" => catalog::playlist(cx, id).await?,
            "radio" => json!({ "tracks": catalog::radio(cx, id).await? }),
            "lookup" => {
                need_post()?;
                json!({ "results": lookup(cx).await })
            }
            "lyrics" => {
                let p = |k: &str| cx.req.param(k).unwrap_or_default().trim().chars().take(200).collect::<String>();
                let want = json!({ "title": p("title"), "artists": [{ "name": p("artist") }], "album": p("album"),
                    "duration": p("dur").parse::<f64>().ok(), "isrc": p("isrc"), "link": p("link") });
                if p("title").is_empty() {
                    return Err(Error::bad_request("title is missing"));
                }
                return Ok(Resp::json(&catalog::lyrics(cx, &want, p("n").parse().unwrap_or(0)).await?).max_age(86400));
            }
            "import" => {
                let link = cx.req.param("link").unwrap_or_default();
                if link.is_empty() {
                    return Err(Error::bad_request("link is missing"));
                }
                catalog::import(cx, link.trim()).await?
            }
            _ => return Err(Error::unsupported()),
        };
        Ok(Resp::json(&value))
    }

    async fn lookup(cx: &Ctx<'_>) -> Vec<Value> {
        use futures_util::StreamExt;
        let body = cx.req.json();
        let wanted: Vec<Value> = body["tracks"].as_array().map(|a| a.iter().take(25).cloned().collect()).unwrap_or_default();
        futures_util::stream::iter(wanted)
            .map(|mut want| async move {
                if let Some(list) = want["artists"].as_array() {
                    want["artists"] = list.iter().map(|a| if a.is_string() { json!({ "name": a }) } else { a.clone() }).collect();
                }
                catalog::lookup(cx, &want).await.ok().flatten().unwrap_or(Value::Null)
            })
            .buffered(6)
            .collect()
            .await
    }

    // ---------- Start: Cloudflare Worker ----------

    #[cfg(target_arch = "wasm32")]
    const _: () = assert!(manifest::CLOUDFLARE, "this source cannot run as a Cloudflare Worker");

    #[cfg(target_arch = "wasm32")]
    pub async fn worker_fetch(mut req: worker::Request, env: worker::Env) -> worker::Result<worker::Response> {
        let url = req.url()?;
        let headers: Vec<(String, String)> = req.headers().entries().map(|(k, v)| (k.to_lowercase(), v)).collect();
        let method = req.method().to_string().to_uppercase();
        let body = if method == "POST" { req.bytes().await.unwrap_or_default() } else { Vec::new() };
        let mut vars = HashMap::new();
        for key in SHARED_VARS.iter().chain(manifest::VARS) {
            let value = env.var(key).map(|v| v.to_string()).or_else(|_| env.secret(key).map(|v| v.to_string()));
            if let Ok(v) = value {
                vars.insert(key.to_string(), v);
            }
        }
        let r = Req { method, path: url.path().to_string(), query: url.query().unwrap_or("").to_string(), headers, body, origin: url.origin().ascii_serialization() };
        let resp = handle(r, &Env::new(vars)).await;
        let out = match resp.body {
            Body::Empty => worker::Response::empty()?,
            Body::Bytes(b) => worker::Response::from_bytes(b)?,
        };
        let h = worker::Headers::new();
        for (k, v) in &resp.headers {
            h.set(k, v)?;
        }
        Ok(out.with_status(resp.status).with_headers(h))
    }

    // ---------- Start: local server ----------

    /// Serves this source on `listener` until the task is dropped.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn serve(listener: tokio::net::TcpListener, env: Env) -> std::io::Result<()> {
        use axum::body::to_bytes;
        let env = std::sync::Arc::new(env);
        let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
            let env = env.clone();
            async move {
                let (parts, body) = req.into_parts();
                let headers: Vec<(String, String)> = parts.headers.iter().filter_map(|(k, v)| Some((k.as_str().to_lowercase(), v.to_str().ok()?.to_string()))).collect();
                let host = parts.headers.get("host").and_then(|h| h.to_str().ok()).unwrap_or("localhost").to_string();
                let r = Req {
                    method: parts.method.as_str().to_uppercase(),
                    path: parts.uri.path().to_string(),
                    query: parts.uri.query().unwrap_or("").to_string(),
                    headers,
                    body: to_bytes(body, 1 << 20).await.map(|b| b.to_vec()).unwrap_or_default(),
                    origin: format!("http://{host}"),
                };
                let resp = handle(r, &env).await;
                let mut b = axum::http::Response::builder().status(resp.status);
                for (k, v) in &resp.headers {
                    b = b.header(k, v);
                }
                let body = match resp.body {
                    Body::Empty => axum::body::Body::empty(),
                    Body::Bytes(v) => axum::body::Body::from(v),
                    Body::Stream(s) => s,
                };
                b.body(body).unwrap_or_default()
            }
        });
        axum::serve(listener, app).await
    }

    /// Standalone start: `PORT` (default `manifest::PORT`), `HOST` (default all interfaces; the desktop
    /// app sets 127.0.0.1) and all variables from the environment.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn run() {
        let port: u16 = std::env::var("PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(manifest::PORT);
        let host = std::env::var("HOST").ok().filter(|h| !h.is_empty()).unwrap_or_else(|| "0.0.0.0".into());
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("tokio runtime");
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind((host.as_str(), port)).await.expect("bind port");
            eprintln!("MuzicStream source \"{}\" listening on port {port}", manifest::NAME);
            serve(listener, Env::from_process()).await.expect("server");
        });
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn is_free_accepts_pd_and_cc0_only() {
            for ok in ["Public domain", "CC0", "CC0 1.0", "PD-old", "pd", "http://creativecommons.org/publicdomain/zero/1.0/", "https://creativecommons.org/publicdomain/mark/1.0/"] {
                assert!(is_free(ok), "{ok}");
            }
            for no in ["CC BY 3.0", "CC BY-SA 4.0", "http://creativecommons.org/licenses/by/3.0/", "", "GFDL", "Copyrighted"] {
                assert!(!is_free(no), "{no}");
            }
        }

        #[test]
        fn seconds_parses_numbers_and_clock_times() {
            assert_eq!(seconds("123.6"), Some(124));
            assert_eq!(seconds("2:03"), Some(123));
            assert_eq!(seconds("1:02:03"), Some(3723));
            assert_eq!(seconds(""), None);
            assert_eq!(seconds("abc"), None);
        }

        #[test]
        fn plain_strips_html() {
            assert_eq!(plain("<bdi><a href=\"x\">Fr&eacute; Chopin</a></bdi> &amp; Co"), "Fr&eacute; Chopin & Co");
        }

        #[test]
        fn norm_and_same_track() {
            assert_eq!(norm("Café (Remastered 2011)"), "cafe");
            assert_eq!(norm("Song (Live) [Official Video]"), "song live");
            assert_eq!(norm("Song feat. Someone"), "song");
            assert_eq!(norm("Rock & Roll!"), "rock and roll");
            let a = json!({ "title": "Hello (Remastered)", "artists": [{ "name": "Adele" }], "duration": 295 });
            let b = json!({ "title": "Hello", "artists": ["ADELE"], "duration": 297 });
            let c = json!({ "title": "Hello", "artists": ["Adele"], "duration": 320 });
            assert!(same_track(&a, &b));
            assert!(!same_track(&a, &c));
            assert!(same_track(&json!({ "isrc": "gbbkS1500214" }), &json!({ "isrc": "GBBKS1500214", "title": "x" })));
        }

        #[test]
        fn encoding_round_trip() {
            assert_eq!(enc("a b/ü"), "a%20b%2F%C3%BC");
            assert_eq!(pct_decode("a%20b%2F%C3%BC"), "a b/ü");
            assert_eq!(pct_decode("100%"), "100%");
            let r = Req { query: "q=a+b%26c&x".into(), ..Default::default() };
            assert_eq!(r.param("q").as_deref(), Some("a b&c"));
            assert_eq!(r.param("x").as_deref(), Some(""));
        }

        #[test]
        fn signed_links() {
            let env = Env::new(HashMap::from([("SOURCE_PASSWORD".into(), "pw".into()), ("SIGNING_SECRET".into(), "s".into())]));
            let req = Req::default();
            let cx = Ctx { env: &env, req: &req };
            let q = signed_query(&cx, "song", 60);
            let req2 = Req { query: q.trim_start_matches('?').into(), ..Default::default() };
            let cx2 = Ctx { env: &env, req: &req2 };
            assert!(check_signature(&cx2, "song"));
            assert!(!check_signature(&cx2, "other"));
        }
    }
}

#[cfg(target_arch = "wasm32")]
#[worker::event(fetch)]
pub async fn fetch(req: worker::Request, env: worker::Env, _ctx: worker::Context) -> worker::Result<worker::Response> {
    shared::worker_fetch(req, env).await
}

#[cfg(not(target_arch = "wasm32"))]
pub use shared::{Env, serve};

/// Entry point of the binary; unused in the library.
#[cfg(not(target_arch = "wasm32"))]
#[allow(dead_code)]
pub fn main() {
    shared::run();
}
