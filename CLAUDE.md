# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

- Run all tests: `python3 -m unittest discover -s tests`
- Run one test: `python3 -m unittest tests.test_news_streamer.Security.test_sign`
- Run the server: `./news_streamer.py serve` (web UI on port 8787; `--port N` goes before the subcommand). Other subcommands: `channels`, `tvs`, `cast <channel> --tv <name|ip>`, `stop`.
- There is no build step, linter or dependency file. The code is Python 3 standard library only, and recording needs `ffmpeg` on the PATH.
- Docker: `HOST_IP=<lan ip> TV_IPS=<ips> docker compose up -d`. The image build has not been verified on this machine (rootless Podman has no subuid range).
- The git remote is `personalcyber/news-streamer`, which uses SHA-256 object hashes, so a fresh clone or `git init` there needs `--object-format=sha256`.

## Architecture

Everything lives in `news_streamer.py` (about 2,700 lines), split into banner-commented sections in this order: HTTP helpers, scraper, schedule, network schedule sources, Open EPG, official logos, proxy, Cast v2, discovery, web server (including the single-page UI), DVR, re-encoding, media-server feeds, CLI. `tests/test_news_streamer.py` imports it as a module.

Data flow to keep in mind:

- **Channels** come from scraping livenewsmag.com. `App.chans()` loads the list once and `probe_channels` fills in, per channel: whether a stream resolves and answers (`supported`), the logo, and the schedule. `App._refresh_loop` re-probes every 6 hours (10 minutes after a failure), and `App._openepg_loop` refreshes Open EPG daily. Both run in background threads started by the first `chans()` call.
- **Schedule precedence** per channel, enforced in `schedule_window`: the network's own site (`SCHEDULE_SOURCES`, stored in `airings`), then Open EPG (`OPENEPG_CHANNELS`, stored in `epg_airings`), then the livenewsmag weekly grid (`schedule`). The guide, the XMLTV feed and the web UI all read this one merged view, so new schedule sources must fit it.
- **Streaming** goes through a local proxy. A session (`Sessions`) holds the resolved upstream playlist, and `rewrite_playlist` rewrites every segment and key URL into `/s/<sid>/p?u=...&sig=...`. The signature is an HMAC with a per-run key, and `_proxy` rejects any URL this server did not sign. Do not add proxy paths that accept a bare URL. `/live/<slug>.m3u8` is the stable entry point for media servers: it reuses a session for 30 minutes and redirects to the session playlist.
- **Casting** speaks Cast v2 by hand (`CastClient`, protobuf encoded manually) to the Default Media Receiver on the TV, and hands the TV the proxy URL. `App.my_ip` decides which address the TV is told to fetch from; `NEWS_STREAMER_HOST` overrides it, which Docker bridge mode requires.
- **TV discovery** is hand-rolled mDNS (`_mdns_tvs`) plus manual TVs (`NEWS_STREAMER_TVS` and `config/tvs.json`, merged in `discover_tvs`). `NEWS_STREAMER_NO_MDNS=1` disables the multicast scan.
- **Recording** (`DVR`) runs ffmpeg against a session URL and optionally re-encodes to HEVC through a hardware encoder it probes at start. Its state is saved as JSON in the recordings directory.
- **Media-server feeds**: `/playlist.m3u` (supports `?start=N` for channel numbers) and `/epg.xml` are built from the same channel list, with logos taken from each channel's site favicon (`OFFICIAL_SITES`).

## Web UI

The whole UI is one string, `INDEX_HTML`, with its CSS and JavaScript inline in `news_streamer.py`; there is no other front-end file or build. It is a raw string delimited by `"""`, so neither a literal `"""` nor a stray backslash escape may appear inside it. The page is tab-based (On air, Recordings, Connect) and has five themes set through CSS variables on `data-theme`. State and rendering are plain functions in the inline script (`render`, `renderDeck`, `guideTable`, `renderRecs`), and all server calls go through the `api()` helper, which sends JSON.

## Security rules that are easy to break

- Every state-changing POST must pass `_same_origin_json` (JSON content type, and an `Origin` that matches `Host`). CORS headers are allowed only on `/s/*` and `/rec/*`, because the TV's receiver needs them there. Never add them to `/api/*`.
- Every request passes `host_allowed` (DNS rebinding defence): IP literals, localhost and plain LAN names only, plus `NEWS_STREAMER_ALLOWED_HOSTS` and `NEWS_STREAMER_HOST`. A new public hostname for the server needs one of those variables.
- POSTs also refuse a `Sec-Fetch-Site` of cross-site or same-site, bodies over `MAX_BODY`, and any `tv` the server has not discovered or been given (`App.known_tv`); the CLI's `--tv <ip>` is unrestricted. HTML responses carry `PAGE_CSP`, so the inline script and style are the only code the page may run: do not add external scripts or inline event attributes. Stream sessions are capped at `MAX_SESSIONS`.
- `http_get` goes through `_OPENER`, which follows redirects only to http(s) and never from a public host to a private one. Upstream stream fetches use `public_only=True` (`_PUBLIC_OPENER`): its connection classes resolve the host once, keep only global addresses and connect to that checked address, on every redirect hop, so the proxy cannot be pointed at the LAN and DNS rebinding cannot swap the address after the check. Keep `_proxy` on `public_only=True`.

## Gotchas

- Open EPG allows 20 downloads per file per day and bans heavy users. Downloads are cached in the config directory and reused for 4 hours at start, so do not remove that guard when testing repeated restarts.
- Restarting the server means stopping the old process and waiting for port 8787 to free up before starting the new one, or the new one fails with "Address already in use".
- The Channels DVR source (`NewsStreamer` on 192.168.5.11:8089) was created through its API: `PUT /providers/m3u/sources/NewsStreamer` with fields `source`, `type: "HLS"`, `url`, `xmltv_url`.
- Configuration is by environment variable: `NEWS_STREAMER_CONFIG`, `NEWS_STREAMER_DIR`, `NEWS_STREAMER_HOST`, `NEWS_STREAMER_TVS`, `NEWS_STREAMER_NO_MDNS`, `NEWS_STREAMER_REENCODE`, `NEWS_STREAMER_REENCODE_RATIO`.
