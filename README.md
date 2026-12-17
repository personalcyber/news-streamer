# Live News Streamer

Cast live news channels from livenewsmag.com to a Google TV / Chromecast, browse a TV guide, record shows, and serve the channels to Plex or Channels DVR. Single file, Python 3 stdlib only. No install.

    ./news_streamer.py channels            # list channels (OK = castable)
    ./news_streamer.py tvs                 # find TVs on the LAN
    ./news_streamer.py cast cnn --tv Den   # name fragment or IP; Ctrl-C stops
    ./news_streamer.py stop --tv Den
    ./news_streamer.py serve               # web UI on http://<this-pc>:8787/

![News Streamer web UI: On air cards and the timeline guide](docs/screenshot.png)

## Web UI (`serve`)

- **On air**: a card per castable channel (current show, time left, what is next) with Cast and Record buttons, then a scrollable timeline guide. Select any program to cast that channel live.
- **Recordings**: scheduled, running and saved recordings. Play on a TV, download, stop, delete. Recordings are re-encoded to HEVC when a hardware encoder is found.
- **Connect**: the Plex / Channels DVR URLs with copy buttons and setup steps, a TVs box to add or remove TVs by IP, and the theme picker (Day, Sepia, Slate, Night, High contrast; Day is the default).
- A bar at the bottom shows what is playing on your TV, with Stop.

## TVs

TVs are found automatically with mDNS. To add one by hand, which you need when mDNS cannot reach the LAN (Docker bridge networking, other subnets):

- set `NEWS_STREAMER_TVS=192.168.1.20,192.168.1.21`, or
- add it in the web UI (Connect, TVs). These are saved in `config/tvs.json` and can be removed there.

`NEWS_STREAMER_NO_MDNS=1` skips the multicast scan completely. On the command line, `--tv <ip>` needs no discovery.

## Plex / Channels DVR

With `serve` running:

| What | URL |
|---|---|
| Playlist (M3U) | `http://<this-pc>:8787/playlist.m3u` |
| Guide (XMLTV) | `http://<this-pc>:8787/epg.xml` |
| Stream | `http://<this-pc>:8787/live/<slug>.m3u8` |

- `playlist.m3u?start=50` numbers channels from 50 (`tvg-chno`).
- Only channels whose stream check passed are listed. Each has `tvg-logo`; the guide carries an `<icon>` per channel.
- Channels DVR: Settings, Sources, Add Source, Custom Channels, Stream Format HLS, paste both URLs. Channels DVR can also be configured with `PUT /providers/m3u/sources/<name>` on port 8089.
- Plex cannot read M3U/XMLTV directly. Put an IPTV bridge (Threadfin, xTeVe) in front and add the bridge as the tuner.
- The server answers `GET` and `HEAD`.

## Schedules

Per channel, first match wins:

1. The network's own site (CNN, MS NOW, C-SPAN, CW).
2. Open EPG (open-epg.com): fetched at start and once a day, mapped in `OPENEPG_CHANNELS`. Files are cached in `~/.config/news-streamer/openepg/`. A cache under 4h old is reused at start, because the site allows 20 downloads per file per day. Data covers about 2 days.
3. The weekly grid on the livenewsmag.com channel page.

## Channel logos

Each logo is the favicon of the channel's own website (`OFFICIAL_SITES`): the largest icon the page declares, else `/favicon.ico`. Channels with no reachable favicon show initials in the web UI and have no logo in the feeds.

## Docker

    HOST_IP=192.168.1.10 TV_IPS=192.168.1.20 docker compose up -d

1. `HOST_IP` (required) is this machine's LAN address. The TV and your media server use it to reach the stream, and the server hands it to the TV as the stream URL.
2. `TV_IPS` is a comma separated list of TV addresses. You can leave it out and add TVs later in the web UI.
3. Open `http://<HOST_IP>:8787/`.

Details:

- The compose file uses a normal bridge network, which cannot carry mDNS, so TVs are added by IP. Give your TVs DHCP reservations so their addresses stay put.
- For automatic discovery on Linux, use `network_mode: host` instead: delete `ports:`, `NEWS_STREAMER_HOST` and `NEWS_STREAMER_NO_MDNS`, and add `network_mode: host` (see the comment in `docker-compose.yml`). Host networking does not work on Docker Desktop.
- Recordings go to `./recordings`; config, the TV list and the Open EPG cache go to `./config`. Keep both as volumes.
- The `/dev/dri` device line enables Intel Quick Sync HEVC re-encoding. Remove it if the host has no Intel GPU; recordings are then saved as received.
- With Podman, rootless builds need subuid/subgid ranges for your user (`/etc/subuid`).

## How it works

Scrapes the channel page for its HLS (`.m3u8`) URL, serves it through a local proxy (adds Referer, rewrites playlists, CORS), and tells the TV (Default Media Receiver, Cast v2) to play the proxy URL. `/live/<slug>.m3u8` resolves a stream on first request and reuses the session for 30 minutes.

## Notes

- Requests are accepted only when the `Host` header is an IP, `localhost` or a plain LAN name (single label, `.local`, `.lan`, `.home.arpa`). To reach it by a public-looking DNS name, set `NEWS_STREAMER_ALLOWED_HOSTS=name1,name2`. The stream proxy refuses upstream addresses on private networks.
- Keep the server on a trusted LAN. Stream URLs are signed per run, and state-changing requests must come from the page's own origin, but there is no login.
- PC and TV must be on the same network. Fedora firewall may block the TV: `sudo firewall-cmd --add-port=8787/tcp`.
- Iframe-only channels (e.g. BBC via FilmOn) have no extractable stream and are marked `--`.
- Stream tokens expire (~2h); recast to refresh. Some upstream CDNs go dead (C-SPAN currently does not resolve in DNS).
- Environment: `NEWS_STREAMER_TVS` (comma separated TV IPs), `NEWS_STREAMER_HOST` (address advertised to TVs), `NEWS_STREAMER_NO_MDNS=1` (skip discovery), `NEWS_STREAMER_CONFIG` (config and cache dir), `NEWS_STREAMER_DIR` (recordings), `NEWS_STREAMER_REENCODE` (`auto`, `off` or an encoder name), `NEWS_STREAMER_REENCODE_RATIO`.
- Tests: `python3 -m unittest discover -s tests`
