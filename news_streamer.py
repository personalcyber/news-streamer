#!/usr/bin/env python3
"""news-streamer: cast livenewsmag.com live feeds to a Google TV / Chromecast.

Pure Python stdlib. No install: run ./news_streamer.py

  ./news_streamer.py channels            list channels (probes which are castable)
  ./news_streamer.py tvs                 discover Google TVs / Chromecasts on LAN
  ./news_streamer.py cast cnn --tv Den   cast channel to TV (name or IP), Ctrl-C stops
  ./news_streamer.py stop --tv Den       stop whatever is casting
  ./news_streamer.py serve               web UI at http://<this-pc>:8787/
"""
import argparse
import hashlib
import http.client
import hmac
import ipaddress
import secrets
import concurrent.futures
import datetime
import html
import http.server
import os
import json
import re
import socket
import ssl
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import uuid
import urllib.parse
import urllib.request
import zoneinfo

SITE = "https://www.livenewsmag.com/"
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/124.0 Safari/537.36")
DMR_APP = "CC1AD845"  # Default Media Receiver
NS_CONN = "urn:x-cast:com.google.cast.tp.connection"
NS_HB = "urn:x-cast:com.google.cast.tp.heartbeat"
NS_RECV = "urn:x-cast:com.google.cast.receiver"
NS_MEDIA = "urn:x-cast:com.google.cast.media"

SKIP_SLUGS = {
    "about-us", "contact-us", "disclaimer", "privacy", "terms", "terms-of-use",
    "feed", "comments", "frontend-submission", "category", "page", "tag",
    "author", "wp-json", "wp-content", "wp-admin", "sitemap", "subscribe",
    "livenewspro", "cookie-policy", "dmca", "xmlrpc.php", "terms-of-service",
    # MSNBC rebranded to MS NOW; these duplicate "ms-now-live-stream"
    "msnbc-live-tv", "msnbc-news-live-stream",
}


# --------------------------------------------------------------- http helpers
def http_get(url, referer=None, timeout=20, max_bytes=None, public_only=False):
    headers = {"User-Agent": UA, "Accept": "*/*"}
    if referer:
        headers["Referer"] = referer
        p = urllib.parse.urlparse(referer)
        headers["Origin"] = f"{p.scheme}://{p.netloc}"
    if urllib.parse.urlparse(url).scheme not in ("http", "https"):
        raise ValueError("only http(s) URLs are fetched")
    req = urllib.request.Request(url, headers=headers)
    with (_PUBLIC_OPENER if public_only else _OPENER).open(req, timeout=timeout) as r:
        return r.read(max_bytes), r.headers.get("Content-Type", "")


def is_public_host(host):
    """True if every address the host resolves to is a global (non-private) address."""
    try:
        infos = socket.getaddrinfo(host, None)
        return bool(infos) and all(ipaddress.ip_address(i[4][0].split("%")[0]).is_global
                                   for i in infos)
    except (OSError, ValueError):
        return False


def _connect_public(host, port, timeout):
    """Resolve once, keep only global addresses, and connect to one of those.
    Connecting to the checked address (not the name) closes the DNS-rebinding gap."""
    last = ValueError("refusing to fetch a private or local address")
    for fam, typ, proto, _, addr in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        try:
            if not ipaddress.ip_address(addr[0].split("%")[0]).is_global:
                continue
            sock = socket.socket(fam, typ, proto)
        except (ValueError, OSError):
            continue
        try:
            sock.settimeout(timeout)
            sock.connect(addr)
            return sock
        except OSError as e:
            sock.close()
            last = e
    raise last


class _PinnedHTTP(http.client.HTTPConnection):
    def connect(self):
        self.sock = _connect_public(self.host, self.port, self.timeout)


class _PinnedHTTPS(http.client.HTTPSConnection):
    def connect(self):
        sock = _connect_public(self.host, self.port, self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def ensure_public_url(url):
    """Refuse non-http(s) URLs and hosts on loopback, private or link-local networks."""
    u = urllib.parse.urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("only http(s) URLs are fetched")
    if not is_public_host(u.hostname):
        raise ValueError("refusing to fetch a private or local address")


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to http(s), and never from a public host to a private one."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = urllib.parse.urlparse(newurl)
        if new.scheme not in ("http", "https"):
            raise urllib.error.HTTPError(req.full_url, code, "redirect to a non-http scheme", headers, fp)
        old_host = urllib.parse.urlparse(req.full_url).hostname or ""
        if is_public_host(old_host) and not is_public_host(new.hostname or ""):
            raise urllib.error.HTTPError(req.full_url, code, "redirect to a private address", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_PinnedHTTP, req)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_PinnedHTTPS, req, context=self._context)


_OPENER = urllib.request.build_opener(_SafeRedirect)
# for upstream stream hosts: global addresses only, checked at connect time, every hop
_PUBLIC_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), _PinnedHTTPHandler, _PinnedHTTPSHandler, _SafeRedirect)


def host_allowed(header, extra=()):
    """Host header check against DNS rebinding: IP literals, localhost, plain LAN names
    (single label, .local, .lan, .home.arpa) and NEWS_STREAMER_ALLOWED_HOSTS. Other
    names (anything an outsider can point at your LAN through DNS) are refused."""
    if not header:
        return True  # HTTP/1.0 client without Host: not a browser
    h = header.strip().lower()
    h = h[1:h.index("]")] if h.startswith("[") and "]" in h else h.rsplit(":", 1)[0] if h.count(":") == 1 else h
    h = h.rstrip(".")
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    allowed = {x.strip().lower() for x in os.environ.get("NEWS_STREAMER_ALLOWED_HOSTS", "").split(",") if x.strip()}
    allowed |= {x.lower() for x in extra if x}
    return (h in allowed or h == "localhost" or "." not in h
            or h.endswith((".local", ".lan", ".home.arpa")))


# ------------------------------------------------------------------- scraper
def parse_channel_links(page_html):
    """Return [(slug, url)] of channel pages found in homepage HTML."""
    seen, out = set(), []
    for m in re.finditer(r'href="(https?://(?:www\.)?livenewsmag\.com/([^"/?#]+)/?)"',
                         page_html):
        url, slug = m.group(1), m.group(2)
        if slug in SKIP_SLUGS or slug.startswith(("wp-", "page")) or slug in seen:
            continue
        seen.add(slug)
        out.append((slug, url.replace("://livenewsmag.com", "://www.livenewsmag.com")))
    return out


def find_m3u8(page_html):
    """First .m3u8 URL in page HTML/JS, handling \\/ escapes and entities."""
    text = html.unescape(page_html.replace("\\/", "/"))
    m = re.search(r'https?://[^\s"\'<>\\]+?\.m3u8[^\s"\'<>\\]*', text)
    return m.group(0) if m else None


def find_iframes(page_html):
    return [html.unescape(u) for u in
            re.findall(r'<iframe[^>]*?\ssrc=["\']([^"\']+)["\']', page_html, re.I)]


def resolve_stream(page_url, depth=1, text=None):
    """Fetch channel page (and one iframe level); return (m3u8_url, referer)."""
    if text is None:
        body, _ = http_get(page_url, referer=SITE)
        text = body.decode("utf-8", "replace")
    m3u8 = find_m3u8(text)
    if m3u8:
        return m3u8, page_url
    if depth > 0:
        for src in find_iframes(text):
            src = urllib.parse.urljoin(page_url, src)
            if "filmon.com" in src:
                continue
            try:
                found = resolve_stream(src, depth - 1)
            except Exception:
                continue
            if found:
                return found[0], src
    return None


NAME_OVERRIDES = {"livecnnnewslatest": "CNN", "c-span-live-stream": "C-SPAN",
                  "ms-now-live-stream": "MS NOW"}
ACRONYMS = {"tv", "uk", "cnn", "msnbc", "bbc", "cw", "lbci", "cnc3", "kgw",
            "wymt", "whio", "tvj", "c5n", "nbc", "abc", "tv3"}


def pretty_name(slug):
    slug = re.sub(r"-(live-?stream(ing)?|live-tv|live)$", "", slug)
    return " ".join(w.upper() if w in ACRONYMS else w.title()
                    for w in slug.split("-"))


def list_channels():
    body, _ = http_get(SITE)
    chans = []
    for slug, url in parse_channel_links(body.decode("utf-8", "replace")):
        name = NAME_OVERRIDES.get(slug) or pretty_name(slug)
        chans.append({"slug": slug, "name": name, "url": url})
    return chans


# ----------------------------------------------------------------- schedule
DAY_NAMES = ["mon", "tues", "wednes", "thurs", "fri", "satur", "sun"]
TZ_LABELS = {"America/New_York": "Eastern Time", "Europe/London": "UK time"}


def _text(fragment):
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", fragment))).strip()


def parse_times(text, ctx_days, prev):
    """'Saturday at 12:00AM Sunday at 4:00AM' -> [(days|None, minutes)]."""
    out = []
    pat = (r"(?:(mon|tues|wednes|thurs|fri|satur|sun)day\s+at\s+)?"
           r"(\d{1,2})(?::(\d\d))?\s*(am|pm)?")
    for m in re.finditer(pat, text, re.I):
        day, h, mi, ap = m.groups()
        h, mi = int(h), int(mi or 0)
        if h > 24 or mi > 59 or (not ap and not mi and not day and ":" not in m.group(0)):
            continue
        if ap:
            h = h % 12 + (12 if ap.lower() == "pm" else 0)
        elif h < 12 and day is None and prev is not None and h * 60 + mi < prev:
            h += 12  # untagged times in a lineup only move forward
        days = [DAY_NAMES.index(day.lower())] if day else ctx_days
        out.append((days, (h % 24) * 60 + mi))
        if day is None:
            prev = (h % 24) * 60 + mi
    return out, prev


def parse_schedule(page_html):
    """Timetable slots from a channel page: [{title,category,host,days,start}]."""
    slots = []
    # MSNBC style: <div class="msnbc-program-row"> blocks
    for blk in re.findall(r'class="msnbc-program-row">(.*?)class="msnbc-program-status"',
                          page_html, re.S):
        t = re.search(r'msnbc-program-time">(.*?)</div>', blk, re.S)
        n = re.search(r'msnbc-program-title">(.*?)</div>', blk, re.S)
        h = re.search(r'msnbc-program-host">(.*?)</div>', blk, re.S)
        if t and n:
            times, _ = parse_times(_text(t.group(1)), None, None)
            for days, start in times[:1]:
                slots.append({"title": _text(n.group(1)), "category": "",
                              "host": _text(h.group(1)) if h else "",
                              "days": days, "start": start})
    # tables with Program + Timing columns
    for m in re.finditer(r"<table.*?</table>", page_html, re.S):
        rows = [[_text(c) for c in re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", r, re.S)]
                for r in re.findall(r"<tr.*?</tr>", m.group(0), re.S)]
        if not rows:
            continue
        head = [c.lower() for c in rows[0]]
        ix = lambda pat: next((i for i, c in enumerate(head) if re.search(pat, c)), None)
        pi, ti, ci = ix("program"), ix(r"tim(e|ing)"), ix("categor")
        if pi is None or ti is None:
            continue
        before = _text(page_html[max(0, m.start() - 600):m.start()]).lower()[-200:]
        ctx = ([5, 6] if re.search(r"weekend|saturday|sunday", before)
               else [0, 1, 2, 3, 4] if "weekday" in before else None)
        prev = None
        tab = []
        for r in rows[1:]:
            if len(r) <= max(pi, ti):
                continue
            times, prev = parse_times(r[ti], ctx, prev)
            for days, start in times:
                tab.append({"title": r[pi], "category": r[ci] if ci is not None and ci < len(r) else "",
                            "host": "", "days": days, "start": start})
        if ctx is None:
            # no day labels: a time that goes backwards starts another day's
            # lineup, which cannot be placed. Keep only the first day.
            for i in range(1, len(tab)):
                if tab[i]["start"] < tab[i - 1]["start"]:
                    tab = tab[:i]
                    break
        slots.extend(tab)
    return slots


def channel_tz(slug, page_html):
    """(tz name, stated_on_page)."""
    if "Eastern Time" in page_html:
        return "America/New_York", True
    if slug.startswith("bbc") or slug.startswith("revelation"):
        return "Europe/London", False
    return "America/New_York", False


def fmt_minutes(m):
    h, mi = divmod(m, 60)
    return f"{(h % 12) or 12}:{mi:02d} {'AM' if h < 12 else 'PM'}"


def _day_slots(slots, day):
    return sorted((s for s in slots if s["days"] is None or day in s["days"]),
                  key=lambda s: s["start"])


def schedule_window(c, w0, w1):
    """Programs overlapping epoch window [w0, w1]: [{start,end,title,category,host}].
    A program ends when the next one starts; the last one ends at midnight."""
    # network's own schedule > Open EPG > livenewsmag.com weekly grid
    for key in ("airings", "epg_airings"):
        if c.get(key):
            return [dict(a) for a in c[key] if a["end"] > w0 and a["start"] < w1]
    slots = c.get("schedule") or []
    if not slots:
        return []
    tz = zoneinfo.ZoneInfo(c["tz"])
    day = datetime.datetime.fromtimestamp(w0, tz).date() - datetime.timedelta(days=1)
    last = datetime.datetime.fromtimestamp(w1, tz).date()
    out = []
    while day <= last:
        midnight = datetime.datetime.combine(day, datetime.time(), tz)
        todays = _day_slots(slots, day.weekday())
        for i, sl in enumerate(todays):
            end_min = min(todays[i + 1]["start"] if i + 1 < len(todays) else 1440,
                          sl["start"] + 180)  # length unknown: cap at 3 hours
            a = (midnight + datetime.timedelta(minutes=sl["start"])).timestamp()
            b = (midnight + datetime.timedelta(minutes=end_min)).timestamp()
            if b > a and b > w0 and a < w1:
                out.append({"start": a, "end": b, "title": sl["title"],
                            "category": sl["category"], "host": sl["host"], "desc": ""})
        day += datetime.timedelta(days=1)
    return out


def guide_view(chans, now=None, before_h=3, hours=16):
    """On-screen-guide data: a shared time window plus each channel's programs."""
    now = now or time.time()
    w0 = int((now - before_h * 3600) // 3600 * 3600)
    w1 = w0 + hours * 3600
    out = []
    for c in chans:
        label = TZ_LABELS.get(c.get("tz"), c.get("tz") or "")
        out.append({"slug": c["slug"], "name": c["name"],
                    "supported": c.get("supported"), "logo": c.get("logo", ""),
                    "has_schedule": (has_schedule(c) if "schedule" in c else None),
                    "source": ("open-epg.com" if c.get("epg_airings") and not c.get("airings")
                               else c.get("source", "")),
                    "tz": label + ("" if c.get("tz_stated") else " (assumed)"),
                    "items": schedule_window(c, w0, w1) if has_schedule(c) else []})
    return {"now": now, "start": w0, "end": w1, "channels": out}


# ------------------------------------------------- network schedule sources
MSNOW_URL = "https://www.ms.now/schedule"
SCHEDULE_SOURCES = {}  # channel slug -> (url, parser); filled below
_SRC_CACHE = {}


def fetch_source(url):
    """Page text, cached 15 min so channels sharing a source fetch it once."""
    hit = _SRC_CACHE.get(url)
    if hit and time.time() - hit[0] < 900:
        return hit[1]
    body, _ = http_get(url, timeout=40)
    text = body.decode("utf-8", "replace")
    if not text.strip():
        raise RuntimeError("empty response (rate limited?)")
    _SRC_CACHE[url] = (time.time(), text)
    return text


def parse_cnn_schedule(page):
    """cnn.com/tv/schedule/cnn: absolute airings (US feed only)."""
    airings = {}
    entry = re.compile(r'<div class="tv-schedule__entry[^"]*tv-schedule__entry-region-(\w+)"\s+id="([^"]+)"')
    marks = list(entry.finditer(page))
    for i, m in enumerate(marks):
        if m.group(1) != "N":
            continue
        blk = page[m.end():marks[i + 1].start() if i + 1 < len(marks) else m.end() + 6000]
        t = re.search(r'tv-schedule__entry-title">\s*(?:<a[^>]*>)?(.*?)(?:</a>|</div>)', blk, re.S)
        d = re.search(r'tv-schedule__entry-duration">\s*(\d+)', blk)
        desc = re.search(r'tv-schedule__entry-description">(.*?)</div>', blk, re.S)
        if not (t and d):
            continue
        start = datetime.datetime.fromisoformat(m.group(2).replace("Z", "+00:00")).timestamp()
        airings[start] = {"start": start, "end": start + int(d.group(1)) * 60,
                          "title": _text(t.group(1)), "category": "", "host": "",
                          "desc": _text(desc.group(1)) if desc else ""}
    return {"airings": sorted(airings.values(), key=lambda a: a["start"]),
            "tz": "America/New_York"}


_DAYS = {"monday": 0, "tuesday": 1, "wednesday": 2, "thursday": 3, "friday": 4,
         "saturday": 5, "sunday": 6}


def parse_day_spec(spec):
    spec = spec.lower()
    if "weekday" in spec or "weeknight" in spec:
        return [0, 1, 2, 3, 4]
    if "weekend" in spec:
        return [5, 6]
    names = [_DAYS[n] for n in re.findall(r"(monday|tuesday|wednesday|thursday|friday|saturday|sunday)", spec)]
    if len(names) == 2 and re.search(r"[\u2013\u2014-]|through|thru", spec):
        return list(range(names[0], names[1] + 1))
    return names or None


def parse_msnow_schedule(page):
    """ms.now/schedule: 'Weekdays at 6AM ET' show patterns -> recurring slots."""
    text = re.sub(r"<(script|style)[^>]*>.*?</\1>", "", page, flags=re.S)
    lines = [html.unescape(re.sub(r"\s+", " ", ln)).strip()
             for ln in re.sub(r"<[^>]+>", "\n", text).split("\n")]
    lines = [ln for ln in lines if ln]
    pat = re.compile(r"^(.+?)\s+at\s+((?:\d{1,2}(?::\d\d)?\s?[AP]M(?:\s*(?:&|and|,)\s*)?)+)\s*ET$", re.I)
    slots, seen = [], set()
    for i in range(1, len(lines)):
        m = pat.match(lines[i])
        if not m:
            continue
        days = parse_day_spec(m.group(1))
        if not days:
            continue
        title, _, host = lines[i - 1].partition(" with ")
        for h, mi, ap in re.findall(r"(\d{1,2})(?::(\d\d))?\s?([AP]M)", m.group(2), re.I):
            start = (int(h) % 12 + (12 if ap.upper() == "PM" else 0)) * 60 + int(mi or 0)
            key = (title, start, tuple(days))
            if key not in seen:
                seen.add(key)
                slots.append({"title": title, "category": "", "host": host,
                              "days": days, "start": start})
    return {"schedule": slots, "tz": "America/New_York"}


def parse_cspan_schedule(page):
    """c-span.org/schedule: dated program lists (Eastern) -> absolute airings."""
    tz = zoneinfo.ZoneInfo("America/New_York")
    airings = []
    for day in re.finditer(r'<section class="schedule-day" id="(\d{4}-\d\d-\d\d)">(.*?)(?=<section class="schedule-day"|$)',
                           page, re.S):
        date = datetime.date.fromisoformat(day.group(1))
        for li in re.findall(r"<li>\s*<span class=\"time\">.*?</li>\s*(?=<li>|</ul>)", day.group(2), re.S):
            t = re.search(r"<time>\s*(\d{1,2})(?::(\d\d))?\s*([ap])m", li, re.I)
            n = re.search(r'<h4 class="title">(.*?)</h4>', li, re.S)
            d = re.search(r'class="duration">\s*(?:(\d+)\s*hours?)?[ ,]*(?:(\d+)\s*min)?', li)
            if not (t and n):
                continue
            mins = int(d.group(1) or 0) * 60 + int(d.group(2) or 0) if d else 0
            h = int(t.group(1)) % 12 + (12 if t.group(3).lower() == "p" else 0)
            start = datetime.datetime.combine(date, datetime.time(h, int(t.group(2) or 0)), tz).timestamp()
            airings.append({"start": start, "end": start + (mins or 30) * 60,
                            "title": _text(n.group(1)), "category": "", "host": "",
                            "desc": ""})
    airings.sort(key=lambda a: a["start"])
    return {"airings": airings, "tz": "America/New_York"}


def parse_cw_schedule(page):
    """cwtv.com/schedule: dated broadcast lineup, times Eastern."""
    tz = zoneinfo.ZoneInfo("America/New_York")
    text = re.sub(r"<(script|style)[^>]*>.*?</\1>", "", page, flags=re.S)
    lines = [html.unescape(re.sub(r"\s+", " ", ln)).strip()
             for ln in re.sub(r"<[^>]+>", "\n", text).split("\n")]
    lines = [ln for ln in lines if ln]
    head = re.compile(r"^(?:today|(?:mon|tues|wednes|thurs|fri|satur|sun)day)\s+([A-Z][a-z]{2})\s+(\d{1,2})$", re.I)
    span = re.compile(r"^(\d{1,2}):(\d\d)([AP]M)-(\d{1,2}):(\d\d)([AP]M)$")
    now = datetime.datetime.now(tz)
    day, airings = None, []
    for i, ln in enumerate(lines):
        h = head.match(ln)
        if h:
            try:
                d = datetime.datetime.strptime(f"{h.group(1)} {h.group(2)} {now.year}", "%b %d %Y").date()
            except ValueError:
                continue
            if (d - now.date()).days < -180:
                d = d.replace(year=d.year + 1)
            day = d
            continue
        m = span.match(ln)
        if not (m and day and i + 1 < len(lines)):
            continue
        def at(hh, mm, ap):
            return datetime.datetime.combine(day, datetime.time(
                int(hh) % 12 + (12 if ap == "PM" else 0), int(mm)), tz)
        a, b = at(*m.group(1, 2, 3)), at(*m.group(4, 5, 6))
        if b <= a:
            b += datetime.timedelta(days=1)
        airings.append({"start": a.timestamp(), "end": b.timestamp(), "title": lines[i + 1],
                        "category": "", "host": "", "desc": ""})
    return {"airings": airings, "tz": "America/New_York"}


SCHEDULE_SOURCES.update({
    "cw-tv-live-stream": ("https://www.cwtv.com/schedule/", parse_cw_schedule),
    "livecnnnewslatest": ("https://www.cnn.com/tv/schedule/cnn", parse_cnn_schedule),
    "ms-now-live-stream": (MSNOW_URL, parse_msnow_schedule),
    "c-span-live-stream": ("https://www.c-span.org/schedule/?channel=c-span", parse_cspan_schedule),
})


# ------------------------------------------------------------- Open EPG
OPENEPG_URL = "https://www.open-epg.com/files/%s.xml.gz"
OPENEPG_MIN_AGE = 4 * 3600   # at start, reuse a cache newer than this (site: 20 downloads/day)
OPENEPG_EVERY = 24 * 3600
# channel slug -> (country file, XMLTV channel id)
OPENEPG_CHANNELS = {
    "ms-now-live-stream": ("unitedstates", "MSNOWHDTV.us"),
    "fox-news-live-stream": ("unitedstates", "FoxNews.us"),
    "livecnnnewslatest": ("unitedstates", "CNN.us"),
    "c-span-live-stream": ("unitedstates", "CSPAN.us"),
    "cw-tv-live-stream": ("unitedstates", "CW.us"),
    "kgw-news-live-stream": ("unitedstates", "NBCKGWKGW8PortlandOR.us"),
    "wymt-tv-news-live-stream": ("unitedstates", "CBSWYMTHazardKY.us"),
    "whio-tv-news-live-stream": ("unitedstates", "CBSWHIODaytonOH.us"),
    "cartoon-network-tv-live-streaming": ("unitedstates", "CartoonNetwork.us"),
    "bbc-four-tv-live-stream": ("unitedkingdom", "BBCFour.uk"),
    "bbc-one-wales-live-stream": ("unitedkingdom", "BBCOneWales.uk"),
    "bbc-parliament-live-stream": ("unitedkingdom", "BBCParliament.uk"),
    "bbc-two-news-live-stream": ("unitedkingdom", "BBCTwo.uk"),
    "bbc-one-news-live": ("unitedkingdom", "BBCOne.uk"),
    "revelation-tv-uk": ("unitedkingdom", "Revelation.uk"),
    "tv-tokyo-live-stream": ("japan", "10736Jp.jp"),
}


def _xmltv_ts(v):
    return datetime.datetime.strptime(v, "%Y%m%d%H%M%S %z").timestamp()


def openepg_download(country, force=False):
    """Fetch <country>.xml.gz into the cache dir; return its path (or None)."""
    d = os.path.join(CONFIG_DIR, "openepg")
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, country + ".xml.gz")
    if (not force and os.path.exists(path)
            and time.time() - os.path.getmtime(path) < OPENEPG_MIN_AGE):
        return path
    try:
        req = urllib.request.Request(OPENEPG_URL % country, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=120) as r, open(path + ".tmp", "wb") as f:
            shutil.copyfileobj(r, f)
        os.replace(path + ".tmp", path)
    except Exception as e:
        print(f"open-epg: {country}: {e}", file=sys.stderr)
    return path if os.path.exists(path) else None


def parse_openepg(path, ids):
    """{channel id: [airings]} for the wanted ids; streams, the US file is ~300 MB."""
    import gzip
    import xml.etree.ElementTree as ET
    out = {i: [] for i in ids}
    with gzip.open(path) as f:
        for _, e in ET.iterparse(f):
            if e.tag == "programme" and e.get("channel") in out:
                try:
                    out[e.get("channel")].append({
                        "start": _xmltv_ts(e.get("start")), "end": _xmltv_ts(e.get("stop")),
                        "title": (e.findtext("title") or "").strip(),
                        "category": (e.findtext("category") or "").strip(),
                        "host": "", "desc": (e.findtext("desc") or "").strip()})
                except (ValueError, TypeError):
                    pass
            if e.tag in ("programme", "channel"):
                e.clear()
    return out


def update_openepg(chans, force=False):
    """Fill c["epg_airings"] from Open EPG for every mapped channel."""
    by_country = {}
    for c in chans:
        m = OPENEPG_CHANNELS.get(c["slug"])
        if m:
            by_country.setdefault(m[0], []).append((c, m[1]))
    for country, items in by_country.items():
        path = openepg_download(country, force)
        if not path:
            continue
        try:
            got = parse_openepg(path, {i for _, i in items})
        except Exception as e:
            print(f"open-epg: {country}: parse: {e}", file=sys.stderr)
            continue
        for c, i in items:
            c["epg_airings"] = sorted(got.get(i) or [], key=lambda a: a["start"])
        print(f"open-epg: {country}: {sum(len(got[i]) for _, i in items)} programmes",
              file=sys.stderr)


def apply_official_schedule(c):
    """Replace a channel's schedule with the network's own, when it parses."""
    src = SCHEDULE_SOURCES.get(c["slug"])
    if not src:
        return
    url, parser = src
    try:
        got = parser(fetch_source(url))
    except Exception as e:
        print(f"schedule: {c['slug']}: {e}", file=sys.stderr)
        return
    if not (got.get("airings") or got.get("schedule")):
        print(f"schedule: {c['slug']}: nothing parsed from {url}", file=sys.stderr)
        return
    c["official_ok"] = True
    c["airings"] = got.get("airings") or []
    c["schedule"] = got.get("schedule") or []
    c["tz"], c["tz_stated"] = got["tz"], True
    c["source"] = urllib.parse.urlparse(url).netloc.removeprefix("www.")


def has_schedule(c):
    return bool(c.get("airings") or c.get("epg_airings") or c.get("schedule"))


def stream_reachable(m3u8, referer):
    """True if the playlist host resolves and serves an HLS playlist.
    401/403 count as reachable: tokens are refreshed when casting."""
    try:
        data, _ = http_get(m3u8, referer=referer, timeout=8)
        return data[:7] == b"#EXTM3U"
    except urllib.error.HTTPError as e:
        return e.code in (401, 403)
    except Exception:
        return False


# ------------------------------------------------------- official logos
OFFICIAL_SITES = {
    "ms-now-live-stream": "https://www.ms.now/",
    "fox-news-live-stream": "https://www.foxnews.com/",
    "livecnnnewslatest": "https://www.cnn.com/",
    "revelation-tv-uk": "https://www.revelationtv.com/",
    "bbc-four-tv-live-stream": "https://www.bbc.co.uk/",
    "bbc-one-wales-live-stream": "https://www.bbc.co.uk/",
    "bbc-parliament-live-stream": "https://www.bbc.co.uk/",
    "bbc-two-news-live-stream": "https://www.bbc.co.uk/",
    "bbc-one-news-live": "https://www.bbc.co.uk/",
    "cnc3-news-live-stream": "https://www.cnc3.co.tt/",
    "kgw-news-live-stream": "https://www.kgw.com/",
    "wymt-tv-news-live-stream": "https://www.wymt.com/",
    "cw-tv-live-stream": "https://www.cwtv.com/",
    "whio-tv-news-live-stream": "https://www.whio.com/",
    "tv-tokyo-live-stream": "https://www.tv-tokyo.co.jp/",
    "c5n-live-stream": "https://www.c5n.com/",
    "channel-3-thailand-live-stream": "https://www.ch3thailand.com/",
    "tvj-live-tv-streaming": "https://televisionjamaica.com/",
    "c-span-live-stream": "https://www.c-span.org/",
    "tv3-malaysia-live-stream": "https://www.tv3.com.my/",
    "lbci-lebanon-news-live-stream": "https://www.lbcgroup.tv/",
    "cartoon-network-tv-live-streaming": "https://www.cartoonnetwork.com/",
    "star-world-india-live-stream": "https://www.hotstar.com/",
}
_ICON_CACHE = {}


def find_site_icon(site):
    """The site's own favicon: the largest icon it declares, else /favicon.ico. '' if none."""
    if site in _ICON_CACHE:
        return _ICON_CACHE[site]
    best, best_px = "", -1
    try:
        body, _ = http_get(site, timeout=10)
        page = body.decode("utf-8", "replace")
        for tag in re.findall(r"<link\b[^>]*>", page, re.I):
            rel = re.search(r'rel=["\']?([^"\'>]*)', tag, re.I)
            href = re.search(r'href=["\']([^"\']+)', tag, re.I)
            if not (rel and href) or "icon" not in rel.group(1).lower():
                continue
            url = urllib.parse.urljoin(site, html.unescape(href.group(1)))
            if re.search(r"\.svg(\?|$)", url, re.I):
                continue
            sz = re.search(r'sizes=["\']?(\d+)x\d+', tag, re.I)
            px = int(sz.group(1)) if sz else 1
            if re.search(r"\.ico(\?|$)", url, re.I):
                px = min(px, 1)  # .ico only when nothing else is declared
            if "apple" in rel.group(1).lower():
                px += 1  # prefer touch icons on a tie
            if px > best_px:
                best, best_px = url, px
    except Exception:
        pass
    if not best:
        try:
            url = urllib.parse.urljoin(site, "/favicon.ico")
            data, ctype = http_get(url, timeout=10)
            if data and ctype.startswith("image/"):
                best = url
        except Exception:
            pass
    _ICON_CACHE[site] = best
    return best


def probe_channels(chans):
    def one(c):
        try:
            body, _ = http_get(c["url"], referer=SITE)
            text = body.decode("utf-8", "replace")
        except Exception:
            c["supported"], c["schedule"] = False, []
            return c
        site = OFFICIAL_SITES.get(c["slug"])
        c["logo"] = find_site_icon(site) if site else ""
        try:
            c["tz"], c["tz_stated"] = channel_tz(c["slug"], text)
            c["schedule"] = parse_schedule(text)
            c["source"] = "livenewsmag.com"
        except Exception:
            c["schedule"] = []
        apply_official_schedule(c)
        try:
            found = resolve_stream(c["url"], text=text)
            c["supported"] = found is not None and stream_reachable(*found)
        except Exception:
            c["supported"] = False
        return c
    with concurrent.futures.ThreadPoolExecutor(8) as ex:
        return list(ex.map(one, chans))


class ChannelNotFound(ValueError):
    pass


def match_channel(chans, query):
    q = re.sub(r"[^a-z0-9]", "", query.lower())
    exact = [c for c in chans if q in (re.sub(r"[^a-z0-9]", "", c["slug"].lower()),
                                       re.sub(r"[^a-z0-9]", "", c["name"].lower()))]
    if exact:
        return exact[0]
    part = [c for c in chans if q in re.sub(r"[^a-z0-9]", "", c["slug"].lower())
            or q in re.sub(r"[^a-z0-9]", "", c["name"].lower())]
    if len(part) >= 1:
        return part[0]
    raise ChannelNotFound(f"no channel matches '{query}' (try: channels)")


# -------------------------------------------------------------------- proxy
MAX_SESSIONS = 64  # a session is a few hundred bytes, but each one invites upstream fetches


class Sessions:
    """Stream sessions served by the proxy: sid -> page url + current upstream."""
    def __init__(self):
        self.lock = threading.Lock()
        self.data = {}
        self.n = 0

    def create(self, page_url):
        found = resolve_stream(page_url)
        if not found:
            raise RuntimeError("no direct HLS stream on that page (iframe-only channel)")
        with self.lock:
            if len(self.data) >= MAX_SESSIONS:  # drop the oldest; dicts keep insertion order
                for old in list(self.data)[:len(self.data) - MAX_SESSIONS + 1]:
                    del self.data[old]
            sid = secrets.token_urlsafe(9)
            self.data[sid] = {"page": page_url, "root": found[0], "ref": found[1]}
        return sid

    def get(self, sid):
        with self.lock:
            return self.data.get(sid)

    def refresh(self, sid):
        s = self.get(sid)
        found = resolve_stream(s["page"])
        if found:
            with self.lock:
                s["root"], s["ref"] = found
        return s


_SIGN_KEY = secrets.token_bytes(32)  # per run: only URLs this server wrote can be proxied


def sign_url(sid, url):
    return hmac.new(_SIGN_KEY, f"{sid}\n{url}".encode(), hashlib.sha256).hexdigest()[:32]


def rewrite_playlist(text, base_url, sid):
    def prox(u):
        full = urllib.parse.urljoin(base_url, u)
        return (f"/s/{sid}/p?u=" + urllib.parse.quote(full, safe="")
                + "&sig=" + sign_url(sid, full))
    out = []
    for line in text.splitlines():
        if not line.strip():
            out.append(line)
        elif line.startswith("#"):
            line = re.sub(r'URI="([^"]+)"', lambda m: f'URI="{prox(m.group(1))}"', line)
            out.append(line)
        else:
            out.append(prox(line.strip()))
    return "\n".join(out) + "\n"


# ------------------------------------------------------------------ cast v2
def _varint(n):
    b = bytearray()
    while True:
        c = n & 0x7F
        n >>= 7
        if n:
            b.append(c | 0x80)
        else:
            b.append(c)
            return bytes(b)


def _field_str(num, s):
    s = s.encode()
    return _varint(num << 3 | 2) + _varint(len(s)) + s


def encode_cast_message(src, dst, ns, payload):
    return (_varint(1 << 3 | 0) + _varint(0)          # protocol_version CASTV2_1_0
            + _field_str(2, src) + _field_str(3, dst) + _field_str(4, ns)
            + _varint(5 << 3 | 0) + _varint(0)        # payload_type STRING
            + _field_str(6, payload))


def decode_cast_message(buf):
    out, i = {}, 0

    def rv(i):
        n = shift = 0
        while True:
            b = buf[i]
            i += 1
            n |= (b & 0x7F) << shift
            shift += 7
            if not b & 0x80:
                return n, i
    while i < len(buf):
        key, i = rv(i)
        num, wt = key >> 3, key & 7
        if wt == 0:
            v, i = rv(i)
        elif wt == 2:
            ln, i = rv(i)
            v = buf[i:i + ln]
            i += ln
        else:
            raise ValueError("unsupported wire type")
        out[num] = v
    return {"src": out.get(2, b"").decode(), "dst": out.get(3, b"").decode(),
            "ns": out.get(4, b"").decode(),
            "payload": out.get(6, b"").decode("utf-8", "replace")}


class CastClient:
    def __init__(self, host, port=8009):
        # Cast devices use self-signed per-device certs; verification is not
        # possible. Only used for LAN connections to port 8009.
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        raw = socket.create_connection((host, port), timeout=10)
        self.sock = ctx.wrap_socket(raw)
        self.sock.settimeout(None)
        self.host = host
        self.local_ip = self.sock.getsockname()[0]
        self.req = 0
        self.cv = threading.Condition()
        self.msgs = []
        self.alive = True
        self.wlock = threading.Lock()
        threading.Thread(target=self._reader, daemon=True).start()
        threading.Thread(target=self._heartbeat, daemon=True).start()
        self.send(NS_CONN, "receiver-0", {"type": "CONNECT"})

    def send(self, ns, dst, obj):
        data = encode_cast_message("sender-0", dst, ns, json.dumps(obj))
        with self.wlock:
            self.sock.sendall(struct.pack(">I", len(data)) + data)

    def _recvn(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("closed")
            buf += chunk
        return buf

    def _reader(self):
        try:
            while True:
                (ln,) = struct.unpack(">I", self._recvn(4))
                m = decode_cast_message(self._recvn(ln))
                try:
                    m["json"] = json.loads(m["payload"])
                except ValueError:
                    m["json"] = {}
                if m["ns"] == NS_HB and m["json"].get("type") == "PING":
                    self.send(NS_HB, m["src"], {"type": "PONG"})
                with self.cv:
                    self.msgs.append(m)
                    self.cv.notify_all()
        except Exception:
            pass
        self.alive = False
        with self.cv:
            self.cv.notify_all()

    def _heartbeat(self):
        while self.alive:
            time.sleep(5)
            try:
                self.send(NS_HB, "receiver-0", {"type": "PING"})
            except Exception:
                self.alive = False

    def wait_for(self, pred, timeout=15):
        end = time.time() + timeout
        with self.cv:
            while True:
                for m in self.msgs:
                    if pred(m):
                        self.msgs.remove(m)
                        return m
                left = end - time.time()
                if left <= 0 or not self.alive:
                    raise TimeoutError("no response from TV")
                self.cv.wait(left)

    def request(self, ns, dst, obj, timeout=15):
        self.req += 1
        obj = dict(obj, requestId=self.req)
        rid = self.req
        self.send(ns, dst, obj)
        return self.wait_for(lambda m: m["json"].get("requestId") == rid, timeout)

    def status(self):
        return self.request(NS_RECV, "receiver-0", {"type": "GET_STATUS"})["json"]

    def launch_dmr(self):
        end = time.time() + 20
        self.send(NS_RECV, "receiver-0", {"type": "LAUNCH", "appId": DMR_APP,
                                          "requestId": 900})
        while time.time() < end:
            m = self.wait_for(lambda m: m["json"].get("type") == "RECEIVER_STATUS", 20)
            for app in m["json"].get("status", {}).get("applications", []):
                if app.get("appId") == DMR_APP and app.get("transportId"):
                    return app["transportId"], app["sessionId"]
        raise TimeoutError("receiver app did not start")

    def load(self, url, content_type="application/x-mpegURL", title="Live",
             stream_type="LIVE"):
        transport, session = self.launch_dmr()
        self.send(NS_CONN, transport, {"type": "CONNECT"})
        self.transport, self.session = transport, session
        reply = self.request(NS_MEDIA, transport, {
            "type": "LOAD", "autoplay": True, "currentTime": 0,
            "media": {"contentId": url, "contentType": content_type,
                      "streamType": stream_type,
                      "metadata": {"metadataType": 0, "title": title}}}, 30)
        if reply["json"].get("type") in ("LOAD_FAILED", "INVALID_REQUEST"):
            raise RuntimeError("TV rejected stream: " + reply["payload"])
        return reply["json"]

    def stop_app(self):
        st = self.status().get("status", {})
        for app in st.get("applications", []):
            self.request(NS_RECV, "receiver-0",
                         {"type": "STOP", "sessionId": app["sessionId"]})
        return bool(st.get("applications"))

    def close(self):
        self.alive = False
        try:
            self.sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------- discovery
def _dns_name(buf, i):
    labels, jumped, end, hops = [], False, i, 0
    while True:
        if i >= len(buf):
            raise ValueError("dns name runs past the packet")
        ln = buf[i]
        if ln == 0:
            i += 1
            break
        if ln & 0xC0 == 0xC0:
            ptr = ((ln & 0x3F) << 8) | buf[i + 1]
            if not jumped:
                end = i + 2
            jumped = True
            hops += 1
            if hops > 16 or ptr >= i:  # pointers must go backwards: no loops
                raise ValueError("bad dns compression pointer")
            i = ptr
            continue
        labels.append(buf[i + 1:i + 1 + ln].decode("utf-8", "replace"))
        i += 1 + ln
    return ".".join(labels), (end if jumped else i)


def parse_mdns(buf):
    """Return list of (name, type, rdata) records from an mDNS packet."""
    recs = []
    qd, an, ns, ar = struct.unpack(">4H", buf[4:12])
    i = 12
    for _ in range(qd):
        _, i = _dns_name(buf, i)
        i += 4
    for _ in range(an + ns + ar):
        name, i = _dns_name(buf, i)
        typ, _cls, _ttl, ln = struct.unpack(">HHIH", buf[i:i + 10])
        i += 10
        rd = buf[i:i + ln]
        if typ == 12:
            val = _dns_name(buf, i)[0]
        elif typ == 33:
            port = struct.unpack(">H", rd[4:6])[0]
            val = (_dns_name(buf, i + 6)[0], port)
        elif typ == 16:
            val, j = {}, 0
            while j < len(rd):
                n = rd[j]
                kv = rd[j + 1:j + 1 + n].decode("utf-8", "replace")
                j += 1 + n
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    val[k] = v
        elif typ == 1:
            val = socket.inet_ntoa(rd)
        else:
            val = None
        recs.append((name, typ, val))
        i += ln
    return recs


def _mdns_tvs(wait=3.0):
    q = b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    for lab in ("_googlecast", "_tcp", "local"):
        q += bytes([len(lab)]) + lab.encode()
    q += b"\x00\x00\x0c\x00\x01"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    s.settimeout(0.5)
    # Bind 5353 and join the group like avahi: Fedora's firewall drops
    # unicast replies to random ports but allows mDNS on 5353.
    try:
        s.bind(("", 5353))
    except OSError:
        s.bind(("", 0))
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.connect(("224.0.0.251", 5353))
        lan = probe.getsockname()[0]
        probe.close()
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                     struct.pack("4s4s", socket.inet_aton("224.0.0.251"),
                                 socket.inet_aton(lan)))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                     socket.inet_aton(lan))
    except OSError:
        pass
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    end = time.time() + wait
    sent = 0
    srv, txt, addr = {}, {}, {}
    while time.time() < end:
        if sent < 3 and time.time() > end - wait + sent * 1.0:
            s.sendto(q, ("224.0.0.251", 5353))
            sent += 1
        try:
            data, src = s.recvfrom(9000)
        except socket.timeout:
            continue
        try:
            recs = parse_mdns(data)
        except Exception:
            continue
        for name, typ, val in recs:
            if typ == 33:
                srv[name] = val
            elif typ == 16:
                txt[name] = val
            elif typ == 1:
                addr[name] = val
    s.close()
    tvs = []
    for inst, (host, port) in srv.items():
        if "_googlecast" not in inst:
            continue
        t = txt.get(inst, {})
        ip = addr.get(host)
        if ip:
            try:
                video = bool(int(t.get("ca", "1")) & 1)  # bit 0: video out
            except ValueError:
                video = True
            tvs.append({"name": t.get("fn", inst.split("._")[0]), "ip": ip,
                        "port": port, "model": t.get("md", ""), "video": video})
    return sorted(tvs, key=lambda t: t["name"])


CONFIG_DIR = os.environ.get("NEWS_STREAMER_CONFIG") or os.path.join(
    os.path.expanduser("~"), ".config", "news-streamer")
IPV4 = re.compile(r"\d{1,3}(\.\d{1,3}){3}")


def _saved_tv_ips():
    try:
        with open(os.path.join(CONFIG_DIR, "tvs.json")) as f:
            return [i for i in json.load(f) if isinstance(i, str) and IPV4.fullmatch(i)]
    except (OSError, ValueError):
        return []


def manual_tv_ips():
    """TVs given by hand: NEWS_STREAMER_TVS=ip,ip and those added in the web UI."""
    env = [x.strip() for x in os.environ.get("NEWS_STREAMER_TVS", "").split(",")]
    return list(dict.fromkeys(i for i in env + _saved_tv_ips() if IPV4.fullmatch(i)))


def add_manual_tv(ip):
    ip = (ip or "").strip()
    if not IPV4.fullmatch(ip) or any(int(x) > 255 for x in ip.split(".")):
        raise ValueError("enter an IPv4 address like 192.168.1.20")
    if not ipaddress.ip_address(ip).is_private or ipaddress.ip_address(ip).is_loopback:
        raise ValueError("a TV must be on your local network (a private address)")
    ips = _saved_tv_ips()
    if ip not in ips:
        os.makedirs(CONFIG_DIR, exist_ok=True)
        with open(os.path.join(CONFIG_DIR, "tvs.json"), "w") as f:
            json.dump(ips + [ip], f)


def remove_manual_tv(ip):
    ips = _saved_tv_ips()
    if ip in ips:
        with open(os.path.join(CONFIG_DIR, "tvs.json"), "w") as f:
            json.dump([i for i in ips if i != ip], f)


def tv_info(ip):
    """Name and model of a Cast device at ip, asked directly (no mDNS needed)."""
    name, model = ip, ""
    try:
        body, _ = http_get(f"http://{ip}:8008/setup/eureka_info?options=detail",
                           timeout=3, max_bytes=65536)
        j = json.loads(body)
        n = j.get("name")
        name = n[:80] if isinstance(n, str) and n.strip() else ip
        d = j.get("detail")
        m = d.get("model_name") if isinstance(d, dict) else ""
        model = m[:80] if isinstance(m, str) else ""
    except Exception:
        pass
    return {"name": name, "ip": ip, "port": 8009, "model": model, "video": True, "manual": True}


def discover_tvs(wait=3.0):
    """mDNS discovery (skip with NEWS_STREAMER_NO_MDNS=1) plus the manual list."""
    found = [] if os.environ.get("NEWS_STREAMER_NO_MDNS") else _mdns_tvs(wait)
    have = {t["ip"] for t in found}
    extra = [i for i in manual_tv_ips() if i not in have]
    if extra:
        with concurrent.futures.ThreadPoolExecutor(8) as ex:
            found += list(ex.map(tv_info, extra))
    saved = set(_saved_tv_ips())
    for t in found:
        t["removable"] = t["ip"] in saved
    return sorted(found, key=lambda t: t["name"].lower())


def load_last_tv():
    """IP of the TV last used for streaming, or None."""
    try:
        with open(os.path.join(CONFIG_DIR, "last_tv.json")) as f:
            return json.load(f).get("ip")
    except (OSError, ValueError, AttributeError):
        return None


def save_last_tv(ip):
    try:
        os.makedirs(CONFIG_DIR, exist_ok=True)
        with open(os.path.join(CONFIG_DIR, "last_tv.json"), "w") as f:
            json.dump({"ip": ip}, f)
    except OSError as e:
        print("could not save last TV:", e, file=sys.stderr)


def pin_last_tv(tvs):
    """Mark the last-used TV and move it to the front."""
    last = load_last_tv()
    for t in tvs:
        t["last"] = t["ip"] == last
    return sorted(tvs, key=lambda t: not t["last"])


def pick_tv(spec):
    if spec and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", spec):
        return {"name": spec, "ip": spec, "port": 8009}
    tvs = pin_last_tv(discover_tvs())
    if not tvs:
        raise SystemExit("no TVs found; pass --tv <ip> or check same network")
    if spec:
        hit = [t for t in tvs if spec.lower() in t["name"].lower()]
        if not hit:
            raise SystemExit("no TV named '%s'; found: %s" %
                             (spec, ", ".join(t["name"] for t in tvs)))
        return hit[0]
    return tvs[0]


# --------------------------------------------------------------- web server
INDEX_HTML = r"""<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>News Streamer</title>
<style>
:root{
  --bg:#eceef5; --surface:#ffffff; --raised:#f1f3f9; --line:#d9dde9; --line-hi:#aab1c8;
  --text:#0f1220; --muted:#545c76; --accent:#3446d6; --accent-bg:#e1e5fb; --on-accent:#fff;
  --danger:#c4261e; --ok:#16743f; --hover:#e5e8f3; --press:#d9ddec;
  --danger-bg:#fdebe9; --danger-line:#e8a9a5; --danger-hi:#d27b76;
  --sat:70%; --lum:42%; --tintA:11%; --tintB:20%; --card-l:95%;
  --r:16px; --cw:13rem; --pph:13rem; --rowh:4.5rem;
  --sans:ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Noto Sans",sans-serif;
  color-scheme:light;
}
:root[data-theme=dark]{
  --bg:#080a10; --surface:#10131b; --raised:#181c27; --line:#232838; --line-hi:#384058;
  --text:#f0f2f9; --muted:#9aa3bc; --accent:#8196ff; --accent-bg:#1c2347; --on-accent:#0a1030;
  --danger:#ff6f64; --ok:#62d88d; --hover:#1f2433; --press:#272d40;
  --danger-bg:#2d1a1a; --danger-line:#5e302c; --danger-hi:#8a443e;
  --sat:62%; --lum:55%; --tintA:18%; --tintB:34%; --card-l:0%; color-scheme:dark}
:root[data-theme=slate]{
  --bg:#1c2230; --surface:#262e40; --raised:#303a50; --line:#44506b; --line-hi:#64738f;
  --text:#eef1f8; --muted:#b9c3d6; --accent:#9fb0ff; --accent-bg:#34406e; --on-accent:#0d1230;
  --danger:#ff9d94; --ok:#8ae0ae; --hover:#3a4660; --press:#344054;
  --danger-bg:#442c30; --danger-line:#7a4a4f; --danger-hi:#a05b60;
  --sat:60%; --lum:62%; --tintA:20%; --tintB:36%; --card-l:0%; color-scheme:dark}
:root[data-theme=sepia]{
  --bg:#e8dcc0; --surface:#f6ecd2; --raised:#eadcb9; --line:#d0bf95; --line-hi:#a08b5c;
  --text:#2a2010; --muted:#645538; --accent:#8c3a0c; --accent-bg:#efcfa4; --on-accent:#fff;
  --danger:#a52a1e; --ok:#35691f; --hover:#e0d0a8; --press:#d6c498;
  --danger-bg:#f0d0c0; --danger-line:#cf9a85; --danger-hi:#bf7f6e;
  --sat:55%; --lum:40%; --tintA:14%; --tintB:24%; --card-l:95%; color-scheme:light}
:root[data-theme=contrast]{
  --bg:#000; --surface:#000; --raised:#141414; --line:#8a8a8a; --line-hi:#fff;
  --text:#fff; --muted:#e0e0e0; --accent:#ffd60a; --accent-bg:#2b2400; --on-accent:#000;
  --danger:#ff7b72; --ok:#5cf08f; --hover:#2a2a2a; --press:#383838;
  --danger-bg:#3a0f0c; --danger-line:#ff7b72; --danger-hi:#fff;
  --sat:0%; --lum:60%; --tintA:10%; --tintB:20%; --card-l:0%; color-scheme:dark}
*{box-sizing:border-box}
html{background:var(--bg)}
body{margin:0;background:var(--bg);color:var(--text);min-height:100dvh;
  font:15px/1.5 var(--sans);font-variant-numeric:tabular-nums;-webkit-font-smoothing:antialiased;
  padding-bottom:6rem}
::selection{background:var(--accent);color:var(--on-accent)}
button,select,input{font:inherit;color:inherit}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
h1,h2,h3,h4,p{margin:0}
code{font:.82em ui-monospace,SFMono-Regular,Menlo,monospace;background:var(--raised);
  padding:.1rem .35rem;border-radius:6px;overflow-wrap:anywhere}
.wrap{max-width:96rem;margin:0 auto;padding:0 clamp(1rem,3vw,2.25rem)}
[hidden]{display:none!important}

/* app bar */
.app{position:sticky;top:0;z-index:30;background:color-mix(in oklab,var(--bg) 88%,transparent);
  backdrop-filter:blur(14px);border-bottom:1px solid var(--line)}
.bar{display:flex;flex-wrap:wrap;align-items:center;gap:.6rem 1.5rem;padding-top:.7rem;padding-bottom:.7rem}
.brand{display:flex;align-items:center;gap:.65rem}
.brand svg{width:2.1rem;height:2.1rem;flex:none}
.brand h1{font-size:1.125rem;font-weight:800;letter-spacing:-.025em;line-height:1}
.tabs{display:flex;gap:.25rem;padding:.25rem;border-radius:999px;background:var(--raised);border:1px solid var(--line)}
.tab{display:inline-flex;align-items:center;gap:.45rem;min-height:38px;padding:0 1.1rem;border:0;border-radius:999px;
  background:none;cursor:pointer;font-weight:650;color:var(--muted);transition:background-color .15s,color .15s}
.tab:hover{color:var(--text)}
.tab[aria-selected=true]{background:var(--text);color:var(--bg)}
.pill{min-width:1.4rem;padding:0 .4rem;border-radius:999px;background:var(--danger);color:#fff;font-size:.75rem;
  font-weight:800;line-height:1.4rem;text-align:center}
.grow{flex:1 1 0}
.dev{display:flex;align-items:center;gap:.5rem;flex:0 1 26rem;min-width:0}
select{min-width:0;min-height:42px;padding:0 .75rem;border-radius:12px;background:var(--surface);border:1px solid var(--line-hi)}
.dev select{flex:1}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:.5rem;
  min-height:42px;min-width:42px;padding:0 1.1rem;border-radius:12px;cursor:pointer;font-weight:650;
  background:var(--surface);border:1px solid var(--line-hi);
  transition:background-color .15s,border-color .15s,transform .15s}
.btn:hover{background:var(--hover)}
.btn:active{background:var(--press);transform:translateY(1px)}
.btn:disabled{opacity:.5;cursor:default}
.btn svg{width:18px;height:18px;flex:none;fill:none;stroke:currentColor;stroke-width:1.75;stroke-linecap:round;stroke-linejoin:round}
.btn.icon{padding:0}
.btn.primary{background:var(--accent);border-color:var(--accent);color:var(--on-accent)}
.btn.primary:hover{filter:brightness(1.1)}
.btn.stop{color:var(--danger);border-color:var(--danger-line);background:var(--danger-bg)}
.btn.stop:hover{border-color:var(--danger-hi)}
.btn.spin svg{animation:spin .8s linear infinite}
a.btn{text-decoration:none;color:inherit}
.clk2{text-align:right;line-height:1.1}
.clk2 b{display:block;font-size:1.5rem;font-weight:800;letter-spacing:-.03em}
.clk2 span{color:var(--muted);font-size:.75rem}

/* toast + dock */
.status{position:fixed;left:50%;bottom:5.75rem;transform:translateX(-50%);z-index:50;
  display:flex;flex-wrap:wrap;gap:.25rem .6rem;align-items:baseline;max-width:min(40rem,calc(100vw - 2rem));
  padding:.8rem 1.1rem;border-radius:14px;background:var(--text);color:var(--bg);
  box-shadow:0 14px 34px -10px rgba(0,0,0,.5);font-size:.9375rem;transition:opacity .25s,transform .25s}
.status:empty{opacity:0;pointer-events:none;transform:translate(-50%,.75rem)}
.status strong{font-weight:800}
.status.err{background:var(--danger);color:#fff}
.status>span:not(.dot){flex:1 1 0;min-width:0}
.status .dot{flex:none;width:.5rem;height:.5rem;border-radius:50%;background:currentColor;transform:translateY(-.08rem)}
.status.busy .dot{animation:pulse 1s ease-in-out infinite}
.status code{background:rgba(255,255,255,.2);color:inherit}
.hint{flex-basis:100%;font-size:.8125rem;opacity:.85}
.dock{position:fixed;left:50%;bottom:1rem;transform:translateX(-50%);z-index:40;width:min(46rem,calc(100vw - 1.5rem));
  display:flex;align-items:center;gap:.9rem;padding:.65rem .75rem .65rem .8rem;border-radius:20px;
  background:var(--surface);border:1px solid var(--accent);
  box-shadow:0 18px 44px -12px rgba(0,0,0,.55),0 0 0 4px color-mix(in oklab,var(--accent) 18%,transparent)}
.dock .ico,.dock .ph{width:2.75rem;height:2.75rem;flex:none;border-radius:10px;background:#fff;object-fit:contain;padding:3px}
.dock .txt{min-width:0;flex:1;line-height:1.25}
.dock .txt small{display:block;font-size:.6875rem;font-weight:800;letter-spacing:.1em;text-transform:uppercase;color:var(--accent)}
.dock .txt b{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.dock .txt span{display:block;color:var(--muted);font-size:.8125rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.dock.enter{animation:rise .35s cubic-bezier(.16,1,.3,1)}

main.wrap{padding-top:1.75rem}
.sh{display:flex;flex-wrap:wrap;align-items:end;justify-content:space-between;gap:.5rem 1.5rem;margin-bottom:1rem}
.sh h2{font-size:1.75rem;font-weight:800;letter-spacing:-.035em;line-height:1.1}
.sh .sub{color:var(--muted);font-size:.875rem}
.note{color:var(--muted);font-size:.8125rem;max-width:70ch}
.panel+.panel{margin-top:0}
section.blk+section.blk{margin-top:2.5rem}

/* on air: channel color blocks */
.deck{display:grid;grid-template-columns:repeat(auto-fill,minmax(21rem,1fr));gap:1rem}
.card{--h:210;position:relative;display:flex;flex-direction:column;gap:.5rem;padding:1.15rem 1.2rem 1.2rem;
  border-radius:20px;overflow:hidden;
  background:color-mix(in oklab,hsl(var(--h) var(--sat) var(--lum)) var(--tintB),var(--surface));
  border:1px solid color-mix(in oklab,hsl(var(--h) var(--sat) var(--lum)) 45%,var(--line))}
.card.on{border-color:var(--accent);box-shadow:0 0 0 3px color-mix(in oklab,var(--accent) 30%,transparent)}
.c-head{display:flex;align-items:center;gap:.8rem}
.c-head .ico,.c-head .ph{width:3.5rem;height:3.5rem;flex:none;border-radius:14px;object-fit:contain;background:#fff;padding:5px}
.ph{display:grid;place-items:center;font-weight:800;font-size:1rem;letter-spacing:-.03em;
  color:hsl(var(--h) 70% 22%);background:hsl(var(--h) 60% 85%)}
.c-name{font-weight:800;font-size:1.0625rem;letter-spacing:-.02em;line-height:1.15;flex:1;min-width:0;overflow-wrap:anywhere}
.badge{display:inline-flex;align-items:center;gap:.4rem;padding:.2rem .6rem;border-radius:999px;
  font-size:.6875rem;font-weight:800;letter-spacing:.1em;text-transform:uppercase;background:var(--danger);color:#fff}
.badge::before{content:"";width:.45rem;height:.45rem;border-radius:50%;background:#fff;animation:pulse 1.6s ease-in-out infinite}
.card.on .badge{background:var(--accent);color:var(--on-accent)}
.card.on .badge::before{background:var(--on-accent)}
.show{font-size:1.5rem;font-weight:800;line-height:1.12;letter-spacing:-.03em;text-wrap:balance;margin-top:.5rem}
.when2{color:var(--muted);font-size:.875rem}
.meter{height:6px;border-radius:3px;background:color-mix(in oklab,var(--text) 14%,transparent);overflow:hidden;margin:.25rem 0}
.meter i{display:block;height:100%;border-radius:3px;background:hsl(var(--h) var(--sat) calc(var(--lum) + 8%))}
.next{color:var(--muted);font-size:.8125rem;margin-top:auto;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.next b{color:var(--text);font-weight:700}
.acts{display:flex;gap:.5rem;margin-top:.5rem}
.acts .btn{flex:1;min-height:46px}
.acts .btn.rec{flex:0 0 auto}
.acts .btn.rec svg{fill:var(--danger);stroke:none}
.acts .btn.rec[aria-pressed=true]{background:var(--danger);border-color:var(--danger);color:#fff}
.acts .btn.rec[aria-pressed=true] svg{fill:#fff}

/* guide */
.tools{display:flex;flex-wrap:wrap;gap:.5rem .75rem;align-items:center}
input[type=search]{width:15rem;max-width:100%;min-height:42px;padding:0 .9rem;border-radius:12px;background:var(--surface);border:1px solid var(--line-hi)}
input::placeholder{color:var(--muted);opacity:1}
.count{color:var(--muted);font-size:.875rem}
.guide{overflow:auto;max-height:min(36rem,72dvh);position:relative;border:1px solid var(--line);border-radius:var(--r);
  background:var(--surface);overscroll-behavior:contain;scrollbar-color:var(--line-hi) var(--surface)}
.g-in{position:relative;width:max-content;min-width:100%}
.g-head,.g-row{display:flex}
.g-head{position:sticky;top:0;z-index:4;background:var(--raised);border-bottom:1px solid var(--line)}
.g-corner,.g-ch{position:sticky;left:0;z-index:3;flex:none;width:var(--cw)}
.g-corner{z-index:5;background:var(--raised);padding:0 1rem;display:flex;align-items:center;
  color:var(--muted);font-size:.6875rem;font-weight:800;letter-spacing:.1em;text-transform:uppercase}
.g-axis{position:relative;flex:none;height:3rem}
.g-tick{position:absolute;top:0;bottom:0;padding:1.4rem 0 0 .6rem;border-left:1px solid var(--line);color:var(--muted);font-size:.8125rem;font-weight:600;white-space:nowrap}
.g-row{--h:210;min-height:var(--rowh);border-top:1px solid var(--line);
  --tint:color-mix(in oklab,hsl(var(--h) var(--sat) var(--lum)) var(--tintA),var(--surface))}
.g-head+.g-row{border-top:0}
.g-ch{display:grid;grid-template-columns:2.5rem minmax(0,1fr);align-items:center;gap:.1rem .7rem;text-align:left;padding:.5rem .85rem;
  background:color-mix(in oklab,hsl(var(--h) var(--sat) var(--lum)) calc(var(--tintB) - 2%),var(--surface));
  border:0;border-right:1px solid var(--line);cursor:pointer;transition:filter .15s}
.g-ch:hover:not(:disabled){filter:brightness(1.08)}
.g-ch:disabled{cursor:progress;opacity:.6}
.g-ch .ico,.g-ch .ph{grid-row:1/3;width:2.5rem;height:2.5rem;border-radius:11px;object-fit:contain;background:#fff;padding:3px}
.g-ch .ph{padding:0;font-size:.8125rem}
.g-ch .n{font-weight:750;line-height:1.15;align-self:end;overflow-wrap:anywhere;font-size:.9rem;letter-spacing:-.01em}
.g-ch .s{font-size:.75rem;color:var(--muted);line-height:1.2;align-self:start;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.g-ch.on .s{color:var(--accent);font-weight:700}
.g-ch.on{box-shadow:inset 0 0 0 2px var(--accent)}
.g-ch.static{cursor:default}
.g-line{position:relative;flex:none;background-image:linear-gradient(to right,var(--line) 1px,transparent 1px);background-size:var(--pph) 100%}
.g-prog{position:absolute;top:.4rem;bottom:.4rem;min-width:0;border-radius:12px;overflow:hidden;background:var(--tint);
  border:1px solid color-mix(in oklab,hsl(var(--h) var(--sat) var(--lum)) 34%,var(--line));transition:border-color .15s}
.g-prog:hover{border-color:hsl(var(--h) var(--sat) var(--lum))}
.g-hit{display:flex;flex-direction:column;justify-content:center;width:100%;height:100%;min-width:0;overflow:clip;text-align:left;
  padding:.25rem 2.75rem .25rem .8rem;background:none;border:0;border-radius:inherit;cursor:pointer;position:relative}
.g-hit:disabled{cursor:progress;opacity:.6}
.g-hit .t,.g-hit .m{position:sticky;left:calc(var(--cw) + .8rem);align-self:flex-start;max-width:100%}
div.g-hit{cursor:default}
.g-rec{position:absolute;top:50%;right:.35rem;transform:translateY(-50%);width:32px;height:32px;display:grid;place-items:center;padding:0;
  border-radius:50%;cursor:pointer;background:var(--surface);border:1px solid var(--line-hi);transition:background-color .15s,border-color .15s}
.g-rec:hover{border-color:var(--danger)}
.g-rec svg{width:13px;height:13px;fill:var(--danger)}
.g-rec[aria-pressed=true]{background:var(--danger);border-color:var(--danger)}
.g-rec[aria-pressed=true] svg{fill:#fff}
.g-prog.recset{border-color:var(--danger)}
.g-prog .t{font-weight:750;font-size:.9rem;line-height:1.25;letter-spacing:-.01em;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.g-prog .m{font-size:.75rem;color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.g-prog.now{border-color:hsl(var(--h) var(--sat) var(--lum));
  background:linear-gradient(90deg,color-mix(in oklab,hsl(var(--h) var(--sat) var(--lum)) calc(var(--tintB) + 24%),var(--surface)) calc(var(--p,0)*1%),var(--tint) calc(var(--p,0)*1%))}
.g-prog.now .m{color:var(--text)}
.g-prog.past{opacity:.5}
.g-prog.live{background:transparent;border-style:dashed}
.g-nowline{position:absolute;top:0;bottom:0;width:2px;margin-left:-1px;background:var(--danger);z-index:2;pointer-events:none}
.g-nowtag{position:absolute;top:.3rem;z-index:6;transform:translateX(-50%);padding:0 .55rem;border-radius:999px;background:var(--danger);color:#fff;
  font-size:.6875rem;font-weight:800;letter-spacing:.1em;text-transform:uppercase;line-height:1.6;pointer-events:none}
.sk{height:var(--rowh);border-top:1px solid var(--line);animation:pulse 1.2s ease-in-out infinite}
.sk:first-child{border-top:0}
details.rest{margin-top:.75rem}
details.rest>summary{cursor:pointer;color:var(--muted);min-height:40px;display:flex;align-items:center;font-size:.875rem;font-weight:650}
details.rest>summary:hover{color:var(--text)}
details.rest .guide{margin-top:.5rem;max-height:24rem}
.empty{padding:2rem 0;color:var(--muted)}
.empty .btn{margin-top:.75rem}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}

/* recordings panel */
.rlist{list-style:none;margin:0;padding:0;display:grid;grid-template-columns:repeat(auto-fill,minmax(23rem,1fr));gap:1rem}
.rrow{display:flex;flex-direction:column;gap:.9rem;padding:1.1rem 1.2rem;border-radius:20px;background:var(--surface);border:1px solid var(--line)}
.rrow:has(.rstate.recording){border-color:var(--danger-line);background:color-mix(in oklab,var(--danger) 8%,var(--surface))}
.rinfo{min-width:0}
.rtitle{font-size:1.125rem;font-weight:800;letter-spacing:-.02em;line-height:1.25;overflow-wrap:anywhere;margin-bottom:.2rem}
.rmeta{color:var(--muted);font-size:.8125rem;overflow-wrap:anywhere}
.rstate{display:inline-flex;align-items:center;gap:.4rem;font-size:.6875rem;font-weight:800;text-transform:uppercase;letter-spacing:.1em;color:var(--muted);margin-top:.5rem}
.rstate::before{content:"";width:.5rem;height:.5rem;border-radius:50%;background:currentColor}
.rstate.recording{color:var(--danger)}
.rstate.recording::before{animation:pulse 1s ease-in-out infinite}
.rstate.done{color:var(--ok)}
.rstate.failed,.rstate.missed,.rstate.interrupted{color:var(--danger)}
.ract{display:flex;flex-wrap:wrap;gap:.45rem;margin-top:auto}
.ract .btn{min-height:40px;padding:0 .9rem;font-size:.875rem}
.ract select{flex:1 1 100%;min-height:40px;font-size:.875rem}

/* connect panel */
.conn{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,24rem),1fr));gap:1rem;align-items:start}
.box{padding:1.2rem 1.3rem;border-radius:20px;background:var(--surface);border:1px solid var(--line)}
.box h3{font-size:1.125rem;font-weight:800;letter-spacing:-.02em;margin-bottom:.35rem}
.box ol{color:var(--muted);line-height:1.6;font-size:.9rem;padding-left:1.25rem;margin:.6rem 0 0}
.feeds{list-style:none;padding:0;margin:.9rem 0 0;display:grid;gap:.8rem}
.feeds li{display:grid;grid-template-columns:1fr auto;gap:.3rem .5rem;align-items:center}
.feeds li span{grid-column:1/-1;font-size:.6875rem;font-weight:800;letter-spacing:.1em;text-transform:uppercase;color:var(--muted)}
.feeds code{display:block;padding:.65rem .8rem;font-size:.8125rem;color:var(--text);border-radius:10px}
.feeds .btn{min-height:40px}
.pref{display:flex;align-items:center;gap:.75rem;margin-top:.9rem}
.pref label{color:var(--muted);font-size:.875rem}

.tvlist{list-style:none;margin:.75rem 0 0;padding:0;display:grid;gap:.4rem}
.tvlist li{display:flex;align-items:center;gap:.6rem;justify-content:space-between;padding:.5rem .7rem;border-radius:10px;background:var(--raised);font-size:.875rem}
.tvlist small{color:var(--muted)}
.tvlist .btn{min-height:34px;padding:0 .7rem;font-size:.8125rem}
.addtv{display:flex;gap:.5rem;margin-top:.75rem}
.addtv input{flex:1;min-width:0;width:auto}
@keyframes spin{to{transform:rotate(360deg)}}
@keyframes pulse{50%{opacity:.4}}
@keyframes rise{from{opacity:0;transform:translate(-50%,1.25rem)}}
@media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
@media (max-width:48rem){
  :root{--cw:6.75rem;--pph:9rem}
  .clk2{display:none}
  .tabs{order:3;width:100%}.tab{flex:1;justify-content:center;padding:0 .5rem}
  .dev{flex:1 1 100%}
  .g-ch{grid-template-columns:1fr;padding:.5rem .6rem}.g-ch .ico,.g-ch .ph{display:none}.g-ch .n{font-size:.8125rem}
  .deck,.rlist{grid-template-columns:1fr}
  .btn.stop span{display:none}.btn.stop{padding:0}
}
</style>
<script>try{document.documentElement.dataset.theme=localStorage.getItem('ns-theme')||'light'}catch(e){}</script>
<header class="app"><div class="wrap bar">
  <div class="brand">
    <svg viewBox="0 0 36 36" aria-hidden="true"><rect width="36" height="36" rx="11" fill="var(--accent)"/><rect x="7" y="9.5" width="22" height="14.5" rx="3.5" fill="none" stroke="var(--on-accent)" stroke-width="2.4"/><path d="M13 28h10" stroke="var(--on-accent)" stroke-width="2.4" stroke-linecap="round"/><path d="M16 14.5v5l4.5-2.5z" fill="var(--on-accent)"/></svg>
    <h1>News Streamer</h1>
  </div>
  <nav class="tabs" role="tablist" aria-label="Sections">
    <button class="tab" role="tab" id="t-live" aria-controls="p-live" aria-selected="true" data-tab="live">On air</button>
    <button class="tab" role="tab" id="t-rec" aria-controls="p-rec" aria-selected="false" data-tab="rec">Recordings <span class="pill" id="rec-n" hidden></span></button>
    <button class="tab" role="tab" id="t-conn" aria-controls="p-conn" aria-selected="false" data-tab="conn">Connect</button>
  </nav>
  <span class="grow"></span>
  <div class="dev">
    <label class="sr" for="tv">Cast to</label>
    <select id="tv" aria-label="TV to cast to"></select>
    <button class="btn icon" id="rescan" aria-label="Rescan for TVs" title="Rescan for TVs">
      <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20 12a8 8 0 1 1-2.34-5.66"/><path d="M20 4v5h-5"/></svg>
    </button>
    <button class="btn stop" id="stop" aria-label="Stop casting" title="Stop casting">
      <svg viewBox="0 0 24 24" aria-hidden="true"><rect x="6" y="6" width="12" height="12" rx="2"/></svg><span>Stop</span>
    </button>
  </div>
  <div class="clk2"><b id="clk"></b><span id="dt"></span></div>
</div></header>
<div class="status" id="status" role="status" aria-live="polite"></div>
<div class="dock" id="dock" hidden></div>
<main class="wrap">
  <div class="panel" id="p-live" role="tabpanel" aria-labelledby="t-live">
    <section class="blk" aria-labelledby="h-live">
      <div class="sh"><h2 id="h-live">On air now</h2><span class="sub" id="live-sub"></span></div>
      <div class="deck" id="deck"></div>
    </section>
    <section class="blk" aria-labelledby="h-guide">
      <div class="sh"><h2 id="h-guide">Guide</h2>
        <div class="tools">
          <label class="sr" for="q">Filter channels</label>
          <input id="q" type="search" placeholder="Filter channels" autocomplete="off">
          <span class="count" id="count"></span>
          <button class="btn" id="jump" type="button">Jump to now</button>
        </div>
      </div>
      <div id="guide" aria-busy="true"></div>
      <p class="note" id="note" style="margin-top:.75rem">Schedules come from each network's website or Open EPG where available, otherwise from livenewsmag.com. Shown in your local time; actual programming may differ.</p>
    </section>
  </div>
  <div class="panel" id="p-rec" role="tabpanel" aria-labelledby="t-rec" hidden>
    <div class="sh"><h2>Recordings</h2><span class="sub" id="enc"></span></div>
    <div id="recs"></div>
  </div>
  <div class="panel" id="p-conn" role="tabpanel" aria-labelledby="t-conn" hidden>
    <div class="sh"><h2>Connect a media server</h2><span class="sub">Plex &amp; Channels DVR</span></div>
    <div class="conn">
      <div class="box"><h3>Your feeds</h3>
        <p class="note">Add these two URLs as a custom channel source. Each channel streams live through this PC, so it must stay running.</p>
        <ul class="feeds">
<li><span>Playlist (M3U)</span><code id="u-m3u"></code><button class="btn" data-copy="u-m3u" type="button">Copy</button></li>
<li><span>Guide (XMLTV)</span><code id="u-epg"></code><button class="btn" data-copy="u-epg" type="button">Copy</button></li>
</ul>
      </div>
      <div class="box"><h3>Channels DVR</h3><ol>
<li>Settings &rarr; Sources &rarr; Add Source &rarr; Custom Channels.</li>
<li>Source name: <code>News</code>. Stream Format: HLS. Paste the playlist URL.</li>
<li>Under XMLTV Guide Data, choose URL and paste the guide URL.</li>
<li>Save, then enable the channels you want.</li></ol></div>
      <div class="box"><h3>Plex</h3><ol>
<li>Settings &rarr; Live TV &amp; DVR &rarr; Set Up Plex DVR. Plex needs an XMLTV-compatible tuner source such as an IPTV bridge (e.g. Threadfin or xTeVe): point the bridge at the playlist and guide URLs, then add the bridge as the tuner in Plex.</li>
<li>Pick the bridge&rsquo;s guide when Plex asks for EPG data.</li></ol></div>
      <div class="box"><h3>TVs</h3>
        <p class="note">TVs are found automatically on the LAN. If this runs in Docker without host networking, add each TV by IP.</p>
        <ul class="tvlist" id="tvlist"></ul>
        <form class="addtv" id="addtv">
          <label class="sr" for="tvip">TV IP address</label>
          <input id="tvip" type="text" inputmode="decimal" placeholder="192.168.1.20" autocomplete="off" pattern="[0-9.]+">
          <button class="btn" type="submit">Add TV</button>
        </form>
      </div>
      <div class="box"><h3>Appearance</h3>
        <div class="pref"><label for="theme">Theme</label>
          <select id="theme" aria-label="Color theme">
            <option value="light">Day</option><option value="sepia">Sepia</option>
            <option value="slate">Slate</option><option value="dark">Night</option>
            <option value="contrast">High contrast</option>
          </select></div>
      </div>
    </div>
  </div>
</main>
<script>
const $ = s => document.querySelector(s);
for (const [id, path] of [['u-m3u', '/playlist.m3u'], ['u-epg', '/epg.xml']]) $('#'+id).textContent = location.origin + path;
document.addEventListener('click', e => {
  const b = e.target.closest('[data-copy]');
  if (!b) return;
  const t = document.getElementById(b.dataset.copy).textContent;
  (navigator.clipboard ? navigator.clipboard.writeText(t) : Promise.reject()).then(
    () => { b.textContent = 'Copied'; setTimeout(() => b.textContent = 'Copy', 1500); },
    () => { const r = document.createRange(); r.selectNodeContents(document.getElementById(b.dataset.copy));
            getSelection().removeAllRanges(); getSelection().addRange(r); });
});
const state = {data: null, q: '', now: null, busy: false, tvs: [], failed: false, recs: [], recOk: true, recTv: {}};
let pollTimer = null, firstScroll = true;
{
  const sel = $('#theme'), root = document.documentElement;
  sel.value = root.dataset.theme in {light:1,sepia:1,slate:1,dark:1,contrast:1} ? root.dataset.theme : 'light';
  sel.addEventListener('change', () => {
    root.dataset.theme = sel.value;
    try { localStorage.setItem('ns-theme', sel.value); } catch (e) {}
  });
}
const PPH = () => parseFloat(getComputedStyle(document.documentElement).fontSize) *
  parseFloat(getComputedStyle(document.documentElement).getPropertyValue('--pph'));
const clock = sec => new Date(sec * 1000).toLocaleTimeString([], {hour: 'numeric', minute: '2-digit'});

let statusTimer = null;
function setStatus(kind, parts, hint) {
  const el = $('#status');
  clearTimeout(statusTimer);
  el.className = 'status ' + kind;
  el.replaceChildren();
  if (!parts) return;
  if (kind === '' || kind === 'ok') statusTimer = setTimeout(() => setStatus('', null), 7000);
  const dot = document.createElement('span');
  dot.className = 'dot';
  dot.setAttribute('aria-hidden', 'true');
  const span = document.createElement('span');
  [].concat(parts).forEach(p => {
    if (p && p.b) { const b = document.createElement('strong'); b.textContent = p.b; span.append(b); }
    else span.append(p);
  });
  el.append(dot, span);
  if (hint) {
    const h = document.createElement('div');
    h.className = 'hint';
    h.append(...hint);
    el.append(h);
  }
}

async function api(path, body) {
  const r = await fetch(path, body ? {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(body)} : {});
  let j = {};
  try { j = await r.json(); } catch (e) {}
  if (!r.ok) throw new Error(j.error || ('HTTP ' + r.status));
  return j;
}

function tvIp() { return $('#tv').value; }
function tvName() { const o = $('#tv').selectedOptions[0]; return o ? o.dataset.name : ''; }

async function scanTvs() {
  const btn = $('#rescan');
  btn.classList.add('spin'); btn.disabled = true;
  setStatus('busy', 'Looking for TVs on your network...');
  try {
    state.tvs = await api('/api/tvs');
  } catch (e) {
    state.tvs = [];
    setStatus('err', "Couldn't scan for TVs: " + e.message);
  }
  const sel = $('#tv');
  const prev = sel.value;
  sel.replaceChildren();
  state.tvs.forEach(t => {
    const o = new Option(t.name + ' (' + t.ip + ')' + (t.last ? ' \u00b7 last used' : ''), t.ip);
    o.dataset.name = t.name;
    sel.add(o);
  });
  if (prev && state.tvs.some(t => t.ip === prev)) sel.value = prev;
  sel.disabled = !state.tvs.length;
  if (!state.tvs.length) {
    sel.add(new Option('No TVs found', ''));
    setStatus('err', 'No TVs found.', ['Check that this PC and the TV are on the same network, then rescan.']);
  } else if (!state.now) {
    setStatus('', 'Pick a program to cast its channel to ' + tvName() + '.');
  }
  btn.classList.remove('spin'); btn.disabled = false;
  renderTvList();
  renderRecs();
}

function renderTvList() {
  const ul = $('#tvlist');
  ul.replaceChildren();
  state.tvs.forEach(t => {
    const li = el('li'), nm = el('span', null, t.name + ' ');
    nm.append(el('small', null, t.ip));
    li.append(nm);
    if (t.removable) {
      const b = el('button', 'btn', 'Remove'); b.type = 'button';
      b.onclick = async () => { try { await api('/api/tvs/remove', {ip: t.ip}); } catch (e) { setStatus('err', "Couldn't remove: " + e.message); } scanTvs(); };
      li.append(b);
    }
    ul.append(li);
  });
  if (!state.tvs.length) ul.append(el('li', null, 'No TVs yet.'));
}
$('#addtv').onsubmit = async e => {
  e.preventDefault();
  const ip = $('#tvip').value.trim();
  try { await api('/api/tvs/add', {ip}); $('#tvip').value = ''; setStatus('ok', ['Added ', {b: ip}, '.']); }
  catch (err) { setStatus('err', "Couldn't add TV: " + err.message); return; }
  scanTvs();
};

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

const hue = s => { let h = 0; for (const ch of s) h = (h * 31 + ch.charCodeAt(0)) % 360; return h; };

function guideTable(chans, d, withCast) {
  const pph = PPH();
  const hours = (d.end - d.start) / 3600;
  const W = 'calc(var(--pph) * ' + hours + ')';
  const wrap = el('div', 'guide');
  wrap.tabIndex = 0;
  wrap.setAttribute('role', 'region');
  wrap.setAttribute('aria-label', 'TV guide. Scroll sideways to see later times.');
  const inner = el('div', 'g-in');
  const head = el('div', 'g-head');
  head.append(el('div', 'g-corner', 'Channel'));
  const axis = el('div', 'g-axis'); axis.style.width = W;
  for (let h = 0; h < hours; h++) {
    const t = el('div', 'g-tick', clock(d.start + h * 3600));
    t.style.left = 'calc(var(--pph) * ' + h + ')';
    axis.append(t);
  }
  const nowX = 'calc(var(--cw) + var(--pph) * ' + ((d.now - d.start) / 3600) + ')';
  const tag = el('div', 'g-nowtag', 'Now'); tag.style.left = nowX; head.append(axis, tag);
  inner.append(head);
  const line = el('div', 'g-nowline'); line.style.left = nowX; inner.append(line);

  chans.forEach(c => {
    const row = el('div', 'g-row');
    row.style.setProperty('--h', hue(c.slug));
    const castable = withCast && c.supported !== false;
    const cell = el(castable ? 'button' : 'div', 'g-ch' + (state.now === c.slug ? ' on' : '') + (castable ? '' : ' static'));
    if (castable) { cell.type = 'button'; cell.disabled = state.busy; cell.onclick = () => cast(c); }
    const ph = () => el('span', 'ph', c.name.replace(/[^A-Za-z0-9 ]/g, '').split(' ').map(w => w[0]).join('').slice(0, 3).toUpperCase());
    if (c.logo) {
      const im = el('img', 'ico'); im.src = c.logo; im.alt = ''; im.loading = 'lazy';
      im.referrerPolicy = 'no-referrer'; im.onerror = () => im.replaceWith(ph());
      cell.append(im);
    } else cell.append(ph());
    cell.append(el('span', 'n', c.name));
    const cur = c.items.find(it => it.start <= d.now && d.now < it.end);
    const sub = state.now === c.slug ? 'Playing on TV'
      : c.supported === null ? 'Checking stream...'
      : c.supported === false ? 'No direct stream' : cur ? cur.title : '';
    if (sub) cell.append(el('span', 's', sub));
    row.append(cell);
    const ln = el('div', 'g-line'); ln.style.width = W;
    const put = (cls, a, b, title, meta, tip, rec) => {
      const p = el('div', 'g-prog ' + cls);
      if (cls === 'now') p.style.setProperty('--p', Math.max(0, Math.min(100, (d.now - a) / (b - a) * 100)).toFixed(1));
      const l = Math.max(a, d.start), r = Math.min(b, d.end);
      p.style.left = 'calc(var(--pph) * ' + ((l - d.start) / 3600) + ' + 1px)';
      p.style.width = 'calc(var(--pph) * ' + ((r - l) / 3600) + ' - 2px)';
      const hit = el(castable ? 'button' : 'div', 'g-hit');
      hit.append(el('span', 't', title));
      if (meta) hit.append(el('span', 'm', meta));
      hit.title = tip || title;
      if (castable) {
        hit.type = 'button'; hit.disabled = state.busy;
        hit.setAttribute('aria-label', 'Cast ' + c.name + ' live: ' + title);
        hit.onclick = () => cast(c);
      }
      p.append(hit);
      if (rec && withCast && c.supported !== false && state.recOk) {
        const set = state.recs.find(x => x.slug === c.slug && (x.state === 'scheduled' || x.state === 'recording')
          && Math.abs(x.start - rec.start) < 60);
        const rb = el('button', 'g-rec'); rb.type = 'button';
        rb.setAttribute('aria-pressed', String(!!set));
        const what = rec.live ? 'the next hour of ' + c.name : title;
        rb.setAttribute('aria-label', (set ? 'Cancel recording of ' : 'Record ') + what);
        rb.title = set ? 'Cancel recording' : (rec.live ? 'Record the next hour' : 'Record this show');
        rb.innerHTML = '<svg viewBox="0 0 14 14" aria-hidden="true"><circle cx="7" cy="7" r="5.5"/></svg>';
        rb.onclick = () => set ? cancelRec(set.id) : record(c, rec);
        if (set) p.classList.add('recset');
        p.append(rb);
      }
      ln.append(p);
    };
    if (c.items.length) {
      c.items.forEach(it => {
        const cls = it.start <= d.now && d.now < it.end ? 'now' : it.end <= d.now ? 'past' : '';
        const info = [it.host, it.category].filter(Boolean).join(' · ');
        put(cls, it.start, it.end, it.title, clock(it.start) + ' – ' + clock(it.end),
            it.title + ' · ' + clock(it.start) + ' – ' + clock(it.end) + (info ? ' · ' + info : '') +
            (it.desc ? ' \u00b7 ' + it.desc : '') + ' (' + c.tz + (c.source ? ', from ' + c.source : '') + ')',
            it.end > d.now ? {title: it.title, start: it.start, end: it.end} : null);
      });
    } else if (c.has_schedule !== null) {
      put('live', d.now + 300, d.now + 5400, 'Live stream',
          c.supported === false ? 'No direct stream to cast' : 'No timetable listed', null,
          {title: c.name + ' (live)', start: d.now, end: d.now + 3600, live: true});
    }
    row.append(ln);
    inner.append(row);
  });
  wrap.append(inner);
  return wrap;
}

function deckCard(c, d) {
  const cur = c.items.find(it => it.start <= d.now && d.now < it.end);
  const nxt = c.items.find(it => it.start >= (cur ? cur.end : d.now));
  const card = el('article', 'card' + (state.now === c.slug ? ' on' : ''));
  card.style.setProperty('--h', hue(c.slug));
  const head = el('div', 'c-head');
  const ph = () => el('span', 'ph', c.name.replace(/[^A-Za-z0-9 ]/g, '').split(' ').map(w => w[0]).join('').slice(0, 3).toUpperCase());
  if (c.logo) {
    const im = el('img', 'ico'); im.src = c.logo; im.alt = ''; im.loading = 'lazy';
    im.referrerPolicy = 'no-referrer'; im.onerror = () => im.replaceWith(ph());
    head.append(im);
  } else head.append(ph());
  head.append(el('h3', 'c-name', c.name), el('span', 'badge', state.now === c.slug ? 'On your TV' : 'Live'));
  card.append(head);
  card.append(el('h4', 'show', cur ? cur.title : 'Live stream'));
  card.append(el('p', 'when2', cur ? clock(cur.start) + ' \u2013 ' + clock(cur.end) + ' \u00b7 ' + Math.max(1, Math.round((cur.end - d.now) / 60)) + ' min left'
    : 'No timetable listed'));
  const m = el('div', 'meter'), bar = el('i');
  bar.style.width = (cur ? Math.max(2, Math.min(100, (d.now - cur.start) / (cur.end - cur.start) * 100)) : 0) + '%';
  m.append(bar); card.append(m);
  const nx = el('p', 'next');
  if (nxt) { const b = el('b', null, 'Next '); nx.append(b, clock(nxt.start) + ' ' + nxt.title); }
  card.append(nx);
  const acts = el('div', 'acts');
  const go = el('button', 'btn primary', state.now === c.slug ? 'Playing on TV' : 'Cast to TV');
  go.type = 'button'; go.disabled = state.busy; go.onclick = () => cast(c);
  acts.append(go);
  if (state.recOk) {
    const rec = cur ? {title: cur.title, start: cur.start, end: cur.end}
      : {title: c.name + ' (live)', start: d.now, end: d.now + 3600, live: true};
    const set = state.recs.find(x => x.slug === c.slug && (x.state === 'scheduled' || x.state === 'recording')
      && Math.abs(x.start - rec.start) < 60);
    const rb = el('button', 'btn rec'); rb.type = 'button';
    rb.setAttribute('aria-pressed', String(!!set));
    rb.setAttribute('aria-label', (set ? 'Cancel recording of ' : 'Record ') + (cur ? cur.title : c.name));
    rb.title = set ? 'Cancel recording' : 'Record this show';
    rb.innerHTML = '<svg viewBox="0 0 14 14" aria-hidden="true"><circle cx="7" cy="7" r="5.5"/></svg>' + (set ? 'Recording' : 'Record');
    rb.onclick = () => set ? cancelRec(set.id) : record(c, rec);
    acts.append(rb);
  }
  card.append(acts);
  return card;
}

function renderDeck() {
  const box = $('#deck');
  box.replaceChildren();
  const d = state.data;
  if (!d) { $('#live-sub').textContent = ''; return; }
  const q = state.q.trim().toLowerCase();
  const live = d.channels.filter(c => c.supported && (!q || c.name.toLowerCase().includes(q)));
  $('#live-sub').textContent = live.length ? live.length + (live.length === 1 ? ' channel' : ' channels') + ' ready to cast' : '';
  if (!live.length) { box.append(el('p', 'note', d.channels.some(c => c.supported === null) ? 'Checking which streams work...' : 'No castable channels right now.')); return; }
  live.forEach(c => box.append(deckCard(c, d)));
}

function render() {
  renderDeck();
  dockRender();
  const box = $('#guide');
  const sc = (box.querySelector('.g-in') || {}).parentElement;
  const keep = sc ? {l: sc.scrollLeft, t: sc.scrollTop} : null;
  box.setAttribute('aria-busy', String(!state.data && !state.failed));
  box.replaceChildren();
  $('#jump').hidden = !state.data;
  if (state.failed) {
    const e = el('div', 'empty', "Couldn't load the guide from livenewsmag.com.");
    const b = el('button', 'btn', 'Try again'); b.type = 'button'; b.onclick = loadGuide;
    e.append(el('div')); e.lastChild.append(b); box.append(e);
    $('#count').textContent = '';
    return;
  }
  if (!state.data) {
    const g = el('div', 'guide');
    for (let i = 0; i < 6; i++) g.append(el('div', 'sk'));
    box.append(g);
    $('#count').textContent = '';
    return;
  }
  const d = state.data;
  const q = state.q.trim().toLowerCase();
  const hit = d.channels.filter(c => !q || c.name.toLowerCase().includes(q));
  $('#count').textContent = hit.length + (hit.length === 1 ? ' channel' : ' channels');
  if (!hit.length) {
    box.append(el('div', 'empty', 'No channels match "' + state.q.trim() + '".'));
    return;
  }
  const rank = c => (c.items.length ? 0 : 1);
  const main = hit.filter(c => c.supported !== false).sort((a, b) => rank(a) - rank(b));
  const rest = hit.filter(c => c.supported === false).sort((a, b) => rank(a) - rank(b));
  if (main.length) box.append(guideTable(main, d, true));
  if (rest.length) {
    const det = el('details', 'rest');
    if (!main.length || q) det.open = true;
    det.append(el('summary', null, 'No direct stream (' + rest.length + ')'), guideTable(rest, d, false));
    box.append(det);
  }
  const first = box.querySelector('.guide');
  if (first && keep) { first.scrollLeft = keep.l; first.scrollTop = keep.t; }
  else if (first && firstScroll) { firstScroll = false; jumpNow(); }
}

function jumpNow(smooth) {
  if (!state.data) return;
  const x = (state.data.now - 1800 - state.data.start) / 3600 * PPH();
  document.querySelectorAll('.guide').forEach(g => g.scrollTo({left: Math.max(0, x),
    behavior: smooth === true && !matchMedia('(prefers-reduced-motion:reduce)').matches ? 'smooth' : 'auto'}));
}

async function loadGuide() {
  clearTimeout(pollTimer);
  state.failed = false;
  try {
    state.data = await api('/api/guide');
  } catch (e) {
    if (!state.data) state.failed = true;
  }
  render();
  if (state.data && state.data.channels.some(c => c.has_schedule === null || c.supported === null)) {
    pollTimer = setTimeout(loadGuide, 3000);
  }
}

const fmtSize = n => n > 1e9 ? (n / 1e9).toFixed(2) + ' GB' : (n / 1e6).toFixed(1) + ' MB';
const fmtDur = s => { s = Math.max(0, Math.round(s)); const h = Math.floor(s / 3600), m = Math.floor(s % 3600 / 60);
  return h ? h + 'h ' + m + 'm' : m + 'm ' + (s % 60) + 's'; };
const dayLabel = sec => { const d = new Date(sec * 1000), t = new Date();
  const same = d.toDateString() === t.toDateString();
  return (same ? 'Today' : d.toLocaleDateString([], {weekday: 'short', month: 'short', day: 'numeric'})) + ' ' + clock(sec); };

async function loadRecs() {
  try {
    state.recs = await api('/api/recordings');
    state.recOk = true;
  } catch (e) { state.recOk = false; }
  renderRecs();
  const sig = state.recs.filter(r => r.state === 'scheduled' || r.state === 'recording')
    .map(r => r.id + r.state).join();
  if (sig !== state.recSig) { state.recSig = sig; if (state.data) render(); }
}

function renderRecs() {
  const box = $('#recs');
  const act = state.recs.filter(r => r.state === 'recording').length;
  $('#rec-n').textContent = act; $('#rec-n').hidden = !act;
  if (document.activeElement && document.activeElement.classList.contains('rtv')) return;  // user is choosing a TV
  box.replaceChildren();
  if (!state.recs.length) {
    box.append(el('p', 'note', 'Nothing recorded yet. Use Record on a card or the red dot on any program in the guide.'));
    return;
  }
  const ul = el('ul', 'rlist');
  state.recs.forEach(r => {
    const li = el('li', 'rrow');
    const info = el('div', 'rinfo');
    info.append(el('div', 'rtitle', r.title));
    const now = Date.now() / 1000;
    let meta = r.channel + ' \u00b7 ' + dayLabel(r.start) + ' \u2013 ' + clock(r.end);
    if (r.state === 'recording') meta += ' \u00b7 ' + fmtDur(now - r.began) + ', ' + fmtSize(r.size);
    if (r.state === 'done') meta += ' \u00b7 ' + fmtSize(r.size);
    if (r.codec && r.state !== 'scheduled') meta += ' \u00b7 ' + (r.codec === 'copy' ? 'H.264 (copied)' : 'HEVC');
    info.append(el('div', 'rmeta', meta));
    const label = {scheduled: 'Scheduled', recording: 'Recording', done: 'Saved', failed: 'Failed',
      missed: 'Missed', interrupted: 'Interrupted'}[r.state] || r.state;
    const st = el('span', 'rstate ' + r.state, label);
    info.append(st);
    if (r.error) info.append(el('div', 'rmeta', r.error.split('\n').pop().slice(0, 160)));
    li.append(info);
    const act = el('div', 'ract');
    const btn = (text, fn, cls) => { const b = el('button', 'btn' + (cls ? ' ' + cls : ''), text); b.type = 'button'; b.onclick = fn; act.append(b); return b; };
    if (r.state === 'scheduled') btn('Cancel', () => cancelRec(r.id));
    if (r.state === 'recording') btn('Stop and save', () => cancelRec(r.id));
    if (r.file && r.size > 0 && r.state !== 'scheduled') {
      if (r.state !== 'recording') {
        const sel = el('select', 'rtv');
        sel.setAttribute('aria-label', 'TV to play ' + r.title + ' on');
        state.tvs.forEach(t => sel.add(new Option(t.name, t.ip)));
        const want = state.recTv[r.id] || tvIp();
        if (state.tvs.some(t => t.ip === want)) sel.value = want;
        sel.disabled = !state.tvs.length;
        sel.onchange = () => { state.recTv[r.id] = sel.value; };
        act.append(sel);
        const go = btn('Play', () => playRec(r, sel.value));
        go.disabled = !state.tvs.length;
        go.setAttribute('aria-label', 'Play ' + r.title + ' on the selected TV');
      }
      const a = el('a', 'btn', 'Download'); a.href = '/rec/' + r.id + '.mp4'; a.download = r.file; act.append(a);
    }
    if (r.state !== 'scheduled' && r.state !== 'recording') {
      const del = btn('Delete', () => {
        if (del.dataset.arm) return deleteRec(r.id);
        del.dataset.arm = '1'; del.textContent = 'Delete file?'; del.classList.add('stop');
        setTimeout(() => { del.dataset.arm = ''; del.textContent = 'Delete'; del.classList.remove('stop'); }, 4000);
      });
    }
    li.append(act);
    ul.append(li);
  });
  box.append(ul);
}

async function record(c, rec) {
  try {
    const r = await api('/api/record', {slug: c.slug, title: rec.title, start: rec.start, end: rec.end});
    const started = rec.start <= Date.now() / 1000 + 60;
    setStatus('ok', [{b: rec.title}, started ? ' is recording from ' + c.name + '.'
      : ' is scheduled on ' + c.name + ' for ' + dayLabel(rec.start) + '.']);
  } catch (e) {
    setStatus('err', "Couldn't record " + rec.title + ': ' + e.message);
  }
  loadRecs();
}

async function cancelRec(id) {
  try { await api('/api/record/cancel', {id}); } catch (e) { setStatus('err', "Couldn't cancel: " + e.message); }
  setTimeout(loadRecs, 400);
}

async function deleteRec(id) {
  try { await api('/api/record/delete', {id}); } catch (e) { setStatus('err', "Couldn't delete: " + e.message); }
  loadRecs();
}

async function playRec(r, ip) {
  const tv = state.tvs.find(t => t.ip === ip);
  if (!tv) { setStatus('err', 'Choose a TV first.', ['Rescan if your TV is not listed.']); return; }
  setStatus('busy', ['Sending ', {b: r.title}, ' to ' + tv.name + '...']);
  try {
    await api('/api/play', {id: r.id, tv: tv.ip});
    if (tv.ip === tvIp()) state.now = null;
    setStatus('ok', [{b: r.title}, ' is playing on ' + tv.name + '.']);
  } catch (e) {
    setStatus('err', "Couldn't play on the TV: " + e.message);
  }
  render();
}

async function cast(c) {
  if (state.busy) return;
  if (!tvIp()) { setStatus('err', 'Choose a TV first.', ['Rescan if your TV is not listed.']); return; }
  state.busy = true; render();
  setStatus('busy', ['Casting ', {b: c.name}, ' to ' + tvName() + '...']);
  try {
    await api('/api/cast', {channel: c.slug, tv: tvIp()});
    state.now = c.slug;
    setStatus('ok', [{b: c.name}, ' is playing on ' + tvName() + '.']);
  } catch (e) {
    const port = location.port || '80';
    setStatus('err', "Couldn't cast " + c.name + ': ' + e.message,
      ['Make sure the TV is on. If it opens the app but never plays, allow the TV through the firewall: ',
       Object.assign(document.createElement('code'), {textContent: 'sudo firewall-cmd --add-port=' + port + '/tcp'})]);
  }
  state.busy = false; render();
}

async function stop() {
  if (!tvIp()) { setStatus('err', 'Choose a TV first.'); return; }
  const b = $('#stop'); b.disabled = true;
  try {
    const r = await api('/api/stop', {tv: tvIp()});
    state.now = null;
    setStatus('', r.stopped ? 'Stopped casting on ' + tvName() + '.' : 'Nothing was playing on ' + tvName() + '.');
  } catch (e) {
    setStatus('err', "Couldn't stop: " + e.message);
  }
  b.disabled = false; render();
}

function showTab(name) {
  if (!['live', 'rec', 'conn'].includes(name)) name = 'live';
  document.querySelectorAll('.tab').forEach(t => t.setAttribute('aria-selected', String(t.dataset.tab === name)));
  document.querySelectorAll('.panel').forEach(p => { p.hidden = p.id !== 'p-' + name; });
  try { history.replaceState(null, '', '#' + name); } catch (e) {}
  if (name === 'live') jumpNow();
}
document.querySelectorAll('.tab').forEach(t => t.onclick = () => showTab(t.dataset.tab));
$('.tabs').addEventListener('keydown', e => {
  const tabs = [...document.querySelectorAll('.tab')], i = tabs.indexOf(document.activeElement);
  if (i < 0 || !['ArrowLeft', 'ArrowRight'].includes(e.key)) return;
  const n = tabs[(i + (e.key === 'ArrowRight' ? 1 : tabs.length - 1)) % tabs.length];
  n.focus(); showTab(n.dataset.tab); e.preventDefault();
});
function dockRender() {
  const box = $('#dock'), d = state.data;
  const c = d && state.now ? d.channels.find(x => x.slug === state.now) : null;
  if (!c) { box.hidden = true; box.dataset.slug = ''; return; }
  const cur = c.items.find(it => it.start <= d.now && d.now < it.end);
  const fresh = box.dataset.slug !== c.slug;
  box.replaceChildren();
  const ph = () => el('span', 'ph', c.name.replace(/[^A-Za-z0-9 ]/g, '').split(' ').map(w => w[0]).join('').slice(0, 3).toUpperCase());
  if (c.logo) { const im = el('img', 'ico'); im.src = c.logo; im.alt = ''; im.referrerPolicy = 'no-referrer'; im.onerror = () => im.replaceWith(ph()); box.append(im); }
  else box.append(ph());
  const t = el('div', 'txt');
  t.append(el('small', null, 'Playing on ' + (tvName() || 'TV')), el('b', null, c.name), el('span', null, cur ? cur.title : 'Live stream'));
  box.append(t);
  const b = el('button', 'btn stop', 'Stop'); b.type = 'button'; b.onclick = stop;
  box.append(b);
  box.hidden = false; box.dataset.slug = c.slug;
  if (fresh) { box.classList.remove('enter'); void box.offsetWidth; box.classList.add('enter'); }
}

function tick() {
  const n = new Date();
  $('#clk').textContent = n.toLocaleTimeString([], {hour: 'numeric', minute: '2-digit'});
  $('#dt').textContent = n.toLocaleDateString([], {weekday: 'long', month: 'long', day: 'numeric'});
}
tick(); setInterval(tick, 15000);
showTab(location.hash.slice(1));
$('#rescan').onclick = scanTvs;
$('#stop').onclick = stop;
$('#jump').onclick = () => jumpNow(true);
$('#q').oninput = e => { state.q = e.target.value; render(); };
$('#tv').onchange = () => { state.now = null; render(); setStatus('', 'Pick a program to cast its channel to ' + tvName() + '.'); };
setInterval(loadGuide, 60000);
setInterval(loadRecs, 5000);
api('/api/encoder').then(e => { $('#enc').textContent = e.name === 'copy'
  ? 'Recordings are saved as received (no hardware HEVC encoder found).'
  : 'Recordings are re-encoded to ' + e.label + ' to save disk space.'; }).catch(() => {});
render();
renderRecs();
loadRecs();
loadGuide();
scanTvs();
</script>
"""


# ---------------------------------------------------------------------- DVR
REC_DIR = os.environ.get("NEWS_STREAMER_DIR") or os.path.join(
    os.path.expanduser("~"), "Videos", "news-streamer")
REC_LEAD = 60    # start recording this many seconds before the show
REC_TAIL = 120   # keep recording this long after, shows often overrun
ACTIVE = ("scheduled", "recording")


def _slug(text):
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:40] or "show"


# ------------------------------------------------------------- re-encoding
REENCODE = os.environ.get("NEWS_STREAMER_REENCODE", "auto")  # auto | off | <encoder>
REENCODE_RATIO = float(os.environ.get("NEWS_STREAMER_REENCODE_RATIO", "0.65"))


def _render_node():
    for n in sorted(os.listdir("/dev/dri")) if os.path.isdir("/dev/dri") else []:
        if n.startswith("renderD"):
            return "/dev/dri/" + n
    return None


def encoder_candidates():
    """Hardware HEVC encoders, most efficient first. CPU encoders are left out:
    x265/SVT-AV1 compress a little better but cost 5-10x the CPU in real time."""
    node = _render_node()
    out = [{"name": "hevc_nvenc", "label": "HEVC (NVIDIA NVENC)", "pre": [], "vf": [],
            "args": ["-c:v", "hevc_nvenc", "-b:v", "{kbps}"]}]
    if node:
        out += [
            {"name": "hevc_qsv", "label": "HEVC (Intel Quick Sync)",
             "pre": ["-init_hw_device", f"vaapi=va:{node}", "-init_hw_device", "qsv=qs@va",
                     "-filter_hw_device", "qs"],
             "vf": ["-vf", "format=nv12,hwupload=extra_hw_frames=64,format=qsv"],
             "args": ["-c:v", "hevc_qsv", "-b:v", "{kbps}"]},
            {"name": "hevc_vaapi", "label": "HEVC (VAAPI)",
             "pre": ["-vaapi_device", node], "vf": ["-vf", "format=nv12,hwupload"],
             "args": ["-c:v", "hevc_vaapi", "-b:v", "{kbps}"]},
        ]
    out.append({"name": "hevc_amf", "label": "HEVC (AMD AMF)", "pre": [], "vf": [],
                "args": ["-c:v", "hevc_amf", "-b:v", "{kbps}"]})
    for c in out:
        c["args"] += ["-tag:v", "hvc1"]  # plays in browsers and on TVs
    return out


_ENC = {"done": False, "enc": None}
_ENC_LOCK = threading.Lock()


def get_encoder():
    """Best working hardware HEVC encoder, or None (then video is copied).
    Each candidate is proven with a tiny real encode, once per run."""
    with _ENC_LOCK:
        if _ENC["done"]:
            return _ENC["enc"]
        _ENC["done"] = True
        if REENCODE == "off" or not shutil.which("ffmpeg"):
            return None
        have = subprocess.run(["ffmpeg", "-hide_banner", "-encoders"],
                              capture_output=True, text=True).stdout
        for c in encoder_candidates():
            if REENCODE not in ("auto", c["name"]) or c["name"] not in have:
                continue
            cmd = ["ffmpeg", "-nostdin", "-loglevel", "error", *c["pre"], "-f", "lavfi",
                   "-i", "testsrc2=s=640x360:r=30:d=0.4", *c["vf"],
                   *[a.replace("{kbps}", "300k") for a in c["args"]], "-f", "null", "-"]
            try:
                if subprocess.run(cmd, capture_output=True, timeout=30).returncode == 0:
                    _ENC["enc"] = c
                    break
            except (subprocess.TimeoutExpired, OSError):
                pass
        return _ENC["enc"]


def target_kbps(master_text):
    """Video bitrate for the re-encode: a fraction of the source's own rate, which
    HEVC can hold at similar quality. Source rate = first HLS BANDWIDTH minus audio."""
    m = re.search(r"BANDWIDTH=(\d+)", master_text or "")
    src = max(200, int(m.group(1)) // 1000 - 130) if m else 700
    return max(250, int(src * REENCODE_RATIO))


def build_record_cmd(url, out, secs, enc=None, kbps=500):
    """ffmpeg command: video re-encoded with enc (or copied), audio copied."""
    cmd = ["ffmpeg", "-nostdin", "-loglevel", "error", "-y", *(enc["pre"] if enc else []),
           "-i", url, *(enc["vf"] if enc else []),
           "-map", "0:v:0", "-map", "0:a:0?"]
    cmd += ([a.replace("{kbps}", f"{kbps}k") for a in enc["args"]] if enc else ["-c:v", "copy"])
    return cmd + ["-c:a", "copy", "-bsf:a", "aac_adtstoasc", "-t", str(secs),
                  "-movflags", "+frag_keyframe+empty_moov+default_base_moof", out]


class DVR:
    """Records shows with ffmpeg, through the local proxy (which adds the
    Referer the CDN needs). Schedule is kept in REC_DIR/recordings.json."""

    def __init__(self, app, directory=REC_DIR):
        self.app = app
        self.dir = directory
        self.lock = threading.RLock()
        self.procs = {}  # id -> (Popen, stderr tempfile)
        os.makedirs(directory, exist_ok=True)
        self.index = os.path.join(directory, "recordings.json")
        try:
            with open(self.index) as f:
                self.recs = json.load(f)
        except (OSError, ValueError):
            self.recs = []
        now = time.time()
        for r in self.recs:
            if r["state"] == "recording":      # server died mid-recording
                r["state"] = "interrupted"
            elif r["state"] == "scheduled" and now > r["end"] + REC_TAIL:
                r["state"] = "missed"
        self._save()
        threading.Thread(target=self._loop, daemon=True).start()

    def _save(self):
        tmp = self.index + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.recs, f, indent=1)
        os.replace(tmp, self.index)

    def get(self, rid):
        with self.lock:
            return next((r for r in self.recs if r["id"] == rid), None)

    def add(self, chan, title, start, end):
        if not shutil.which("ffmpeg"):
            raise ValueError("ffmpeg is not installed (sudo dnf install ffmpeg)")
        now = time.time()
        if chan.get("supported") is False:
            raise ValueError(chan["name"] + " has no direct stream to record")
        if end <= now:
            raise ValueError("that show has already ended")
        if end <= start or end - start > 8 * 3600:
            raise ValueError("bad time range")
        with self.lock:
            for r in self.recs:
                if (r["slug"] == chan["slug"] and r["state"] in ACTIVE
                        and abs(r["start"] - start) < 60):
                    return r
            rec = {"id": uuid.uuid4().hex[:16], "slug": chan["slug"],
                   "channel": chan["name"], "title": title, "start": start,
                   "end": end, "state": "scheduled", "file": None, "error": "",
                   "size": 0}
            self.recs.append(rec)
            self._save()
            return rec

    def cancel(self, rid):
        """Scheduled: forget it. Recording: stop and keep what was captured."""
        with self.lock:
            r = self.get(rid)
            if not r:
                raise ValueError("no such recording")
            if r["state"] == "scheduled":
                self.recs.remove(r)
            elif r["state"] == "recording":
                r["stop"] = True
                self.procs[rid][0].send_signal(signal.SIGINT)  # ffmpeg finalizes
            self._save()

    def delete(self, rid):
        with self.lock:
            r = self.get(rid)
            if not r:
                raise ValueError("no such recording")
            if r["state"] in ACTIVE:
                raise ValueError("cancel it first")
            if r.get("file"):
                try:
                    os.remove(os.path.join(self.dir, r["file"]))
                except OSError:
                    pass
            self.recs.remove(r)
            self._save()

    def path(self, rid):
        r = self.get(rid)
        if r and r.get("file"):
            p = os.path.join(self.dir, r["file"])
            if os.path.isfile(p):
                return p
        return None

    def _loop(self):
        while True:
            try:
                self._tick()
            except Exception as e:
                print("dvr:", e, file=sys.stderr)
            time.sleep(3)

    def _tick(self):
        now = time.time()
        with self.lock:
            changed = False
            for r in list(self.recs):
                if r["state"] == "scheduled" and now >= r["start"] - REC_LEAD:
                    if now >= r["end"] + REC_TAIL:
                        r["state"] = "missed"
                    else:
                        self._start(r)
                    changed = True
                elif r["state"] == "recording":
                    proc, errf = self.procs[r["id"]]
                    if proc.poll() is not None:
                        self._finish(r)
                        changed = True
            if changed:
                self._save()

    def _start(self, r):
        chan = next((c for c in self.app.chans() if c["slug"] == r["slug"]), None)
        try:
            if chan is None:
                raise RuntimeError("channel no longer listed")
            sid = self.app.sessions.create(chan["url"])
        except Exception as e:
            r.update(state="failed", error=str(e))
            return
        url = f"http://127.0.0.1:{self.app.port}/s/{sid}/index.m3u8"
        secs = max(5, int(r["end"] + REC_TAIL - time.time()))
        name = "%s_%s_%s.mp4" % (time.strftime("%Y%m%d-%H%M", time.localtime(r["start"])),
                                 _slug(r["channel"]), _slug(r["title"]))
        enc = None if r.get("force_copy") else get_encoder()
        kbps = 500
        if enc:
            try:
                s = self.app.sessions.get(sid)
                kbps = target_kbps(http_get(s["root"], referer=s["ref"])[0].decode("utf-8", "replace"))
            except Exception:
                pass
        # Fragmented MP4: playable while recording and survives a crash.
        cmd = build_record_cmd(url, os.path.join(self.dir, name), secs, enc, kbps)
        r["codec"] = enc["name"] if enc else "copy"
        errf = tempfile.TemporaryFile()
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=errf)
        self.procs[r["id"]] = (proc, errf)
        r.update(state="recording", file=name, began=time.time())

    def _finish(self, r):
        proc, errf = self.procs.pop(r["id"])
        errf.seek(0)
        err = errf.read().decode("utf-8", "replace").strip()[-300:]
        errf.close()
        path = os.path.join(self.dir, r["file"])
        size = os.path.getsize(path) if os.path.exists(path) else 0
        early = time.time() < r["end"] - 30
        if r.get("stop") or (proc.returncode == 0 and not early):
            r["state"] = "done"
        else:
            r["state"] = "failed"
            r["error"] = err or "stream ended early"
        if size == 0:
            r["file"] = None
            try:
                os.remove(path)
            except OSError:
                pass
            if r.get("codec") != "copy" and time.time() < r["end"]:
                # encoder produced nothing (driver hiccup?): retry as a plain copy
                r.update(state="scheduled", force_copy=True, error="")
                return
        r["size"] = size

    def view(self):
        out = []
        with self.lock:
            for r in self.recs:
                v = dict(r)
                if r["state"] == "recording" and r.get("file"):
                    try:
                        v["size"] = os.path.getsize(os.path.join(self.dir, r["file"]))
                    except OSError:
                        pass
                v.pop("stop", None)
                v.pop("force_copy", None)
                out.append(v)
        return sorted(out, key=lambda v: (v["state"] not in ACTIVE, v["start"]))

    def shutdown(self):
        with self.lock:
            for rid, (proc, _) in list(self.procs.items()):
                proc.send_signal(signal.SIGINT)
            for rid, (proc, _) in list(self.procs.items()):
                try:
                    proc.wait(10)
                except subprocess.TimeoutExpired:
                    proc.kill()
            for r in self.recs:
                if r["state"] == "recording":
                    r["state"] = "done"
            self._save()


# ------------------------------------------------- media-server feeds
def _xml_time(ts):
    return time.strftime("%Y%m%d%H%M%S +0000", time.gmtime(ts))


def build_m3u(chans, base, first=1):
    """IPTV playlist for Plex / Channels DVR. Skips channels known to be dead."""
    out = ['#EXTM3U url-tvg="%s/epg.xml"' % base]
    n = first - 1
    for c in chans:
        if c.get("supported") is False:
            continue
        n += 1
        name = c["name"].replace('"', "'")
        out.append(f'#EXTINF:-1 channel-id="{c["slug"]}" tvg-id="{c["slug"]}" '
                   f'tvg-name="{name}" tvg-chno="{n}" tvg-logo="{c.get("logo", "")}" '
                   f'group-title="News",{name}')
        out.append(f"{base}/live/{c['slug']}.m3u8")
    return "\n".join(out) + "\n"


def build_xmltv(chans, now=None, back_h=3, days=7):
    """XMLTV guide covering [now-back_h, now+days]."""
    from xml.sax.saxutils import escape, quoteattr
    now = now or time.time()
    w0 = int(now - back_h * 3600)
    w1 = int(now + days * 86400)
    out = ['<?xml version="1.0" encoding="UTF-8"?>',
           '<tv generator-info-name="news-streamer">']
    live = [c for c in chans if c.get("supported") is not False]
    for c in live:
        icon = f'<icon src={quoteattr(c["logo"])}/>' if c.get("logo") else ""
        out.append(f'<channel id={quoteattr(c["slug"])}>'
                   f'<display-name>{escape(c["name"])}</display-name>{icon}</channel>')
    for c in live:
        if not has_schedule(c):
            continue
        for a in schedule_window(c, w0, w1):
            out.append(f'<programme start="{_xml_time(a["start"])}" '
                       f'stop="{_xml_time(a["end"])}" channel={quoteattr(c["slug"])}>'
                       f'<title>{escape(a["title"])}</title>')
            d = a.get("desc") or ("Hosted by " + a["host"] if a.get("host") else "")
            if d:
                out.append(f'<desc>{escape(d)}</desc>')
            if a.get("category"):
                out.append(f'<category>{escape(a["category"])}</category>')
            out.append("</programme>")
    out.append("</tv>")
    return "\n".join(out) + "\n"


class App:
    def __init__(self, port):
        self.port = port
        self.sessions = Sessions()
        self.casts = {}  # tv ip -> CastClient
        self.seen_tvs = set()  # IPs discovery has found; web requests may only drive these
        self.channels = None
        self.dvr = None
        self.live = {}  # slug -> (sid, created); reused by /live/<slug>.m3u8
        self._chans_lock = threading.Lock()

    def chans(self):
        with self._chans_lock:
            if self.channels is None:
                chans = list_channels()
                for c in chans:
                    c["supported"] = None
                self.channels = chans
                # probe in background; fills c["supported"] in place
                threading.Thread(target=probe_channels, args=(chans,),
                                 daemon=True).start()
                threading.Thread(target=self._refresh_loop, daemon=True).start()
                threading.Thread(target=self._openepg_loop, daemon=True).start()
            return self.channels

    def _openepg_loop(self):
        """Open EPG guides: once at start, then once a day."""
        while True:
            try:
                update_openepg(self.channels)
            except Exception as e:
                print("open-epg:", e, file=sys.stderr)
            time.sleep(OPENEPG_EVERY)

    def _refresh_loop(self):
        """Schedules go stale: re-read every channel page and network site."""
        while True:
            failed = any(c["slug"] in SCHEDULE_SOURCES and not c.get("official_ok")
                         for c in self.channels)
            time.sleep(600 if failed else 6 * 3600)  # retry failures soon
            try:
                probe_channels(self.channels)
            except Exception as e:
                print("refresh:", e, file=sys.stderr)

    def my_ip(self, tv_ip):
        if os.environ.get("NEWS_STREAMER_HOST"):  # behind Docker NAT: advertise the host's LAN IP
            return os.environ["NEWS_STREAMER_HOST"]
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect((tv_ip, 9))
        ip = s.getsockname()[0]
        s.close()
        return ip

    def known_tv(self, tv_ip):
        """For web requests: only a TV this server found or was told about may be
        driven, or the Cast client would connect to any address a request names.
        (The CLI passes --tv straight through; that is the user's own shell.)"""
        tv_ip = str(tv_ip)
        if tv_ip in set(manual_tv_ips()) | self.seen_tvs:
            return tv_ip
        self.seen_tvs |= {t["ip"] for t in discover_tvs()}  # may have appeared since
        if tv_ip not in self.seen_tvs:
            raise ValueError("unknown TV: " + tv_ip[:64])
        return tv_ip

    def cast(self, tv_ip, channel):
        chan = match_channel(self.chans(), channel)
        sid = self.sessions.create(chan["url"])
        url = f"http://{self.my_ip(tv_ip)}:{self.port}/s/{sid}/index.m3u8"
        self.cast_media(tv_ip, url, chan["name"])
        return chan["name"], url

    def live_session(self, slug, max_age=1800):
        """Session id for a channel, reused so media servers share one upstream."""
        chan = match_channel(self.chans(), slug)
        with self._chans_lock:
            sid, t = self.live.get(chan["slug"], (None, 0))
        if sid is None or time.time() - t > max_age:
            sid = self.sessions.create(chan["url"])
            with self._chans_lock:
                self.live[chan["slug"]] = (sid, time.time())
        return sid

    def cast_media(self, tv_ip, url, title, content_type="application/x-mpegURL",
                   stream_type="LIVE"):
        old = self.casts.pop(tv_ip, None)
        if old:
            old.close()
        cc = CastClient(tv_ip)
        try:
            cc.load(url, content_type, title, stream_type)
        except Exception:
            cc.close()
            raise
        self.casts[tv_ip] = cc
        save_last_tv(tv_ip)

    def play_recording(self, tv_ip, rid):
        r = self.dvr.get(rid)
        if not r or not self.dvr.path(rid):
            raise ValueError("recording file not found")
        url = f"http://{self.my_ip(tv_ip)}:{self.port}/rec/{rid}.mp4"
        self.cast_media(tv_ip, url, f"{r['title']} ({r['channel']})",
                        "video/mp4", "BUFFERED")

    def stop(self, tv_ip):
        cc = self.casts.pop(tv_ip, None)
        if cc is None or not cc.alive:
            cc = CastClient(tv_ip)
        try:
            return cc.stop_app()
        finally:
            cc.close()


MAX_BODY = 64 * 1024  # API bodies are a few dozen bytes
# The page is one inline script and stylesheet; it loads logos from anywhere (scraped
# favicons) and nothing else, and may not be framed (clickjacking the Cast/Delete buttons).
PAGE_CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
            "img-src * data:; connect-src 'self'; form-action 'none'; base-uri 'none'; "
            "frame-ancestors 'none'")


def make_handler(app):
    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 30  # a stalled client must not hold a thread forever

        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype="application/json", cors=False):
            if isinstance(body, (dict, list)):
                body = json.dumps(body)
            if isinstance(body, str):
                body = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            if ctype.startswith("text/html"):
                self.send_header("Content-Security-Policy", PAGE_CSP)
                self.send_header("X-Frame-Options", "DENY")
            if cors:  # the TV's receiver needs it on streams only
                self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _base(self):
            return "http://" + (self.headers.get("Host") or f"{app.my_ip('8.8.8.8')}:{app.port}")

        def _host_ok(self):
            if host_allowed(self.headers.get("Host"), [os.environ.get("NEWS_STREAMER_HOST", "")]):
                return True
            self._send(403, {"error": "unexpected Host header"})
            return False

        def do_OPTIONS(self):
            if not self._host_ok():
                return
            self.send_response(204)
            if self.path.startswith(("/s/", "/rec/")):
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Headers", "*")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_HEAD(self):
            self.do_GET()  # _send/_file omit the body when command == "HEAD"

        def do_GET(self):
            if not self._host_ok():
                return
            try:
                p = urllib.parse.urlparse(self.path)
                if p.path == "/":
                    self._send(200, INDEX_HTML, "text/html; charset=utf-8")
                elif p.path in ("/playlist.m3u", "/channels.m3u"):
                    q = urllib.parse.parse_qs(p.query)
                    first = int(q.get("start", ["1"])[0])
                    self._send(200, build_m3u(app.chans(), self._base(), first),
                               "audio/x-mpegurl; charset=utf-8")
                elif p.path in ("/epg.xml", "/xmltv.xml"):
                    self._send(200, build_xmltv(app.chans()), "application/xml; charset=utf-8")
                elif p.path.startswith("/live/") and p.path.endswith(".m3u8"):
                    sid = app.live_session(p.path[6:-5])
                    self.send_response(302)
                    self.send_header("Location", f"/s/{sid}/index.m3u8")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                elif p.path == "/api/guide":
                    self._send(200, guide_view(app.chans()))
                elif p.path == "/api/tvs":
                    self._send(200, pin_last_tv([t for t in discover_tvs() if t["video"]]))
                elif p.path == "/api/encoder":
                    enc = get_encoder()
                    self._send(200, {"name": enc["name"] if enc else "copy",
                                     "label": enc["label"] if enc else "Copied (not re-encoded)"})
                elif p.path == "/api/recordings":
                    self._send(200, app.dvr.view() if app.dvr else [])
                elif p.path.startswith("/rec/"):
                    self._file(p.path[5:].removesuffix(".mp4"))
                elif p.path.startswith("/s/"):
                    self._proxy(p)
                else:
                    self._send(404, {"error": "not found"})
            except (BrokenPipeError, ConnectionResetError):
                pass
            except ChannelNotFound as e:
                self._send(404, {"error": str(e)})
            except Exception as e:
                try:
                    self._send(502, {"error": str(e)})
                except OSError:
                    pass

        def _same_origin_json(self):
            """Block cross-site POSTs: need a JSON body and, from a browser, our own Origin."""
            if not (self.headers.get("Content-Type") or "").lower().startswith("application/json"):
                return False
            if self.headers.get("Sec-Fetch-Site") not in (None, "same-origin", "none"):
                return False  # the browser says another site (or just another origin) sent this
            origin = self.headers.get("Origin")
            return not origin or urllib.parse.urlparse(origin).netloc == self.headers.get("Host")

        def do_POST(self):
            if not self._host_ok():
                return
            try:
                if not self._same_origin_json():
                    return self._send(403, {"error": "cross-site or non-JSON request refused"})
                n = int(self.headers.get("Content-Length") or 0)
                if not 0 <= n <= MAX_BODY:
                    self.close_connection = True
                    return self._send(413, {"error": "request body too large"})
                body = json.loads(self.rfile.read(n) or b"{}")
                if not isinstance(body, dict):
                    raise ValueError("expected a JSON object")
                if self.path in ("/api/tvs/add", "/api/tvs/remove"):
                    (add_manual_tv if self.path.endswith("add") else remove_manual_tv)(body.get("ip"))
                    self._send(200, {"ok": True})
                elif self.path == "/api/cast":
                    name, url = app.cast(app.known_tv(body["tv"]), body["channel"])
                    self._send(200, {"ok": True, "name": name, "url": url})
                elif self.path == "/api/stop":
                    self._send(200, {"ok": True, "stopped": app.stop(app.known_tv(body["tv"]))})
                elif self.path.startswith("/api/record") or self.path == "/api/play":
                    if app.dvr is None:
                        raise ValueError("recording is only available with: serve")
                    self._dvr_post(body)
                else:
                    self._send(404, {"error": "not found"})
            except (ValueError, KeyError, TypeError) as e:  # bad or incomplete request body
                self._send(400, {"error": str(e) or "bad request"})
            except Exception as e:
                self._send(500, {"error": str(e)})

        def _dvr_post(self, body):
            if self.path == "/api/record":
                chan = match_channel(app.chans(), body["slug"])
                rec = app.dvr.add(chan, str(body["title"])[:120],
                                  float(body["start"]), float(body["end"]))
                self._send(200, rec)
            elif self.path == "/api/record/cancel":
                app.dvr.cancel(body["id"])
                self._send(200, {"ok": True})
            elif self.path == "/api/record/delete":
                app.dvr.delete(body["id"])
                self._send(200, {"ok": True})
            elif self.path == "/api/play":
                app.play_recording(app.known_tv(body["tv"]), body["id"])
                self._send(200, {"ok": True})
            else:
                self._send(404, {"error": "not found"})

        def _file(self, rid):
            path = app.dvr.path(rid) if app.dvr else None
            if not path:
                return self._send(404, {"error": "no such recording"})
            size = os.path.getsize(path)
            start, end = 0, size - 1
            m = re.match(r"bytes=(\d*)-(\d*)$", self.headers.get("Range", ""))
            code = 200
            if m and (m.group(1) or m.group(2)):
                if m.group(1):
                    start = int(m.group(1))
                    end = int(m.group(2)) if m.group(2) else size - 1
                else:
                    start = max(0, size - int(m.group(2)))
                end = min(end, size - 1)
                if start > end:
                    self.send_response(416)
                    self.send_header("Content-Range", f"bytes */{size}")
                    self.send_header("Content-Length", "0")
                    return self.end_headers()
                code = 206
            self.send_response(code)
            self.send_header("Content-Type", "video/mp4")
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Length", str(end - start + 1))
            if code == 206:
                self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
            self.send_header("Access-Control-Allow-Origin", "*")  # TV receiver plays recordings
            self.send_header("Access-Control-Expose-Headers", "Content-Range, Content-Length")
            self.end_headers()
            if self.command == "HEAD":
                return
            left = end - start + 1
            try:
                with open(path, "rb") as f:
                    f.seek(start)
                    while left > 0:
                        chunk = f.read(min(262144, left))
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        left -= len(chunk)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def _proxy(self, p):
            parts = p.path.split("/")  # '', 's', sid, rest
            sid = parts[2]
            s = app.sessions.get(sid)
            if not s:
                return self._send(404, {"error": "unknown session"})
            if parts[3:] == ["index.m3u8"]:
                target = s["root"]
            else:
                q = urllib.parse.parse_qs(p.query)
                target = q.get("u", [None])[0]
                if not target:
                    return self._send(400, {"error": "missing u"})
                if not hmac.compare_digest(q.get("sig", [""])[0], sign_url(sid, target)):
                    return self._send(403, {"error": "bad signature"})
            try:
                data, ctype = http_get(target, referer=s["ref"], public_only=True)
            except ValueError as e:
                return self._send(403, {"error": str(e)})
            except urllib.error.HTTPError as e:
                if e.code in (401, 403) and target == s["root"]:
                    s = app.sessions.refresh(sid)
                    target = s["root"]
                    data, ctype = http_get(target, referer=s["ref"], public_only=True)
                else:
                    return self._send(e.code, {"error": f"upstream {e.code}"})
            if data[:7] == b"#EXTM3U":
                text = rewrite_playlist(data.decode("utf-8", "replace"), target, sid)
                return self._send(200, text, "application/vnd.apple.mpegurl", cors=True)
            self._send(200, data, ctype or "application/octet-stream", cors=True)

    return H


def serve(port, dvr=False):
    app = App(port)
    if dvr:
        app.dvr = DVR(app)
        threading.Thread(target=get_encoder, daemon=True).start()  # probe once, early
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", port), make_handler(app))
    srv.daemon_threads = True
    if dvr:  # web UI: verify streams now, not on first page load
        def warm():
            try:
                app.chans()
            except Exception as e:
                print("startup probe failed (will retry on first request):", e, file=sys.stderr)
        threading.Thread(target=warm, daemon=True).start()
    return app, srv


# ---------------------------------------------------------------------- CLI
def firewall_hint(port):
    print(f"If the TV cannot load the stream, open the port:\n"
          f"  sudo firewall-cmd --add-port={port}/tcp   (temporary until reboot)")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8787, help="local proxy/web port")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("channels")
    sub.add_parser("tvs")
    c = sub.add_parser("cast")
    c.add_argument("channel")
    c.add_argument("--tv")
    st = sub.add_parser("stop")
    st.add_argument("--tv")
    sub.add_parser("serve")
    a = ap.parse_args(argv)

    if a.cmd == "channels":
        for c in probe_channels(list_channels()):
            print(f"{'OK ' if c['supported'] else '-- '} {c['slug']:40} {c['name']}")
    elif a.cmd == "tvs":
        tvs = discover_tvs()
        if not tvs:
            print("no TVs found")
        for t in tvs:
            print(f"{t['ip']:16} {t['name']}  {t['model']}")
    elif a.cmd == "stop":
        tv = pick_tv(a.tv)
        app = App(a.port)
        print("stopped" if app.stop(tv["ip"]) else "nothing was playing")
    else:
        app, srv = serve(a.port, dvr=(a.cmd == "serve"))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        if a.cmd == "serve":
            print(f"Web UI: http://{app.my_ip('8.8.8.8')}:{a.port}/  (Ctrl-C quits)")
            print(f"Recordings: {REC_DIR}")
            base = f"http://{app.my_ip('8.8.8.8')}:{a.port}"
            print(f"Plex / Channels DVR:  M3U {base}/playlist.m3u   EPG {base}/epg.xml")
            firewall_hint(a.port)
        else:
            tv = pick_tv(a.tv)
            try:
                name, url = app.cast(tv["ip"], a.channel)
            except ChannelNotFound as e:
                sys.exit(str(e))
            print(f"Casting {name} to {tv['name']}\n  {url}\nCtrl-C stops.")
            firewall_hint(a.port)
        signal.signal(signal.SIGTERM, signal.default_int_handler)  # kill = Ctrl-C
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            if app.dvr:
                app.dvr.shutdown()
            if a.cmd == "cast":
                try:
                    app.stop(tv["ip"])
                except Exception:
                    pass
            print()


if __name__ == "__main__":
    main()
