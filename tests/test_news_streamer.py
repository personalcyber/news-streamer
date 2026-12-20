import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import news_streamer as ns  # noqa: E402


class Scrape(unittest.TestCase):
    def test_links(self):
        h = ('<a href="https://www.livenewsmag.com/c-span-live-stream/">x</a>'
             '<a href="https://www.livenewsmag.com/about-us/">x</a>'
             '<a href="https://www.livenewsmag.com/category/american/">x</a>'
             '<a href="https://livenewsmag.com/c-span-live-stream/">dup</a>'
             '<a href="https://www.livenewsmag.com/page/2/">x</a>')
        self.assertEqual([s for s, _ in ns.parse_channel_links(h)],
                         ["c-span-live-stream"])

    def test_m3u8_escaped(self):
        h = r'var s="https:\/\/cdn.x.org\/a\/index.m3u8?t=1&amp;h=2";'
        self.assertEqual(ns.find_m3u8(h), "https://cdn.x.org/a/index.m3u8?t=1&h=2")

    def test_m3u8_none(self):
        self.assertIsNone(ns.find_m3u8("<iframe src='x'></iframe>"))

    def test_iframes(self):
        self.assertEqual(ns.find_iframes('<iframe width=1 src="http://a/b">'),
                         ["http://a/b"])


class Playlist(unittest.TestCase):
    def test_rewrite(self):
        pl = ('#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI="key.bin"\n'
              '#EXTINF:4,\nseg1.ts\nhttps://o.com/seg2.ts?a=1\n')
        out = ns.rewrite_playlist(pl, "https://h.com/live/index.m3u8", "7")
        self.assertIn("/s/7/p?u=https%3A%2F%2Fh.com%2Flive%2Fseg1.ts", out)
        self.assertIn("https%3A%2F%2Fo.com%2Fseg2.ts%3Fa%3D1", out)
        self.assertIn('URI="/s/7/p?u=https%3A%2F%2Fh.com%2Flive%2Fkey.bin&sig=', out)
        self.assertIn("#EXTINF:4,", out)


class Cast(unittest.TestCase):
    def test_roundtrip(self):
        raw = ns.encode_cast_message("sender-0", "receiver-0", ns.NS_CONN,
                                     '{"type":"CONNECT"}')
        m = ns.decode_cast_message(raw)
        self.assertEqual((m["src"], m["dst"], m["ns"], m["payload"]),
                         ("sender-0", "receiver-0", ns.NS_CONN, '{"type":"CONNECT"}'))

    def test_long_payload_varint(self):
        p = "x" * 300
        m = ns.decode_cast_message(ns.encode_cast_message("a", "b", "c", p))
        self.assertEqual(m["payload"], p)


def _name(n):
    return b"".join(bytes([len(x)]) + x.encode() for x in n.split(".")) + b"\0"


def _rr(name, typ, rd):
    return _name(name) + struct.pack(">HHIH", typ, 1, 120, len(rd)) + rd


class Mdns(unittest.TestCase):
    def test_parse(self):
        inst = "Den._googlecast._tcp.local"
        host = "abc.local"
        pkt = struct.pack(">6H", 0, 0x8400, 0, 4, 0, 0)
        pkt += _rr("_googlecast._tcp.local", 12, _name(inst))
        pkt += _rr(inst, 33, struct.pack(">HHH", 0, 0, 8009) + _name(host))
        txt = b"fn=Living Room"
        pkt += _rr(inst, 16, bytes([len(txt)]) + txt)
        pkt += _rr(host, 1, bytes([192, 168, 1, 5]))
        recs = {(n, t): v for n, t, v in ns.parse_mdns(pkt)}
        self.assertEqual(recs[(inst, 33)], (host, 8009))
        self.assertEqual(recs[(inst, 16)], {"fn": "Living Room"})
        self.assertEqual(recs[(host, 1)], "192.168.1.5")


class Schedule(unittest.TestCase):
    TABLE = ("<p>Weekdays Program</p><table><tr><td>Sr</td><td>Program</td><td>Timing</td>"
             "<td>Category</td></tr>"
             "<tr><td>1</td><td>Early</td><td>5:00AM</td><td>Morning</td></tr>"
             "<tr><td>2</td><td>Midday</td><td>12:00PM</td><td>News</td></tr></table>"
             "<p>Weekend</p><table><tr><td>Program</td><td>Time</td></tr>"
             "<tr><td>Brunch</td><td>Saturday at 10:00AM Sunday at 11:00AM</td></tr></table>")

    def test_parse_days_and_times(self):
        sl = ns.parse_schedule(self.TABLE)
        got = [(s["title"], s["days"], s["start"]) for s in sl]
        self.assertIn(("Early", [0, 1, 2, 3, 4], 300), got)
        self.assertIn(("Midday", [0, 1, 2, 3, 4], 720), got)
        self.assertIn(("Brunch", [5], 600), got)
        self.assertIn(("Brunch", [6], 660), got)

    def test_untagged_times_move_forward(self):
        t, _ = ns.parse_times("9:15", None, None)
        self.assertEqual(t[0][1], 9 * 60 + 15)
        t, _ = ns.parse_times("1:30", None, 13 * 60)
        self.assertEqual(t[0][1], 13 * 60 + 30)

    def test_dayless_table_keeps_first_day(self):
        h = ("<table><tr><td>Program</td><td>Timing</td></tr>"
             "<tr><td>A</td><td>6:00 AM</td></tr><tr><td>B</td><td>8:00 PM</td></tr>"
             "<tr><td>C</td><td>9:00 AM</td></tr></table>")
        self.assertEqual([s["title"] for s in ns.parse_schedule(h)], ["A", "B"])

    def test_msnbc_rows(self):
        h = ('<div class="msnbc-program-row"><div class="msnbc-program-time"> 6:00 AM </div>'
             '<div class="msnbc-program-info"><div class="msnbc-program-title"> Morning Joe </div>'
             '<div class="msnbc-program-host"> Joe </div></div>'
             '<div class="msnbc-program-status"> LIVE </div></div>')
        sl = ns.parse_schedule(h)
        self.assertEqual((sl[0]["title"], sl[0]["host"], sl[0]["start"]), ("Morning Joe", "Joe", 360))

    def test_window(self):
        import datetime, zoneinfo
        tz = zoneinfo.ZoneInfo("America/New_York")
        c = {"tz": "America/New_York", "schedule": ns.parse_schedule(self.TABLE)}
        mon = datetime.datetime(2026, 12, 14, 0, 0, tzinfo=tz)  # a Monday
        w0, w1 = mon.timestamp() + 3 * 3600, mon.timestamp() + 19 * 3600
        got = [(r["title"], r["start"] - mon.timestamp(), r["end"] - mon.timestamp())
               for r in ns.schedule_window(c, w0, w1)]
        # length unknown: each program is capped at 3 hours
        self.assertEqual(got, [("Early", 5 * 3600, 8 * 3600), ("Midday", 12 * 3600, 15 * 3600)])

    def test_window_weekend_slot(self):
        import datetime, zoneinfo
        tz = zoneinfo.ZoneInfo("America/New_York")
        c = {"tz": "America/New_York", "schedule": ns.parse_schedule(self.TABLE)}
        sat = datetime.datetime(2026, 12, 19, 0, 0, tzinfo=tz)
        w = ns.schedule_window(c, sat.timestamp(), sat.timestamp() + 86400)
        self.assertEqual([r["title"] for r in w], ["Brunch"])

    def test_guide_view_shape(self):
        c = {"slug": "x", "name": "X", "url": "u", "tz": "America/New_York", "tz_stated": True,
             "supported": True, "schedule": ns.parse_schedule(self.TABLE)}
        g = ns.guide_view([c, {"slug": "y", "name": "Y", "url": "u"}], now=1_800_000_000)
        self.assertEqual(g["end"] - g["start"], 16 * 3600)
        self.assertTrue(g["start"] <= g["now"] < g["end"])
        self.assertIsNone(g["channels"][1]["has_schedule"])


class OfficialSchedules(unittest.TestCase):
    def test_cnn(self):
        h = ('<div class="tv-schedule__entry tv-schedule__entry-region-N"\n id="2026-12-17T23:00:00.000Z">'
             '<div class="tv-schedule__entry-title"><a href="x">The Lead</a> </div>'
             '<div class="tv-schedule__entry-duration">60</div>'
             '<div class="tv-schedule__entry-description">Jake &amp; co</div></div>'
             '<div class="tv-schedule__entry tv-schedule__entry-region-LA" id="2026-12-17T23:00:00.000Z">'
             '<div class="tv-schedule__entry-title"><a>Other</a></div>'
             '<div class="tv-schedule__entry-duration">30</div></div>')
        a = ns.parse_cnn_schedule(h)["airings"]
        self.assertEqual([(x["title"], x["end"] - x["start"], x["desc"]) for x in a],
                         [("The Lead", 3600, "Jake & co")])
        self.assertEqual(a[0]["start"], 1797548400.0)

    def test_msnow(self):
        h = ("<p>Morning Joe</p><p>Weekdays at 6AM ET</p>"
             "<p>Deadline: White House with Nicolle Wallace</p><p>Weeknights at 4PM &amp; 7PM ET</p>"
             "<p>The Briefing with Jen Psaki</p><p>Tuesdays \u2013 Fridays at 9PM ET</p>"
             "<p>The Weekend</p><p>Weekends at 7AM ET</p>")
        got = {(x["title"], x["start"], tuple(x["days"])): x["host"]
               for x in ns.parse_msnow_schedule(h)["schedule"]}
        self.assertIn(("Morning Joe", 360, (0, 1, 2, 3, 4)), got)
        self.assertEqual(got[("Deadline: White House", 960, (0, 1, 2, 3, 4))], "Nicolle Wallace")
        self.assertIn(("Deadline: White House", 1140, (0, 1, 2, 3, 4)), got)
        self.assertIn(("The Briefing", 1260, (1, 2, 3, 4)), got)
        self.assertIn(("The Weekend", 420, (5, 6)), got)

    def test_cspan(self):
        h = ('<section class="schedule-day" id="2026-12-17"><ul class=\'programs\'>'
             '<li> <span class="time"><time>7:00am</time></span> <h4 class="title"><a><em>Washington Journal:</em> Dec 17</a></h4>'
             '<div><span class="duration">2 hours, 0 minute</span></div></li>'
             '<li> <span class="time"><time>9:30pm</time></span> <h4 class="title"><a>Evening</a></h4>'
             '<div><span class="duration">1 hour, 30 minute</span></div></li></ul>')
        a = ns.parse_cspan_schedule(h)["airings"]
        self.assertEqual([(x["title"], (x["end"] - x["start"]) / 60) for x in a],
                         [("Washington Journal: Dec 17", 120.0), ("Evening", 90.0)])

    def test_cw(self):
        h = ("<p>today Dec 17</p><p>8:00PM-9:00PM</p><p>Masters Of Illusion</p><p>New!</p>"
             "<p>Saturday Dec 19</p><p>11:00PM-1:00AM</p><p>Late Movie</p>")
        a = ns.parse_cw_schedule(h)["airings"]
        self.assertEqual([(x["title"], (x["end"] - x["start"]) / 3600) for x in a],
                         [("Masters Of Illusion", 1.0), ("Late Movie", 2.0)])
        self.assertEqual((a[1]["start"] - a[0]["start"]) / 86400, 2 + 3 / 24)  # Dec 17 8PM -> Dec 19 11PM

    def test_window_uses_airings_and_caps_recurring(self):
        c = {"tz": "America/New_York", "airings": [{"start": 100.0, "end": 200.0, "title": "A",
             "category": "", "host": "", "desc": ""}]}
        self.assertEqual(len(ns.schedule_window(c, 150, 400)), 1)
        self.assertEqual(ns.schedule_window(c, 300, 400), [])
        import datetime, zoneinfo
        tz = zoneinfo.ZoneInfo("America/New_York")
        r = {"tz": "America/New_York", "schedule": [{"title": "X", "category": "", "host": "",
             "days": None, "start": 360}]}
        mon = datetime.datetime(2026, 12, 14, tzinfo=tz).timestamp()
        w = ns.schedule_window(r, mon, mon + 86400)
        self.assertEqual(w[0]["end"] - w[0]["start"], 3 * 3600)


class LastTv(unittest.TestCase):
    def test_pin(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            old = ns.CONFIG_DIR
            ns.CONFIG_DIR = d
            try:
                self.assertIsNone(ns.load_last_tv())
                tvs = [{"ip": "1.1.1.1"}, {"ip": "2.2.2.2"}, {"ip": "3.3.3.3"}]
                self.assertEqual([t["ip"] for t in ns.pin_last_tv(tvs)], ["1.1.1.1", "2.2.2.2", "3.3.3.3"])
                ns.save_last_tv("3.3.3.3")
                out = ns.pin_last_tv(tvs)
                self.assertEqual([t["ip"] for t in out], ["3.3.3.3", "1.1.1.1", "2.2.2.2"])
                self.assertTrue(out[0]["last"] and not out[1]["last"])
            finally:
                ns.CONFIG_DIR = old


class Reencode(unittest.TestCase):
    def test_target_kbps(self):
        self.assertEqual(ns.target_kbps("#EXT-X-STREAM-INF:BANDWIDTH=750699"), int((750 - 130) * 0.65))
        self.assertEqual(ns.target_kbps(None), int(700 * 0.65))
        self.assertEqual(ns.target_kbps("BANDWIDTH=300000"), 250)  # floor

    def test_cmd_copy_and_encode(self):
        c = ns.build_record_cmd("http://x/i.m3u8", "o.mp4", 60)
        self.assertEqual(c[c.index("-c:v") + 1], "copy")
        enc = {"pre": ["-vaapi_device", "/dev/dri/renderD128"], "vf": ["-vf", "format=nv12,hwupload"],
               "args": ["-c:v", "hevc_vaapi", "-b:v", "{kbps}"]}
        c = ns.build_record_cmd("http://x/i.m3u8", "o.mp4", 60, enc, 400)
        self.assertEqual(c[c.index("-b:v") + 1], "400k")
        self.assertLess(c.index("-vaapi_device"), c.index("-i"))   # device before input
        self.assertGreater(c.index("-vf"), c.index("-i"))          # filter after input
        self.assertEqual(c[c.index("-c:a") + 1], "copy")
        self.assertEqual(c[-1], "o.mp4")



class Reachable(unittest.TestCase):
    def _run(self, effect):
        from unittest import mock
        with mock.patch.object(ns, "http_get", side_effect=effect):
            return ns.stream_reachable("http://x/a.m3u8", "http://r/")

    def test_playlist_ok(self):
        self.assertTrue(self._run(lambda *a, **k: (b"#EXTM3U\n", "")))

    def test_dns_failure(self):
        import urllib.error
        self.assertFalse(self._run(urllib.error.URLError("Name or service not known")))

    def test_not_a_playlist(self):
        self.assertFalse(self._run(lambda *a, **k: (b"<html>", "")))

    def test_forbidden_counts_ok(self):
        import urllib.error
        self.assertTrue(self._run(urllib.error.HTTPError("u", 403, "x", {}, None)))
        self.assertFalse(self._run(urllib.error.HTTPError("u", 404, "x", {}, None)))

class Feeds(unittest.TestCase):
    chans = [{"slug": "cnn", "name": 'CNN "US"', "supported": True, "logo": "http://l/a.png?x=1&y=2",
              "tz": "America/New_York", "airings": [
                  {"start": 1000, "end": 2000, "title": "A & B", "category": "News",
                   "host": "", "desc": ""}]},
             {"slug": "dead", "name": "Dead", "supported": False}]

    def test_m3u(self):
        m = ns.build_m3u(self.chans, "http://h:1")
        self.assertIn("url-tvg=\"http://h:1/epg.xml\"", m)
        self.assertIn("http://h:1/live/cnn.m3u8", m)
        self.assertNotIn("dead", m)

    def test_logo(self):
        import xml.etree.ElementTree as ET
        self.assertIn('tvg-logo="http://l/a.png?x=1&y=2"', ns.build_m3u(self.chans, "http://h:1"))
        x = ET.fromstring(ns.build_xmltv(self.chans, now=1500))
        self.assertEqual(x.find("channel/icon").get("src"), "http://l/a.png?x=1&y=2")

    def test_m3u_start(self):
        self.assertIn('tvg-chno="50"', ns.build_m3u(self.chans, "http://h:1", 50))

    def test_xmltv(self):
        import xml.etree.ElementTree as ET
        x = ET.fromstring(ns.build_xmltv(self.chans, now=1500, back_h=1, days=1))
        self.assertEqual([c.get("id") for c in x.findall("channel")], ["cnn"])
        p = x.find("programme")
        self.assertEqual(p.find("title").text, "A & B")
        self.assertEqual(p.get("start"), "19700101001640 +0000")


class OpenEpg(unittest.TestCase):
    def test_parse_and_precedence(self):
        import gzip, tempfile
        x = (b'<tv><channel id="A.us"/><programme start="20261217040000 +0000" '
             b'stop="20261217050000 +0000" channel="A.us"><title>T</title>'
             b'<desc>D</desc></programme><programme start="20261217040000 +0000" '
             b'stop="20261217050000 +0000" channel="B.us"><title>X</title></programme></tv>')
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "u.xml.gz")
            with gzip.open(p, "wb") as f:
                f.write(x)
            got = ns.parse_openepg(p, {"A.us"})
        self.assertEqual(len(got["A.us"]), 1)
        a = got["A.us"][0]
        self.assertEqual((a["title"], a["desc"], a["end"] - a["start"]), ("T", "D", 3600))
        c = {"epg_airings": [a], "schedule": []}
        self.assertTrue(ns.has_schedule(c))
        self.assertEqual(len(ns.schedule_window(c, a["start"] - 10, a["end"] + 10)), 1)
        c["airings"] = [dict(a, title="official")]
        self.assertEqual(ns.schedule_window(c, a["start"] - 10, a["end"] + 10)[0]["title"], "official")


class Security(unittest.TestCase):
    def test_sign(self):
        a = ns.sign_url("1", "http://x/a")
        self.assertEqual(a, ns.sign_url("1", "http://x/a"))
        self.assertNotEqual(a, ns.sign_url("2", "http://x/a"))
        self.assertNotEqual(a, ns.sign_url("1", "file:///etc/passwd"))

    def test_scheme(self):
        with self.assertRaises(ValueError):
            ns.http_get("file:///etc/passwd")

    def test_dns_loop(self):
        buf = b"\xc0\x00"  # pointer to itself
        with self.assertRaises(ValueError):
            ns._dns_name(buf, 0)
        self.assertEqual(ns._dns_name(b"\x03abc\x00", 0), ("abc", 5))


class ManualTvs(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.d = tempfile.TemporaryDirectory()
        self.old = ns.CONFIG_DIR
        ns.CONFIG_DIR = self.d.name
        os.environ["NEWS_STREAMER_TVS"] = "10.0.0.5, bogus"

    def tearDown(self):
        ns.CONFIG_DIR = self.old
        os.environ.pop("NEWS_STREAMER_TVS", None)
        self.d.cleanup()

    def test_list(self):
        ns.add_manual_tv("192.168.1.20")
        ns.add_manual_tv("192.168.1.20")
        self.assertEqual(ns.manual_tv_ips(), ["10.0.0.5", "192.168.1.20"])
        ns.remove_manual_tv("192.168.1.20")
        self.assertEqual(ns.manual_tv_ips(), ["10.0.0.5"])

    def test_tv_info_untrusted_reply(self):
        old = ns.http_get
        try:
            for reply in (b'{"name": 5, "detail": []}', b'{"name": ["x"], "detail": {"model_name": 3}}',
                          b'[1]', b'not json', b'{"name": "", "detail": null}'):
                ns.http_get = lambda *a, _r=reply, **k: (_r, "")
                t = ns.tv_info("10.0.0.9")
                self.assertEqual((t["name"], t["model"]), ("10.0.0.9", ""))
            ns.http_get = lambda *a, **k: (b'{"name": "Den", "detail": {"model_name": "X"}}', "")
            self.assertEqual(ns.tv_info("10.0.0.9")["name"], "Den")
        finally:
            ns.http_get = old

    def test_bad_ip(self):
        for bad in ("", "tv.local", "1.2.3", "999.1.1.1"):
            with self.assertRaises(ValueError):
                ns.add_manual_tv(bad)

    def test_host_override(self):
        os.environ["NEWS_STREAMER_HOST"] = "192.168.5.67"
        try:
            self.assertEqual(ns.App(1).my_ip("1.2.3.4"), "192.168.5.67")
        finally:
            del os.environ["NEWS_STREAMER_HOST"]


class Hardening(unittest.TestCase):
    def test_public_addresses(self):
        for bad in ("http://127.0.0.1/", "http://192.168.1.1/x", "http://169.254.169.254/",
                    "http://10.0.0.1/", "http://[::1]/", "file:///etc/passwd", "ftp://1.1.1.1/"):
            with self.assertRaises(ValueError, msg=bad):
                ns.ensure_public_url(bad)
        ns.ensure_public_url("http://93.184.216.34/")

    def test_redirect_rules(self):
        import io
        h = ns._SafeRedirect()
        req = ns.urllib.request.Request("http://93.184.216.34/a")
        for new in ("ftp://93.184.216.34/x", "file:///etc/passwd", "http://127.0.0.1:9/x", "http://192.168.1.5/"):
            with self.assertRaises(ns.urllib.error.HTTPError, msg=new):
                h.redirect_request(req, io.BytesIO(), 302, "Found", {}, new)
        self.assertIsNotNone(h.redirect_request(req, io.BytesIO(), 302, "Found", {}, "https://93.184.216.35/b"))
        lan = ns.urllib.request.Request("http://192.168.1.5/a")  # LAN device may redirect inside the LAN
        self.assertIsNotNone(h.redirect_request(lan, io.BytesIO(), 302, "Found", {}, "http://192.168.1.6/b"))

    def test_host_header(self):
        for ok in ("192.168.5.17:8787", "localhost:8787", "[::1]:8787", "mypc", "mypc.local:8787",
                   "nas.lan", "10.0.0.1", None):
            self.assertTrue(ns.host_allowed(ok), ok)
        for bad in ("evil.example.com", "evil.example.com:8787", "a.b.c", "rebind.attacker.net:8787"):
            self.assertFalse(ns.host_allowed(bad), bad)
        self.assertTrue(ns.host_allowed("tv.example.com", ["tv.example.com"]))


class Pinned(unittest.TestCase):
    def test_private_refused_at_connect(self):
        for h in ("127.0.0.1", "localhost", "192.168.1.1", "169.254.169.254"):
            with self.assertRaises(ValueError, msg=h):
                ns._connect_public(h, 80, 2)

    def test_local_server_unreachable_when_public_only(self):
        import http.server, threading
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
            def log_message(self, *a): pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        url = "http://127.0.0.1:%d/" % srv.server_port
        try:
            self.assertEqual(ns.http_get(url)[0], b"ok")
            with self.assertRaises(ValueError):
                ns.http_get(url, public_only=True)
        finally:
            srv.shutdown()

    def test_connects_only_to_checked_address(self):
        calls = []
        class Sock:
            def __init__(self, *a): pass
            def settimeout(self, t): pass
            def connect(self, addr): calls.append(addr)
            def close(self): pass
        old_gai, old_sock = ns.socket.getaddrinfo, ns.socket.socket
        ns.socket.getaddrinfo = lambda *a, **k: [
            (2, 1, 6, "", ("10.0.0.1", 80)), (2, 1, 6, "", ("93.184.216.34", 80))]
        ns.socket.socket = Sock
        try:
            ns._connect_public("cdn.example", 80, 2)
        finally:
            ns.socket.getaddrinfo, ns.socket.socket = old_gai, old_sock
        self.assertEqual(calls, [("93.184.216.34", 80)])


class WebHardening(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import threading
        os.environ["NEWS_STREAMER_NO_MDNS"] = "1"
        cls.app = ns.App(0)
        cls.app.channels = [{"slug": "abc-news", "name": "ABC News", "url": "http://x/", "supported": True}]
        cls.srv = ns.http.server.ThreadingHTTPServer(("127.0.0.1", 0), ns.make_handler(cls.app))
        cls.port = cls.srv.server_port
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def req(self, method, path, body=None, headers=None):
        import http.client
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        h = {"Content-Type": "application/json"} if method == "POST" else {}
        h.update(headers or {})
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, r, data

    def test_page_headers(self):
        code, r, _ = self.req("GET", "/")
        self.assertEqual(code, 200)
        self.assertIn("frame-ancestors 'none'", r.getheader("Content-Security-Policy"))
        self.assertEqual(r.getheader("X-Frame-Options"), "DENY")
        self.assertEqual(r.getheader("X-Content-Type-Options"), "nosniff")
        self.assertEqual(r.getheader("Referrer-Policy"), "no-referrer")

    def test_api_has_no_cors(self):
        _, r, _ = self.req("GET", "/api/guide")
        self.assertIsNone(r.getheader("Access-Control-Allow-Origin"))

    def test_cross_site_post_refused(self):
        for h in ({"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"},
                  {"Origin": "http://evil.example"}):
            code, _, _ = self.req("POST", "/api/stop", b'{"tv":"192.168.1.9"}', h)
            self.assertEqual(code, 403, h)
        code, _, _ = self.req("POST", "/api/stop", b"{}", {"Content-Type": "text/plain"})
        self.assertEqual(code, 403)

    def test_body_limits(self):
        code, _, _ = self.req("POST", "/api/stop", b"x" * (ns.MAX_BODY + 1))
        self.assertEqual(code, 413)
        code, _, _ = self.req("POST", "/api/stop", b"[1]")
        self.assertEqual(code, 400)
        code, _, _ = self.req("POST", "/api/cast", b"{}")  # missing keys
        self.assertEqual(code, 400)

    def test_only_known_tvs(self):
        for path, body in (("/api/cast", b'{"tv":"192.168.77.77","channel":"abc"}'),
                           ("/api/stop", b'{"tv":"169.254.169.254"}')):
            code, _, data = self.req("POST", path, body)
            self.assertEqual(code, 400, path)
            self.assertIn(b"unknown TV", data)

    def test_unknown_channel(self):
        with self.assertRaises(ns.ChannelNotFound):
            ns.match_channel(self.app.channels, "nope")
        code, _, _ = self.req("GET", "/live/nope.m3u8")
        self.assertEqual(code, 404)

    def test_manual_tv_must_be_private(self):
        for bad in ("8.8.8.8", "127.0.0.1"):
            with self.assertRaises(ValueError, msg=bad):
                ns.add_manual_tv(bad)

    def test_session_cap(self):
        ss = ns.Sessions()
        old = ns.resolve_stream
        ns.resolve_stream = lambda url: ("http://u/", "http://r/")
        try:
            first = ss.create("p")
            for _ in range(ns.MAX_SESSIONS):
                ss.create("p")
        finally:
            ns.resolve_stream = old
        self.assertEqual(len(ss.data), ns.MAX_SESSIONS)
        self.assertIsNone(ss.get(first))


if __name__ == "__main__":
    unittest.main()
