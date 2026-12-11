"""Tests run against a local fake site that imitates the shell's HTTP responses.

The fake pages contain only the HTML markers the scanner looks for. No part of
the real shell is used.
"""

import io
import json
import threading
import unittest
from unittest import mock
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from f35scan import fingerprints as fp
from f35scan.cli import main
from f35scan import spam
from f35scan.reputation import RateLimiter, Reputation
from f35scan.scanner import Http, Scanner, normalise_target

PANEL = (
    b"<html> <!--  </form><table class=info cellpadding=3 cellspacing=0 width=100%><tr><td width=1>"
    b"<span>Uname:<br>User:<br>Php:<br>Hdd:<br>Cwd:</span></td><td><nobr>Linux</nobr><br> --></html>"
    b"<html><head><meta http-equiv='Content-Type' content='text/html; charset=UTF-8'>"
    b"<title>victim.test - F35 Manager </title></head><body><script>"
    b"d.mf.p1.value = encrypt(d.mf.p1.value,'k');</script></body></html>"
)
LOCKED = (
    b"<pre align=center><form method=post>Password:<br><input type=password name=pass "
    b"style='background-color:whitesmoke;border:1px solid #FFF;outline:none;' required>"
    b"<input type=submit name='watching' value='>>' style='border:none'></form></pre>"
)
UPLOADER = (
    b"<form method='POST' enctype='multipart/form-data'><input type='file'name='file' />"
    b"<input type='submit' value='upload' /></form>"
)
HOME = b"<html><head><title>Example Site</title></head><body>Welcome</body></html>"


def listing(path, entries):
    links = "".join(f'<a href="{e}">{e}</a>' for e in entries)
    return f"<html><head><title>Index of {path}</title></head><body><h1>Index of {path}</h1>" \
           f'<a href="?C=N;O=D">Name</a><a href="/">Parent Directory</a>{links}</body></html>'.encode()


INFECTED_ROUTES = {
    "/": (200, HOME),
    "/wp-content/f35.php": (200, PANEL),
    "/wp-content/qwxmzpl/tnvbrke/hjdslao/m.php": (200, PANEL),
    "/wp-content/qwxmzpl/tnvbrke/index.php?f=f": (200, UPLOADER),
    "/images/": (200, listing("/images", ["kfrtwop/", "logo.png"])),
    "/images/kfrtwop/": (200, listing("/images/kfrtwop", ["anonfox.php"])),
    "/images/kfrtwop/anonfox.php": (200, PANEL),
    "/wp-content/mu-plugins/sso-loader.php": (200, b""),
    "/wp-content/mu-plugins/wp-compat-layer.php": (500, b""),
    "/wp-json/wp/v2/users?per_page=100": (200, json.dumps([{"slug": "admin"}, {"slug": "wphiddenbot"}]).encode()),
}


def make_handler(routes, soft404=False):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            ua = self.headers.get("User-Agent", "")
            hit = routes.get(self.path)
            if callable(hit):
                hit = hit(self.headers)
            if hit and hit[1] in (PANEL, LOCKED) and "Googlebot" in ua:
                hit = (404, b"")  # the shell's search-engine cloaking
            if hit is None:
                hit = (200, HOME) if soft404 else (404, b"<h1>Not Found</h1>")
            code, body, extra = (hit + ({},))[:3]
            self.send_response(code)
            for k, v in extra.items():
                self.send_header(k, v)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):  # the scanner must never POST
            raise AssertionError("scanner sent a POST")

    return H


class FakeSite:
    def __init__(self, routes, soft404=False):
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(routes, soft404))
        self.host = f"127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def scanner():
    return Scanner(http=Http(timeout=3), schemes=("http",))


class FingerprintTests(unittest.TestCase):
    def test_panel(self):
        m = fp.match_body(PANEL)
        self.assertEqual(m.kind, "panel")
        self.assertIn("title", m.markers)
        self.assertEqual(m.title, "victim.test - F35 Manager")

    def test_locked(self):
        self.assertEqual(fp.match_body(LOCKED).kind, "locked")

    def test_uploader(self):
        self.assertEqual(fp.match_body(UPLOADER).kind, "uploader")

    def test_article_mentioning_f35_is_not_a_hit(self):
        body = b"<html><title>Threat report</title><p>The F35 Manager shell shows Back to F35</p></html>"
        self.assertFalse(fp.match_body(body).hit)

    def test_normalise(self):
        self.assertEqual(normalise_target("Example.COM"), ("example.com", None))
        self.assertEqual(
            normalise_target("https://a.test/wp-content/x/m.php#"),
            ("a.test", "https://a.test/wp-content/x/m.php"),
        )


class ScanTests(unittest.TestCase):
    def test_infected_site(self):
        site = FakeSite(INFECTED_ROUTES)
        try:
            r = scanner().scan(f"http://{site.host}/wp-content/qwxmzpl/tnvbrke/hjdslao/m.php#")
        finally:
            site.close()
        self.assertEqual(r.verdict, "infected")
        by_url = {f.url.split(site.host)[1]: f for f in r.findings}
        # explicit URL, with cloaking corroborated
        f = by_url["/wp-content/qwxmzpl/tnvbrke/hjdslao/m.php"]
        self.assertEqual(f.kind, "f35_panel")
        self.assertIn("cloaking", f.detail)
        # uploader one level above the shell folder
        self.assertEqual(by_url["/wp-content/qwxmzpl/tnvbrke/index.php?f=f"].kind, "f35_uploader")
        # known-name probe
        self.assertEqual(by_url["/wp-content/f35.php"].kind, "f35_panel")
        # directory-listing crawl
        self.assertEqual(by_url["/images/kfrtwop/anonfox.php"].kind, "f35_panel")
        # related indicators
        self.assertEqual(by_url["/wp-content/mu-plugins/sso-loader.php"].severity, "suspicious")
        self.assertIn("wphiddenbot", by_url["/wp-json/wp/v2/users?per_page=100"].detail)

    def test_schemeless_url_uses_working_scheme(self):
        site = FakeSite(INFECTED_ROUTES)
        try:
            r = Scanner(http=Http(timeout=3), probe=False, crawl=False, iocs=False).scan(
                f"{site.host}/wp-content/qwxmzpl/tnvbrke/hjdslao/m.php")
        finally:
            site.close()
        kinds = sorted(f.kind for f in r.findings)
        self.assertEqual(kinds, ["f35_panel", "f35_uploader"])

    def test_compromised_without_panel(self):
        # Bare domain, panel at an unguessable path: kit malware still shows.
        gz = __import__("gzip").compress(b"<?php goto HqFqZ;")
        routes = {
            "/": (200, HOME),
            "/wp-slgnup.gz": (200, gz),
            "/wp-log1n.php": (200, b'<form method="post"><input type="password" name="pwdyt" value=""></form>'),
            "/wp-content/mu-plugins/content-tools.php": (200, b""),
            "/wp-content/mu-plugins/sso-loader.php": (500, b""),
        }
        site = FakeSite(routes)
        try:
            r = scanner().scan(site.host)
        finally:
            site.close()
        self.assertEqual(r.verdict, "compromised")
        sev = {f.url.split(site.host)[1]: f.severity for f in r.findings}
        self.assertEqual(sev["/wp-slgnup.gz"], "malware")
        self.assertEqual(sev["/wp-log1n.php"], "malware")
        self.assertEqual(sev["/wp-content/mu-plugins/content-tools.php"], "suspicious")
        self.assertEqual(sev["/wp-content/mu-plugins/sso-loader.php"], "suspicious")

    def test_500_everywhere_is_not_presence(self):
        site = FakeSite({"/": (200, HOME)})
        def all_500(h):
            body = HOME if h.path == "/" else b""
            h.send_response(200 if h.path == "/" else 500)
            h.send_header("Content-Length", str(len(body)))
            h.end_headers()
            h.wfile.write(body)
        site.srv.RequestHandlerClass.do_GET = all_500
        try:
            r = scanner().scan(site.host)
        finally:
            site.close()
        self.assertEqual(r.verdict, "clean", r.findings)

    def test_one_weak_indicator_is_only_suspicious(self):
        site = FakeSite({"/": (200, HOME), "/wp-content/mu-plugins/content-tools.php": (200, b"")})
        try:
            r = scanner().scan(site.host)
        finally:
            site.close()
        self.assertEqual(r.verdict, "suspicious")

    def test_clean_site(self):
        site = FakeSite({"/": (200, HOME)})
        try:
            r = scanner().scan(site.host)
        finally:
            site.close()
        self.assertEqual(r.verdict, "clean", r.findings)

    def test_soft_404_site_is_clean(self):
        site = FakeSite({"/": (200, HOME)}, soft404=True)
        try:
            r = scanner().scan(site.host)
        finally:
            site.close()
        self.assertEqual(r.verdict, "clean", r.findings)

    def test_unreachable(self):
        r = Scanner(http=Http(timeout=1), schemes=("http",)).scan("127.0.0.1:1")
        self.assertEqual(r.verdict, "error")

    def test_verbose_log(self):
        site = FakeSite(INFECTED_ROUTES)
        lines = []
        try:
            Scanner(http=Http(timeout=3), schemes=("http",),
                    log=lambda lvl, t, m: lines.append((lvl, m))).scan(site.host)
        finally:
            site.close()
        msgs = [m for _, m in lines]
        self.assertTrue(any(m.startswith("phase: known-name probe") for m in msgs))
        self.assertTrue(any(m.startswith("open listing:") for m in msgs))
        self.assertTrue(any(m.startswith("FOUND [confirmed] f35_panel") for m in msgs))
        self.assertTrue(any("[as Googlebot] -> 404" in m for m in msgs))
        self.assertTrue(any(m.startswith("scan done: INFECTED") for m in msgs))
        self.assertTrue(all(lvl == 2 for lvl, m in lines if m.startswith("GET ")))

    def test_cli_exit_code_and_json(self):
        site = FakeSite(INFECTED_ROUTES)
        buf = io.StringIO()
        try:
            with redirect_stdout(buf):
                with mock.patch("f35scan.cli._build_reputation", return_value=None):
                    code = main([site.host, "-o", "-"])
        finally:
            site.close()
        self.assertEqual(code, 3)
        data = json.loads(buf.getvalue())
        self.assertEqual(data[0]["verdict"], "infected")



def bot_aware(visitor, googlebot):
    return lambda h: googlebot if "Googlebot" in h.get("User-Agent", "") else visitor


SPAM_PAGE = (b"<html><title>Cheap Viagra Online</title><body>buy viagra cialis "
             b'<a href="https://pills-shop.example/">x</a><a href="https://casino-win.example/">y</a></body></html>')


class SpamTests(unittest.TestCase):
    def test_cloaked_homepage_is_compromised(self):
        site = FakeSite({"/": bot_aware((200, HOME), (200, SPAM_PAGE))})
        try:
            r = Scanner(http=Http(timeout=3), schemes=("http",), probe=False, crawl=False, iocs=False).scan(site.host)
        finally:
            site.close()
        self.assertEqual(r.verdict, "compromised", r.findings)
        f = [f for f in r.findings if f.kind == "cloaking"][0]
        self.assertEqual(f.severity, "spam")
        self.assertIn("viagra", f.detail)

    def test_google_referrer_redirect(self):
        def home(h):
            if "google.com" in h.get("Referer", ""):
                return (302, b"", {"Location": "https://spam-landing.example/x"})
            return (200, HOME)
        site = FakeSite({"/": home})
        try:
            r = Scanner(http=Http(timeout=3), schemes=("http",), probe=False, crawl=False, iocs=False).scan(site.host)
        finally:
            site.close()
        self.assertEqual([f.kind for f in r.findings], ["search_redirect"])
        self.assertEqual(r.verdict, "compromised")

    def test_firewall_blocking_fake_googlebot_is_not_cloaking(self):
        site = FakeSite({"/": bot_aware((200, HOME), (403, b"denied")),
                         "/robots.txt": bot_aware((200, b"User-agent: *"), (403, b"denied"))})
        try:
            r = Scanner(http=Http(timeout=3), schemes=("http",), probe=False, crawl=False, iocs=False).scan(site.host)
        finally:
            site.close()
        self.assertEqual(r.verdict, "clean", r.findings)

    def test_robots_cloaking_with_foreign_sitemaps(self):
        site = FakeSite({"/": (200, HOME), "/robots.txt": bot_aware(
            (200, b"User-agent: *\nDisallow: /wp-admin/"),
            (200, b"User-agent: *\nSitemap: https://doorways.example/sitemap1.xml"))})
        try:
            r = Scanner(http=Http(timeout=3), schemes=("http",), probe=False, crawl=False, iocs=False).scan(site.host)
        finally:
            site.close()
        f = [f for f in r.findings if f.url.endswith("robots.txt")][0]
        self.assertEqual(f.severity, "spam")
        self.assertIn("doorways.example", f.detail)

    def test_doorway_generator_from_robots(self):
        robots = (b"User-agent: *\nAllow: /\n\nSitemap: http://HOST/?sitemap74.xml\n"
                  b"Sitemap: http://HOST/goods.php?sitemap681.xml\n")
        sitemap = b"<urlset>" + b"".join(
            b"<url><loc>http://HOST/goods.php?item-detail-X00%d.shtm</loc></url>" % i for i in range(8)) + b"</urlset>"
        routes = {"/": (200, HOME)}
        site = FakeSite(routes)
        routes["/robots.txt"] = (200, robots.replace(b"HOST", site.host.encode()))
        routes["/goods.php?sitemap681.xml"] = (200, sitemap.replace(b"HOST", site.host.encode()))
        try:
            r = Scanner(http=Http(timeout=3), schemes=("http",), probe=False, crawl=False, iocs=False).scan(site.host)
        finally:
            site.close()
        self.assertEqual(r.verdict, "compromised", r.findings)
        f = r.findings[0]
        self.assertEqual((f.severity, f.kind), ("spam", "doorway"))
        self.assertIn("/goods.php", f.detail)

    def test_normal_wordpress_robots_not_doorway(self):
        robots = b"User-agent: *\nDisallow: /wp-admin/\nSitemap: https://site.test/wp-sitemap.xml\n" \
                 b"Sitemap: https://site.test/sitemap_index.xml\n"
        self.assertEqual(spam.robots_doorway_sitemaps(robots, "site.test"), [])

    def test_hidden_links_and_odd_plugins(self):
        body = (b"<html><title>Shop</title><link href='/wp-content/plugins/fxmbsfporj-helper/a.css'>"
                b"<div style=\"display:none\"><a href='https://a.example/'>a</a><a href='https://b.example/'>b</a>"
                b"<a href='https://c.example/'>casino</a></div></html>")
        site = FakeSite({"/": (200, body)})
        try:
            r = Scanner(http=Http(timeout=3), schemes=("http",), probe=False, crawl=False, iocs=False).scan(site.host)
        finally:
            site.close()
        kinds = {f.kind: f.severity for f in r.findings}
        self.assertEqual(kinds["hidden_links"], "spam")
        self.assertEqual(kinds["odd_plugin"], "suspicious")

    def test_normal_hidden_social_menu_is_fine(self):
        body = (b"<html><div style='display:none'><a href='https://facebook.com/x'>f</a>"
                b"<a href='https://www.linkedin.com/x'>l</a><a href='https://instagram.com/x'>i</a></div></html>")
        self.assertEqual(spam.hidden_links(body, "site.test"), (set(), set()))

    def test_real_plugin_slugs_not_flagged(self):
        body = b"/wp-content/plugins/contact-form-7/x.js /wp-content/plugins/duplicator-pro/a /wp-content/themes/thegem/s.css"
        self.assertEqual(spam.odd_slugs(body), [])


class CliTests(unittest.TestCase):
    def test_output_extension_required(self):
        import contextlib
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(main(["x.test", "-o", "results.txt"]), 64)
        self.assertIn(".json or .csv", err.getvalue())

    def test_csv_output(self):
        import csv, os, tempfile
        site = FakeSite(INFECTED_ROUTES)
        path = os.path.join(tempfile.mkdtemp(), "r.csv")
        try:
            with redirect_stdout(io.StringIO()), mock.patch("f35scan.cli._build_reputation", return_value=None):
                main([site.host, "-o", path])
        finally:
            site.close()
        rows = list(csv.DictReader(open(path)))
        self.assertTrue(rows and all(r["verdict"] == "infected" for r in rows))


class EnvTests(unittest.TestCase):
    def test_load_env(self):
        import os, tempfile
        from f35scan.cli import load_env
        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as fh:
            fh.write('# comment\nF35SCAN_T1=abc\nexport F35SCAN_T2="q x"\nF35SCAN_T3=\nF35SCAN_T4=file\n')
        os.environ["F35SCAN_T4"] = "shell"
        try:
            load_env(fh.name)
            self.assertEqual(os.environ["F35SCAN_T1"], "abc")
            self.assertEqual(os.environ["F35SCAN_T2"], "q x")
            self.assertNotIn("F35SCAN_T3", os.environ)          # blank = unset
            self.assertEqual(os.environ["F35SCAN_T4"], "shell")  # shell wins
        finally:
            os.unlink(fh.name)
            for k in ("F35SCAN_T1", "F35SCAN_T2", "F35SCAN_T4"):
                os.environ.pop(k, None)


class BatchFindingsTests(unittest.TestCase):
    """Regressions from the first 499-domain batch (false alarms and a miss)."""

    def scan(self, routes, **kw):
        site = FakeSite(routes)
        self._host = site.host
        try:
            return Scanner(http=Http(timeout=3), schemes=("http",), probe=False, crawl=False, **kw).scan(site.host)
        finally:
            site.close()

    def test_rate_limit_and_firewall_codes_are_not_presence(self):
        r = self.scan({"/": (200, HOME), "/wp-log1n.php": (503, b""), "/wp-slgnup.gz": (429, b""),
                       "/wp-content/uploads/.s.php": (403, b"")})
        self.assertEqual(r.verdict, "clean", r.findings)

    def test_pki_redirect_to_homepage_ignored(self):
        busy_home = HOME + b"".join(b'<a href="https://site%d.example/">x</a>' % i for i in range(9))
        r = self.scan({"/": (200, busy_home), "/.well-known/pki-validation/": (301, b"", {"Location": "/"})},
                      iocs=False)
        self.assertEqual(r.verdict, "clean", r.findings)

    def test_html_robots_ignored(self):
        r = self.scan({"/": (200, HOME), "/robots.txt": bot_aware((200, b"<!DOCTYPE html><a>1</a>"),
                                                                  (200, b"<!DOCTYPE html><a>2</a>"))}, iocs=False)
        self.assertEqual(r.verdict, "clean", r.findings)

    def test_foreign_sitemap_is_info_only(self):
        r = self.scan({"/": (200, HOME), "/robots.txt": (200, b"Sitemap: https://sister-site.example/s.xml")},
                      iocs=False)
        self.assertEqual(r.verdict, "clean")
        self.assertEqual([f.severity for f in r.findings], ["info"])

    def test_doorway_template_without_working_generator(self):
        # djmadvisors.com: template present, buy.php answers 200 empty, site setup screen.
        robots = (b"User-agent: *\nAllow: /\n\nSitemap: http://H/?sitemapindex.xml\n"
                  b"Sitemap: http://H/?sitemap727.xml\nSitemap: http://H/buy.php?sitemap539.xml")
        routes = {"/": (302, b"", {"Location": "/wp-admin/setup-config.php"}),
                  "/wp-admin/setup-config.php": (200, b"<html>setup</html>"),
                  "/buy.php?sitemap539.xml": (200, b"")}
        site = FakeSite(routes)
        routes["/robots.txt"] = (200, robots.replace(b"H", site.host.encode()))
        try:
            r = Scanner(http=Http(timeout=3), schemes=("http",), probe=False, crawl=False).scan(site.host)
        finally:
            site.close()
        self.assertEqual(r.verdict, "compromised", r.findings)
        kinds = {(f.severity, f.kind) for f in r.findings}
        self.assertIn(("spam", "doorway"), kinds)
        self.assertIn(("suspicious", "broken_wp"), kinds)

    def test_generator_probed_directly(self):
        sm = b"<urlset>" + b"".join(b"<url><loc>http://H/goods.php?x-detail-%d.shtm</loc></url>" % i
                                    for i in range(6)) + b"</urlset>"
        routes = {"/": (200, HOME)}
        site = FakeSite(routes)
        routes["/goods.php?sitemap1.xml"] = (200, sm.replace(b"H", site.host.encode()))
        try:
            r = Scanner(http=Http(timeout=3), schemes=("http",), probe=False, crawl=False, iocs=False).scan(site.host)
        finally:
            site.close()
        self.assertEqual(r.verdict, "compromised", r.findings)

    def test_author_archive_reveals_attacker_login(self):
        r = self.scan({"/": (200, HOME), "/?author=4": (301, b"", {"Location": "/author/wpenginebot/"}),
                       "/author/wpenginebot/": (200, HOME)}, spam_checks=False)
        self.assertEqual(r.verdict, "compromised", r.findings)
        self.assertIn("wpenginebot", r.findings[0].detail)

    def test_real_plugin_with_consonant_start_not_random(self):
        self.assertEqual(spam.odd_slugs(b"/wp-content/plugins/cmsmasters-mega-menu/x.js"), [])
        self.assertEqual(spam.odd_slugs(b"/wp-content/plugins/fxmbsfporj-sync/x.js"), ["plugins/fxmbsfporj-sync"])


class ReputationTests(unittest.TestCase):
    def fake_fetch(self, calls):
        def fetch(method, url, headers=None, body=None):
            calls.append((method, url, body))
            if "urlscan.io" in url:
                return 200, {"has_more": False, "results": [
                    {"page": {"domain": "www.victim.test", "url": "https://www.victim.test/a/b/c/m.php",
                              "title": "victim.test - F35 Manager"}, "task": {"time": "2026-11-30T10:00:00Z"},
                     "sort": [1]}]}
            if "safebrowsing" in url:
                return 200, {"matches": [{"threatType": "MALWARE", "threat": {"url": "http://listed.test/"}}]}
            if "virustotal" in url:
                mal = 7 if "listed.test" in url else 0
                return 200, {"data": {"attributes": {"last_analysis_stats": {"malicious": mal, "suspicious": 1}}}}
            return 404, None
        return fetch

    def test_providers(self):
        calls = []
        rep = Reputation(urlscan=True, gsb_key="k", vt_key="k", vt_per_minute=6000, fetch=self.fake_fetch(calls))
        rep.prepare(["victim.test", "listed.test", "clean.test"])
        # urlscan sweep sends no target domains
        us = [c for c in calls if "urlscan" in c[1]]
        self.assertTrue(us and all("victim" not in c[1] and "listed" not in c[1] for c in us))
        v = rep.findings_for("victim.test")
        self.assertEqual(v[0].kind, "urlscan_f35")
        self.assertEqual(v[0].recheck, ["https://www.victim.test/a/b/c/m.php"])
        kinds = {f.kind: f.severity for f in rep.findings_for("listed.test")}
        self.assertEqual(kinds, {"safebrowsing": "malware", "virustotal": "suspicious"})
        self.assertEqual([f.severity for f in rep.findings_for("clean.test")], ["info"])

    def test_urlscan_hit_is_rechecked_live(self):
        site = FakeSite({"/": (200, HOME), "/x/y/z/m.php": (200, PANEL)})
        shell = f"http://{site.host}/x/y/z/m.php"
        rep = Reputation(urlscan=True, fetch=lambda *a, **k: (200, {"has_more": False, "results": [
            {"page": {"domain": "127.0.0.1", "url": shell, "title": "F35"}, "task": {"time": "2026-12-01"}}]}))
        rep.prepare(["127.0.0.1"])
        try:
            r = Scanner(http=Http(timeout=3), schemes=("http",), probe=False, crawl=False, iocs=False,
                        spam_checks=False, reputation=rep).scan(site.host)
        finally:
            site.close()
        self.assertEqual(r.verdict, "infected")
        self.assertIn("f35_panel", [f.kind for f in r.findings])


if __name__ == "__main__":
    unittest.main()


SHELL_DIR = "/wp-content/qwxmzpl/tnvbrke/hjdslao"
PHP_LOG = (
    "[01-Dec-2026 10:00:00 UTC] PHP Warning:  Undefined variable $x in "
    "/home/site/public_html/wp-content/plugins/akismet/class.akismet.php on line 12\n"
    "[01-Dec-2026 10:00:01 UTC] PHP Warning:  file_get_contents(): read of 8192 bytes failed in "
    f"/home/site/public_html{SHELL_DIR}/m.php on line 3\n"
    "[01-Dec-2026 10:00:02 UTC] PHP Notice:  Undefined index: f in "
    "/home/site/public_html/voucher.php on line 9\n"
).encode()


class KitPathTests(unittest.TestCase):
    def test_classify(self):
        from f35scan.kitpaths import classify
        self.assertEqual(classify(f"{SHELL_DIR}/m.php"), "shell")
        self.assertEqual(classify("wp-content/languages/abcdefg/hijklmn/opqrstu/f35.php"), "shell")
        self.assertEqual(classify(f"{SHELL_DIR}/php.ini"), "kit")
        self.assertEqual(classify("wp-log1n.php"), "ioc")
        self.assertEqual(classify("wp-content/uploads/2024/05/m.php"), "name")
        self.assertIsNone(classify("wp-content/plugins/akismet/classes/x.php"))  # real words
        self.assertIsNone(classify("wp-content/plugins/akismet/akismet.php"))

    def test_site_relative(self):
        from f35scan.kitpaths import doc_roots, site_relative
        roots = doc_roots(["/home/u/public_html/wp-content/a.php"])
        self.assertEqual(site_relative("/home/u/public_html/voucher.php", roots), "voucher.php")
        self.assertIsNone(site_relative("/usr/share/php/x.php", roots))


class ErrorLogTests(unittest.TestCase):
    def test_log_leads_to_live_shell(self):
        site = FakeSite({"/": (200, HOME), "/error_log": (200, PHP_LOG), f"{SHELL_DIR}/m.php": (200, PANEL)})
        try:
            r = scanner().scan(site.host)
        finally:
            site.close()
        self.assertEqual(r.verdict, "infected")
        self.assertIn("exposed_log", {f.kind for f in r.findings})
        self.assertTrue(any(f.kind == "log_kit_path" and f.severity == "malware" and "m.php" in f.detail
                            for f in r.findings))
        self.assertTrue(any(f.kind == "f35_panel" and f.url.endswith(f"{SHELL_DIR}/m.php") for f in r.findings))
        self.assertTrue(any("voucher.php" in f.detail for f in r.findings if f.kind == "log_kit_path"))

    def test_log_naming_removed_shell_is_compromised(self):
        site = FakeSite({"/": (200, HOME), "/wp-content/debug.log": (200, PHP_LOG)})
        try:
            r = scanner().scan(site.host)
        finally:
            site.close()
        self.assertEqual(r.verdict, "compromised")

    def test_html_at_log_path_is_ignored(self):
        page = b"<html><body>PHP Warning: how to fix it</body></html>"
        site = FakeSite({"/": (200, HOME), "/error_log": (200, page)})
        try:
            r = scanner().scan(site.host)
        finally:
            site.close()
        self.assertEqual((r.verdict, r.findings), ("clean", []))

    def test_ordinary_log_is_info_only(self):
        log = b"[01-Dec-2026] PHP Warning:  x in /home/s/public_html/wp-content/themes/astra/functions.php on line 1\n"
        site = FakeSite({"/": (200, HOME), "/error_log": (200, log)})
        try:
            r = scanner().scan(site.host)
        finally:
            site.close()
        self.assertEqual(r.verdict, "clean")
        self.assertEqual([f.kind for f in r.findings], ["exposed_log"])


class WaybackTests(unittest.TestCase):
    def _rep(self, host, calls):
        rows = [
            ["original", "timestamp", "statuscode"],
            [f"http://{host}{SHELL_DIR}/m.php", "20250101000000", "404"],
            [f"http://{host}{SHELL_DIR}/m.php", "20250301000000", "200"],
            [f"http://other.{host.split(':')[0]}{SHELL_DIR}/m.php", "20250301000000", "200"],  # other subdomain
            [f"http://{host}/wp-content/plugins/akismet/classes/x.php", "20250301000000", "200"],
        ]

        def fetch(method, url, headers=None, body=None, timeout=30.0):
            calls.append(url)
            return 200, rows

        return Reputation(wayback=True, fetch=fetch)

    def test_archived_urls_filtering(self):
        calls = []
        got = self._rep("victim.test", calls).archived_urls("www.victim.test")
        self.assertEqual(len(calls), 1)
        self.assertIn("matchType=domain", calls[0])
        self.assertEqual([(c["rel"], c["kind"], c["timestamp"]) for c in got],
                         [(f"{SHELL_DIR.lstrip('/')}/m.php", "shell", "20250301000000")])

    def test_archived_shell_still_live(self):
        site = FakeSite({"/": (200, HOME), f"{SHELL_DIR}/m.php": (200, PANEL)})
        try:
            s = Scanner(http=Http(timeout=3), schemes=("http",), reputation=self._rep(site.host, []))
            r = s.scan(site.host)
        finally:
            site.close()
        self.assertEqual(r.verdict, "infected")
        self.assertFalse(any(f.kind == "archived_shell" for f in r.findings))

    def test_archived_shell_gone_uses_snapshot(self):
        routes = {"/": (200, HOME)}
        site = FakeSite(routes)
        routes[f"/wb/20250301000000id_/http://{site.host}{SHELL_DIR}/m.php"] = (200, PANEL)
        try:
            s = Scanner(http=Http(timeout=3), schemes=("http",), reputation=self._rep(site.host, []))
            with mock.patch("f35scan.scanner.WAYBACK_RAW", f"http://{site.host}/wb/{{ts}}id_/{{url}}"):
                r = s.scan(site.host)
        finally:
            site.close()
        self.assertEqual(r.verdict, "suspicious")
        f = [f for f in r.findings if f.kind == "archived_shell"]
        self.assertEqual(len(f), 1)
        self.assertIn("2025-03-01", f[0].detail)

    def test_wayback_on_by_default_in_cli(self):
        from f35scan import cli
        with mock.patch.dict("os.environ", {}, clear=False) as env, \
                mock.patch.object(Reputation, "prepare"), redirect_stdout(io.StringIO()):
            env.pop("F35SCAN_WAYBACK", None)
            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                rep = cli._build_reputation(["a.test"], None)
            self.assertTrue(rep.use_wayback)
            self.assertIn("archive.org", err.getvalue())
            env["F35SCAN_WAYBACK"] = "0"
            with mock.patch("sys.stderr", io.StringIO()):
                self.assertFalse(cli._build_reputation(["a.test"], None).use_wayback)

    def test_wayback_retries_then_reports_failure(self):
        calls = []

        def fetch(method, url, headers=None, body=None, timeout=30.0):
            calls.append(url)
            return 503, None

        rep = Reputation(wayback=True, wayback_per_minute=60000, fetch=fetch)
        rep.retry_wait = 0
        self.assertIsNone(rep.archived_urls("victim.test"))
        self.assertEqual(len(calls), 4)  # first try + 3 retries
        site = FakeSite({"/": (200, HOME)})
        try:
            r = Scanner(http=Http(timeout=3), schemes=("http",), reputation=rep).scan(site.host)
        finally:
            site.close()
        self.assertEqual(r.verdict, "clean")
        self.assertEqual([(f.severity, f.kind) for f in r.findings], [("info", "address_lookup")])


class HarvestTests(unittest.TestCase):
    def test_php_error_on_page_names_live_shell(self):
        err = (b"<br /><b>Fatal error</b>: Uncaught Error in "
               b"/home/site/public_html" + SHELL_DIR.encode() + b"/index.php on line 1<br />"
               b"called from /home/site/public_html" + SHELL_DIR.encode() + b"/m.php")
        site = FakeSite({"/": (200, HOME), "/wp-content/mu-plugins/sso-loader.php": (500, err),
                         f"{SHELL_DIR}/m.php": (200, PANEL)})
        try:
            r = scanner().scan(site.host)
        finally:
            site.close()
        self.assertEqual(r.verdict, "infected")
        hits = [f for f in r.findings if f.kind == "page_kit_path"]
        self.assertTrue(any(f.severity == "malware" and "PHP error" in f.detail for f in hits))

    def test_link_to_kit_folder_on_homepage(self):
        home = HOME.replace(b"Welcome", f'<a href="/wp-content/qwxmzpl/tnvbrke/hjdslao/x.php">x</a>'.encode())
        site = FakeSite({"/": (200, home)})
        try:
            r = scanner().scan(site.host)
        finally:
            site.close()
        self.assertEqual(r.verdict, "suspicious")
        self.assertEqual([(f.severity, f.kind) for f in r.findings], [("suspicious", "page_kit_path")])

    def test_plain_wordpress_paths_ignored(self):
        home = HOME.replace(b"Welcome", b'<script src="/wp-content/plugins/akismet/classes/a.php"></script>'
                                        b"Warning in /home/s/public_html/wp-content/themes/astra/functions.php")
        site = FakeSite({"/": (200, home)})
        try:
            r = scanner().scan(site.host)
        finally:
            site.close()
        self.assertEqual((r.verdict, r.findings), ("clean", []))


class AddressSourceTests(unittest.TestCase):
    def test_urlscan_domain_search(self):
        calls = []

        def fetch(method, url, headers=None, body=None, timeout=30.0):
            calls.append(url)
            return 200, {"results": [
                {"page": {"url": f"https://victim.test{SHELL_DIR}/m.php", "title": "victim.test - F35 Manager",
                          "status": 200}, "task": {"url": f"https://victim.test{SHELL_DIR}/m.php",
                                                   "time": "2026-11-30T10:00:00Z"}},
                {"page": {"url": "https://victim.test/about/", "title": "About"}, "task": {}},
            ]}

        got = Reputation(urlscan_domains=True, fetch=fetch).urlscan_urls("victim.test")
        self.assertIn("domain%3Avictim.test", calls[0])
        self.assertEqual([(c["kind"], c["titled"], c["timestamp"]) for c in got], [("shell", True, "20261130")])

    def test_commoncrawl(self):
        texts = {}

        def fetch(method, url, headers=None, body=None, timeout=30.0):
            return 200, [{"cdx-api": "https://cc.test/A-index"}, {"cdx-api": "https://cc.test/B-index"},
                         {"cdx-api": "https://cc.test/C-index"}]

        def fetch_text(url, timeout=30.0):
            texts[url.split("?")[0]] = url
            if url.startswith("https://cc.test/A-index"):
                return 200, (f'{{"url": "https://victim.test{SHELL_DIR}/m.php", "timestamp": "20261107", "status": "404"}}\n'
                             '{"url": "https://victim.test/", "timestamp": "20261107", "status": "200"}\n')
            return 404, None  # "No Captures found"

        rep = Reputation(commoncrawl=True, fetch=fetch, fetch_text=fetch_text)
        rep._cc_limit = RateLimiter(60000)
        got = rep.commoncrawl_urls("victim.test")
        self.assertEqual(sorted(texts), ["https://cc.test/A-index", "https://cc.test/B-index"])  # newest 2
        self.assertEqual([c["kind"] for c in got], ["shell"])

    def test_commoncrawl_all_failing_is_none(self):
        rep = Reputation(commoncrawl=True, fetch=lambda *a, **k: (200, [{"cdx-api": "https://cc.test/A"}]),
                         fetch_text=lambda url, timeout=30.0: (502, None))
        rep.retry_wait = 0
        rep._cc_limit = RateLimiter(60000)
        self.assertIsNone(rep.commoncrawl_urls("victim.test"))

    def test_urlscan_titled_panel_gone_is_suspicious(self):
        site = FakeSite({"/": (200, HOME)})

        def fetch(method, url, headers=None, body=None, timeout=30.0):
            return 200, {"results": [{"page": {"url": f"http://{site.host}{SHELL_DIR}/m.php",
                                               "title": "x - F35 Manager"},
                                      "task": {"time": "2026-11-30T10:00:00Z"}}]}
        try:
            rep = Reputation(urlscan_domains=True, fetch=fetch)
            r = Scanner(http=Http(timeout=3), schemes=("http",), reputation=rep).scan(site.host)
        finally:
            site.close()
        self.assertEqual(r.verdict, "suspicious")
        self.assertEqual([f.kind for f in r.findings], ["urlscan_f35"])
        self.assertIn("2026-11-30", r.findings[0].detail)

    def test_new_lookups_on_by_default_in_cli(self):
        from f35scan import cli
        with mock.patch.dict("os.environ", {}, clear=False) as env, mock.patch.object(Reputation, "prepare"):
            for k in ("F35SCAN_URLSCAN_DOMAINS", "F35SCAN_COMMONCRAWL"):
                env.pop(k, None)
            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                rep = cli._build_reputation(["a.test"], None)
            self.assertTrue(rep.use_urlscan_domains and rep.use_commoncrawl)
            self.assertIn("commoncrawl.org", err.getvalue())
            env["F35SCAN_URLSCAN_DOMAINS"] = env["F35SCAN_COMMONCRAWL"] = "0"
            with mock.patch("sys.stderr", io.StringIO()):
                rep = cli._build_reputation(["a.test"], None)
            self.assertFalse(rep.use_urlscan_domains or rep.use_commoncrawl)


import hashlib as _hashlib

JQ = b"/*! jQuery v3.7.1 */!function(e){return e}(window);\n"
MIGRATE = b"/*! jQuery Migrate v3.4.1 */!function(){}();\n"
PLUGIN_JS = b"(function(){console.log('form');})();\n"


def _md5(b):
    return _hashlib.md5(b).hexdigest()


def fake_integrity():
    from f35scan.wpintegrity import WpIntegrity

    def fetch(method, url, headers=None, body=None, timeout=30.0):
        if "core/checksums" in url and "version=6.7.1" in url:
            return 200, {"checksums": {"wp-includes/js/jquery/jquery.min.js": _md5(JQ),
                                       "wp-includes/js/jquery/jquery-migrate.min.js": _md5(MIGRATE)}}
        if "plugin-checksums/contact-form/2.1.json" in url:
            return 200, {"files": {"js/form.js": {"md5": _md5(PLUGIN_JS)}, "js/other.js": {"md5": ["x", "y"]}}}
        return 404, None

    def fetch_bytes(url, timeout=30.0):
        if url.endswith("jquery.min.js"):
            return 200, JQ
        if url.endswith("form.js"):
            return 200, PLUGIN_JS
        return 404, None

    return WpIntegrity(fetch=fetch, fetch_bytes=fetch_bytes)


WP_HOME = (b'<html><head><meta name="generator" content="WordPress 6.7.1" />'
           b'<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>'
           b'<script src="/wp-content/plugins/contact-form/js/form.js?ver=2.1"></script>'
           b"<title>Example Site</title></head><body>Welcome</body></html>")


class IntegrityTests(unittest.TestCase):
    def scan(self, routes):
        site = FakeSite(routes)
        try:
            return Scanner(http=Http(timeout=3), schemes=("http",), integrity=fake_integrity()).scan(site.host)
        finally:
            site.close()

    def test_injected(self):
        from f35scan.wpintegrity import injected
        self.assertEqual(injected(JQ + b"\n<script>evil()</script>", JQ), b"<script>evil()</script>")
        self.assertEqual(injected(b"var a=1;" + JQ, JQ), b"var a=1;")
        self.assertIsNone(injected(JQ, JQ))
        self.assertIsNone(injected(b"minified differently", JQ))

    def test_clean_files(self):
        r = self.scan({"/": (200, WP_HOME), "/wp-includes/js/jquery/jquery.min.js": (200, JQ),
                       "/wp-includes/js/jquery/jquery-migrate.min.js": (200, MIGRATE),
                       "/wp-content/plugins/contact-form/js/form.js": (200, PLUGIN_JS)})
        self.assertEqual((r.verdict, r.findings), ("clean", []))

    def test_injected_core_file_is_malware(self):
        r = self.scan({"/": (200, WP_HOME),
                       "/wp-includes/js/jquery/jquery.min.js": (200, JQ + b'document.write("<script src=//bad.test>")'),
                       "/wp-includes/js/jquery/jquery-migrate.min.js": (200, MIGRATE)})
        self.assertEqual(r.verdict, "compromised")
        f = [f for f in r.findings if f.kind == "modified_file"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0].severity, "malware")
        self.assertIn("bad.test", f[0].detail)

    def test_rewritten_file_is_info_only(self):
        r = self.scan({"/": (200, WP_HOME), "/wp-includes/js/jquery/jquery.min.js": (200, b"/*min*/x"),
                       "/wp-includes/js/jquery/jquery-migrate.min.js": (200, MIGRATE)})
        self.assertEqual(r.verdict, "clean")
        self.assertEqual([(f.severity, f.kind) for f in r.findings], [("info", "modified_file")])

    def test_wrong_version_not_judged(self):
        r = self.scan({"/": (200, WP_HOME), "/wp-includes/js/jquery/jquery.min.js": (200, b"other"),
                       "/wp-includes/js/jquery/jquery-migrate.min.js": (200, b"other too")})
        self.assertEqual((r.verdict, r.findings), ("clean", []))

    def test_injected_plugin_file(self):
        r = self.scan({"/": (200, WP_HOME), "/wp-includes/js/jquery/jquery.min.js": (200, JQ),
                       "/wp-content/plugins/contact-form/js/form.js": (200, b"eval(atob('x'));" + PLUGIN_JS)})
        # one plugin file only, and it's modified: no file proves the version, so it isn't judged
        self.assertEqual((r.verdict, r.findings), ("clean", []))

    def test_version_from_feed(self):
        home = WP_HOME.replace(b'<meta name="generator" content="WordPress 6.7.1" />', b"")
        r = self.scan({"/": (200, home), "/feed/": (200, b"<rss><generator>https://wordpress.org/?v=6.7.1</generator></rss>"),
                       "/wp-includes/js/jquery/jquery.min.js": (200, JQ + b";evil()"),
                       "/wp-includes/js/jquery/jquery-migrate.min.js": (200, MIGRATE)})
        self.assertEqual(r.verdict, "compromised")


class FeedTests(unittest.TestCase):
    def test_openphish_match(self):
        feed = "https://victim.test/wp-content/x/login.html\nhttps://other.test/a\n"
        rep = Reputation(openphish=True, fetch_text=lambda url, timeout=30.0: (200, feed))
        rep.load_openphish()
        got = rep.findings_for("www.victim.test")
        self.assertEqual([(f.severity, f.kind) for f in got], [("malware", "openphish")])
        self.assertEqual(rep.findings_for("clean.test"), [])

    def test_internetdb(self):
        data = {"ports": [22, 80, 443, 2083], "vulns": ["CVE-2023-1", "CVE-2024-2"], "cpes": [], "tags": []}
        rep = Reputation(internetdb=True, resolve=lambda h: "203.0.113.5",
                         fetch=lambda m, u, *a, **k: (200, data) if u.endswith("203.0.113.5") else (404, None))
        f = rep.findings_for("victim.test")
        self.assertEqual([(x.severity, x.kind) for x in f], [("info", "internetdb")])
        self.assertIn("2083", f[0].detail)
        self.assertIn("2 known vulnerabilities", f[0].detail)

    def test_internetdb_skips_cdn(self):
        data = {"ports": [80, 443], "vulns": [], "cpes": ["cpe:/a:cloudflare:cloudflare"], "tags": ["cdn"]}
        rep = Reputation(internetdb=True, resolve=lambda h: "104.16.0.1", fetch=lambda *a, **k: (200, data))
        self.assertEqual(rep.findings_for("victim.test"), [])


class ThreadingModeTests(unittest.TestCase):
    def run_cli(self, argv):
        seen = {}
        real = Scanner

        def spy(*a, **kw):
            seen.update(kw)
            return real(*a, **kw)

        site = FakeSite({"/": (200, HOME)})
        try:
            with mock.patch("f35scan.cli.Scanner", side_effect=spy), \
                    mock.patch("f35scan.cli._build_reputation", return_value=None), \
                    mock.patch("f35scan.cli.cf.ThreadPoolExecutor", wraps=__import__("concurrent.futures").futures.ThreadPoolExecutor) as pool, \
                    redirect_stdout(io.StringIO()):
                main([a.replace("HOST", site.host) for a in argv])
        finally:
            site.close()
        return seen["threads"], pool.call_args.kwargs["max_workers"]

    def test_single_target_is_sequential(self):
        self.assertEqual(self.run_cli(["HOST"]), (1, 1))

    def test_file_is_threaded(self):
        import tempfile, os
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write("HOST\n")
        try:
            self.assertEqual(self.run_cli(["-f", fh.name, "-w", "3"])[1], 3)
            self.assertEqual(self.run_cli(["-f", fh.name])[0], 6)
        finally:
            os.unlink(fh.name)
