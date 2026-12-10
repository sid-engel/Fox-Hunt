"""Tests run against a local fake site that imitates the shell's HTTP responses.

The fake pages contain only the HTML markers the scanner looks for. No part of
the real shell is used.
"""

import io
import json
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from f35scan import fingerprints as fp
from f35scan.cli import main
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
            if hit and hit[1] in (PANEL, LOCKED) and "Googlebot" in ua:
                hit = (404, b"")  # the shell's search-engine cloaking
            if hit is None:
                hit = (200, HOME) if soft404 else (404, b"<h1>Not Found</h1>")
            code, body = hit
            self.send_response(code)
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
        site.srv.RequestHandlerClass.do_GET = lambda h: (
            h.send_response(200 if h.path == "/" else 500), h.send_header("Content-Length", "0"), h.end_headers())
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
                code = main([site.host, "--http-only", "--json", "-", "--no-color"])
        finally:
            site.close()
        self.assertEqual(code, 3)
        data = json.loads(buf.getvalue())
        self.assertEqual(data[0]["verdict"], "infected")


if __name__ == "__main__":
    unittest.main()
