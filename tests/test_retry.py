"""Second tries for momentary failures, slowing down for sites that drop
bursts, and following a homepage that moved to another host."""

import io
import threading
import time
import unittest

from f35scan.cli import _print
from f35scan.scanner import Response, Scanner

TLS_RESET = "URLError: <urlopen error [SSL: UNEXPECTED_EOF_WHILE_READING] EOF in violation of protocol>"


def quiet_scanner(http, **kw):
    opts = dict(probe=False, crawl=False, iocs=False, spam_checks=False, retry_delay=0, slow_gap=0)
    opts.update(kw)
    s = Scanner(http=http, **opts)
    s.waits = []
    s.sleep = s.waits.append
    return s


class Flaky:
    """Answers 200, except that listed URLs fail a set number of times first."""

    def __init__(self, fail=None, error=TLS_RESET, status=0, retry_after=None):
        self.fail = dict(fail or {})
        self.error, self.status, self.retry_after = error, status, retry_after
        self.calls = []

    def get(self, url, *_):
        self.calls.append(url)
        if self.fail.get(url, 0) > 0:
            self.fail[url] -= 1
            return Response(url, self.status, b"", None if self.status else self.error,
                            retry_after=self.retry_after)
        return Response(url, 200, b"<html>ok</html>")


class RetryTests(unittest.TestCase):
    def test_momentary_failure_recovers_on_second_try(self):
        http = Flaky({"https://example.test/": 1})
        r = quiet_scanner(http).scan("example.test")
        self.assertEqual(r.verdict, "clean")
        self.assertEqual(r.base_url, "https://example.test/")
        self.assertEqual((r.retried, r.recovered), (1, 1))
        self.assertEqual(r.request_failures, {})
        self.assertEqual(r.target_requests, 1)
        self.assertEqual(r.requests, 2)  # both attempts reached the site
        self.assertEqual(r.coverage["Site connection"], "completed")

    def test_failure_counts_once_when_second_try_also_fails(self):
        url = "https://example.test/wp-content/m.php"
        r = quiet_scanner(Flaky({url: 2}), probe=True).scan("example.test")
        self.assertEqual(r.request_failures, {"tls": 1})
        self.assertEqual((r.retried, r.recovered), (1, 0))
        self.assertFalse(r.assessment_incomplete)

    def test_permanent_errors_are_not_retried(self):
        for error in ("URLError: <urlopen error [Errno -2] Name or service not known>",
                      "URLError: <urlopen error [Errno 111] Connection refused>",
                      "URLError: <urlopen error example.test resolves to non-public address 10.0.0.1>",
                      "URLError: <urlopen error [SSL: WRONG_VERSION_NUMBER] wrong version number>"):
            http = Flaky({"https://example.test/": 1, "http://example.test/": 1}, error=error)
            r = quiet_scanner(http).scan("example.test")
            self.assertEqual(r.retried, 0, error)
            self.assertEqual(r.verdict, "error", error)

    def test_rate_limit_waits_for_retry_after_within_limit(self):
        http = Flaky({"https://example.test/": 1}, status=429, retry_after=3)
        s = quiet_scanner(http)
        r = s.scan("example.test")
        self.assertEqual(s.waits, [3])
        self.assertEqual(r.recovered, 1)

    def test_long_retry_after_is_not_waited_for(self):
        http = Flaky({"https://example.test/": 1}, status=503, retry_after=120)
        s = quiet_scanner(http)
        r = s.scan("example.test")
        self.assertEqual(s.waits, [])
        self.assertEqual(r.retried, 0)

    def test_retries_stop_after_five_misses_in_a_row(self):
        class Down(Flaky):
            def get(self, url, *_):
                self.calls.append(url)
                if url.endswith("/"):
                    return Response(url, 200, b"home")
                return Response(url, 0, b"", TLS_RESET)

        r = quiet_scanner(Down(), probe=True, threads=1).scan("example.test")
        self.assertEqual((r.retried, r.recovered), (5, 0))
        self.assertTrue(r.assessment_incomplete)

    def test_no_retry_without_time_left(self):
        http = Flaky({"https://example.test/": 1})
        s = quiet_scanner(http, retry_delay=1.5)
        r = s.scan("example.test", deadline=time.monotonic() + 2.5)
        self.assertEqual(r.retried, 0)


class SlowDownTests(unittest.TestCase):
    def test_burst_failures_switch_to_one_request_at_a_time(self):
        lock = threading.Lock()
        slow_flag = threading.Event()
        state = {"slow_now": 0, "peak_after_slow": 0, "failures": 0}

        class Throttling:
            """Drops the first burst of handshakes, then answers normally."""

            def get(self, url, *_):
                if url.endswith("example.test/"):
                    return Response(url, 200, b"home")
                if slow_flag.is_set():  # started after the switch: must be alone
                    with lock:
                        state["slow_now"] += 1
                        state["peak_after_slow"] = max(state["peak_after_slow"], state["slow_now"])
                    time.sleep(0.01)
                    with lock:
                        state["slow_now"] -= 1
                    return Response(url, 404, b"")
                with lock:
                    state["failures"] += 1
                    first_burst = state["failures"] <= 6
                time.sleep(0.02)
                return Response(url, 0, b"", TLS_RESET) if first_burst else Response(url, 404, b"")

        logs = []

        def log(level, _t, msg):
            logs.append(msg)
            if "slowing to one request at a time" in msg:
                slow_flag.set()

        r = quiet_scanner(Throttling(), probe=True, threads=6, log=log).scan("example.test")
        self.assertTrue(r.slowed_down)
        self.assertGreater(state["peak_after_slow"], 0)
        self.assertEqual(state["peak_after_slow"], 1)
        self.assertGreater(r.recovered, 0)

    def test_off_switch(self):
        failing = {f"https://example.test/wp-content/{n}": 2 for n in ("m.php", "f35.php", "fox.php")}
        r = quiet_scanner(Flaky(failing), probe=True, threads=1, slow_after=0).scan("example.test")
        self.assertEqual(r.request_failures, {"tls": 3})
        self.assertFalse(r.slowed_down)

    def test_slow_down_counts_failures_in_a_row(self):
        failing = {f"https://example.test/wp-content/{n}": 2 for n in ("m.php", "f35.php", "fox.php")}
        r = quiet_scanner(Flaky(failing), probe=True, threads=1).scan("example.test")
        self.assertTrue(r.slowed_down)  # each failed twice in a row: well past three


class Moved:
    """A tiny multi-host web: {host: {path: (status, location_or_body)}}."""

    def __init__(self, hosts):
        self.hosts = hosts
        self.calls = []

    def get(self, url, *_):
        self.calls.append(url)
        from urllib.parse import urlsplit
        parts = urlsplit(url)
        site = self.hosts.get(parts.netloc)
        if site is None:
            return Response(url, 0, b"", "URLError: <urlopen error [Errno -2] Name or service not known>")
        status, value = site.get(parts.path or "/", (404, b""))
        if 300 <= status < 400:
            return Response(url, status, b"", location=value)
        return Response(url, status, value)


class RedirectTests(unittest.TestCase):
    def test_moved_domain_is_followed_and_flagged(self):
        web = Moved({
            "oldname.test": {"/": (301, "https://newname.test/")},
            "newname.test": {"/": (200, b"<html>new</html>")},
        })
        r = quiet_scanner(web).scan("oldname.test")
        self.assertEqual(r.target, "oldname.test")
        self.assertEqual(r.base_url, "https://newname.test/")
        self.assertEqual(r.redirected_to, "newname.test")
        self.assertTrue(r.redirect_offsite)
        self.assertEqual(r.redirect_chain, ["https://newname.test/"])
        self.assertEqual(r.verdict, "clean")

    def test_checks_run_against_the_destination(self):
        web = Moved({
            "oldname.test": {"/": (301, "https://newname.test/home")},
            "newname.test": {"/": (200, b"<html>new</html>")},
        })
        quiet_scanner(web, probe=True).scan("oldname.test")
        probes = [u for u in web.calls if u.endswith("/m.php")]
        self.assertTrue(probes)
        self.assertTrue(all(u.startswith("https://newname.test/") for u in probes))

    def test_www_redirect_is_followed_quietly(self):
        web = Moved({
            "example.test": {"/": (301, "https://www.example.test/")},
            "www.example.test": {"/": (200, b"home")},
        })
        r = quiet_scanner(web).scan("example.test")
        self.assertEqual(r.redirected_to, "www.example.test")
        self.assertFalse(r.redirect_offsite)

    def test_chain_and_loop(self):
        web = Moved({
            "a.test": {"/": (301, "https://b.test/")},
            "b.test": {"/": (302, "https://c.test/")},
            "c.test": {"/": (301, "https://a.test/")},
        })
        r = quiet_scanner(web).scan("a.test")
        self.assertEqual(r.redirected_to, "c.test")
        self.assertEqual(r.redirect_chain, ["https://b.test/", "https://c.test/"])

    def test_unreachable_destination_keeps_the_submitted_host(self):
        web = Moved({"oldname.test": {"/": (301, "https://gone.test/")}})
        r = quiet_scanner(web).scan("oldname.test")
        self.assertIsNone(r.redirected_to)
        self.assertIsNone(r.error)
        self.assertEqual(r.base_url, "https://oldname.test/")

    def test_redirect_to_bare_address_is_not_followed(self):
        web = Moved({"oldname.test": {"/": (301, "https://203.0.113.5/")},
                     "203.0.113.5": {"/": (200, b"x")}})
        r = quiet_scanner(web).scan("oldname.test")
        self.assertIsNone(r.redirected_to)
        self.assertNotIn("https://203.0.113.5/", web.calls)

    def test_off_switch(self):
        web = Moved({"oldname.test": {"/": (301, "https://newname.test/")},
                     "newname.test": {"/": (200, b"x")}})
        r = quiet_scanner(web, follow_redirects=0).scan("oldname.test")
        self.assertIsNone(r.redirected_to)

    def test_summary_names_the_move_and_the_retries(self):
        web = Moved({"oldname.test": {"/": (301, "https://newname.test/")},
                     "newname.test": {"/": (200, b"x")}})
        r = quiet_scanner(web).scan("oldname.test")
        r.retried, r.recovered, r.slowed_down = 4, 3, True
        out = io.StringIO()
        _print(r, out, colour=False, quiet=False)
        text = out.getvalue()
        self.assertIn("NOT THE SITE YOU ENTERED", text)
        self.assertIn("newname.test", text)
        self.assertIn("4 requests failed once and were tried again; 3 worked on the second try", text)
        self.assertIn("one request at a time", text)



class RedirectOverHttpTests(unittest.TestCase):
    def test_renamed_domain_is_scanned_and_its_shell_found(self):
        from f35scan.scanner import Http
        from tests.test_f35scan import INFECTED_ROUTES, FakeSite

        new = FakeSite(INFECTED_ROUTES)
        port = new.host.rsplit(":", 1)[1]
        old = FakeSite({"/": (301, b"", {"Location": f"http://localhost:{port}/"})})
        try:
            r = Scanner(http=Http(timeout=3), schemes=("http",)).scan(old.host)
        finally:
            old.close()
            new.close()
        self.assertEqual(r.redirected_to, f"localhost:{port}")
        self.assertTrue(r.redirect_offsite)
        self.assertEqual(r.verdict, "infected")
        self.assertTrue(all(f"localhost:{port}" in f.url for f in r.findings))

if __name__ == "__main__":
    unittest.main()
