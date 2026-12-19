"""Remote scanner: finds the F35 Manager web shell on a domain using only GETs.

The shell sits under random folder names (e.g.
/wp-content/qwxmzpl/tnvbrke/hjdslao/m.php), so a domain is checked four ways:

1. Any full URL you pass is fingerprinted directly.
2. The kit's known file names are probed in the usual WordPress drop folders.
3. Open directory listings are crawled (shallow, capped) for shell files.
4. Other indicators from the same intrusion are checked (rogue mu-plugins,
   root droppers, attacker admin logins exposed by the REST API).

Only (1) to (3) can confirm the shell. (4) marks a domain as suspicious.
The scanner never POSTs and never follows panel actions.
"""

from __future__ import annotations

import concurrent.futures as cf
import functools
import copy
import hashlib
import ipaddress
import json
import re
import secrets
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import asdict, dataclass, field
from html.parser import HTMLParser

from .budget import ProviderPool
from . import fingerprints as fp
from . import kitpaths
from . import spam
from . import wpintegrity

BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
MAX_BODY = 768 * 1024
MAX_DECODED = 8 * 1024 * 1024  # cap on a decompressed body (gzip bombs)

# Folders the kit was seen dropping into, plus the usual WordPress spots.
PROBE_DIRS = [
    "",
    "images",
    "wp-content",
    "wp-content/uploads",
    "wp-content/plugins",
    "wp-content/themes",
    "wp-content/languages",
    "wp-content/mu-plugins",
    "wp-includes",
    "wp-admin",
    "cgi-bin",
    ".well-known",
]
SHELL_NAMES = ["m.php", "f35.php", "anonfox.php", "ufox.php", "fox.php"]

# Folders worth checking for an open directory listing.
LISTING_DIRS = [
    "images/",
    "wp-content/",
    "wp-content/uploads/",
    "wp-content/languages/",
    "wp-content/mu-plugins/",
    "wp-content/plugins/",
]

# Files from the same intrusion. A path counts as present when it answers
# differently from a made-up path in the same folder (e.g. 500 or 200 where a
# missing file gives 404). Contents are then checked: served PHP source or the
# backdoor login form prove malware, mere presence is only suspicious.
IOC_PATHS = {
    "voucher.php": "root dropper",
    "wp-log1n.php": "fake login page",
    "wp-slgnup.gz": "dropped archive",
    "wp-content/uploads/.s.php": "uploads web shell",
    "wp-content/mu-plugins/sso-loader.php": "rogue mu-plugin",
    "wp-content/mu-plugins/wp-compat-layer.php": "rogue mu-plugin",
    "wp-content/mu-plugins/site-compat-layer.php": "rogue mu-plugin",
    "wp-content/mu-plugins/content-tools.php": "rogue mu-plugin",
}
ATTACKER_LOGINS = {"wpenginebot", "wphiddenbot", "whoadminknows"}

# PHP error logs left readable on the web. They print full server paths, which
# can name the kit's random folders.
ERROR_LOGS = [
    "error_log",
    "php_errorlog",
    "wp-content/debug.log",
    "wp-content/error_log",
    "wp-admin/error_log",
    "wp-includes/error_log",
]
PHP_LOG_LINE = re.compile(rb"PHP (?:Warning|Notice|Fatal error|Parse error|Deprecated|Stack trace)")
MAX_LEADS = 50  # kit-like paths from logs or the archive checked live, per scan
MAX_SNAPSHOTS = 5  # archived copies fetched from the Wayback Machine, per scan
WAYBACK_RAW = "https://web.archive.org/web/{ts}id_/{url}"

# WordPress file checksums: how many served files to compare.
CORE_FILES_MAX = 8
PLUGINS_MAX = 5
PLUGIN_FILES_MAX = 3
ALWAYS_CHECK = ("wp-includes/js/jquery/jquery.min.js", "wp-includes/js/jquery/jquery-migrate.min.js")
_GENERATOR = re.compile(rb'<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress (\d+\.\d+(?:\.\d+)?)', re.I)
# Where WordPress gives its version away when the page's generator tag is removed.
VERSION_LEAKS = (
    ("feed/", re.compile(rb"<generator>https?://wordpress\.org/\?v=(\d+\.\d+(?:\.\d+)?)</generator>")),
    ("wp-links-opml.php", re.compile(rb'generator="WordPress/(\d+\.\d+(?:\.\d+)?)"')),
    ("readme.html", re.compile(rb"<br />\s*Version\s*(\d+\.\d+(?:\.\d+)?)", re.I)),
)
_ASSET = re.compile(rb'(?:src|href)=["\']([^"\'<>]+?\.(?:js|css)(?:\?[^"\'<>]*)?)["\']', re.I)
AUTHOR_IDS = 12  # user IDs checked through /?author=N


# --------------------------------------------------------------------------- HTTP


@dataclass
class Response:
    url: str
    status: int
    body: bytes
    error: str | None = None
    location: str | None = None  # redirect target the client did not follow (off-site)
    retry_after: float | None = None  # seconds, from a Retry-After header on 429/503


class _SameHostRedirect(urllib.request.HTTPRedirectHandler):
    """Follow redirects, but never across hosts (a shell does not redirect)."""

    def redirect_request(self, req, fp_, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).hostname != urllib.parse.urlsplit(req.full_url).hostname:
            return None
        return super().redirect_request(req, fp_, code, msg, headers, newurl)


class Http:
    def __init__(self, timeout: float = 10.0, verify_tls: bool = True, connect_handlers=None):
        """connect_handlers: optional callable(ssl_context) -> list of urllib
        handlers that open connections, used in place of the default HTTPS
        handler. A hosted service passes one that refuses non-public addresses."""
        self.timeout = timeout
        ctx = ssl.create_default_context()
        if not verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        if connect_handlers is not None:
            handlers = list(connect_handlers(ctx))
        else:
            handlers = [urllib.request.HTTPSHandler(context=ctx)]
        self._opener = urllib.request.build_opener(*handlers, _SameHostRedirect())

    def get(self, url: str, ua: str = BROWSER_UA, referer: str | None = None,
            *, timeout: float | None = None) -> Response:
        headers = {
            "User-Agent": ua,
            "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
            "Accept-Encoding": "gzip, deflate",
        }
        if referer:
            headers["Referer"] = referer
        req = urllib.request.Request(url, headers=headers)
        try:
            with self._opener.open(req, timeout=self.timeout if timeout is None else min(timeout, self.timeout)) as r:
                return Response(r.geturl(), r.status, _decode(r, r.read(MAX_BODY)))
        except urllib.error.HTTPError as e:
            try:
                body = _decode(e, e.read(MAX_BODY))
            except Exception:
                body = b""
            finally:
                e.close()
            loc = e.headers.get("Location") if e.headers else None
            final = getattr(e, "url", None) or url  # where we ended up after same-host redirects
            wait = None
            raw_wait = (e.headers.get("Retry-After") or "").strip() if e.headers else ""
            if raw_wait.isdigit():
                wait = float(raw_wait)
            return Response(final, e.code, body, location=urllib.parse.urljoin(final, loc) if loc else None,
                            retry_after=wait)
        except Exception as e:  # DNS, TLS, timeout, reset
            return Response(url, 0, b"", f"{type(e).__name__}: {e}")


def _decode(resp, raw: bytes) -> bytes:
    enc = (resp.headers.get("Content-Encoding") or "").lower()
    try:
        if enc == "gzip":
            return zlib.decompressobj(31).decompress(raw, MAX_DECODED)  # tolerates truncation
        if enc == "deflate":
            try:
                return zlib.decompressobj().decompress(raw, MAX_DECODED)
            except zlib.error:
                return zlib.decompressobj(-15).decompress(raw, MAX_DECODED)
    except Exception:
        pass
    return raw


_PROVIDER_TIMEOUT = object()

def _request_failure(response: Response) -> str | None:
    if response.status == 429:
        return "rate_limited"
    if response.status in (502, 503, 504):
        return "service_unavailable"
    if response.status:
        return None
    error = (response.error or "").lower()
    if "ssl" in error or "tls" in error or "certificate" in error:
        return "tls"
    if "timed out" in error or "timeout" in error:
        return "timeout"
    return "connection"


# Failures that a second try will not fix: the name does not resolve, nothing
# listens on the port, or the address was refused by a connection guard.
_PERMANENT_ERRORS = (
    "name or service not known", "nodename nor servname", "no address associated",
    "getaddrinfo failed", "did not resolve", "non-public address", "not allowed",
    "connection refused", "certificate verify failed",
    "wrong version number", "record layer failure",  # TLS spoken to a plain-HTTP port
)


def _retryable(response: Response) -> bool:
    """True for a failure that is often momentary: a dropped TLS handshake, a
    timeout, a reset connection, or a busy/rate-limited answer (429/502/503/504)."""
    if not _request_failure(response):
        return False
    error = (response.error or "").lower()
    return not any(p in error for p in _PERMANENT_ERRORS)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _site_name(host: str) -> str:
    """Host without port or a leading "www.", to tell a www redirect from a move."""
    host = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    return host[4:] if host.startswith("www.") else host


# ------------------------------------------------------------------------ results


@dataclass
class Finding:
    severity: str  # "confirmed" (F35 panel), "malware" (kit malware proven by content), "suspicious"
    kind: str
    url: str
    detail: str


@dataclass
class DomainResult:
    target: str
    base_url: str | None = None
    verdict: str = "clean"  # clean | suspicious | compromised | infected | error
    findings: list[Finding] = field(default_factory=list)
    requests: int = 0
    error: str | None = None
    incomplete: str | None = None  # set when a request cap or time limit cut the scan short

    coverage: dict[str, str] = field(default_factory=dict)
    target_requests: int = 0
    request_failures: dict[str, int] = field(default_factory=dict)  # failed after any retry

    retried: int = 0  # site requests that failed once and were tried again
    recovered: int = 0  # ...of which the second try worked
    slowed_down: bool = False  # site kept dropping requests; scan went one request at a time

    # Set when the homepage sent visitors to another host and the scan followed.
    redirected_to: str | None = None  # host that was actually scanned
    redirect_offsite: bool = False  # a different domain, not just adding/removing "www."
    redirect_chain: list[str] = field(default_factory=list)  # each Location followed

    @property
    def failed_requests(self) -> int:
        return sum(self.request_failures.values())

    @property
    def partial(self) -> bool:
        return bool(self.incomplete or self.failed_requests) or any(
            status in {"partial", "timed out", "unavailable"} for status in self.coverage.values()
        )

    @property
    def assessment_incomplete(self) -> bool:
        return self.target_requests > 0 and self.failed_requests * 2 >= self.target_requests

    def to_dict(self) -> dict:
        return {**asdict(self), "partial": self.partial, "failed_requests": self.failed_requests,
                "assessment_incomplete": self.assessment_incomplete}


# ------------------------------------------------------------------------- helper


class _Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.hrefs: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            for k, v in attrs:
                if k == "href" and v:
                    self.hrefs.append(v)


_LISTING_RE = re.compile(rb"<title>\s*Index of /|<h1>\s*Index of /", re.I)


def is_listing(body: bytes) -> bool:
    return bool(_LISTING_RE.search(body))


def listing_children(dir_url: str, body: bytes) -> list[str]:
    p = _Links()
    try:
        p.feed(body.decode("utf-8", "replace"))
    except Exception:
        return []
    out = []
    for h in p.hrefs:
        if h.startswith(("?", "#", "/", "..")) or "://" in h or h.startswith("mailto:"):
            continue  # sort links, parent dir, absolute links
        out.append(urllib.parse.urljoin(dir_url, h))
    return out


def normalise_target(raw: str) -> tuple[str, str | None]:
    """Return (host, explicit_url). explicit_url is set when a path was given."""
    raw = raw.strip()
    if "://" not in raw:
        raw = "https://" + raw
    parts = urllib.parse.urlsplit(raw)
    host = (parts.hostname or "").lower()
    if parts.port:
        host = f"{host}:{parts.port}"
    explicit = None
    if parts.path not in ("", "/") or parts.query:
        explicit = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))
    return host, explicit


# ------------------------------------------------------------------------ scanner


class Scanner:
    def __init__(
        self,
        http: Http | None = None,
        threads: int = 6,
        crawl: bool = True,
        probe: bool = True,
        iocs: bool = True,
        spam_checks: bool = True,
        reputation=None,
        integrity=None,
        max_requests: int = 250,
        max_depth: int = 4,
        schemes: tuple[str, ...] = ("https", "http"),
        log=None,
        time_limit: float | None = None,
        provider_pool=None,
        request_pool=None,
        retries: bool = True,
        retry_delay: float = 1.5,
        max_retry_wait: float = 5.0,
        max_retries: int = 60,
        slow_after: int = 3,
        slow_gap: float = 0.5,
        follow_redirects: int = 3,
    ):
        """log: optional callable(level, target, message). Level 1 = progress,
        level 2 = every request. time_limit: seconds after which a scan stops
        sending requests and reports what it has.

        retries: a site request that fails in a way that is often momentary
        (dropped TLS handshake, timeout, reset, 429/502/503/504) is tried once
        more after retry_delay seconds (or the site's Retry-After, if that is
        no more than max_retry_wait). At most max_retries per scan, and retries
        stop once five in a row fail again.

        slow_after: after this many momentary failures in a row the site is
        probably throttling bursts, so the rest of the scan sends one request
        at a time, slow_gap seconds apart. 0 turns this off.

        follow_redirects: when the homepage redirects to another host (a
        renamed domain, or adding/removing "www."), scan that host instead,
        following at most this many hops. The result records the move. 0 = off."""
        self.http = http or Http()
        self.log = log
        self.threads = threads
        self.crawl = crawl
        self.probe = probe
        self.iocs = iocs
        self.spam_checks = spam_checks
        self.reputation = reputation
        self.integrity = integrity
        self.max_requests = max_requests
        self.max_depth = max_depth
        self.schemes = schemes
        self.time_limit = time_limit
        self.provider_pool = provider_pool
        self.request_pool = request_pool
        self.retries = retries
        self.retry_delay = retry_delay
        self.max_retry_wait = max_retry_wait
        self.max_retries = max_retries
        self.slow_after = slow_after
        self.slow_gap = slow_gap
        self.follow_redirects = follow_redirects
        self.sleep = time.sleep  # replaceable in tests

    # ---- public

    def scan(self, raw_target: str, *, deadline: float | None = None) -> DomainResult:
        # Per-scan state lives on a shallow copy, so one Scanner can serve
        # many domains from many threads.
        return copy.copy(self)._run(raw_target, deadline)

    def _run(self, raw_target: str, deadline: float | None = None) -> DomainResult:
        host, explicit = normalise_target(raw_target)
        res = DomainResult(target=raw_target.strip())
        if not host:
            res.verdict, res.error = "error", "could not parse target"
            return res

        self._res = res
        self._seen: set[str] = set()
        self._lock = threading.Lock()
        self._capped = False
        self._missed = 0
        self._sent = 0  # requests made, counting a retried one once
        self._provider_timeouts = 0
        self._streak = 0  # momentary failures in a row, across threads
        self._retry_misses = 0  # retries in a row that failed again
        self._slow = False
        self._gate = threading.Lock()  # held around each request once the scan slows down
        self._last_sent = 0.0
        self._host = host
        self._harvest_fs: dict[str, str] = {}  # server path -> page that printed it
        self._harvest_web: dict[str, str] = {}  # site path -> page that linked it
        started = time.monotonic()
        self._deadline = deadline
        if deadline is None and self.time_limit is not None:
            self._deadline = started + self.time_limit
        self._log(1, f"scan start (host {host})")

        # A URL typed without a scheme waits until we know which scheme answers.
        has_scheme = "://" in raw_target
        if explicit and has_scheme:
            self._log(1, f"phase: direct URL check: {explicit}")
            self._phase("Submitted URL", self._check_shell_url, explicit)

        if self.reputation is not None and self.reputation.enabled:
            self._phase("Reputation", self._check_reputation, host)

        self._submitted_base = None
        base = self._phase("Site connection", self._connect, host)
        if explicit and not has_scheme and self._submitted_base is not None:
            # The typed path belongs to the typed host, even if its homepage moved.
            explicit = self._submitted_base.split("://", 1)[0] + "://" + explicit.split("://", 1)[1]
            self._log(1, f"phase: direct URL check: {explicit}")
            self._phase("Submitted URL", self._check_shell_url, explicit)
        if res.redirected_to:
            host = self._host
            if res.redirect_offsite and self.reputation is not None and self.reputation.enabled:
                self._phase("Reputation (redirect destination)", self._check_reputation, host)
        if base is None:
            if not self._res.incomplete:
                res.coverage["Site connection"] = "unavailable"
            self._log(1, f"unreachable: {res.error}")
            if not res.findings:
                res.verdict = "error"
            self._finalise(res)
            return res
        res.base_url = base
        if (res.coverage["Site connection"] == "partial" and not res.incomplete
                and self._home.status not in (429, 503)):
            res.coverage["Site connection"] = "completed"
        self._log(1, f"base URL: {base}")

        if self.probe:
            urls = [
                urllib.parse.urljoin(base, f"{d}/{n}" if d else n)
                for d in PROBE_DIRS
                for n in SHELL_NAMES
            ]
            self._log(1, f"phase: known-name probe ({len(urls)} URLs: "
                         f"{len(SHELL_NAMES)} names x {len(PROBE_DIRS)} folders)")
            n0 = len(res.findings)
            self._phase("Known file names", self._parallel, self._check_shell_url, urls)
            self._log(1, f"known-name probe done: {len(res.findings) - n0} finding(s)")
        else:
            self._log(1, "phase: known-name probe skipped (--no-probe)")

        if self.crawl:
            self._phase("Open directories", self._crawl, base)
        else:
            self._log(1, "phase: directory-listing crawl skipped (--no-crawl)")

        if self.iocs:
            self._phase("Related indicators", self._check_iocs, base)
            self._phase("Public error logs", self._check_error_logs, base)
        else:
            self._log(1, "phase: related indicators skipped (--no-iocs)")

        if self.spam_checks:
            self._phase("Search spam", self._check_spam, base, host)
        else:
            self._log(1, "phase: search-spam checks skipped (--no-spam)")

        if self.integrity is not None:
            self._phase("WordPress checksums", self._check_integrity, base)

        # Last of the outside checks: these services can be slow, and the
        # scan's time limit should never cost the checks above.
        if self.reputation is not None and getattr(self.reputation, "address_sources", False):
            self._phase("Archive lookups", self._check_address_sources, base, host)

        self._phase("Site-linked addresses", self._check_harvest, base)

        self._finalise(res)
        self._log(1, f"scan done: {res.verdict.upper()}, {len(res.findings)} finding(s), "
                     f"{res.requests} requests, {time.monotonic() - started:.1f}s")
        return res

    # ---- internals

    def _phase(self, name, check, *args):
        if self._deadline is not None and self._remaining() <= 0:
            self._time_up()
        if self._capped:
            self._res.coverage[name] = "skipped"
            return None
        missed = self._missed
        sent = self._sent
        timeouts = self._provider_timeouts
        result = check(*args)
        if self._res.incomplete and self._res.incomplete.startswith("time limit"):
            status = "timed out"
        elif self._capped:
            status = "partial"
        elif self._missed > missed:
            status = "unavailable" if self._missed - missed == self._sent - sent else "partial"
        elif self._provider_timeouts > timeouts:
            status = "timed out"
        else:
            status = "completed"
        self._res.coverage[name] = status
        return result

    def _log(self, level: int, msg: str) -> None:
        if self.log:
            self.log(level, self._res.target, msg)

    def _get(self, url: str, ua: str = BROWSER_UA, referer: str | None = None,
             *, target_request: bool = True) -> Response | None:
        """One logical request: sent, and sent once more if it failed in a way
        that is often momentary. Only the final answer counts as a failure."""
        r = self._send(url, ua, referer)
        if r is None:
            return None
        failure = _request_failure(r)
        wait = self._retry_wait(r) if failure and target_request else None
        if wait is not None:
            self._log(2, f"  {failure.replace('_', ' ')}; trying {url} again in {wait:g}s")
            self.sleep(wait)
            again = self._send(url, ua, referer, retry=True)
            if again is not None:
                r, failure = again, _request_failure(again)
                with self._lock:
                    self._res.retried += 1
                    if failure:
                        self._retry_misses += 1
                    else:
                        self._res.recovered += 1
                        self._retry_misses = 0
        with self._lock:
            self._sent += 1
            if target_request:
                self._res.target_requests += 1
            if failure:
                self._missed += 1
                if target_request:
                    failures = self._res.request_failures
                    failures[failure] = failures.get(failure, 0) + 1
        if r.body:
            self._harvest(url, r)
        return r

    def _retry_wait(self, r: Response) -> float | None:
        """Seconds to wait before a second try, or None when it is not worth one."""
        if not self.retries or not _retryable(r):
            return None
        wait = self.retry_delay
        if r.retry_after is not None:
            if r.retry_after > self.max_retry_wait:
                return None  # the site asked for a longer pause than a scan can give
            wait = max(wait, r.retry_after)
        with self._lock:
            if (self._capped or self._res.retried >= self.max_retries or self._retry_misses >= 5
                    or self._res.requests >= self.max_requests):
                return None
        left = self._remaining()
        if left is not None and left < wait + 2:
            return None
        return wait

    def _send(self, url: str, ua: str, referer: str | None, *, retry: bool = False) -> Response | None:
        """One HTTP attempt within the scan's request cap and time limit."""
        with self._lock:
            if self._capped:
                return None
            if self._res.requests >= self.max_requests:
                self._capped = True
                self._res.incomplete = f"request cap ({self.max_requests}) reached"
                self._log(1, f"request cap ({self.max_requests}) reached; remaining checks skipped")
                return None
            left = self._remaining()
            if left is not None and left <= 0:
                self._time_up(locked=True)
                return None
            self._res.requests += 1
        if self._slow:
            # One request at a time, spaced out, so a site that drops bursts can answer.
            with self._gate:
                gap = self._last_sent + self.slow_gap - time.monotonic()
                left = self._remaining()
                if gap > 0:
                    self.sleep(gap if left is None else max(0.0, min(gap, left)))
                t0 = time.monotonic()
                r = self._fetch(url, ua, referer)
                self._last_sent = time.monotonic()
        else:
            t0 = time.monotonic()
            r = self._fetch(url, ua, referer)
        if r is None:
            return None
        if self._deadline is not None and self._remaining() <= 0:
            self._time_up()
        slowed = False
        with self._lock:
            self._streak = self._streak + 1 if _retryable(r) else 0
            if self.slow_after and not self._slow and self._streak >= self.slow_after:
                self._slow = slowed = self._res.slowed_down = True
        if self.log:
            ms = (time.monotonic() - t0) * 1000
            who = " [as Googlebot]" if ua == fp.CLOAK_UA else ""
            if referer:
                who += f" [Referer: {referer}]"
            if retry:
                who += " [second try]"
            if r.status:
                moved = f" -> {r.url}" if r.url != url else (f" -> Location {r.location}" if r.location else "")
                self._log(2, f"GET {url}{who} -> {r.status} ({len(r.body):,} B, {ms:.0f} ms){moved}")
            else:
                self._log(2, f"GET {url}{who} -> failed: {r.error} ({ms:.0f} ms)")
        if slowed:
            self._log(1, f"site dropped {self.slow_after} requests in a row; "
                         f"slowing to one request at a time, {self.slow_gap:g}s apart")
        return r

    def _fetch(self, url: str, ua: str, referer: str | None) -> Response | None:
        args = (url, ua, referer) if referer else (url, ua)
        left = self._remaining()
        if left is not None and left <= 0:
            with self._lock:
                self._res.requests -= 1
            self._time_up()
            return None
        kwargs = {"timeout": left} if left is not None and isinstance(self.http, Http) else {}
        if self.request_pool is None:
            return self.http.get(*args, **kwargs)
        r, = self.request_pool.run([functools.partial(self.http.get, *args, **kwargs)], self._deadline)
        if r is None:
            if self._deadline is not None and self._remaining() <= 0:
                self._time_up()
                return Response(url, 0, b"", "Request timed out")
            with self._lock:
                self._res.requests -= 1
                self._capped = True
                self._res.incomplete = self._res.incomplete or "request workers busy"
        return r

    def _remaining(self) -> float | None:
        return None if self._deadline is None else self._deadline - time.monotonic()

    def _provider_values(self, calls):
        if self.provider_pool is not None:
            values = self.provider_pool.run(calls, self._deadline, missing=_PROVIDER_TIMEOUT)
            return self._checked_provider_values(values)
        if self._deadline is None:
            return [call() for call in calls]
        with_pool = ProviderPool(len(calls))
        try:
            values = with_pool.run(calls, self._deadline, missing=_PROVIDER_TIMEOUT)
            return self._checked_provider_values(values)
        finally:
            with_pool.shutdown()

    def _checked_provider_values(self, values):
        with self._lock:
            self._provider_timeouts = getattr(self, "_provider_timeouts", 0) + values.count(_PROVIDER_TIMEOUT)
        if self._deadline is not None and self._remaining() <= 0:
            self._time_up()
        return values

    def _time_up(self, locked: bool = False) -> None:
        if not locked:
            with self._lock:
                return self._time_up(locked=True)
        first = not self._capped
        self._capped = True
        if first:
            limit = "time limit" if self.time_limit is None else f"time limit ({self.time_limit:g}s)"
            self._res.incomplete = f"{limit} reached"
            self._log(1, f"{limit} reached; remaining checks skipped")

    def _parallel(self, fn, items):
        with cf.ThreadPoolExecutor(max_workers=self.threads) as ex:
            list(ex.map(fn, items))

    def _add(self, severity, kind, url, detail):
        with self._lock:
            self._res.findings.append(Finding(severity, kind, url, detail))
        self._log(1, f"FOUND [{severity}] {kind}: {url} ({detail})")

    def _claim(self, url: str) -> bool:
        """True the first time a URL is seen in this scan."""
        with self._lock:
            if url in self._seen:
                return False
            self._seen.add(url)
            return True

    def _connect(self, host: str) -> str | None:
        """Find the base URL. When the homepage sends visitors to another host
        (a renamed domain, or adding/removing "www."), follow it and scan that
        host: checking the old name would only ever see redirects."""
        base = self._pick_base(host)
        self._submitted_base = base
        if base is None or not self.follow_redirects:
            return base
        submitted, seen = host, {host}
        for _ in range(self.follow_redirects):
            home = self._home
            if not (300 <= home.status < 400 and home.location):
                break
            parts = urllib.parse.urlsplit(home.location)
            try:
                port = parts.port
            except ValueError:
                break
            if parts.scheme not in ("http", "https") or not parts.hostname or _is_ip(parts.hostname):
                break  # only follow to another domain name, never to a bare address
            new_host = parts.hostname.lower() + (f":{port}" if port else "")
            if new_host in seen:
                self._log(1, f"homepage redirect loops back to {new_host}; staying on {host}")
                break
            seen.add(new_host)
            self._log(1, f"homepage redirects to {home.location}; following it to scan the site visitors reach")
            kept_home, kept_error = self._home, self._res.error
            schemes = (parts.scheme,) + tuple(s for s in self.schemes if s != parts.scheme)
            new_base = self._pick_base(new_host, schemes)
            if new_base is None:
                self._log(1, f"{new_host} did not answer ({self._res.error}); scanning {host} instead")
                self._home, self._res.error = kept_home, kept_error
                break
            self._res.redirect_chain.append(home.location)
            base, host = new_base, new_host
        if host != submitted:
            self._host = host
            self._res.redirected_to = host
            self._res.redirect_offsite = _site_name(host) != _site_name(submitted)
            if self._res.redirect_offsite:
                self._log(1, f"NOTE: {submitted} sends visitors to a different domain, {host}. "
                             f"Results below are for {host}, not {submitted}")
            else:
                self._log(1, f"{submitted} redirects to {host}; scanning {host}")
        return base

    def _pick_base(self, host: str, schemes: tuple[str, ...] | None = None) -> str | None:
        errors = []
        for scheme in schemes or self.schemes:
            base = f"{scheme}://{host}/"
            self._log(1, f"trying {base}")
            r = self._get(base)
            if r and r.status:
                self._home = r
                return base
            errors.append(f"{scheme}: {r.error if r else 'request cap'}")
        self._res.error = "; ".join(errors)
        return None

    def _check_shell_url(self, url: str) -> None:
        if not self._claim(url):
            return
        r = self._get(url)
        if not r or not r.status:
            return
        m = fp.match_body(r.body)
        if not m.hit:
            if m.markers:
                self._log(1, f"partial match at {url} (markers: {', '.join(m.markers)}); "
                             "not enough to confirm")
            return
        if m.kind == "panel":
            detail = f"F35 Manager panel open (markers: {', '.join(m.markers)})"
            if m.title:
                detail += f'; title "{m.title[:120]}"'
            cloak = self._get(url, fp.CLOAK_UA)
            if cloak and cloak.status == 404 and not fp.match_body(cloak.body).hit:
                detail += "; returns 404 to Googlebot (cloaking)"
            elif cloak and cloak.status:
                detail += "; no Googlebot cloaking in this build"
            self._add("confirmed", "f35_panel", url, detail)
            self._check_uploader(url)
        elif m.kind == "locked":
            self._add("confirmed", "f35_locked", url, "F35 Manager password prompt")
            self._check_uploader(url)
        elif m.kind == "uploader":
            self._add("confirmed", "f35_uploader", url, "F35 kit file uploader form")

    def _check_uploader(self, shell_url: str) -> None:
        # Kit layout: <a>/<b>/index.php (uploader) and <a>/<b>/<c>/m.php (shell).
        parts = urllib.parse.urlsplit(shell_url)
        segs = parts.path.rstrip("/").split("/")  # ['', 'a', 'b', 'c', 'm.php']
        if len(segs) < 4:
            return  # shell not inside the kit's nested folders
        up_path = "/".join(segs[:-2]) + "/index.php"
        url = urllib.parse.urlunsplit((parts.scheme, parts.netloc, up_path, "f=f", ""))
        if not self._claim(url):
            return
        r = self._get(url)
        if r and r.status == 200 and fp.UPLOADER_MARKER.search(r.body):
            self._add("confirmed", "f35_uploader", url, "F35 kit file uploader form next to the shell")

    def _crawl(self, base: str) -> None:
        frontier = [(urllib.parse.urljoin(base, d), 0) for d in LISTING_DIRS]
        self._log(1, f"phase: directory-listing crawl ({len(frontier)} start folders, "
                     f"max depth {self.max_depth})")
        listings = 0
        visited: set[str] = set()
        while frontier:
            batch, frontier = frontier, []
            batch = [(u, d) for u, d in batch if u not in visited]
            for u, _ in batch:
                visited.add(u)
            results: list[tuple[str, int, Response | None]] = []

            def fetch(item):
                u, d = item
                results.append((u, d, self._get(u)))

            self._parallel(fetch, batch)
            shell_candidates = []
            for u, depth, r in results:
                if not r or r.status != 200 or not is_listing(r.body):
                    continue
                listings += 1
                children = listing_children(u, r.body)
                self._log(1, f"open listing: {u} ({len(children)} entries)")
                for child in children:
                    name = child.rstrip("/").rsplit("/", 1)[-1].lower()
                    if child.endswith("/"):
                        if depth + 1 <= self.max_depth:
                            frontier.append((child, depth + 1))
                    elif name in SHELL_NAMES or (name.endswith(".php") and depth >= 1):
                        shell_candidates.append(child)
            if shell_candidates:
                self._log(1, f"fingerprinting {len(shell_candidates)} PHP file(s) from listings")
            self._parallel(self._check_shell_url, shell_candidates)
        self._log(1, f"crawl done: {listings} open listing(s), {len(visited)} folder(s) requested")

    def _check_iocs(self, base: str) -> None:
        self._log(1, f"phase: related indicators ({len(IOC_PATHS)} paths + WP REST user list)")

        # One made-up path per folder (same extension), so "present" means
        # "answers differently from a file that does not exist there".
        canaries: dict[tuple[str, str], Response | None] = {}
        for path in IOC_PATHS:
            folder, ext = path.rpartition("/")[0], path.rpartition(".")[2]
            canaries.setdefault((folder, ext), None)

        def fetch_canary(key):
            folder, ext = key
            name = f"f35scan-{secrets.token_hex(6)}.{ext}"
            r = self._get(urllib.parse.urljoin(base, f"{folder}/{name}" if folder else name))
            canaries[key] = r
            if r and r.status:
                self._log(1, f"baseline for missing /{folder + '/' if folder else ''}*.{ext}: HTTP {r.status}")

        self._parallel(fetch_canary, list(canaries))

        def check(item):
            path, label = item
            url = urllib.parse.urljoin(base, path)
            r = self._get(url)
            if not r:
                return
            key = (path.rpartition("/")[0], path.rpartition(".")[2])
            if not _present(r, canaries.get(key)):
                return
            if r.status == 200 and fp.match_body(r.body).hit:
                self._check_shell_url(url)  # a shell at an indicator path
                return
            if r.status == 200 and fp.served_php_source(r.body):
                self._add("malware", "ioc_malware", url,
                          f"{label}: serves PHP source{' (gzipped)' if r.body[:2] == bytes([0x1F, 0x8B]) else ''}")
            elif r.status == 200 and fp.BACKDOOR_LOGIN.search(r.body):
                self._add("malware", "ioc_malware", url, f"{label}: backdoor login form (password field 'pwdyt')")
            else:
                why = "crashes when loaded directly" if r.status >= 500 else "exists"
                self._add("suspicious", "ioc_path", url,
                          f"{label} present (HTTP {r.status}, {why}; missing files give "
                          f"{canaries[key].status if canaries.get(key) else '?'})")

        self._parallel(check, list(IOC_PATHS.items()))

        for path in ("wp-json/wp/v2/users?per_page=100", "?rest_route=/wp/v2/users&per_page=100"):
            r = self._get(urllib.parse.urljoin(base, path))
            if not r or r.status != 200:
                continue
            try:
                users = json.loads(r.body.decode("utf-8", "replace"))
            except ValueError:
                continue
            if not isinstance(users, list):
                continue
            self._log(1, f"WP REST user list exposed: {len(users)} user(s)")
            bad = sorted(
                {str(u.get("slug", "")).lower() for u in users if isinstance(u, dict)} & ATTACKER_LOGINS
            )
            if bad:
                self._add(
                    "malware",
                    "attacker_user",
                    r.url,
                    f"known attacker admin login(s) listed: {', '.join(bad)}",
                )
            break

        # Author archives reveal logins even when the REST list is empty:
        # /?author=4 -> /author/wpenginebot/.
        def author(n):
            r = self._get(urllib.parse.urljoin(base, f"?author={n}"))
            if not r or not r.status:
                return
            target = r.location or r.url
            m = re.search(r"/author/([^/?#]+)", target or "")
            if m and m.group(1).lower() in ATTACKER_LOGINS:
                self._add("malware", "attacker_user", target,
                          f"known attacker login '{m.group(1)}' exists (user #{n}, via author archive)")
        self._parallel(author, range(1, AUTHOR_IDS + 1))

    def _confirmed_at(self, url: str) -> bool:
        with self._lock:
            return any(f.url == url and f.severity == "confirmed" for f in self._res.findings)

    def _check_address_sources(self, base: str, host: str) -> None:
        """Addresses that the Wayback Machine, urlscan.io and Common Crawl have
        seen on this site and that look like kit files: check each one live;
        for any that no longer answer as the shell, fingerprint the Wayback
        Machine's copy."""
        rep = self.reputation
        sources = [(name, fn) for name, on, fn in (
            ("Wayback Machine", rep.use_wayback, rep.archived_urls),
            ("urlscan.io domain search", rep.use_urlscan_domains, rep.urlscan_urls),
            ("Common Crawl", rep.use_commoncrawl, rep.commoncrawl_urls),
        ) if on]
        self._log(1, f"phase: address lookups ({', '.join(n for n, _ in sources)})")
        if not sources:
            return
        calls = [functools.partial(fn, host) for _, fn in sources]
        if self.provider_pool is None and self._deadline is None:
            with cf.ThreadPoolExecutor(max_workers=self.threads) as executor:
                answers = list(executor.map(lambda call: call(), calls))
        else:
            answers = self._provider_values(calls)
        merged: dict[str, dict] = {}
        for (name, _), got in zip(sources, answers):
            if got is _PROVIDER_TIMEOUT:
                self._res.coverage[name] = "timed out"
                continue
            if got is None:
                self._res.coverage[name] = "unavailable"
                self._add("info", "address_lookup", base,
                          f"{name} lookup failed (service busy or down); its addresses were not checked")
                continue
            self._res.coverage[name] = "completed"
            for c in got:
                key = c["rel"].lower()
                have = merged.get(key)
                if have is None:
                    merged[key] = dict(c, sources={c["source"]}, snap=c if c["source"] == "wayback" else None)
                    continue
                have["sources"].add(c["source"])
                have["titled"] = have["titled"] or c["titled"]
                if c["source"] == "wayback" and have["snap"] is None:
                    have["snap"] = c
                if c["kind"] == "shell":
                    have["kind"] = "shell"
        leads = sorted(merged.values(), key=lambda c: ({"shell": 0, "kit": 1, "ioc": 2, "name": 3}[c["kind"]],
                                                       c["rel"]))[:MAX_LEADS]
        if not leads:
            self._log(1, "address lookups: nothing kit-like recorded")
            return
        self._log(1, f"address lookups: checking {len(leads)} recorded address(es) live")
        live = {c["rel"]: urllib.parse.urljoin(base, c["rel"]) for c in leads}
        self._parallel(self._check_shell_url, list(dict.fromkeys(live.values())))

        for c in leads:
            if self._confirmed_at(live[c["rel"]]):
                self._log(1, f"lead from {', '.join(sorted(c['sources']))} confirmed live: {live[c['rel']]}")
            elif c["titled"]:
                ts = c["timestamp"]
                self._add("suspicious", "urlscan_f35", live[c["rel"]],
                          f"urlscan.io recorded the F35 panel here on {ts[:4]}-{ts[4:6]}-{ts[6:8]}; "
                          "it no longer answers, so it was removed or moved")

        snaps = [c["snap"] for c in leads if c["snap"] and c["snap"]["status"] == "200"
                 and c["kind"] in ("shell", "kit", "name") and not self._confirmed_at(live[c["rel"]])][:MAX_SNAPSHOTS]

        def snapshot(c):
            r = self._get(WAYBACK_RAW.format(ts=c["timestamp"], url=c["url"]), target_request=False)
            if not r or r.status != 200:
                return
            m = fp.match_body(r.body)
            if not m.hit:
                return
            what = {"panel": "F35 Manager panel", "locked": "locked F35 Manager panel",
                    "uploader": "F35 kit file uploader"}[m.kind]
            ts = c["timestamp"]
            self._add("suspicious", "archived_shell", live[c["rel"]],
                      f"the Wayback Machine's copy from {ts[:4]}-{ts[4:6]}-{ts[6:8]} is the {what} "
                      f"({r.url}); it no longer answers there, so it was removed or moved")
        self._parallel(snapshot, snaps)

    def _check_integrity(self, base: str) -> None:
        """Compare the WordPress core and plugin JS/CSS the site serves with the
        official files' checksums. A group (core, or one plugin) is judged only
        when at least one of its files matches exactly, which proves the
        version was read right."""
        home = getattr(self, "_home", None)
        body = home.body if home and home.status == 200 else b""
        own = urllib.parse.urlsplit(base).hostname
        core_refs: list[str] = []
        plugins: dict[str, dict] = {}
        for raw in _ASSET.findall(body):
            u = urllib.parse.urljoin(base, raw.decode("utf-8", "replace").replace("&amp;", "&"))
            parts = urllib.parse.urlsplit(u)
            if parts.hostname != own:
                continue
            path = parts.path.lstrip("/")
            ver = urllib.parse.parse_qs(parts.query).get("ver", [""])[0]
            if path.startswith("wp-includes/"):
                core_refs.append(path)
            m = re.match(r"wp-content/plugins/([a-z0-9_-]+)/(.+)$", path)
            if m and re.fullmatch(r"\d+(?:\.\d+){1,3}", ver):
                p = plugins.setdefault(m[1], {"vers": {}, "paths": []})
                p["vers"][ver] = p["vers"].get(ver, 0) + 1
                if m[2] not in p["paths"]:
                    p["paths"].append(m[2])

        m = _GENERATOR.search(body)
        for path, pattern in VERSION_LEAKS:
            if m:
                break
            r = self._get(urllib.parse.urljoin(base, path))
            m = pattern.search(r.body) if r and r.status == 200 else None
        wp_ver = m.group(1).decode() if m else None
        self._log(1, f"phase: WordPress file checksums (core {wp_ver or 'version unknown'}, "
                     f"{len(plugins)} plugin(s) with versions)")

        groups: list[tuple[tuple, list[str], dict]] = []
        if wp_ver:
            sums, = self._provider_values([functools.partial(self.integrity.core_sums, wp_ver)])
            if sums and sums is not _PROVIDER_TIMEOUT:
                paths = [p for p in dict.fromkeys(core_refs + list(ALWAYS_CHECK)) if p in sums]
                groups.append((("core", wp_ver), paths[:CORE_FILES_MAX], sums))
            else:
                self._log(1, f"no wordpress.org checksums for WordPress {wp_ver}")
        for slug, p in list(plugins.items())[:PLUGINS_MAX]:
            ver = max(p["vers"], key=p["vers"].get)
            sums, = self._provider_values([functools.partial(self.integrity.plugin_sums, slug, ver)])
            if not sums or sums is _PROVIDER_TIMEOUT:
                continue  # not in the wordpress.org directory (premium), or the ver tag isn't the plugin version
            paths = [x for x in p["paths"] if x in sums][:PLUGIN_FILES_MAX]
            if paths:
                groups.append((("plugin", slug, ver), paths, sums))

        def check(group_item):
            group, paths, sums = group_item
            prefix = "" if group[0] == "core" else f"wp-content/plugins/{group[1]}/"
            results = []
            for path in paths:
                r = self._get(urllib.parse.urljoin(base, prefix + path))
                if r and r.status == 200 and r.body:
                    results.append((path, r, hashlib.md5(r.body).hexdigest() in sums[path]))
            label = f"WordPress {group[1]}" if group[0] == "core" else f"plugin {group[1]} {group[2]}"
            if not any(ok for _, _, ok in results):
                if results:
                    self._log(1, f"{label}: no file matches its checksum; version unclear, not judged")
                return
            self._log(1, f"{label}: {sum(ok for _, _, ok in results)} of {len(results)} file(s) match "
                         "wordpress.org's checksums")
            for path, r, ok in results:
                if ok:
                    continue
                url = urllib.parse.urljoin(base, prefix + path)
                orig, = self._provider_values([functools.partial(self.integrity.original, group, path)])
                extra = wpintegrity.injected(r.body, orig) if orig and orig is not _PROVIDER_TIMEOUT else None
                if extra:
                    snippet = extra[:160].decode("utf-8", "replace").replace("\n", " ")
                    self._add("malware", "modified_file", url,
                              f"{label} file has code added to the official copy ({len(extra):,} B): {snippet}")
                else:
                    self._add("info", "modified_file", url,
                              f"{label} file differs from the official copy (often an optimisation plugin "
                              "or CDN rewriting it; worth a look)")

        self._parallel(check, groups)

    def _harvest(self, url: str, r: Response) -> None:
        """Note kit-shaped paths in any page from the site: PHP errors shown on
        the page print server paths; links and scripts can name kit folders."""
        parts = urllib.parse.urlsplit(r.url or url)
        if parts.hostname != urllib.parse.urlsplit(f"//{self._host}").hostname:
            return  # third-party (e.g. archive.org copies)
        if parts.path.lstrip("/") in ERROR_LOGS:
            return  # read by the error-log check
        text = r.body.decode("utf-8", "replace")
        fs = kitpaths.FS_PATH.findall(text) if "/" in text else []
        web = kitpaths.web_paths(text) if "/" in text else []
        if not fs and not web:
            return
        with self._lock:
            for p in fs:
                self._harvest_fs.setdefault(p, url)
            for p in web:
                self._harvest_web.setdefault(p, url)

    def _check_harvest(self, base: str) -> None:
        with self._lock:
            fs, web = dict(self._harvest_fs), dict(self._harvest_web)
        if not fs and not web:
            return
        self._log(1, f"phase: paths seen in the site's own pages ({len(fs)} server path(s), "
                     f"{len(web)} kit-shaped address(es))")
        roots = kitpaths.doc_roots(list(fs))
        leads: dict[str, tuple[str, str, str]] = {}  # site path -> (kind, page, as printed)
        for p, page in fs.items():
            rel = kitpaths.site_relative(p, roots)
            kind = kitpaths.classify(rel or p)
            if not kind or not rel:
                continue
            if urllib.parse.urlsplit(page).path.lstrip("/") == rel:
                continue  # a file printing its own path: already judged by the check that fetched it
            leads.setdefault(rel, (kind, page, p))
        for rel, page in web.items():
            leads.setdefault(rel, (kitpaths.classify(rel) or "kit", page, rel))
        severity = {"shell": "malware", "kit": "suspicious", "ioc": "suspicious"}
        what = {"shell": "the kit's shell file", "kit": "a file in the kit's random folders",
                "ioc": "one of the kit's files"}
        to_check = []
        for rel, (kind, page, shown) in list(leads.items())[:MAX_LEADS]:
            if kind in severity:
                how = "shows a PHP error naming" if shown.startswith("/") and shown != rel else "references"
                self._add(severity[kind], "page_kit_path", page, f"page {how} {what[kind]}: {shown}")
            if kind in ("shell", "kit", "name"):
                to_check.append(urllib.parse.urljoin(base, rel))
        if to_check:
            self._log(1, f"checking {len(to_check)} file(s) named in the site's pages live")
            self._parallel(self._check_shell_url, to_check)

    def _check_error_logs(self, base: str) -> None:
        self._log(1, f"phase: exposed PHP error logs ({len(ERROR_LOGS)} paths)")
        logs: list[tuple[str, bytes]] = []

        def fetch(path):
            url = urllib.parse.urljoin(base, path)
            r = self._get(url)
            if r and r.status == 200 and PHP_LOG_LINE.search(r.body) and not spam.looks_like_html(r.body):
                logs.append((url, r.body))

        self._parallel(fetch, ERROR_LOGS)
        leads: dict[str, tuple[str, str, str]] = {}  # rel -> (kind, log url, server path)
        for url, body in sorted(logs):
            text = body.decode("utf-8", "replace")
            paths = list(dict.fromkeys(kitpaths.FS_PATH.findall(text)))
            self._add("info", "exposed_log", url,
                      f"PHP error log readable by anyone ({len(body):,} B read, {len(paths)} file path(s)); "
                      "it leaks server paths and should be deleted or blocked")
            roots = kitpaths.doc_roots(paths)
            for p in paths:
                rel = kitpaths.site_relative(p, roots)
                kind = kitpaths.classify(rel or p)
                if kind and (rel or kind != "name") and (rel or p) not in leads:
                    leads[rel or p] = (kind, url, p)
        if not leads:
            return
        self._log(1, f"error logs name {len(leads)} kit-like file(s)")
        severity = {"shell": "malware", "kit": "suspicious", "ioc": "suspicious"}
        what = {"shell": "the kit's shell file", "kit": "a file in the kit's random folders",
                "ioc": "one of the kit's files"}
        to_check = []
        for rel, (kind, log_url, path) in list(leads.items())[:MAX_LEADS]:
            if kind in severity:
                self._add(severity[kind], "log_kit_path", log_url, f"error log names {what[kind]}: {path}")
            if rel != path and kind in ("shell", "kit", "name"):
                to_check.append(urllib.parse.urljoin(base, rel))
        if to_check:
            self._log(1, f"checking {len(to_check)} file(s) named in error logs live")
            self._parallel(self._check_shell_url, to_check)

    def _check_reputation(self, host: str) -> None:
        self._log(1, "phase: reputation lookups")
        findings, = self._provider_values([functools.partial(self.reputation.findings_for, host)])
        if findings is None or findings is _PROVIDER_TIMEOUT:
            return
        for f in findings:
            self._add(f.severity, f.kind, f.url, f.detail)
            for u in f.recheck:
                self._log(1, f"rechecking third-party URL live: {u}")
                self._check_shell_url(u)

    def _check_spam(self, base: str, host: str) -> None:
        self._log(1, "phase: search-spam checks (homepage, robots.txt, pki-validation; visitor vs Googlebot)")
        own = urllib.parse.urlsplit(base).hostname or host
        home = getattr(self, "_home", None)

        # 0. Broken WordPress: the kit replaces wp-config.php and empties the
        # active plugins, leaving a blank homepage or the setup screen.
        if home:
            dest = (home.location or home.url or "").lower()
            if "/wp-admin/setup-config.php" in dest or "/wp-admin/install.php" in dest:
                self._add("suspicious", "broken_wp", base,
                          "homepage redirects to the WordPress setup screen: wp-config.php is missing or replaced")
            elif home.status == 200 and not home.body.strip():
                self._add("suspicious", "broken_wp", base, "homepage answers 200 with an empty page")

        # 0b. The kit's doorway generator scripts, asked directly.
        def generator(name):
            url = urllib.parse.urljoin(base, f"{name}?sitemap1.xml")
            r = self._get(url, fp.CLOAK_UA)
            if r and r.status == 200 and urllib.parse.urlsplit(r.url).path.endswith(name):
                locs = spam.doorway_locs(r.body, own)
                if len(locs) >= 5:
                    self._generators.add("/" + name)
                    self._add("spam", "doorway", url,
                              f"doorway generator at /{name}: sitemap lists {len(locs)} generated pages "
                              f"(e.g. {locs[0][:120]})")
        self._generators: set[str] = set()
        self._parallel(generator, spam.GENERATOR_SCRIPTS)

        # 1. Homepage: visitor vs Googlebot.
        bot = self._get(base, fp.CLOAK_UA)
        if home and bot and home.status == 200:
            if bot.status in (403, 429, 503) or not bot.status:
                self._log(1, f"Googlebot request answered {bot.status or bot.error}; likely a firewall "
                             "verifying real Googlebot, so the cloaking check is inconclusive")
            elif bot.status == 200:
                self._judge_cloak(base, "homepage", home.body, bot.body, own)
            elif bot.location and not spam.is_own(urllib.parse.urlsplit(bot.location).hostname or "", own):
                self._add("spam", "cloaking", base, f"homepage redirects Googlebot off-site to {bot.location}")

        # 2. Visitor arriving from a Google search.
        ref = self._get(base, BROWSER_UA, referer="https://www.google.com/")
        plain_off = bool(home is not None and home.location and
                         not spam.is_own(urllib.parse.urlsplit(home.location).hostname or "", own))
        if ref and ref.location and not plain_off:
            dest = urllib.parse.urlsplit(ref.location).hostname or ""
            if dest and not spam.is_own(dest, own):
                self._add("spam", "search_redirect", base,
                          f"visitors arriving from Google are redirected to {ref.location}; direct visitors are not")

        # 3. Hidden links and odd plugin folders in the homepage visitors get.
        if home and home.status == 200:
            hosts, terms = spam.hidden_links(home.body, own)
            if terms:
                self._add("spam", "hidden_links", base,
                          f"hidden block with spam terms ({', '.join(sorted(terms))}); "
                          f"links to {', '.join(sorted(hosts)[:5]) or 'n/a'}")
            elif len(hosts) >= 3:
                self._add("suspicious", "hidden_links", base,
                          f"{len(hosts)} off-site links inside hidden blocks: {', '.join(sorted(hosts)[:5])}")
            visible = spam.spam_terms(home.body)
            if visible and not terms:
                self._log(1, f"spam terms visible on homepage: {', '.join(sorted(visible))} "
                             "(not reported: could be legitimate content)")
            slugs = spam.odd_slugs(home.body)
            if slugs:
                self._add("suspicious", "odd_plugin", base,
                          f"page loads plugin/theme folders that match the kit or look random: {', '.join(slugs[:5])}")

        # 4. robots.txt: visitor vs Googlebot, and foreign sitemaps.
        rurl = urllib.parse.urljoin(base, "robots.txt")
        rb, rg = self._get(rurl), self._get(rurl, fp.CLOAK_UA)
        if rb and rb.status == 200 and spam.looks_like_html(rb.body):
            self._log(1, "robots.txt is an HTML page (the site's catch-all), not a robots file; skipped")
            rb = rg = None
        if rb and rg and rb.status == 200 and rg.status == 200:
            if rb.body.strip() != rg.body.strip():
                terms = spam.spam_terms(rg.body)
                foreign = spam.robots_sitemap_hosts(rg.body, own)
                if terms or foreign:
                    self._add("spam", "cloaking", rurl,
                              "robots.txt differs for Googlebot"
                              + (f"; spam terms: {', '.join(sorted(terms))}" if terms else "")
                              + (f"; sitemaps on {', '.join(sorted(foreign))}" if foreign else ""))
                else:
                    self._add("suspicious", "cloaking", rurl, "robots.txt differs for Googlebot")
            else:
                foreign = spam.robots_sitemap_hosts(rb.body, own)
                if foreign:  # usually a sister or renamed domain: shown, not counted
                    self._add("info", "robots_sitemap", rurl,
                              f"robots.txt lists sitemaps on other sites: {', '.join(sorted(foreign))}")
        if rb and rb.status == 200:
            self._check_doorway_sitemaps(rurl, rb.body, own)

        # 5. The doorway folder seen in this intrusion.
        purl = urllib.parse.urljoin(base, ".well-known/pki-validation/")
        pg = self._get(purl, fp.CLOAK_UA)
        if pg and pg.status == 200 and urllib.parse.urlsplit(pg.url).path != urllib.parse.urlsplit(purl).path:
            self._log(1, f"pki-validation redirects to {pg.url}; not a doorway folder, skipped")
            pg = None
        if pg and home and pg.status == 200 and _similar(pg.body, home.body):
            self._log(1, "pki-validation serves the homepage (catch-all); skipped")
            pg = None
        if pg and pg.status == 200:
            terms = spam.spam_terms(pg.body)
            hosts = spam.external_hosts(pg.body, own)
            if terms or len(hosts) >= 5:
                what = ", ".join(sorted(terms)) or f"{len(hosts)} off-site links"
                self._add("spam", "doorway", purl, f"doorway content for Googlebot ({what})")
            elif is_listing(pg.body) and len(listing_children(purl, pg.body)) > 20:
                n = len(listing_children(purl, pg.body))
                self._add("suspicious", "doorway", purl,
                          f"pki-validation folder lists {n} entries (a real one holds a few validation files)")

    def _check_doorway_sitemaps(self, rurl: str, robots: bytes, own: str) -> None:
        qs = spam.robots_doorway_sitemaps(robots, own)
        if not qs:
            return
        self._log(1, f"robots.txt lists {len(qs)} query-string sitemap(s), a doorway-generator pattern; "
                     "fetching up to 3 as Googlebot")
        # Script-style ones (goods.php?sitemapN.xml) first: they hit the generator directly.
        for sm in sorted(qs, key=lambda u: ".php?" not in u)[:3]:
            r = self._get(sm, fp.CLOAK_UA)
            if not r or r.status != 200:
                continue
            locs = spam.doorway_locs(r.body, own)
            if len(locs) >= 5:
                script = urllib.parse.urlsplit(locs[0]).path or "/"
                if script in getattr(self, "_generators", set()):
                    self._log(1, f"robots.txt advertises {script}, already confirmed above")
                    return
                self._add("spam", "doorway", sm,
                          f"doorway generator at {script}: sitemap lists {len(locs)} generated pages "
                          f"(e.g. {locs[0][:120]}); advertised in robots.txt")
                return
        if spam.doorway_robots_template(qs):
            self._add("spam", "doorway", rurl,
                      f"robots.txt matches the doorway kit's template: {len(qs)} query-string sitemaps "
                      f"incl. {next((u for u in qs if '.php?' in u), qs[0])} (generator not answering)")
        elif len(qs) >= 3:
            self._add("suspicious", "doorway", rurl,
                      f"robots.txt lists {len(qs)} query-string sitemaps (e.g. {qs[0]}); "
                      "a doorway-generator pattern, but none could be confirmed")

    def _judge_cloak(self, url: str, what: str, browser: bytes, bot: bytes, own: str) -> None:
        c = spam.compare_bot_view(browser, bot, own)
        self._log(1, f"{what}: Googlebot-only spam terms {c['bot_only_terms'] or 'none'}, "
                     f"Googlebot-only off-site hosts {len(c['bot_only_hosts'])}, "
                     f"size change {c['size_change']:.0%}")
        if c["bot_only_terms"] and (c["bot_only_hosts"] or c["size_change"] > 0.2):
            self._add("spam", "cloaking", url,
                      f"{what} shows Googlebot spam visitors don't see ({', '.join(c['bot_only_terms'])}); "
                      f"links to {', '.join(c['bot_only_hosts'][:5]) or 'n/a'}")
        elif len(c["bot_only_hosts"]) >= 5:
            self._add("suspicious", "cloaking", url,
                      f"{what} shows Googlebot {len(c['bot_only_hosts'])} off-site links visitors don't get: "
                      f"{', '.join(c['bot_only_hosts'][:5])}")
        elif c["title_bot"] and c["title_browser"] and c["title_bot"] != c["title_browser"]:
            self._add("suspicious", "cloaking", url,
                      f'{what} title differs for Googlebot: "{c["title_bot"][:80]}" vs "{c["title_browser"][:80]}"')

    def _finalise(self, res: DomainResult) -> None:
        sev = [f.severity for f in res.findings]
        if "confirmed" in sev:
            res.verdict = "infected"
        elif "malware" in sev or "spam" in sev or sev.count("suspicious") >= 2:
            res.verdict = "compromised"
        elif "suspicious" in sev:
            res.verdict = "suspicious"
        elif res.verdict != "error":
            res.verdict = "clean"


def _present(r: Response, canary: Response | None) -> bool:
    """Does the path exist, judged against a made-up path in the same folder?"""
    # Only 200 (served) and 500 (crashes when run directly) show a file exists.
    # 403/401/429/503 come from firewalls and rate limits, so they prove nothing.
    if r.status not in (200, 500):
        return False
    if canary is None or not canary.status:
        return r.status == 200
    if r.status != canary.status:
        return True
    return r.status == 200 and not _similar(r.body, canary.body)


def _similar(a: bytes, b: bytes) -> bool:
    if a == b:
        return True
    la, lb = len(a), len(b)
    return la > 0 and lb > 0 and abs(la - lb) / max(la, lb) < 0.05
