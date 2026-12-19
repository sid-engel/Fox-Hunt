"""Optional third-party reputation lookups. Keyed providers are opt-in.

Privacy, per provider (all but safebrowsing and virustotal run by default):
* urlscan  - one global search for pages titled "F35 Manager". Sends NO target
             domains; matching against your list happens locally.
* safebrowsing - sends every target's homepage URL to Google (one batched call).
* virustotal   - sends every target domain to VirusTotal (one call per domain,
             rate-limited; the free tier allows 4 a minute, 500 a day).
* wayback  - sends every target domain to the Internet Archive (one call per
             domain), asking which of its archived addresses look like kit files.
* urlscan domain search / commoncrawl - send every target domain, asking for
             addresses seen on it.
* openphish    - downloads the public feed once; sends nothing.
* internetdb   - sends each target's server IP address to Shodan.

Keys come from environment variables:
  F35SCAN_URLSCAN_KEY (optional, raises limits), F35SCAN_GSB_KEY, F35SCAN_VT_KEY
The Wayback lookup needs no key; F35SCAN_WAYBACK=0 switches it off.
"""

from __future__ import annotations

import copy
import json
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

from . import __version__
from . import kitpaths

UA = f"f35scan/{__version__}"

CDX_API = "https://web.archive.org/cdx/search/cdx"
# Server-side filter so only kit-like addresses come back: the kit's file
# names anywhere, or any file three 7-letter folders deep.
_CDX_FILTER = (
    "original:.*(?:/(?:"
    + "|".join(n.replace(".", r"\.") for n in kitpaths.SHELL_NAMES + kitpaths.IOC_NAMES)
    + r")|/[a-z]{7}/[a-z]{7}/[a-z]{7}/[^/?]+).*"
)
LOOKUP_RETRIES = 3  # address sources are often busy (503/429) or time out
OPENPHISH_FEED = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
CC_CRAWLS = 2  # newest Common Crawl crawls asked
CC_LIMIT = 10000  # index lines read per crawl
_KIND_ORDER = {"shell": 0, "kit": 1, "ioc": 2, "name": 3}


@dataclass
class RepFinding:
    severity: str  # "malware" or "suspicious"
    kind: str
    url: str
    detail: str
    recheck: list[str] = field(default_factory=list)  # URLs to fingerprint live


def _bare(host: str) -> str:
    host = (host or "").lower().split(":")[0]
    return host[4:] if host.startswith("www.") else host


def http_json(method: str, url: str, headers: dict | None = None, body: dict | None = None,
              timeout: float = 30.0) -> tuple[int, dict | None]:
    data = json.dumps(body).encode() if body is not None else None
    h = {"User-Agent": UA, "Accept": "application/json", **(headers or {})}
    if data is not None:
        h["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        try:
            payload = json.loads(e.read() or b"null")
        except ValueError:
            payload = None
        finally:
            e.close()
        return e.code, payload
    except Exception:
        return 0, None


def http_bytes(url: str, timeout: float = 30.0) -> tuple[int, bytes | None]:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(8 * 1024 * 1024)
    except urllib.error.HTTPError as e:
        e.close()
        return e.code, None
    except Exception:
        return 0, None


def http_text(url: str, timeout: float = 30.0) -> tuple[int, str | None]:
    status, body = http_bytes(url, timeout)
    return status, body.decode("utf-8", "replace") if body is not None else None


def resolve_ipv4(host: str) -> str | None:
    try:
        return socket.gethostbyname(host.split(":")[0])
    except OSError:
        return None


class RateLimiter:
    def __init__(self, per_minute: float):
        self.interval = 60.0 / per_minute if per_minute > 0 else 0.0
        self._next = 0.0
        self._lock = threading.Lock()

    def wait(self) -> None:
        with self._lock:
            now = time.monotonic()
            slot = max(now, self._next)
            self._next = slot + self.interval
        if slot > now:
            time.sleep(slot - now)


class Reputation:
    def __init__(self, *, urlscan: bool = False, urlscan_key: str | None = None,
                 gsb_key: str | None = None, vt_key: str | None = None,
                 vt_per_minute: float = 4.0, urlscan_pages: int = 10,
                 wayback: bool = False, wayback_per_minute: float = 15.0,
                 urlscan_domains: bool = False, commoncrawl: bool = False,
                 openphish: bool = False, internetdb: bool = False,
                 fetch=http_json, fetch_text=None, resolve=resolve_ipv4, log=None):
        self.use_urlscan = urlscan
        self.urlscan_key = urlscan_key
        self.gsb_key = gsb_key
        self.vt_key = vt_key
        self.urlscan_pages = urlscan_pages
        self.fetch = fetch
        self.log = log or (lambda lvl, msg: None)
        self._vt_limit = RateLimiter(vt_per_minute)
        self.use_wayback = wayback
        self.use_urlscan_domains = urlscan_domains
        self.use_commoncrawl = commoncrawl
        self.use_openphish = openphish
        self.use_internetdb = internetdb
        self.resolve = resolve
        self._phish: dict[str, list[str]] = {}
        self._idb_limit = RateLimiter(60)
        self.fetch_text = fetch_text or http_text
        self._wb_limit = RateLimiter(wayback_per_minute)
        self._us_limit = RateLimiter(10)
        self._cc_limit = RateLimiter(20)
        self._cc_lock = threading.Lock()
        self._cc_endpoints: list[str] | None = None
        self.retry_wait = 10.0
        self._f35_seen: dict[str, list[dict]] = {}
        self._gsb: dict[str, list[str]] = {}
        self.notes: list[str] = []

    def fork(self) -> "Reputation":
        """A copy for one scan: shares the urlscan sweep and the VirusTotal rate
        limit, but keeps its own Safe Browsing answers. Used by the web service,
        which runs the sweep on a timer and looks domains up one at a time."""
        new = copy.copy(self)
        new._gsb = {}
        new.notes = []
        return new

    @property
    def enabled(self) -> bool:
        return bool(self.use_urlscan or self.gsb_key or self.vt_key or self.use_wayback
                    or self.use_urlscan_domains or self.use_commoncrawl or self.use_openphish
                    or self.use_internetdb)

    @property
    def address_sources(self) -> bool:
        return bool(self.use_wayback or self.use_urlscan_domains or self.use_commoncrawl)

    # -------------------------------------------------- batch steps (once per run)

    def prepare(self, hosts: list[str]) -> None:
        if self.use_urlscan:
            self._urlscan_sweep()
        if self.gsb_key:
            self._gsb_lookup(hosts)
        if self.use_openphish:
            self.load_openphish()

    def load_openphish(self) -> None:
        """Download OpenPhish's public feed once; targets are matched locally."""
        status, text = self.fetch_text(OPENPHISH_FEED, 60.0)
        if status != 200 or not text:
            self.notes.append(f"OpenPhish feed unavailable (HTTP {status or 'timeout'})")
            self.log(1, f"openphish: feed unavailable (HTTP {status or 'timeout'})")
            return
        phish: dict[str, list[str]] = {}
        for line in text.splitlines():
            line = line.strip()
            host = urllib.parse.urlsplit(line).hostname if line.startswith("http") else None
            if host:
                phish.setdefault(_bare(host), []).append(line)
        self._phish = phish  # swapped in whole: scans running meanwhile see the old or the new list
        self.log(1, f"openphish: {sum(map(len, self._phish.values()))} phishing URLs on {len(self._phish)} host(s)")

    def lookup(self, host: str) -> None:
        """Per-domain batch step: Safe Browsing for this one host."""
        if self.gsb_key:
            self._gsb_lookup([_bare(host)])

    def refresh_urlscan(self) -> None:
        """Re-run the global urlscan sweep; swap the result in only when it
        succeeded, so scans running meanwhile never see a half-filled table."""
        tmp = copy.copy(self)
        tmp._f35_seen, tmp.notes = {}, []
        tmp._urlscan_sweep()
        if not tmp.notes:
            self._f35_seen = tmp._f35_seen
        self.notes = tmp.notes

    def _urlscan_sweep(self) -> None:
        q = urllib.parse.quote('page.title:"F35 Manager"')
        headers = {"API-Key": self.urlscan_key} if self.urlscan_key else {}
        after, total = None, 0
        for _ in range(self.urlscan_pages):
            url = f"https://urlscan.io/api/v1/search/?q={q}&size=100"
            if after:
                url += "&search_after=" + urllib.parse.quote(",".join(map(str, after)))
            status, data = self.fetch("GET", url, headers)
            if status != 200 or not isinstance(data, dict):
                self.notes.append(f"urlscan search failed (HTTP {status})")
                self.log(1, f"urlscan: search failed (HTTP {status})")
                break
            results = data.get("results") or []
            for r in results:
                page, task = r.get("page") or {}, r.get("task") or {}
                dom = _bare(page.get("domain") or urllib.parse.urlsplit(page.get("url", "")).hostname or "")
                if dom:
                    self._f35_seen.setdefault(dom, []).append(
                        {"url": page.get("url") or task.get("url"), "time": task.get("time", "")[:10],
                         "title": page.get("title", "")})
            total += len(results)
            if not data.get("has_more") or not results:
                break
            after = results[-1].get("sort")
            if not after:
                break
        self.log(1, f"urlscan: {total} public scans of F35 panels, on {len(self._f35_seen)} domain(s)")

    def _gsb_lookup(self, hosts: list[str]) -> None:
        api = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={urllib.parse.quote(self.gsb_key)}"
        for i in range(0, len(hosts), 500):
            chunk = hosts[i:i + 500]
            body = {
                "client": {"clientId": "f35scan", "clientVersion": __version__},
                "threatInfo": {
                    "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE",
                                    "POTENTIALLY_HARMFUL_APPLICATION"],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": f"http://{h}/"} for h in chunk],
                },
            }
            status, data = self.fetch("POST", api, None, body)
            if status != 200 or not isinstance(data, dict):
                self.notes.append(f"Safe Browsing lookup failed (HTTP {status})")
                self.log(1, f"safebrowsing: lookup failed (HTTP {status})")
                return
            for m in data.get("matches") or []:
                h = _bare(urllib.parse.urlsplit((m.get("threat") or {}).get("url", "")).hostname or "")
                if h:
                    self._gsb.setdefault(h, []).append(m.get("threatType", "?"))
        self.log(1, f"safebrowsing: {len(self._gsb)} of {len(hosts)} domain(s) listed")

    # ---------------------------------------------------------- per-domain step

    def findings_for(self, host: str) -> list[RepFinding]:
        h = _bare(host)
        out: list[RepFinding] = []

        for hit in self._f35_seen.get(h, []):
            out.append(RepFinding(
                "suspicious", "urlscan_f35", hit["url"] or f"https://{host}/",
                f"urlscan.io recorded an F35 Manager panel here on {hit['time'] or '?'}; rechecking live",
                [hit["url"]] if hit["url"] else []))

        if h in self._gsb:
            types = ", ".join(sorted(set(self._gsb[h])))
            out.append(RepFinding("malware", "safebrowsing", f"http://{host}/",
                                  f"listed by Google Safe Browsing ({types})"))

        phish = self._phish.get(h, [])
        if phish:
            out.append(RepFinding("malware", "openphish", phish[0],
                                  f"listed in the OpenPhish feed as hosting phishing ({len(phish)} URL(s)); "
                                  "address shown as text, don't open it"))

        if self.use_internetdb:
            out += self._internetdb(host)
        if self.vt_key:
            out += self._vt(host)
        return out

    def _internetdb(self, host: str) -> list[RepFinding]:
        """Shodan InternetDB: open ports and known vulnerabilities of the
        site's server. Context, not proof of a hack."""
        ip = self.resolve(host)
        if not ip:
            return []
        self._idb_limit.wait()
        status, data = self.fetch("GET", f"https://internetdb.shodan.io/{ip}")
        if status != 200 or not isinstance(data, dict):
            self.log(1, f"internetdb: nothing for {ip} (HTTP {status})")
            return []
        cpes = " ".join(data.get("cpes") or []).lower()
        if "cdn" in (data.get("tags") or []) or any(c in cpes for c in ("cloudflare", "akamai", "fastly")):
            self.log(1, f"internetdb: {host} resolves to a CDN ({ip}); the real server is hidden, skipped")
            return []
        ports = sorted(int(p) for p in data.get("ports") or [] if str(p).isdigit())
        vulns = sorted(data.get("vulns") or [])
        if not ports and not vulns:
            return []
        detail = f"server {ip}: open ports {', '.join(map(str, ports)) or 'none listed'}"
        if vulns:
            detail += f"; {len(vulns)} known vulnerabilit{'y' if len(vulns) == 1 else 'ies'} by software version " \
                      f"({', '.join(vulns[:5])}{', ...' if len(vulns) > 5 else ''})"
        return [RepFinding("info", "internetdb", f"https://internetdb.shodan.io/{ip}", detail)]

    def _vt(self, host: str) -> list[RepFinding]:
        url = f"https://www.virustotal.com/api/v3/domains/{urllib.parse.quote(_bare(host))}"
        for attempt in range(3):
            self._vt_limit.wait()
            status, data = self.fetch("GET", url, {"x-apikey": self.vt_key})
            if status == 429:
                time.sleep(60)
                continue
            break
        if status == 404:
            return []
        if status != 200 or not isinstance(data, dict):
            return [RepFinding("info", "virustotal", url, f"lookup failed (HTTP {status})")]
        attrs = (data.get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        mal, sus = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
        if mal >= 3:
            return [RepFinding("suspicious", "virustotal", f"https://www.virustotal.com/gui/domain/{_bare(host)}",
                               f"{mal} engines flag the domain malicious, {sus} suspicious")]
        if mal or sus:
            return [RepFinding("info", "virustotal", f"https://www.virustotal.com/gui/domain/{_bare(host)}",
                               f"{mal} malicious / {sus} suspicious engine verdicts (below threshold of 3)")]
        return []

    # -------------------------------------------------- address sources
    # Services that list addresses seen on a site. Kit-like ones become leads
    # for the scanner to fingerprint live. Each returns a list of leads (most
    # telling first) or None when the service could not be reached.

    def _retrying(self, limiter: "RateLimiter", call):
        """Run call() -> (status, data), retrying while the service is busy."""
        for attempt in range(1 + LOOKUP_RETRIES):
            if attempt:
                time.sleep(self.retry_wait * attempt)
            limiter.wait()
            status, data = call()
            if status not in (0, 429, 502, 503, 504):
                break
        return status, data

    @staticmethod
    def _leads(rows, bare: str, source: str, label: str, log) -> list[dict]:
        """rows: (url, timestamp, status, title) tuples from a service."""
        found: dict[str, dict] = {}
        total = 0
        for original, ts, code, title in rows:
            total += 1
            parts = urllib.parse.urlsplit(original)
            if _bare(parts.hostname or "") != bare:
                continue  # another subdomain
            rel = parts.path.lstrip("/") + (f"?{parts.query}" if parts.query else "")
            kind = kitpaths.classify(parts.path)
            titled = "f35 manager" in (title or "").lower()
            if titled:
                kind = "shell"
            if not kind:
                continue
            key = rel.lower()
            seen = found.get(key)
            if seen is None or (seen["status"] != "200" and code == "200"):
                found[key] = {"url": original, "rel": rel, "kind": kind, "timestamp": ts,
                              "status": code, "source": source, "titled": titled or bool(seen and seen["titled"])}
        out = sorted(found.values(), key=lambda c: (_KIND_ORDER[c["kind"]], c["rel"]))
        log(1, f"{label}: {total} address(es) for {bare}, {len(out)} kit-like")
        return out

    def archived_urls(self, host: str) -> list[dict] | None:
        """Wayback Machine. The archive filters server-side, so only kit-like
        addresses come back."""
        if not self.use_wayback:
            return []
        bare = _bare(host)
        q = urllib.parse.urlencode({
            "url": bare, "matchType": "domain", "output": "json", "limit": "2000",
            "fl": "original,timestamp,statuscode", "filter": _CDX_FILTER,
        })
        status, data = self._retrying(self._wb_limit,
                                      lambda: self.fetch("GET", f"{CDX_API}?{q}", None, None, 60.0))
        if status != 200:
            self.log(1, f"wayback: lookup for {bare} failed (HTTP {status or 'timeout'})")
            return None
        rows = data if isinstance(data, list) else []
        return self._leads(((str(r[0]), str(r[1]), str(r[2]), "") for r in rows[1:]  # row 0 is the header
                            if isinstance(r, list) and len(r) >= 3), bare, "wayback", "wayback", self.log)

    def urlscan_urls(self, host: str) -> list[dict] | None:
        """urlscan.io scans of this domain (without a key: the last 30 days)."""
        if not self.use_urlscan_domains:
            return []
        bare = _bare(host)
        q = urllib.parse.quote(f"domain:{bare}")
        headers = {"API-Key": self.urlscan_key} if self.urlscan_key else {}
        status, data = self._retrying(
            self._us_limit,
            lambda: self.fetch("GET", f"https://urlscan.io/api/v1/search/?q={q}&size=100", headers))
        if status != 200 or not isinstance(data, dict):
            self.log(1, f"urlscan: domain search for {bare} failed (HTTP {status or 'timeout'})")
            return None
        rows = []
        for r in data.get("results") or []:
            page, task = r.get("page") or {}, r.get("task") or {}
            ts = (task.get("time") or "").replace("-", "")[:8]
            for u in {page.get("url"), task.get("url")} - {None, ""}:
                rows.append((str(u), ts, str(page.get("status") or ""), page.get("title") or ""))
        return self._leads(rows, bare, "urlscan", "urlscan domain search", self.log)

    def commoncrawl_urls(self, host: str) -> list[dict] | None:
        """Common Crawl's newest crawls. Its server-side filter is unreliable,
        so the domain's whole list (capped) comes back and is filtered here."""
        if not self.use_commoncrawl:
            return []
        bare = _bare(host)
        apis = self._cc_apis()
        if apis is None:
            return None
        rows, failed = [], 0
        for api in apis:
            q = urllib.parse.urlencode({"url": f"*.{bare}", "output": "json",
                                        "fl": "url,timestamp,status", "limit": str(CC_LIMIT)})
            status, text = self._retrying(self._cc_limit,
                                          lambda: self.fetch_text(f"{api}?{q}", 60.0))
            if status == 404:
                continue  # "No Captures found"
            if status != 200:
                failed += 1
                continue
            for line in (text or "").splitlines():
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if isinstance(r, dict) and r.get("url"):
                    rows.append((str(r["url"]), str(r.get("timestamp", "")), str(r.get("status", "")), ""))
        if failed == len(apis):
            self.log(1, f"commoncrawl: lookup for {bare} failed")
            return None
        return self._leads(rows, bare, "commoncrawl", "commoncrawl", self.log)

    def _cc_apis(self) -> list[str] | None:
        """Index endpoints of the newest crawls, fetched once per run."""
        with self._cc_lock:
            if self._cc_endpoints is None:
                status, data = self._retrying(
                    self._cc_limit,
                    lambda: self.fetch("GET", "https://index.commoncrawl.org/collinfo.json", None, None, 60.0))
                if status == 200 and isinstance(data, list):
                    self._cc_endpoints = [c["cdx-api"] for c in data[:CC_CRAWLS]
                                          if isinstance(c, dict) and c.get("cdx-api")]
                else:
                    self.log(1, f"commoncrawl: crawl list unavailable (HTTP {status or 'timeout'})")
                    return None
            return self._cc_endpoints
