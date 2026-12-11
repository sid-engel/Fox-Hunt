"""Optional third-party reputation lookups. Keyed providers are opt-in.

Privacy, per provider (urlscan and wayback run by default):
* urlscan  - one global search for pages titled "F35 Manager". Sends NO target
             domains; matching against your list happens locally.
* safebrowsing - sends every target's homepage URL to Google (one batched call).
* virustotal   - sends every target domain to VirusTotal (one call per domain,
             rate-limited; the free tier allows 4 a minute, 500 a day).
* wayback  - sends every target domain to the Internet Archive (one call per
             domain), asking which of its archived addresses look like kit files.

Keys come from environment variables:
  F35SCAN_URLSCAN_KEY (optional, raises limits), F35SCAN_GSB_KEY, F35SCAN_VT_KEY
The Wayback lookup needs no key; F35SCAN_WAYBACK=0 switches it off.
"""

from __future__ import annotations

import json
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
WAYBACK_RETRIES = 3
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
                 fetch=http_json, log=None):
        self.use_urlscan = urlscan
        self.urlscan_key = urlscan_key
        self.gsb_key = gsb_key
        self.vt_key = vt_key
        self.urlscan_pages = urlscan_pages
        self.fetch = fetch
        self.log = log or (lambda lvl, msg: None)
        self._vt_limit = RateLimiter(vt_per_minute)
        self.use_wayback = wayback
        self._wb_limit = RateLimiter(wayback_per_minute)
        self.wayback_retry_wait = 10.0
        self._f35_seen: dict[str, list[dict]] = {}
        self._gsb: dict[str, list[str]] = {}
        self.notes: list[str] = []

    @property
    def enabled(self) -> bool:
        return bool(self.use_urlscan or self.gsb_key or self.vt_key or self.use_wayback)

    # -------------------------------------------------- batch steps (once per run)

    def prepare(self, hosts: list[str]) -> None:
        if self.use_urlscan:
            self._urlscan_sweep()
        if self.gsb_key:
            self._gsb_lookup(hosts)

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

        if self.vt_key:
            out += self._vt(host)
        return out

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

    # -------------------------------------------------- Wayback Machine

    def archived_urls(self, host: str) -> list[dict] | None:
        """Addresses on this site the Wayback Machine has seen that look like kit
        files, most telling first. Each: url (as archived), rel (path on the
        site, with query), kind (see kitpaths.classify), timestamp (of a 200
        capture when there is one) and status. None when the lookup failed."""
        if not self.use_wayback:
            return []
        bare = _bare(host)
        q = urllib.parse.urlencode({
            "url": bare, "matchType": "domain", "output": "json", "limit": "2000",
            "fl": "original,timestamp,statuscode", "filter": _CDX_FILTER,
        })
        for attempt in range(1 + WAYBACK_RETRIES):  # the archive is often busy (503/429) or times out
            if attempt:
                time.sleep(self.wayback_retry_wait * attempt)
            self._wb_limit.wait()
            status, data = self.fetch("GET", f"{CDX_API}?{q}", None, None, 60.0)
            if status not in (0, 429, 502, 503, 504):
                break
        if status != 200:
            self.log(1, f"wayback: lookup for {bare} failed (HTTP {status or 'timeout'})")
            return None
        rows = data if isinstance(data, list) else []
        found: dict[str, dict] = {}
        for row in rows[1:]:  # first row is the header
            if not isinstance(row, list) or len(row) < 3:
                continue
            original, ts, code = (str(x) for x in row[:3])
            parts = urllib.parse.urlsplit(original)
            if _bare(parts.hostname or "") != bare:
                continue  # another subdomain
            rel = parts.path.lstrip("/") + (f"?{parts.query}" if parts.query else "")
            kind = kitpaths.classify(parts.path)
            if not kind:
                continue
            key = rel.lower()
            seen = found.get(key)
            if seen is None or (seen["status"] != "200" and code == "200"):
                found[key] = {"url": original, "rel": rel, "kind": kind, "timestamp": ts, "status": code}
        out = sorted(found.values(), key=lambda c: (_KIND_ORDER[c["kind"]], c["rel"]))
        self.log(1, f"wayback: {len(rows[1:]) if rows else 0} archived kit-like address(es) for {bare}, "
                    f"{len(out)} kept")
        return out
