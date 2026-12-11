"""WordPress file checksums from wordpress.org, to spot tampered JS and CSS.

Hacks often inject code into the public scripts WordPress and its plugins
serve (wp-includes/js/jquery/jquery.min.js and friends). wordpress.org
publishes an MD5 for every file of every core release and of every plugin
version in its directory, and serves the original files, so a served file can
be compared byte for byte. Only version numbers and plugin names are sent to
wordpress.org, never the domains being scanned. PHP files can't be checked
from outside: the server runs them instead of serving them.
"""

from __future__ import annotations

import threading
import urllib.parse

from .reputation import http_bytes, http_json

CORE_API = "https://api.wordpress.org/core/checksums/1.0/?version={ver}&locale=en_US"
PLUGIN_API = "https://downloads.wordpress.org/plugin-checksums/{slug}/{ver}.json"
CORE_SRC = "https://core.svn.wordpress.org/tags/{ver}/{path}"
PLUGIN_SRC = "https://plugins.svn.wordpress.org/{slug}/tags/{ver}/{path}"


class WpIntegrity:
    """Checksum and original-file lookups, cached for the whole run."""

    def __init__(self, fetch=http_json, fetch_bytes=http_bytes):
        self.fetch = fetch
        self.fetch_bytes = fetch_bytes
        self._lock = threading.Lock()
        self._sums: dict[tuple, dict[str, set[str]] | None] = {}
        self._files: dict[str, bytes | None] = {}

    def core_sums(self, ver: str) -> dict[str, set[str]] | None:
        def get():
            status, data = self.fetch("GET", CORE_API.format(ver=urllib.parse.quote(ver)))
            sums = (data or {}).get("checksums") if status == 200 and isinstance(data, dict) else None
            return {p: {m} for p, m in sums.items() if isinstance(m, str)} if isinstance(sums, dict) else None
        return self._cached(("core", ver), get)

    def plugin_sums(self, slug: str, ver: str) -> dict[str, set[str]] | None:
        def get():
            url = PLUGIN_API.format(slug=urllib.parse.quote(slug), ver=urllib.parse.quote(ver))
            status, data = self.fetch("GET", url)
            files = (data or {}).get("files") if status == 200 and isinstance(data, dict) else None
            if not isinstance(files, dict):
                return None
            out = {}
            for path, info in files.items():
                md5 = info.get("md5") if isinstance(info, dict) else None
                out[path] = set(md5) if isinstance(md5, list) else {md5} if isinstance(md5, str) else set()
            return out
        return self._cached(("plugin", slug, ver), get)

    def original(self, group: tuple, path: str) -> bytes | None:
        """The official copy of a file: group is ("core", ver) or ("plugin", slug, ver)."""
        if group[0] == "core":
            url = CORE_SRC.format(ver=group[1], path=path)
        else:
            url = PLUGIN_SRC.format(slug=group[1], ver=group[2], path=path)
        with self._lock:
            if url in self._files:
                return self._files[url]
        status, body = self.fetch_bytes(url)
        body = body if status == 200 else None
        with self._lock:
            self._files[url] = body
        return body

    def _cached(self, key, get):
        with self._lock:
            if key in self._sums:
                return self._sums[key]
        val = get()
        with self._lock:
            self._sums[key] = val
        return val


def injected(served: bytes, original: bytes) -> bytes | None:
    """The bytes added around an otherwise untouched original, or None when the
    served file isn't the original plus extra code."""
    s = served.replace(b"\r\n", b"\n")
    o = original.replace(b"\r\n", b"\n").strip()
    i = s.find(o)
    if i < 0 or not o:
        return None
    extra = (s[:i] + s[i + len(o):]).strip()
    return extra or None
