"""Response fingerprints for the AnonymousFox "F35 Manager" web shell.

Every marker below was taken from a statically decoded sample (sha256
bf5d07d5b4b511d15a0cd39aaac6d874fb30bc16e08e106fbaadc2b4127d9e91, 215,345 bytes,
dropped as m.php / f35.php / anonfox.php / ufox.php). The sample was never
executed; its four obfuscation layers were peeled with Python.

Behaviour that matters to a scanner:

* No password is set in this build, so any GET with a normal browser
  User-Agent renders the full panel.
* User-Agents matching Google|Slurp|MSNBot|ia_archiver|Yandex|Rambler get
  "HTTP/1.0 404 Not Found" and an empty body (search-engine cloaking).
* An empty User-Agent gets the password prompt instead of the panel.
"""

from __future__ import annotations

import re
import zlib
from dataclasses import dataclass, field

# Strong markers: rendered in the panel header on every page view.
PANEL_MARKERS: dict[str, re.Pattern[bytes]] = {
    "title": re.compile(rb"<title>[^<]{0,300}- F35 Manager", re.I),
    "info_table": re.compile(
        rb"<span>Uname:<br>User:<br>Php:<br>Hdd:<br>Cwd:</span>"
    ),
    "js_encrypt": re.compile(rb"d\.mf\.p1\.value\s*=\s*encrypt\(d\.mf\.p1\.value,"),
    "fox_menu": re.compile(
        # "Fox Cyber Security" menu label, URL-encoded inside document.write(unescape(..))
        rb"%46%6F%78%20%43%79%62%65%72%20%53%65%63%75%72%69%74%79", re.I
    ),
    "contents_codes": re.compile(rb"https?://contents\.codes/", re.I),
    "f35_heading": re.compile(rb"<font color=\"green\">F35 Manager</font>"),
    "back_to_f35": re.compile(rb"Back to F35</button>"),
}

# Password prompt printed when the shell is locked (or the UA is empty).
LOCKED_MARKER = re.compile(
    rb"<form method=post>Password:<br><input type=password name=pass[^>]*>"
    rb"<input type=submit name='watching'"
)

# Tiny uploader the kit drops one directory above the shell (index.php?f=f).
UPLOADER_MARKER = re.compile(
    rb"<form method='POST' enctype='multipart/form-data'>"
    rb"<input type='file'name='file' /><input type='submit' value='upload' /></form>"
)

# Other malware from the same intrusion, recognized by what it serves.
# wp-log1n.php: a password-only backdoor login (field "pwdyt"), not WordPress.
BACKDOOR_LOGIN = re.compile(rb"<input[^>]+type=\"password\"[^>]+name=\"pwdyt\"", re.I)


def served_php_source(body: bytes) -> bool:
    """True if the body is PHP source, either plain or gzipped (wp-slgnup.gz)."""
    if body[:2] == b"\x1f\x8b":
        try:
            body = zlib.decompressobj(31).decompress(body, 4096)
        except zlib.error:
            return False
    return body.lstrip()[:5].lower() == b"<?php"


# User-Agent the shell cloaks from. Used only to corroborate a hit.
CLOAK_UA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"

# Hashes of files from the observed kit (for reference / file scanning).
KNOWN_SHA256 = {
    "bf5d07d5b4b511d15a0cd39aaac6d874fb30bc16e08e106fbaadc2b4127d9e91": "F35 Manager shell (m.php/f35.php/anonfox.php/ufox.php)",
    "6b1eb7e29f8cf496445aba456177bb1be8668688b3900623ac4b217ec0778dc2": "F35 kit companion index.php (obfuscated)",
    "687f083c23b38c13fccd96e0dc6bbb5af62616f4eeb13f8fc7daeb7482363870": "F35 kit uploader index.php (?f=f)",
    "09a782d2cda637d6855bdbc677ee34a98ed38ec1d3ec35d7e62117cca9c96aad": "F35 kit .htaccess (allows .php execution)",
    "1f3f2dce53a17ad51bfeebf10214cfff7f74c4fd6ac8b470fa47e3ba61fb12d3": "F35 kit php.ini (disable_functions = NONE)",
}


@dataclass
class Match:
    kind: str  # "panel", "locked", "uploader" or "" for no match
    markers: list[str] = field(default_factory=list)
    title: str | None = None

    @property
    def hit(self) -> bool:
        return bool(self.kind)


_TITLE_RE = re.compile(rb"<title>([^<]{0,300})</title>", re.I)


def match_body(body: bytes) -> Match:
    """Classify a response body. Pure function, no I/O."""
    found = [name for name, rx in PANEL_MARKERS.items() if rx.search(body)]
    title = None
    m = _TITLE_RE.search(body)
    if m:
        title = m.group(1).decode("utf-8", "replace").strip()

    # The title alone is specific enough; otherwise require two markers so a
    # blog post that quotes one string does not trip the scanner.
    if "title" in found or len(found) >= 2:
        return Match("panel", found, title)
    if LOCKED_MARKER.search(body):
        return Match("locked", ["password_form"], title)
    if UPLOADER_MARKER.search(body):
        return Match("uploader", ["upload_form"], title)
    return Match("", found, title)
