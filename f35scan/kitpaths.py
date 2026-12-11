"""Recognise the kit's file paths in text that names files: PHP error logs and
Wayback Machine URL lists.

The kit nests its files three random 7-letter folders deep under wp-content/
(or its languages/ and mu-plugins/ folders) or images/:

    wp-content/<rand7>/<rand7>/<rand7>/m.php

so a path of that shape is a strong lead even when the file name is new.
"""

from __future__ import annotations

import re

SHELL_NAMES = ("m.php", "f35.php", "anonfox.php", "ufox.php", "fox.php")

# Other files this kit drops, by name (see scanner.IOC_PATHS).
IOC_NAMES = ("wp-log1n.php", "voucher.php", "wp-slgnup.gz", "sso-loader.php",
             "wp-compat-layer.php", "site-compat-layer.php", "content-tools.php")

# Real 7-letter folder names that sit under wp-content/ or images/ on normal
# sites. Random kit folders never spell words.
_WORDS = {
    "plugins", "uploads", "content", "default", "widgets", "classes", "modules", "scripts",
    "library", "vendors", "include", "layouts", "options", "jetpack", "akismet", "general",
    "network", "install", "upgrade", "backups", "sitemap", "gallery", "banners", "sliders",
    "headers", "footers", "product", "archive", "storage", "service", "partial", "imagify",
    "updraft", "avatars", "graphql",
}

_KIT = re.compile(
    r"(?:^|/)(?P<rel>(?:wp-content/(?:languages/|mu-plugins/)?|images/)"
    r"(?P<a>[a-z]{7})/(?P<b>[a-z]{7})/(?P<c>[a-z]{7})/(?P<name>[\w.-]+))$"
)

# WordPress folders that show where the site's document root is in a server path.
_WP_ANCHOR = re.compile(r"^(?P<root>/.*?)/(?:wp-content|wp-includes|wp-admin)/")

# Kit-shaped addresses inside page text (links, scripts, printed errors).
_KIT_IN_TEXT = re.compile(
    r"(?<![\w-])(?:wp-content/(?:languages/|mu-plugins/)?|images/)[a-z]{7}/[a-z]{7}/[a-z]{7}/[\w.-]+\.(?:php|ini)"
)

# Server file paths as PHP prints them: "in /home/u/public_html/x/y.php on line 3".
FS_PATH = re.compile(r"(/[\w.@~+-]+(?:/[\w.@~+-]+)+\.(?:php|gz|ini))")


def classify(rel: str) -> str | None:
    """Kind of kit file a site-relative path looks like:
    "shell"  - a shell file name inside the kit's three random folders;
    "kit"    - another file inside three random folders;
    "ioc"    - one of the kit's other files, by name;
    "name"   - a shell file name somewhere else (common names: a lead only);
    None     - nothing of interest."""
    rel = rel.lstrip("/").split("?", 1)[0].split("#", 1)[0]
    m = _KIT.search(rel.lower())
    if m and not {m["a"], m["b"], m["c"]} & _WORDS:
        name = m["name"]
        if name in SHELL_NAMES:
            return "shell"
        if name.endswith((".php", ".ini", ".htaccess")):
            return "kit"
    name = rel.lower().rsplit("/", 1)[-1]
    if name in IOC_NAMES:
        return "ioc"
    if name in SHELL_NAMES:
        return "name"
    return None


def doc_roots(paths: list[str]) -> set[str]:
    """Document roots implied by server paths that run through WordPress folders."""
    return {m["root"] for p in paths if (m := _WP_ANCHOR.match(p))}


def site_relative(path: str, roots: set[str]) -> str | None:
    """Turn a server file path into a path on the site, or None if it isn't
    under a known document root (and not under wp-content/ or images/)."""
    for root in sorted(roots, key=len, reverse=True):
        if path.startswith(root + "/"):
            return path[len(root) + 1:]
    m = _KIT.search(path)
    return m["rel"] if m else None


def web_paths(text: str) -> list[str]:
    """Site-relative kit-shaped paths mentioned in a page (shell or kit kinds only)."""
    out = []
    for m in _KIT_IN_TEXT.finditer(text):
        if classify(m.group(0)) in ("shell", "kit"):
            out.append(m.group(0))
    return list(dict.fromkeys(out))
