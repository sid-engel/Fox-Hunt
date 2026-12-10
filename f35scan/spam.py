"""Signs that a hacked site is serving search spam. Pure functions, no I/O.

The F35 kit's payoff is SEO spam: a doorway generator that shows search
engines different content (cloaking), redirects visitors who arrive from
Google, serves a spam robots.txt, and injects hidden footer links. These checks
look for that behaviour, so they still work when the panel and the kit's files
have been renamed.
"""

from __future__ import annotations

import re
import urllib.parse

# Terms that show up in pharma / gambling / counterfeit / adult SEO spam.
# Matched case-insensitively on word boundaries where that makes sense.
SPAM_TERMS = {
    "viagra": r"\bviagra\b",
    "cialis": r"\bcialis\b",
    "levitra": r"\blevitra\b",
    "tramadol": r"\btramadol\b",
    "casino": r"\bcasinos?\b",
    "slot gacor": r"\bslot\s*gacor\b",
    "slot online": r"\bslot\s*online\b",
    "situs slot": r"\bsitus\s*slot\b",
    "togel": r"\btogel\b",
    "judi": r"\bjudi\s*(online|bola|slot)\b",
    "sbobet": r"\bsbobet\b",
    "poker online": r"\bpoker\s*online\b",
    "replica watches": r"\breplica\s*(watch|watches|handbags?)\b",
    "payday loan": r"\bpayday\s*loans?\b",
    "essay writing": r"\b(buy|cheap)\s*essays?\b|\bessay\s*writing\s*service\b",
    "porn": r"\bporn\w*\b",
    "escort": r"\bescorts?\s*(service|girls?)\b",
    "jp copy goods": r"スーパーコピー|ブランドコピー|コピー品|激安通販",
    "cn gambling": r"娱乐城|博彩|百家乐|太阳城",
}
_SPAM_RX = {k: re.compile(v, re.I) for k, v in SPAM_TERMS.items()}

# Hosts that legitimately appear in hidden menus or for bots: not spam.
BENIGN_HOSTS = (
    "facebook.com", "twitter.com", "x.com", "instagram.com", "linkedin.com",
    "youtube.com", "pinterest.com", "tiktok.com", "google.com", "googleapis.com",
    "gstatic.com", "googletagmanager.com", "wordpress.org", "w.org", "gravatar.com",
    "cloudflare.com", "jsdelivr.net", "gmpg.org", "schema.org", "apple.com",
    "yelp.com", "vimeo.com", "wp.com", "creativecommons.org",
)

# Plugin/theme folders the kit was seen using.
KIT_SLUG_PREFIXES = ("wp-compat-", "content-sync", "fxmbsfporj", "ktttpuyapb")


def _text(body: bytes) -> str:
    return body.decode("utf-8", "replace")


def spam_terms(body: bytes) -> set[str]:
    t = _text(body)
    return {k for k, rx in _SPAM_RX.items() if rx.search(t)}


_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_HREF = re.compile(r"""<a\b[^>]*?\bhref\s*=\s*["']([^"'#]+)["']""", re.I)


def title(body: bytes) -> str:
    m = _TITLE.search(_text(body))
    return re.sub(r"\s+", " ", m.group(1)).strip() if m else ""


def _bare(host: str) -> str:
    host = (host or "").lower().split(":")[0]
    return host[4:] if host.startswith("www.") else host


def is_own(host: str, own: str) -> bool:
    h, o = _bare(host), _bare(own)
    return h == o or h.endswith("." + o) or o.endswith("." + h)


def is_benign(host: str) -> bool:
    h = _bare(host)
    return any(h == b or h.endswith("." + b) for b in BENIGN_HOSTS)


def external_hosts(body: bytes, own: str) -> set[str]:
    """Hosts of <a href> links pointing off-site (benign hosts excluded)."""
    out = set()
    for href in _HREF.findall(_text(body)):
        h = urllib.parse.urlsplit(href.strip()).hostname
        if h and not is_own(h, own) and not is_benign(h):
            out.add(_bare(h))
    return out


def compare_bot_view(browser: bytes, bot: bytes, own: str) -> dict:
    """What does Googlebot get that a visitor doesn't?"""
    b_terms, g_terms = spam_terms(browser), spam_terms(bot)
    b_hosts, g_hosts = external_hosts(browser, own), external_hosts(bot, own)
    lb, lg = len(browser), len(bot)
    return {
        "bot_only_terms": sorted(g_terms - b_terms),
        "bot_only_hosts": sorted(g_hosts - b_hosts),
        "title_browser": title(browser),
        "title_bot": title(bot),
        "size_change": (abs(lg - lb) / max(lb, lg)) if max(lb, lg) else 0.0,
    }


_HIDDEN_BLOCK = re.compile(
    r"<(div|p|span|section|ul)\b[^>]*style\s*=\s*[\"'][^\"']*"
    r"(display\s*:\s*none|visibility\s*:\s*hidden|(left|top)\s*:\s*-\d{3,}px|font-size\s*:\s*0(px)?\s*[;\"'])"
    r"[^\"']*[\"'][^>]*>(.{0,8000}?)</\1>",
    re.I | re.S,
)


def hidden_links(body: bytes, own: str) -> tuple[set[str], set[str]]:
    """(external hosts, spam terms) inside inline-hidden blocks."""
    hosts, terms = set(), set()
    for m in _HIDDEN_BLOCK.finditer(_text(body)):
        chunk = m.group(5).encode()
        hosts |= external_hosts(chunk, own)
        terms |= spam_terms(chunk)
    return hosts, terms


_SLUG = re.compile(r"/wp-content/(plugins|themes)/([a-z0-9_.-]+)/", re.I)


def _looks_random(slug: str) -> bool:
    """10 letters, then '-': like the kit's fxmbsfporj-* / ktttpuyapb-*. A run of
    5+ consonants is what real names (cmsmasters, duplicator) don't have."""
    head = slug.split("-")[0].lower()
    return (len(head) == 10 and head.isalpha() and sum(c in "aeiou" for c in head) <= 2
            and re.search(r"[^aeiou]{5,}", head) is not None)


def odd_slugs(body: bytes) -> list[str]:
    """Plugin/theme folders referenced by the page that match the kit or look random."""
    out = set()
    for kind, slug in _SLUG.findall(_text(body)):
        s = slug.lower()
        if s.startswith(KIT_SLUG_PREFIXES) or _looks_random(s):
            out.add(f"{kind}/{s}")
    return sorted(out)


def robots_sitemap_hosts(body: bytes, own: str) -> set[str]:
    hosts = set()
    for line in _text(body).splitlines():
        if line.lower().startswith("sitemap:"):
            h = urllib.parse.urlsplit(line.split(":", 1)[1].strip()).hostname
            if h and not is_own(h, own):
                hosts.add(_bare(h))
    return hosts


# Doorway generators advertise themselves in robots.txt with query-string
# sitemaps, e.g. "Sitemap: https://site/?sitemap74.xml" or
# "Sitemap: https://site/goods.php?sitemap681.xml". WordPress and the common SEO
# plugins never write these.
_QS_SITEMAP = re.compile(r"\?[^/\s]*sitemap\w*\.xml", re.I)


def robots_doorway_sitemaps(body: bytes, own: str) -> list[str]:
    out = []
    for line in _text(body).splitlines():
        if line.lower().startswith("sitemap:"):
            url = line.split(":", 1)[1].strip()
            h = urllib.parse.urlsplit(url).hostname
            if h and is_own(h, own) and _QS_SITEMAP.search(url):
                out.append(url)
    return out


_LOC = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)


def doorway_locs(body: bytes, own: str) -> list[str]:
    """Sitemap <loc> entries that look like generated doorway pages on this site:
    a script with a query string that names a page (goods.php?...-detail-X001.shtm)."""
    out = []
    for loc in _LOC.findall(_text(body)):
        p = urllib.parse.urlsplit(loc)
        if p.hostname and is_own(p.hostname, own) and p.query and (
            p.path.lower().endswith(".php") or re.search(r"\.(s?html?|shtm)$", p.query, re.I)
        ):
            out.append(loc)
    return out


def looks_like_html(body: bytes) -> bool:
    head = body[:512].lstrip().lower()
    return head.startswith((b"<!doctype", b"<html")) or b"<head" in head


# The kit's spam robots.txt: "?sitemapindex.xml", numbered "?sitemapNNN.xml",
# and one "<script>.php?sitemapNNN.xml" (goods.php, buy.php, ...).
_TPL_INDEX = re.compile(r"/\?sitemapindex\.xml$", re.I)
_TPL_SCRIPT = re.compile(r"/[\w-]+\.php\?sitemap\d+\.xml$", re.I)


def doorway_robots_template(qs_sitemaps: list[str]) -> bool:
    return len(qs_sitemaps) >= 3 and (
        any(_TPL_INDEX.search(u) for u in qs_sitemaps) or any(_TPL_SCRIPT.search(u) for u in qs_sitemaps))


# Generator scripts seen behind that template.
GENERATOR_SCRIPTS = ("goods.php", "buy.php")
