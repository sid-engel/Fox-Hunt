# Fox Hunt / f35scan

<p align="center">
  <a href="https://foxhunt.engeltech.us">
    <img src="https://foxhunt.engeltech.us/og-image.png" alt="Fox Hunt - WordPress Malware Scanner" width="600">
  </a>
</p>


**An external scanner for when you don't have access to the server.** It
checks WordPress sites from the outside for the AnonymousFox **"F35 Manager"**
PHP web shell (a file manager and attack panel intruders drop into hacked
sites) and for the rest of the hack that comes with it: dropped malware,
rogue plugins, and search-spam doorways.

Sends only GET requests to the sites it scans. Never POSTs, never logs in,
never clicks panel actions. Python 3.10+, standard library only.

> Scan only domains you own or are authorized to assess.

## Why we built it

In late 2026 a small professional firm asked us to look at a WordPress site
that was acting strangely. It had been compromised in two stages. In August,
an outdated slider plugin and premium add-ons that hadn't been updated let
attackers create admin accounts. In November, after PHP2Shell
(CVE-2026-109618 / CVE-2026-109619) went public, they used the AnonymousFox
kit to plant password-less "F35 Manager" shells under random folder names.
They also took over the admin accounts and added hidden plugins that put
themselves back after removal. The site ended up with about 9,400 spam pages
that only Google could see. Every backup the host kept was already infected,
and antivirus missed a live shell when we tested it.

We decoded the kit without running it and turned its fingerprints into this
scanner, so other site owners can check from the outside whether they've been
hit. In a first run across 500 sites, it flagged 4 as compromised.

**Full breakdown:** [PHP2Shell and WordPress: What One Hacked Site Taught Us](https://engeltech.us/php2shell-wordpress-hack/)

## Try it in your browser: [foxhunt.engeltech.us](https://foxhunt.engeltech.us)

No install needed. **[Fox Hunt](https://foxhunt.engeltech.us)** is a free,
hosted version of this scanner from Engel Tech. Enter a domain (or the full
URL of a file you already suspect) and it runs the same checks as the CLI:

* the F35 Manager panel, the files the kit drops, attacker admin accounts and
  hidden search-spam pages;
* a plain-language verdict, the step-by-step scan log, and a JSON download;
* a shareable link to the result (results are kept for a day, then deleted);
* addresses shown as plain text, so nobody opens malware by accident.

A scan takes one to four minutes, with a limit of 5 scans a day. Like the CLI,
it only reads what the site shows the public and never logs in or submits
anything. Use it only on domains you own.

Prefer the command line, need bulk scans, or want your own API keys? Use the
CLI below.

### External scanning has limits

Working from outside, the scanner only sees what a site serves over HTTP.
The panel lives under random folder names (e.g. `/wp-content/abcdefg/hijklmn/opqrstu/m.php`)
that differ on every site, so it can usually only be *confirmed* when you
already know its URL. Otherwise the scanner proves the site is hacked from the
evidence around it, and can miss an infection that leaves no public trace.
Treat a clean result as "nothing visible from outside", not as proof.

**If you have file access to the server, use a file scanner instead.** It
reads every file, so it is far more reliable:

* [PHP Antimalware Scanner (AMWScan)](https://github.com/marcocesarato/PHP-Antimalware-Scanner):
  actively maintained, scans a whole site for web shells and obfuscated PHP
  like this one, and verifies WordPress core files against official checksums.
* [php2shell-scanner](https://github.com/Evil0ctal/php2shell-scanner): if the
  site may have been hit through the 2026 PHP2Shell bug
  (`session.upload_progress`, CVE-2026-109618 / CVE-2026-109619), its read-only
  forensics mode looks for the web shells, poisoned sessions and persistence
  that attack leaves behind. Newer and much smaller project; check it suits you.

Use f35scan for sites you can't log into, or to triage many domains quickly.

## Usage

```sh
python3 -m f35scan example.com
python3 -m f35scan -f domains.txt -o results.csv        # or results.json
python3 -m f35scan "https://example.com/wp-content/abcdefg/hijklmn/opqrstu/m.php"
cat domains.txt | python3 -m f35scan -f - -q
pip install . && f35scan example.com                    # optional install
```

| Option | Does |
|---|---|
| `-f FILE` | read targets from a file, one per line (`-` for stdin) |
| `-o FILE` | save results; `.json` or `.csv` by extension (`-` for JSON on stdout) |
| `-w N` | with `-f`: domains scanned at once (default 4, each sending up to 6 requests at once). Without `-f` the scan is sequential: one domain, one request at a time, so a `-vv` log reads in order |
| `-q` | only print domains with findings |
| `-v` / `-vv` | show each step live / also every request (to stderr; `2> scan.log` keeps it) |

Every check always runs. Certificates aren't verified (hacked sites often have
broken TLS, and the scanner sends nothing secret). Colour turns off when output
isn't a terminal or `NO_COLOR` is set.

| Exit code | Meaning |
|---|---|
| 0 | clean: nothing found |
| 1 | suspicious: one weak indicator |
| 2 | compromised: site proven hacked (kit malware, search spam, or a Safe Browsing listing), or 2+ red flags, but the F35 panel not found |
| 3 | infected: F35 panel confirmed |
| 64 | bad usage |

## API keys (optional)

urlscan.io, the Wayback Machine, Common Crawl, OpenPhish, Shodan InternetDB and
wordpress.org's checksums are used by default (no key needed); the
other third-party lookups switch on when their key is set. To add keys:

```sh
cp .env.example .env
chmod 600 .env
$EDITOR .env
```

`.env` is git-ignored, so keys never get committed. Put keys only in `.env`,
never in `.env.example`, which is tracked. The scanner reads `.env` from the
current folder, then from the project folder. Variables already set in your
shell take precedence.

| Variable | Effect |
|---|---|
| `F35SCAN_URLSCAN_KEY` | optional; urlscan runs without it, a key raises limits |
| `F35SCAN_GSB_KEY` | turns on Google Safe Browsing (**sends your target URLs to Google**) |
| `F35SCAN_VT_KEY` | turns on VirusTotal (**sends your target domains to VirusTotal**) |
| `F35SCAN_VT_RATE` | VirusTotal lookups per minute (default 4, the free tier) |
| `F35SCAN_WAYBACK` | `0` turns off the Wayback Machine lookup, which is on by default (**sends your target domains to archive.org**) |
| `F35SCAN_URLSCAN_DOMAINS` | `0` turns off the urlscan.io domain search, which is on by default (**sends your target domains to urlscan.io**) |
| `F35SCAN_COMMONCRAWL` | `0` turns off the Common Crawl lookup, which is on by default (**sends your target domains to commoncrawl.org**) |
| `F35SCAN_OPENPHISH` | `0` turns off the OpenPhish feed (downloaded once, matched locally; sends nothing) |
| `F35SCAN_INTERNETDB` | `0` turns off Shodan InternetDB, which is on by default (**sends your targets' server IP addresses to Shodan**) |
| `F35SCAN_WP_CHECKSUMS` | `0` turns off the WordPress file checksums (sends version numbers and plugin names to wordpress.org, not your domains) |

Every run starts by printing which lookups are active and what they send.

## How it detects the shell

The shell lives under random folder names (e.g.
`/wp-content/qwxmzpl/tnvbrke/hjdslao/m.php`), so a guessed path will usually
miss it. Each domain gets these checks:

1. **Direct URL**: any target with a path is fingerprinted as given.
2. **Known names**: `m.php`, `f35.php`, `anonfox.php`, `ufox.php`, `fox.php` in
   the site root, `images/`, and the usual `wp-content/`, `wp-includes/` and
   `wp-admin/` folders.
3. **Directory listings**: if `images/` or a `wp-content/` folder lists its
   files, the crawler walks it (depth 4, capped) and fingerprints any PHP it
   finds. The kit drops empty `index.html` files to block this, so a miss
   here proves nothing.
4. **Related indicators**: other files this kit drops (rogue mu-plugins,
   root droppers) and known attacker admin logins, read from
   `/wp-json/wp/v2/users` and from author archives (`/?author=1` to `12`,
   which reveal logins even when the user list is hidden). A path counts as
   present only when it answers 200 or 500 where a made-up path in the same
   folder doesn't; 403, 429 and 503 come from firewalls and rate limits, so
   they're ignored. Contents are then checked: a file serving PHP source
   (`wp-slgnup.gz`, gzipped) or the `pwdyt` backdoor login (`wp-log1n.php`)
   proves malware is present.
5. **Exposed PHP error logs**: `error_log`, `php_errorlog`,
   `wp-content/debug.log` and the `error_log` files in `wp-content/`,
   `wp-admin/` and `wp-includes/`. A readable log is reported as *info* (it
   leaks server paths and should be removed). Logs print full file paths, so
   they can name the panel's random folders: a shell file name three random
   7-letter folders deep (`wp-content/qwxmzpl/tnvbrke/hjdslao/m.php`) proves
   malware; other files in such folders, or the kit's other file names, are
   suspicious. Every file named is then fingerprinted live, so a panel that's
   still there is confirmed.
6. **Address lookups** (on by default, no keys). Three services that record
   addresses they've seen are asked, once per domain, for addresses on the
   site that look like kit files: the kit's file names, or any file three
   7-letter folders deep.
   * **Wayback Machine** (archive.org); `F35SCAN_WAYBACK=0` turns it off;
   * **urlscan.io domain search**: scans other people ran of the site (the
     last 30 days without a key), including any whose page title was
     "F35 Manager"; `F35SCAN_URLSCAN_DOMAINS=0` turns it off;
   * **Common Crawl**: the two newest crawls' address lists (up to 10,000
     addresses each, filtered here); `F35SCAN_COMMONCRAWL=0` turns it off.

   Each address (up to 50) is fingerprinted on the live site; still there =
   INFECTED. If one no longer answers, the Wayback Machine's copy is fetched
   (up to 5 per domain): an archived F35 panel is reported as *suspicious*,
   since the site was infected then but may since have been cleaned. So is a
   page urlscan.io recorded with the F35 title that's gone now. These services
   are slow (often 20 s a query) and sometimes busy; a failed lookup is retried
   3 times, then noted as *info*. Panels are rarely linked from anywhere, so
   these sources only help when someone else already visited or reported one.
7. **Paths in the site's own pages** (no extra requests). Every page the scan
   fetches from the site is read for kit-shaped paths: PHP errors shown on the
   page print full server paths, and links or scripts can name the kit's
   folders. A shell file name three random folders deep proves malware; other
   files there are suspicious; each one is fingerprinted live.
8. **WordPress file checksums**. Hacks often inject code into the public
   JavaScript WordPress serves (`wp-includes/js/jquery/jquery.min.js` is a
   favourite). The scan reads the WordPress version (the page's generator tag,
   or `feed/`, `wp-links-opml.php` or `readme.html` when that's hidden) and
   the version of each plugin from its scripts' `?ver=`, then compares up to
   8 core files and 3 files each for 5 plugins with the MD5s wordpress.org
   publishes. A group is judged only when at least one of its files matches
   exactly, which proves the version was read right. A file that is the
   official one plus extra code is *malware*, with the added code shown as
   text; any other difference is *info*, since optimisation plugins and CDNs
   rewrite files. PHP can't be checked this way: the server runs it rather
   than serving it.

**Why "compromised" exists:** the panel sits under random folder names that
differ on every site, so a scan of the bare domain usually can't reach it. When
the kit's other files are proven present, the verdict is *compromised*: the
site is infected by this kit, and the panel has to be found in the server's
files. Pass the panel URL as a target to confirm it directly.

9. **Search spam** (~7 requests). The kit's
   payoff is SEO spam, which has to be public to work, so this catches hacked
   sites even when every file has been renamed:
   * homepage and `robots.txt` fetched as a visitor and as Googlebot; spam
     terms or extra off-site links only Googlebot gets = cloaking. A firewall
     answering 403 to the fake Googlebot is logged as inconclusive, not flagged;
   * homepage fetched with a Google `Referer`: an off-site redirect that direct
     visitors don't get = search-traffic hijack;
   * the kit's doorway generator: `robots.txt` matching its template
     (`?sitemapindex.xml`, numbered `?sitemapNNN.xml`, and a
     `goods.php`/`buy.php?sitemapNNN.xml`), and those scripts asked directly. A
     sitemap of generated pages (`goods.php?airport-eat-detail-V001028235.shtm`)
     confirms it; the template alone already counts as spam;
   * broken WordPress, which the kit leaves behind: a homepage that redirects
     to `wp-admin/setup-config.php` (replaced `wp-config.php`) or comes back blank;
   * spam links inside inline-hidden blocks, random-looking or kit plugin
     folders in the page source, and `/.well-known/pki-validation/` doorways
     (ignored when it just redirects to or repeats the homepage).

   Sitemaps on other domains are shown as *info* only: in testing they were
   almost always sister or renamed sites. A `robots.txt` that's really an HTML
   page is skipped.

   Spam terms that are merely visible on a homepage are logged, not reported:
   they can be legitimate content.

10. **Reputation lookups**:

   | Service | Runs when | Sends | Effect |
   |---|---|---|---|
   | urlscan.io | always | **nothing about your targets**: one global search for pages titled "F35 Manager", matched locally | a recorded panel URL is re-fetched live; still there = INFECTED |
   | Google Safe Browsing | `F35SCAN_GSB_KEY` set | every target's homepage URL, one batched call | listed = compromised |
   | VirusTotal | `F35SCAN_VT_KEY` set | every target domain | 3+ engines = suspicious; fewer = info only |
   | Wayback Machine | always, unless `F35SCAN_WAYBACK=0` | every target domain | see check 6 |
   | urlscan.io domain search | always, unless `F35SCAN_URLSCAN_DOMAINS=0` | every target domain | see check 6 |
   | Common Crawl | always, unless `F35SCAN_COMMONCRAWL=0` | every target domain | see check 6 |
   | OpenPhish | always, unless `F35SCAN_OPENPHISH=0` | **nothing**: its public feed is downloaded once and matched locally | listed as hosting phishing = compromised |
   | Shodan InternetDB | always, unless `F35SCAN_INTERNETDB=0` | each target's server IP address | open ports and known vulnerabilities, *info* only; skipped behind a CDN, where the IP isn't the real server |
   | wordpress.org | always, unless `F35SCAN_WP_CHECKSUMS=0` | WordPress and plugin version numbers and plugin names | see check 8 |

   These call the providers' APIs only. The addresses they return are then
   checked on your targets like any other.

A response counts as the shell when it carries the page title
`<host> - F35 Manager`, or two of: the `Uname/User/Php/Hdd/Cwd` info table,
the panel's `encrypt(d.mf.p1.value, ...)` JavaScript, the URL-encoded
"Fox Cyber Security" menu, a `contents.codes` image link, the green
"F35 Manager" heading, the "Back to F35" button. The password-locked variant
and the kit's `index.php?f=f` uploader are also recognized.

Confirmed hits are re-requested as Googlebot. The shell answers search-engine
User-Agents (Google, Slurp, MSNBot, ia_archiver, Yandex, Rambler) with a bare
404, so a 404 there backs up the finding. This is also why the scanner itself
uses a desktop Chrome User-Agent.

## Sample analysis notes

Fingerprints came from a sample recovered from a compromised WordPress backup
(2026-12). It was decoded statically with Python and **never executed**.

* Loader: `eval(gzuncompress(str_replace(<marker>,'>',str_replace(<marker>,'<',substr(file_get_contents(__FILE__),-215104)))))`, then
  `base64 → str_rot13 → gzuncompress`, then `substr/base64/gzinflate/strrev`,
  then `base64 → gzuncompress`, then a `goto`-scrambled body with every string
  in a gzinflated `$GLOBALS` table.
* No password is set in this build (`$passhash` is empty), so anyone who knows
  the URL gets the full panel.
* Kit layout seen on disk:

```
wp-content/<rand7>/index.html                 (empty, blocks listing)
wp-content/<rand7>/<rand7>/.htaccess          (re-allows .php)
wp-content/<rand7>/<rand7>/index.php          (uploader: ?f=f)
wp-content/<rand7>/<rand7>/<rand7>/m.php      (shell)
wp-content/<rand7>/<rand7>/<rand7>/index.php  (second obfuscated loader)
wp-content/<rand7>/<rand7>/<rand7>/php.ini    (disable_functions = NONE)
```

Copies of the same shell were also at `images/<r>/<r>/<r>/anonfox.php`,
`wp-content/languages/<r>/<r>/<r>/f35.php` and
`wp-content/mu-plugins/<r>/<r>/<r>/ufox.php`.

### File hashes (SHA-256)

| Hash | File |
|---|---|
| `bf5d07d5b4b511d15a0cd39aaac6d874fb30bc16e08e106fbaadc2b4127d9e91` | shell (`m.php`, `f35.php`, `anonfox.php`, `ufox.php`; 215,345 bytes) |
| `6b1eb7e29f8cf496445aba456177bb1be8668688b3900623ac4b217ec0778dc2` | companion `index.php` next to the shell |
| `687f083c23b38c13fccd96e0dc6bbb5af62616f4eeb13f8fc7daeb7482363870` | uploader `index.php` |
| `09a782d2cda637d6855bdbc677ee34a98ed38ec1d3ec35d7e62117cca9c96aad` | `.htaccess` |
| `1f3f2dce53a17ad51bfeebf10214cfff7f74c4fd6ac8b470fa47e3ba61fb12d3` | `php.ini` |

## Limits

* **External only.** A shell in an unlisted, randomly named folder can't be
  found from outside without its URL, unless an exposed error log, a PHP
  error on a page, or a service that recorded it (Wayback Machine, urlscan.io,
  Common Crawl) gives that URL away. With file access, run a file scanner
  instead (see the top of this README); the hashes above and the loader's tail `-215104)))));` also make quick grep
  targets for this exact build.
* **Clean means "nothing visible".** An infection that serves no spam and uses
  renamed files leaves nothing for an outside scan to see.
* **Other builds.** AnonymousFox builds may change the title or set a
  password; the locked variant is recognized, but a changed title cuts
  detection down to the remaining markers.

## Tests

```sh
python3 -m unittest -v
```

Tests run against a local fake site that serves only the HTML markers, not the
shell.

## License

MIT. See [LICENSE](LICENSE).
