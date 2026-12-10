# Fox Hunt / f35scan

Scans domains for the AnonymousFox **"F35 Manager"** PHP web shell: a file
manager and attack panel that intruders drop into compromised WordPress sites.
Uses only HTTP GETs. Never POSTs, never logs in, never clicks panel actions.
Python 3.10+, standard library only.

> Scan only domains you own or are authorized to assess.

## Usage

```sh
python3 -m f35scan example.com
python3 -m f35scan -f domains.txt --json results.json --csv results.csv
python3 -m f35scan "https://example.com/wp-content/abcdefg/hijklmn/opqrstu/m.php"
cat domains.txt | python3 -m f35scan -f - -q
pip install . && f35scan example.com          # optional install
```

| Exit code | Meaning |
|---|---|
| 0 | clean: nothing found |
| 1 | suspicious: one weak indicator |
| 2 | compromised: this kit's malware proven by content, or 2+ kit files present, but the F35 panel not found |
| 3 | infected: F35 panel confirmed |
| 64 | no targets |

Watch it work: `-v` prints each step live to stderr (phases, open listings,
findings the moment they're found, why a partial match wasn't confirmed);
`-vv` adds every request with status, size and timing. Lines are timestamped
and tagged with the target, so parallel scans stay readable.

```sh
python3 -m f35scan example.com -vv
python3 -m f35scan -f domains.txt -v 2> scan.log   # keep the live log
```

Useful flags: `--insecure` (compromised sites often have broken TLS),
`--no-crawl` / `--no-probe` / `--no-iocs`, `--max-requests`, `-w` (domains in
parallel), `-t` (requests in parallel per domain).

## How it detects the shell

The shell lives under random folder names (e.g.
`/wp-content/qwxmzpl/tnvbrke/hjdslao/m.php`), so a guessed path will usually
miss it. Each domain gets four checks:

1. **Direct URL**: any target with a path is fingerprinted as given.
2. **Known names**: `m.php`, `f35.php`, `anonfox.php`, `ufox.php`, `fox.php` in
   the site root, `images/`, and the usual `wp-content/`, `wp-includes/` and
   `wp-admin/` folders.
3. **Directory listings**: if `images/` or a `wp-content/` folder lists its
   files, the crawler walks it (depth 4, capped) and fingerprints any PHP it
   finds. The kit drops empty `index.html` files to block this, so a miss
   here proves nothing.
4. **Related indicators**: other files this kit drops (rogue mu-plugins,
   root droppers) and known attacker admin logins in `/wp-json/wp/v2/users`.
   A path counts as present when it answers differently from a made-up path
   in the same folder, so a mu-plugin that crashes with 500 where missing
   files give 404 counts. Contents are then checked: a file serving PHP source
   (`wp-slgnup.gz`, gzipped) or the `pwdyt` backdoor login (`wp-log1n.php`)
   proves malware is present.

**Why "compromised" exists:** the panel sits under random folder names that
differ on every site, so a scan of the bare domain usually can't reach it. When
the kit's other files are proven present, the verdict is *compromised*: the
site is infected by this kit, and the panel has to be found in the server's
files. Pass the panel URL as a target to confirm it directly.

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

* A shell in an unlisted, randomly named folder can't be found from outside
  without its URL. For a site you control, scanning the files is the reliable
  check (grep for the hashes above, or for `-215104)))));` in PHP files).
* Other AnonymousFox builds may change the title or set a password; the locked
  variant is recognized, but a changed title cuts detection down to the
  remaining markers.

## Tests

```sh
python3 -m unittest -v
```

Tests run against a local fake site that serves only the HTML markers, not the
shell.
