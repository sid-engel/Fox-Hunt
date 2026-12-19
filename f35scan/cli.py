"""Command line: f35scan example.com -f domains.txt -o results.csv"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import csv
import json
import os
import sys
import threading
import time

from . import __version__
from .reputation import Reputation
from .wpintegrity import WpIntegrity
from .scanner import Http, Scanner, normalise_target

def load_env(path: str | None = None) -> str | None:
    """Load KEY=VALUE lines from .env into os.environ without overriding values
    already set. Looks in the current folder, then the project folder.
    Returns the file used, if any."""
    from pathlib import Path

    candidates = [Path(path)] if path else [Path.cwd() / ".env", Path(__file__).resolve().parent.parent / ".env"]
    for f in candidates:
        if not f.is_file():
            continue
        for line in f.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.removeprefix("export ").partition("=")
            key, val = key.strip(), val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in "'\"":
                val = val[1:-1]
            if key and val and key not in os.environ:
                os.environ[key] = val
        return str(f)
    if path:
        raise FileNotFoundError(path)
    return None


def env_on(name: str) -> bool:
    """Default-on switch: off only when set to 0/false/no/off."""
    return os.environ.get(name, "1").strip().lower() not in ("0", "false", "no", "off")


COLOURS = {"infected": "\033[1;31m", "compromised": "\033[31m", "suspicious": "\033[1;33m", "clean": "\033[32m", "error": "\033[2m"}
RESET = "\033[0m"
BOLD = "\033[1;33m"

# What each kind of failed site request usually means, in plain words.
FAILURE_REASONS = {
    "tls": "HTTPS handshakes dropped (often a firewall or host limiting rapid automated requests)",
    "timeout": "timed out (site slow or overloaded)",
    "connection": "connections refused or reset",
    "rate_limited": "rate-limited, HTTP 429 (the site or its proxy asked us to slow down)",
    "service_unavailable": "server or gateway errors, HTTP 502/503/504 (site busy or down)",
}


def _targets(args) -> list[str]:
    out = list(args.targets)
    for path in args.file or []:
        with (sys.stdin if path == "-" else open(path, encoding="utf-8")) as fh:
            out += [l.strip() for l in fh if l.strip() and not l.lstrip().startswith("#")]
    seen, uniq = set(), []
    for t in out:
        if t not in seen:
            seen.add(t)
            uniq.append(t)
    return uniq


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="f35scan",
        description="External scan of domains for the AnonymousFox 'F35 Manager' web shell and the hack "
                    "it comes with, for sites you can't log into. Less reliable than scanning the server's "
                    "files: with file access, use a file scanner such as AMWScan "
                    "(https://github.com/marcocesarato/PHP-Antimalware-Scanner). urlscan.io, the Wayback Machine and "
                    "Common Crawl are asked by default; other lookups switch on when their API key is in .env (see .env.example).",
    )
    p.add_argument("targets", nargs="*", help="domains or full URLs (a URL with a path is checked directly)")
    p.add_argument("-f", "--file", action="append", help="file with one target per line ('-' for stdin)")
    p.add_argument("-o", "--output", metavar="FILE",
                   help="save results: .json or .csv by extension ('-' for JSON on stdout)")
    p.add_argument("-w", "--workers", type=int, default=4,
                   help="with -f: domains scanned at once (default 4). Without -f the scan is sequential")
    p.add_argument("-q", "--quiet", action="store_true", help="only print domains with findings")
    p.add_argument("-v", "--verbose", action="count", default=0,
                   help="-v: show each step live; -vv: also every request")
    p.add_argument("--time-limit", type=int, metavar="SECONDS",
                   help="per-target scan budget after shared lookup preparation")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _build_reputation(targets, log) -> Reputation:
    vt_rate = float(os.environ.get("F35SCAN_VT_RATE") or 4)
    rep = Reputation(
        urlscan=True,
        urlscan_key=os.environ.get("F35SCAN_URLSCAN_KEY"),
        gsb_key=os.environ.get("F35SCAN_GSB_KEY"),
        vt_key=os.environ.get("F35SCAN_VT_KEY"),
        vt_per_minute=vt_rate,
        wayback=env_on("F35SCAN_WAYBACK"),
        urlscan_domains=env_on("F35SCAN_URLSCAN_DOMAINS"),
        commoncrawl=env_on("F35SCAN_COMMONCRAWL"),
        openphish=env_on("F35SCAN_OPENPHISH"),
        internetdb=env_on("F35SCAN_INTERNETDB"),
        log=(lambda lvl, msg: log(lvl, "reputation", msg)) if log else None,
    )
    # Always say what leaves the machine.
    lines = ["urlscan.io (global F35 search; sends none of your domains)"]
    if rep.gsb_key:
        lines.append("Google Safe Browsing (sends your target URLs to Google)")
    if rep.use_wayback:
        lines.append("Wayback Machine (sends your target domains to archive.org; F35SCAN_WAYBACK=0 turns it off)")
    if rep.use_urlscan_domains:
        lines.append("urlscan.io domain search (sends your target domains to urlscan.io; "
                     "F35SCAN_URLSCAN_DOMAINS=0 turns it off)")
    if rep.use_openphish:
        lines.append("OpenPhish public feed (downloaded once; sends none of your domains)")
    if rep.use_internetdb:
        lines.append("Shodan InternetDB (sends your targets' server IP addresses; F35SCAN_INTERNETDB=0 turns it off)")
    if env_on("F35SCAN_WP_CHECKSUMS"):
        lines.append("wordpress.org checksums (sends WordPress and plugin version numbers, not your domains)")
    if rep.use_commoncrawl:
        lines.append("Common Crawl (sends your target domains to commoncrawl.org; F35SCAN_COMMONCRAWL=0 turns it off)")
    if rep.vt_key:
        mins = len(targets) / max(vt_rate, 0.01)
        lines.append(f"VirusTotal (sends your target domains; {vt_rate:g}/min, ~{mins:.0f} min for this run)")
    print("f35scan: lookups: " + "; ".join(lines), file=sys.stderr)
    rep.prepare([normalise_target(t)[0] for t in targets])
    for note in rep.notes:
        print(f"f35scan: {note}", file=sys.stderr)
    return rep


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.time_limit is not None and args.time_limit < 1:
        print("f35scan: --time-limit must be positive", file=sys.stderr)
        return 64
    load_env()
    targets = _targets(args)
    if not targets:
        build_parser().print_usage(sys.stderr)
        print("f35scan: no targets given", file=sys.stderr)
        return 64
    if args.output and args.output != "-" and not args.output.lower().endswith((".json", ".csv")):
        print("f35scan: -o needs a .json or .csv file name", file=sys.stderr)
        return 64

    no_colour = bool(os.environ.get("NO_COLOR"))
    to_stdout_json = args.output == "-"
    colour = sys.stdout.isatty() and not no_colour and not to_stdout_json
    log = _make_logger(args.verbose, sys.stderr.isatty() and not no_colour) if args.verbose else None
    # Threads only for a file of domains. Targets on the command line are
    # scanned one at a time, one request at a time, so a -vv log reads in order.
    batch = bool(args.file)
    workers, threads = (max(1, args.workers), 6) if batch else (1, 1)
    if log:
        log(1, "-", f"{len(targets)} target(s); " + (f"{workers} domain(s) at once, {threads} requests each"
                                                     if batch else "sequential (no -f file)"))

    scanner = Scanner(
        threads=threads,
        time_limit=args.time_limit,
        http=Http(timeout=10.0, verify_tls=False),  # hacked sites often have broken certs; nothing secret is sent
        reputation=_build_reputation(targets, log),
        integrity=WpIntegrity() if env_on("F35SCAN_WP_CHECKSUMS") else None,
        log=log,
    )
    out = sys.stderr if to_stdout_json else sys.stdout

    results = []
    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(scanner.scan, t): t for t in targets}
        for fut in cf.as_completed(futs):
            r = fut.result()
            results.append(r)
            _print(r, out, colour, args.quiet)

    order = {t: i for i, t in enumerate(targets)}
    results.sort(key=lambda r: order.get(r.target, 0))
    counts = {v: sum(r.verdict == v for r in results) for v in ("infected", "compromised", "suspicious", "clean", "error")}
    partial = sum(r.assessment_incomplete and r.verdict == "clean" for r in results)
    print(
        f"\n{len(results)} scanned: {counts['infected']} infected, {counts['compromised']} compromised, "
        f"{counts['suspicious']} suspicious, {counts['clean'] - partial} clean, {partial} incomplete, {counts['error']} unreachable",
        file=out,
    )

    if args.output:
        _write(results, args.output)
    if counts["infected"] or counts["compromised"] or counts["suspicious"]:
        print("This was an external scan. For sites you can log into, confirm and clean up with a file\n"
              "scanner such as AMWScan: https://github.com/marcocesarato/PHP-Antimalware-Scanner", file=out)

    if counts["infected"]:
        return 3
    if counts["compromised"]:
        return 2
    if counts["suspicious"]:
        return 1
    return 0


def _write(results, path: str) -> None:
    if path == "-" or path.lower().endswith(".json"):
        data = json.dumps([r.to_dict() for r in results], indent=2)
        if path == "-":
            print(data)
        else:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(data + "\n")
        return
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["target", "verdict", "severity", "kind", "url", "detail"])
        for r in results:
            if not r.findings:
                w.writerow([r.target, r.verdict, "", "", r.base_url or "", r.error or ""])
            for f in r.findings:
                w.writerow([r.target, r.verdict, f.severity, f.kind, f.url, f.detail])


def _make_logger(level: int, colour: bool):
    """Thread-safe live log to stderr: HH:MM:SS.mmm [target] message."""
    lock = threading.Lock()

    def log(lvl: int, target: str, msg: str) -> None:
        if lvl > level:
            return
        t = time.time()
        stamp = time.strftime("%H:%M:%S", time.localtime(t)) + f".{int(t % 1 * 1000):03d}"
        line = f"{stamp} [{target}] {msg}"
        if colour:
            if msg.startswith("FOUND"):
                line = f"\033[1;31m{line}{RESET}"
            elif lvl == 2:
                line = f"\033[2m{line}{RESET}"
        with lock:
            print(line, file=sys.stderr, flush=True)

    return log


def _print(r, out, colour: bool, quiet: bool) -> None:
    if quiet and r.verdict not in ("infected", "compromised", "suspicious"):
        return
    tag = "INCOMPLETE" if r.verdict == "clean" and r.assessment_incomplete else r.verdict.upper()
    if colour:
        tag = f"{COLOURS[r.verdict]}{tag}{RESET}"
    extra = f"  ({r.error})" if r.verdict == "error" and r.error else ""
    print(f"[{tag}] {r.target}  [{r.requests} requests]{extra}", file=out)
    if r.redirected_to and r.redirect_offsite:
        moved = f"!! NOT THE SITE YOU ENTERED: {r.target} sends visitors to {r.redirected_to}. " \
                f"These results are for {r.redirected_to}."
        print(f"    {BOLD}{moved}{RESET}" if colour else f"    {moved}", file=out)
    elif r.redirected_to:
        print(f"    redirects to {r.redirected_to}; scanned that", file=out)
    if r.failed_requests:
        reasons = ", ".join(f"{n} {FAILURE_REASONS.get(k, k)}" for k, n in r.request_failures.items())
        print(f"    {r.failed_requests} of {r.target_requests} site requests failed: {reasons}", file=out)
    if r.retried:
        print(f"    {r.retried} requests failed once and were tried again; "
              f"{r.recovered} worked on the second try", file=out)
    if r.slowed_down:
        print("    the site kept dropping requests, so the scan slowed to one request at a time", file=out)
    if r.partial:
        gaps = [f"{name}: {status}" for name, status in r.coverage.items() if status != "completed"]
        if r.incomplete:
            gaps.insert(0, r.incomplete)
        print(f"    coverage: {', '.join(gaps)}", file=out)
    for f in r.findings:
        print(f"    {f.severity:<10} {f.kind:<14} {f.url}\n               {f.detail}", file=out)
    if r.verdict == "compromised":
        print("    note: the site is proven compromised, but the F35 panel was not found from outside\n"
              "          (it lives under random folder names). With file access, scan the server with\n"
              "          AMWScan: https://github.com/marcocesarato/PHP-Antimalware-Scanner", file=out)
