"""Command line: f35scan example.com other.org -f domains.txt --json out.json"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import csv
import json
import sys
import threading
import time

from . import __version__
from .scanner import Http, Scanner

COLOURS = {"infected": "\033[1;31m", "compromised": "\033[31m", "suspicious": "\033[1;33m", "clean": "\033[32m", "error": "\033[2m"}
RESET = "\033[0m"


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
        description="Scan domains for the AnonymousFox 'F35 Manager' web shell. GET requests only.",
    )
    p.add_argument("targets", nargs="*", help="domains or full URLs (a URL with a path is fingerprinted directly)")
    p.add_argument("-f", "--file", action="append", help="file with one target per line ('-' for stdin)")
    p.add_argument("-w", "--workers", type=int, default=4, help="domains scanned at once (default 4)")
    p.add_argument("-t", "--threads", type=int, default=6, help="requests in flight per domain (default 6)")
    p.add_argument("--timeout", type=float, default=10.0, help="per-request timeout, seconds (default 10)")
    p.add_argument("--max-requests", type=int, default=250, help="request cap per domain (default 250)")
    p.add_argument("--insecure", action="store_true", help="do not verify TLS certificates")
    p.add_argument("--http-only", action="store_true", help="use http:// (default: https, falling back to http)")
    p.add_argument("--no-probe", action="store_true", help="skip known shell file names")
    p.add_argument("--no-crawl", action="store_true", help="skip directory-listing crawl")
    p.add_argument("--no-iocs", action="store_true", help="skip related intrusion indicators")
    p.add_argument("--json", metavar="PATH", help="write full results as JSON ('-' for stdout)")
    p.add_argument("--csv", metavar="PATH", help="write one row per finding as CSV")
    p.add_argument("-q", "--quiet", action="store_true", help="only print infected/compromised/suspicious domains")
    p.add_argument(
        "-v", "--verbose", action="count", default=0,
        help="-v: show each step live (phases, listings, findings); -vv: also every request",
    )
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    targets = _targets(args)
    if not targets:
        build_parser().print_usage(sys.stderr)
        print("f35scan: no targets given", file=sys.stderr)
        return 64

    colour = sys.stdout.isatty() and not args.no_color and args.json != "-"
    log = _make_logger(args.verbose, sys.stderr.isatty() and not args.no_color) if args.verbose else None
    if log:
        parts = [n for n, on in (("probe", not args.no_probe), ("crawl", not args.no_crawl),
                                 ("iocs", not args.no_iocs)) if on]
        log(1, "-", f"{len(targets)} target(s); checks: {', '.join(parts) or 'none'}; "
                    f"{args.workers} domain(s) at once, {args.threads} requests each; "
                    f"timeout {args.timeout:g}s; cap {args.max_requests} requests/domain; "
                    f"TLS verify {'off' if args.insecure else 'on'}")

    scanner = Scanner(
        http=Http(timeout=args.timeout, verify_tls=not args.insecure),
        threads=args.threads,
        crawl=not args.no_crawl,
        probe=not args.no_probe,
        iocs=not args.no_iocs,
        max_requests=args.max_requests,
        schemes=("http",) if args.http_only else ("https", "http"),
        log=log,
    )
    out = sys.stderr if args.json == "-" else sys.stdout

    results = []
    with cf.ThreadPoolExecutor(max_workers=max(1, args.workers)) as ex:
        futs = {ex.submit(scanner.scan, t): t for t in targets}
        for fut in cf.as_completed(futs):
            r = fut.result()
            results.append(r)
            _print(r, out, colour, args.quiet)

    order = {t: i for i, t in enumerate(targets)}
    results.sort(key=lambda r: order.get(r.target, 0))
    counts = {v: sum(r.verdict == v for r in results) for v in ("infected", "compromised", "suspicious", "clean", "error")}
    print(
        f"\n{len(results)} scanned: {counts['infected']} infected, {counts['compromised']} compromised, "
        f"{counts['suspicious']} suspicious, "
        f"{counts['clean']} clean, {counts['error']} unreachable",
        file=out,
    )

    if args.json:
        data = json.dumps([r.to_dict() for r in results], indent=2)
        if args.json == "-":
            print(data)
        else:
            with open(args.json, "w", encoding="utf-8") as fh:
                fh.write(data + "\n")
    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["target", "verdict", "severity", "kind", "url", "detail"])
            for r in results:
                if not r.findings:
                    w.writerow([r.target, r.verdict, "", "", r.base_url or "", r.error or ""])
                for f in r.findings:
                    w.writerow([r.target, r.verdict, f.severity, f.kind, f.url, f.detail])

    if counts["infected"]:
        return 3
    if counts["compromised"]:
        return 2
    if counts["suspicious"]:
        return 1
    return 0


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
    tag = r.verdict.upper()
    if colour:
        tag = f"{COLOURS[r.verdict]}{tag}{RESET}"
    extra = f"  ({r.error})" if r.verdict == "error" and r.error else ""
    print(f"[{tag}] {r.target}  [{r.requests} requests]{extra}", file=out)
    for f in r.findings:
        print(f"    {f.severity:<10} {f.kind:<14} {f.url}\n               {f.detail}", file=out)
    if r.verdict == "compromised":
        print("    note: this kit's malware is on the site, but the F35 panel was not found. It lives\n"
              "          under random folder names, so check the server's files to locate it.", file=out)
