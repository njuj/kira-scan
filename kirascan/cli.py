"""Command-line entry point. Exit codes: 0 clean/low · 1 suspicious · 2 malicious · 3 error."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import traceback
from pathlib import Path

from . import __version__, virustotal, yara
from .report import Style, clean, enable_windows_ansi, glyphs_for, render_text, use_color
from .rules import RuleError, load_builtin, load_path
from .scanner import EXTERNALS, Finding, ScanResult, scan_file

EXIT = {"clean": 0, "low": 0, "suspicious": 1, "malicious": 2}
EXIT_ERROR = 3
SCHEMA_VERSION = 2   # 2: per-result "limits"; every field of 1 is unchanged


def _at_least(kind, low, inclusive=False):
    def parse(text):
        value = kind(text)
        if value < low or (value == low and not inclusive):
            raise argparse.ArgumentTypeError(f"must be {'at least' if inclusive else 'greater than'} {low}, not {text}")
        return value
    return parse


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        super().error(clean(message))     # argparse quotes the offending argument (a file name can start with -)

    def exit(self, status=0, message=None):
        super().exit(EXIT_ERROR if status == 2 else status, message)   # argparse's 2 would read as malicious


def build_parser() -> argparse.ArgumentParser:
    ap = _Parser(
        prog="kira-scan",
        description="Zero-dependency static malware triage: hashes, entropy, PE anomalies, IOCs and signature rules.")
    ap.add_argument("paths", nargs="+", type=Path, help="files or directories to scan")
    ap.add_argument("-r", "--recursive", action="store_true", help="descend into sub-directories")
    ap.add_argument("--rules", action="append", type=Path, default=[], metavar="PATH",
                    help="extra rule file or directory of *.json rules (repeatable)")
    ap.add_argument("--yara", action="append", type=Path, default=[], metavar="PATH",
                    help="YARA rule file or directory of *.yar/*.yara rules (repeatable)")
    ap.add_argument("--no-builtin", action="store_true", help="skip the built-in rule set")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("-v", "--verbose", action="store_true", help="show hashes, PE sections and extracted IOCs")
    ap.add_argument("--vt", action="store_true", help="look up SHA-256 on VirusTotal (needs VT_API_KEY)")
    ap.add_argument("--max-size", type=_at_least(int, 0), default=32, metavar="MB", help="bytes analysed per file (default: 32)")
    ap.add_argument("--timeout", type=_at_least(float, 0, inclusive=True), default=300, metavar="SECONDS",
                    help="time for the YARA rules on one file (default: 300, 0 = no limit); "
                         "rules left when it runs out are listed as a limit")
    ap.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    ap.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return ap


def iter_files(paths: list[Path], recursive: bool, skipped: list[dict]):
    for p in paths:
        if p.is_dir():
            # links inside a folder are skipped: scanning a tree must not read (and report on) files outside it
            yield from sorted(f for f in (p.rglob("*") if recursive else p.iterdir()) if f.is_file() and not f.is_symlink())
        elif p.is_file():
            yield p
        elif p.exists():
            print(f"kira-scan: not a regular file (device, FIFO or socket), skipped: {clean(p)}", file=sys.stderr)
            skipped.append({"path": str(p), "reason": "not a regular file (device, FIFO or socket)"})
        else:
            print(f"kira-scan: no such file or directory: {clean(p)}", file=sys.stderr)
            skipped.append({"path": str(p), "reason": "no such file or directory"})


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except Exception:  # noqa: BLE001 - a bug: Python's traceback, escaped (it can quote the input); EXIT_ERROR, as 1 means suspicious
        for line in traceback.format_exc().rstrip("\n").split("\n"):   # not splitlines(): it also splits on \x1c, \x85, \u2028
            print(clean(line), file=sys.stderr)
        return EXIT_ERROR


def _main(argv: list[str] | None) -> int:
    args = build_parser().parse_args(argv)
    try:
        rules = [] if args.no_builtin else load_builtin()
        for p in args.rules:
            rules += load_path(p)
    except (RuleError, OSError) as e:
        print(f"kira-scan: {clean(e)}", file=sys.stderr)
        return EXIT_ERROR

    yara_rules = None
    if args.yara:
        missing = [p for p in args.yara if not p.exists()]
        if missing:
            print(f"kira-scan: no such YARA rule file or directory: {clean(missing[0])}", file=sys.stderr)
            return EXIT_ERROR
        defaults = {k: "" for k in EXTERNALS}
        yara_rules = yara.load_rules(args.yara, defaults)
        _report_yara_load(yara_rules, args.verbose)
        if not yara_rules.rules:
            return EXIT_ERROR

    vt_key = os.environ.get("VT_API_KEY")
    if args.vt and not vt_key:
        print("kira-scan: --vt needs the VT_API_KEY environment variable", file=sys.stderr)
        return EXIT_ERROR

    start = time.perf_counter()
    results, skipped = [], []      # skipped: named in the JSON too, so a pipeline sees what was never scanned
    for path in iter_files(args.paths, args.recursive, skipped):
        try:
            res = scan_file(path, rules, max_bytes=args.max_size << 20, yara_rules=yara_rules,
                            yara_timeout=args.timeout if args.timeout > 0 else None)
        except OSError as e:
            print(f"kira-scan: {clean(path)}: {e.strerror}", file=sys.stderr)
            skipped.append({"path": str(path), "reason": e.strerror or type(e).__name__})
            continue
        if args.vt:
            _add_virustotal(res, vt_key)
        results.append(res)
    elapsed = time.perf_counter() - start

    if args.json:
        print(json.dumps({"version": __version__, "schema_version": SCHEMA_VERSION,
                          "results": [r.to_dict() for r in results], "skipped": skipped}, indent=2))
    else:
        enable_windows_ansi()
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(errors="replace")
        style = Style(use_color(sys.stdout, args.no_color))
        print(render_text(results, elapsed, style, glyphs_for(sys.stdout), args.verbose))

    if not results:
        return EXIT_ERROR
    return max(EXIT[r.verdict] for r in results)


def _report_yara_load(rs: "yara.RuleSet", verbose: bool) -> None:
    files = len({r.namespace for r in rs.rules} | {s[0] for s in rs.skipped})
    line = f"kira-scan: {len(rs.rules)} YARA rule(s) loaded from {files} file(s)"
    if rs.skipped:
        line += f", {len(rs.skipped)} skipped (features this engine does not implement{'' if verbose else '; -v lists them'})"
    print(line, file=sys.stderr)
    if verbose:
        for source, rule, reason in rs.skipped:
            print(clean(f"  skipped {Path(source).name}{':' + rule if rule else ''}: {reason}"), file=sys.stderr)


def _add_virustotal(res: ScanResult, api_key: str) -> None:
    try:
        vt = virustotal.lookup(res.hashes["sha256"], api_key)
    except virustotal.VTError as e:
        print(f"kira-scan: VirusTotal lookup failed for {clean(res.path)}: {clean(e)}", file=sys.stderr)
        return
    res.virustotal = vt
    if vt and vt["malicious"] >= 3:
        label = f", {vt['label']}" if vt["label"] else ""
        score = 70 if vt["malicious"] >= 10 else 40
        res.findings.append(Finding("Flagged on VirusTotal", f"{vt['malicious']}/{vt['engines']} engines{label}",
                                    score, "intel", "virustotal"))
