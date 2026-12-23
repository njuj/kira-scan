"""Terminal output escapes by Unicode category, not by a list (TT-3).

Synthetic inputs only: strings built in memory and small plain-text temporary files with hostile names. Nothing
is run or fetched. Each test fails before this change, which escaped a fixed list of ranges: tag characters (U+E0000-E007F), U+00AD and other format characters reached the terminal raw."""

import io
import json
import os
import sys
import tempfile
import unicodedata
import unittest
from unittest import mock
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from kirascan import cli, report
from kirascan.report import clean
from kirascan.scanner import Finding, ScanResult

UNSAFE = {"Cc", "Cf", "Zl", "Zp", "Cs", "Cn"}
LONE = b"\xff".decode("utf-8", "surrogateescape")        # what a non-UTF-8 byte becomes under surrogateescape
# (raw, as printed)
HOSTILE = [
    ("\x1b[31mred", r"\x1b[31mred"),                     # CSI colour
    ("\x1b[10;5Hmoved", r"\x1b[10;5Hmoved"),             # CSI cursor move
    ("\x1b[2J\x1b[H", r"\x1b[2J\x1b[H"),                 # clear screen, cursor home
    ("\x1b]0;owned\x07", r"\x1b]0;owned\x07"),           # OSC 0 title, BEL terminator
    ("\x1b]52;c;ZXZpbA==\x1b\\", r"\x1b]52;c;ZXZpbA==\x1b" "\\"),   # OSC 52 clipboard, ST terminator
    ("\x9b2J", r"\x9b2J"),                               # C1 CSI
    ("ok\rFAKE", r"ok\x0dFAKE"),                         # carriage return overwrites the line
    ("abc\x08\x08\x08xyz", r"abc\x08\x08\x08xyz"),       # backspace
    ("\u202etxt.exe", r"\u202etxt.exe"),                 # right-to-left override
    ("\u2066\u2067\u2068\u2069", r"\u2066\u2067\u2068\u2069"),   # bidi isolates
    ("a\u2028b\u2029c", r"a\u2028b\u2029c"),             # line and paragraph separators
    ("a\u200bb\ufeffc", r"a\u200bb\ufeffc"),             # zero-width space, BOM
    ("x\U000e0041\U000e007f", r"x\U000e0041\U000e007f"),  # tag characters: invisible text
    ("a\U0001d173b", r"a\U0001d173b"),                   # musical format character
    ("lone" + LONE, r"lone\udcff"),                      # lone surrogate
    ("a\u2065b", r"a\u2065b"),                           # unassigned, inside the bidi block
    ("a\u0378\U00050000b", r"a\u0378\U00050000b"),        # unassigned in Unicode 15.0, 16.0 and 17.0
]
ORDINARY = ["plain ascii ~!@#$%^&*()", "\u0645\u0642\u0647\u0649 \u4e2d\u6587 caf\u00e9 e\u0301", "tab\tshown",  # tab: \x09 here,
            "\U0001f600 emoji", "\u00a0nbsp and \u3000ideographic space"]


def raw_unsafe(text: str, allowed: str = "\n") -> list[str]:
    return sorted({f"U+{ord(c):04X}" for c in text if unicodedata.category(c) in UNSAFE and c not in allowed})




class Escaper(unittest.TestCase):
    def test_every_control_format_and_separator_character_is_escaped(self):
        bad = [f"U+{n:04X}" for n in range(0x110000)
               if unicodedata.category(chr(n)) in UNSAFE and raw_unsafe(clean(chr(n)), "")]
        self.assertEqual(bad, [])

    def test_hostile_sequences_print_as_escapes_and_ordinary_text_is_unchanged(self):
        for raw, shown in HOSTILE:
            with self.subTest(shown=shown):
                self.assertEqual(clean(f"<{raw}>"), f"<{shown}>")
        self.assertEqual(clean("a\tb\nc"), r"a\x09b\x0ac")
        for text in ORDINARY[:2] + ORDINARY[3:] + ["private use \ue000\U000f0000"]:
            self.assertEqual(clean(text), text)


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main([str(a) for a in args])
    return code, out.getvalue(), err.getvalue()


class Report(unittest.TestCase):
    def test_every_field_of_the_text_report_is_escaped(self):
        bad = "".join(raw for raw, _ in HOSTILE)
        shown = "".join(s for _, s in HOSTILE)
        res = ScanResult("dir/a" + bad + ".exe", 10, "PE executable", {"sha256": "0" * 64}, 1.0)
        res.findings.append(Finding("title" + bad, "detail" + bad, 20))
        res.pe = {"machine": "x64", "import_count": 0, "sections": [{"name": "s" + bad, "flags": "RWX"}]}
        res.iocs = {"urls": ["http://example.com/" + bad]}
        res.limits = ["limit" + bad]
        out = report.render_text([res], 0, report.Style(False), report.ASCII, verbose=True)
        self.assertEqual(raw_unsafe(out), [])
        for field in ("dir/a", "title", "detail", "s", "http://example.com/", "limit"):
            self.assertIn(field + shown, out)

    def test_rule_text_is_escaped_and_json_keeps_it(self):
        rule = {"rules": [{"id": "r1", "description": "Rule \U000e0041\u202e\u2028" + chr(0xad),
                           "severity": "high", "strings": ["MARKER"], "condition": "any"}]}
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "rules.json").write_text(json.dumps(rule), encoding="utf-8")
            (Path(d) / "s.txt").write_text("x MARKER y", encoding="utf-8")
            code, out, err = run_cli(Path(d) / "s.txt", "--rules", Path(d) / "rules.json", "--no-builtin",
                                     "--no-color")
            self.assertEqual(raw_unsafe(out + err), [], err)
            self.assertIn(r"Rule \U000e0041\u202e\u2028\xad", out)
            code, out, err = run_cli(Path(d) / "s.txt", "--rules", Path(d) / "rules.json", "--no-builtin", "--json")
        titles = [f["title"] for f in json.loads(out)["results"][0]["findings"]]
        self.assertIn(rule["rules"][0]["description"], titles)


NAMES = ["bidi\u202efdp.txt", "tag\U000e0041\U000e0042.txt", "zw\u200b\ufeff.txt", "line\u2028sep.txt",
         "isolate\u2066x\u2069.txt", "c1\x9b2J.txt", "nel\x85.txt", "lone\udc80.txt", "soft\xadhyphen.txt",
         "esc\x1b[2J.txt", "cr\rx.txt"]


class HostileFileNames(unittest.TestCase):
    """Files whose names this OS accepts (Windows: bidi, tag, zero-width, U+2028, C1, U+00AD, lone surrogates)."""

    def test_printed_path_is_escaped(self):
        tried = 0
        with tempfile.TemporaryDirectory() as d:
            for name in NAMES:
                try:
                    Path(d, name).write_text("hello, plain text", encoding="utf-8")
                except (OSError, UnicodeError):
                    continue                     # this file system does not accept the name
                tried += 1
            code, out, err = run_cli(d, "--no-color")
            self.assertEqual(raw_unsafe(out + err), [], err)
            for name in os.listdir(d):
                self.assertIn(clean(name), out)
        self.assertGreaterEqual(tried, 6)


class UnexpectedError(unittest.TestCase):
    def test_the_traceback_of_an_unexpected_error_is_escaped(self):
        bad = "".join(raw for raw, _ in HOSTILE)
        shown = "".join(s for _, s in HOSTILE)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a.txt"
            p.write_text("x", encoding="utf-8")
            err = io.StringIO()
            with mock.patch("kirascan.cli.scan_file", side_effect=RuntimeError("boom " + bad)), redirect_stderr(err):
                code = cli.main([str(p)])
        self.assertEqual(code, 3)                    # the tool's own error code: 1 means suspicious
        self.assertTrue(err.getvalue().startswith("Traceback (most recent call last):"))
        self.assertIn("\nRuntimeError: boom " + shown + "\n", err.getvalue())
        self.assertEqual(raw_unsafe(err.getvalue()), [])


class UsageError(unittest.TestCase):
    def test_the_argument_argparse_quotes_back_is_escaped(self):
        # argparse repeats an unknown option in its error; a file name can start with - (tool * in a folder)
        import contextlib, io
        from kirascan.cli import build_parser
        bad = "--x" + "".join(raw for raw, _ in HOSTILE)
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as e:
            build_parser().parse_args(["x", bad])
        self.assertEqual(e.exception.code, 3)                       # the error code: 2 means malicious
        self.assertIn("unrecognized arguments: ", err.getvalue())
        self.assertIn("--x" + "".join(s for _, s in HOSTILE), err.getvalue())
        self.assertEqual(raw_unsafe(err.getvalue()), [])


if __name__ == "__main__":
    unittest.main()
