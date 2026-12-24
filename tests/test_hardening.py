"""Hostile input, resource limits, false positives, evidence and output safety added in 0.3.0.

Every fixture is synthetic and built in memory: forged PE headers, runs of one letter, random bytes. Nothing runs a
sample and nothing touches the network (VirusTotal answers are fed as bytes and dictionaries)."""

import io
import json
import os
import random
import struct
import sys
import tempfile
import time
import tracemalloc
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from helpers import OPT_SIZE, RWX, RX, make_pe, random_bytes

from kirascan import cli, iocs, pe, report, virustotal, yara
from kirascan.entropy import ByteCounts, shannon
from kirascan.rules import RuleError, load_builtin, parse_rules
from kirascan.scanner import Finding, ScanResult, scan_file

ROOT = Path(__file__).resolve().parents[1]
RULES = load_builtin()


def header(nsections: int) -> bytearray:
    """DOS + PE + PE32+ optional header with 16 data directories, no section table yet."""
    optional = bytearray(OPT_SIZE)
    struct.pack_into("<H", optional, 0, 0x20B)
    struct.pack_into("<I", optional, 108, 16)
    h = bytearray(b"MZ" + b"\0" * 0x3A + struct.pack("<I", 0x40))
    return h + b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, nsections, 0, 0, 0, OPT_SIZE, 2) + optional


def forged_imports(descriptors: int, thunks: int, shared: bool) -> bytes:
    """An import table whose entries all name one 250-character function.

    shared: every descriptor points at the same thunk array (the same bytes read again and again);
    otherwise each descriptor has its own array, so the file really holds descriptors * thunks entries."""
    h = header(1)
    va, table = 0x1000, (descriptors + 1) * 20
    arrays = 1 if shared else descriptors
    name_off = table + arrays * (thunks + 1) * 8
    dll_off = name_off + 260
    raw = bytearray(dll_off + 16)
    for i in range(descriptors):
        array = table + (0 if shared else i * (thunks + 1) * 8)
        struct.pack_into("<IIIII", raw, i * 20, va + array, 0, 0, va + dll_off, va + array)
    for a in range(arrays):
        for j in range(thunks):
            struct.pack_into("<Q", raw, table + a * (thunks + 1) * 8 + j * 8, va + name_off)
    raw[name_off + 2:name_off + 252] = b"A" * 250
    raw[dll_off:dll_off + 8] = b"evil.dll"
    struct.pack_into("<II", h, 0x40 + 24 + 112 + 8, va, table)
    h += struct.pack("<8sIIIIIIHHI", b".idata", len(raw), va, len(raw), len(h) + 40, 0, 0, 0, 0, 0xC0000040)
    return bytes(h) + bytes(raw)


def overlapping_sections(size: int, n: int = 96) -> bytes:
    """n executable sections that all claim (nearly) the whole file."""
    h = header(n)
    for i in range(n):
        h += struct.pack("<8sIIIIIIHHI", b".x%d" % i, size, 0x1000 * (i + 1), size - i, i, 0, 0, 0, 0, 0x60000020)
    return bytes(h) + random_bytes(size - len(h))


def peak_mb(fn):
    tracemalloc.start()
    try:
        result = fn()
        return result, tracemalloc.get_traced_memory()[1] / 2**20
    finally:
        tracemalloc.stop()


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main([str(a) for a in args])
    return code, out.getvalue(), err.getvalue()


class TempDir:
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, name, data):
        p = self.dir / name
        p.write_bytes(data if isinstance(data, bytes) else data.encode())
        return p


class ForgedPE(unittest.TestCase):
    def test_overlapping_sections_do_not_recount_the_file(self):
        data = overlapping_sections(4 << 20)
        started = time.perf_counter()
        info = pe.parse_pe(data)
        self.assertLess(time.perf_counter() - started, 15)     # 96 recounts of 4 MB took ~42 s
        self.assertEqual(len(info.sections), 96)
        self.assertAlmostEqual(info.sections[5].entropy, shannon(data[5:5 + (4 << 20) - 5]), places=9)

    def test_byte_counts_match_a_direct_count(self):
        data = random_bytes(300_000, seed=3)[:250_000] + bytes(50_000)
        counts, rng = ByteCounts(data), random.Random(5)
        for _ in range(40):
            a, b = sorted(rng.randrange(-10, len(data) + 10) for _ in range(2))
            self.assertAlmostEqual(counts.entropy(a, b), shannon(data[max(a, 0):max(b, 0)]), places=9)
        self.assertEqual(counts.entropy(10, 5), 0.0)

    def test_descriptors_sharing_one_thunk_array_are_read_once(self):
        data = forged_imports(64, 4096, shared=True)               # 64 x 4096 entries from a 40 KB file
        (info, mb) = peak_mb(lambda: pe.parse_pe(data))
        self.assertEqual(len(info.imports), 4096)
        self.assertLess(mb, 20)
        self.assertIn("import table: descriptors share thunk entries (read once)", info.limits)

    def test_import_entries_have_a_budget(self):
        data = forged_imports(9, 4000, shared=False)              # 36,000 real entries
        info = pe.parse_pe(data)
        self.assertEqual(len(info.imports), pe.MAX_IMPORTS)
        self.assertTrue(any("more than 32768 entries" in x for x in info.limits))

    def test_forged_imports_are_reported_as_a_limit(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "imp.exe"
            p.write_bytes(forged_imports(64, 4096, shared=True))
            res = scan_file(p, RULES)
        self.assertIn("import table: descriptors share thunk entries (read once)", res.limits)
        self.assertIn("limit", report.render_text([res], 0, report.Style(False)))

    def test_more_sections_than_read_is_noted(self):
        data = bytearray(make_pe([(".text", RX, b"\x90" * 64)]))
        struct.pack_into("<H", data, 0x46, 200)
        self.assertIn("section table: 200 sections declared, the first 96 read", pe.parse_pe(bytes(data)).limits)

    def test_mutated_headers_never_crash(self):
        base = make_pe([(".text", RX, b"\x90" * 300), ("UPX1", RWX, random_bytes(2048))],
                       imports={"KERNEL32.dll": ["VirtualAlloc", "GetProcAddress"], "ws2_32.dll": ["connect"]})
        rs = yara.compile_text('import "pe"\nrule r { condition: pe.imphash() != "" and pe.number_of_sections > 0 and '
                               'for any s in pe.sections : (s.raw_data_size > 0) and pe.exports("x") == false }')
        rng = random.Random(2026)
        for _ in range(300):
            data = bytearray(base)
            for _ in range(rng.randrange(1, 12)):
                data[rng.randrange(0, 0x400)] = rng.randrange(256)
            data = bytes(data[:rng.randrange(0x40, len(data) + 1)])
            pe.parse_pe(data)
            yara.scan(rs, data)


class YaraHostileRules(unittest.TestCase):
    def scan(self, rules, data, **kw):
        return [m.rule for m in yara.scan(yara.compile_text(rules), data, **kw)]

    def test_a_rule_that_fails_does_not_end_the_scan(self):
        rules = 'import "math"\nrule bad { condition: math.abs("x") == 1 }\nrule good { condition: true }'
        self.assertEqual(self.scan(rules, b"abc"), ["good"])           # was: TypeError out of scan(), ending the run
        limits = []
        self.scan(rules, b"abc", limits=limits)
        self.assertTrue(any(x.startswith("YARA rule bad: not evaluated (TypeError") for x in limits))

    def test_a_huge_loop_stops_at_the_time_limit(self):
        started, limits = time.monotonic(), []
        found = self.scan("rule loop { condition: for any i in (0..100000000) : (i == -1) }\n"
                          "rule after { condition: true }", b"x", timeout=1, limits=limits)
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(found, [])
        self.assertEqual(limits, ["YARA: time limit of 1 s reached, 2 of 2 rule(s) not evaluated"])

    def test_unbounded_hex_jumps_are_linear(self):
        started = time.perf_counter()
        found = self.scan("rule j { strings: $a = { 4D [-] 5A [-] 50 } condition: $a }", b"M" * (256 << 10))
        self.assertLess(time.perf_counter() - started, 5)             # 64 KB took 54 s as one lazy regex
        self.assertEqual(found, [])

    def test_several_short_jumps_are_linear(self):
        started = time.process_time()      # this process's CPU time: a loaded machine does not count against it
        found = self.scan("rule j { strings: $a = { 4D [0-200] 4D [0-200] 4D [0-200] 4D 5A } condition: $a }", b"M" * (64 << 10))
        # many short windows for the next piece, which never comes: each must not be searched to the end of the file
        found += self.scan("rule w { strings: $a = { 4D [0-1] 2E [0-1] 5A } condition: $a }", b"M........." * 50_000)
        self.assertLess(time.process_time() - started, 5)             # 2 such jumps over 4 KB took 2 s, 3 over 100 s
        self.assertEqual(found, [])

    def test_common_bytes_are_only_searched_where_the_chain_allows(self):
        data = b"\x48" * 300_000 + b"\x83\x01\x06" + b"x" * 5 + b"\x45\0\0\x48"
        limits = []
        found = self.scan("rule c { strings: $a = { 83 ?? 06 [0-10] 45 [2-4] 48 } condition: $a }", data, limits=limits)
        self.assertEqual((found, limits), (["c"], []))

    def test_chained_hex_string_finds_the_earliest_continuation(self):
        data = b"..MZ" + b"-" * 500 + b"PE" + b"-" * 300 + b"PE" + b"!"
        rs = yara.compile_text("rule j { strings: $a = { 4D 5A [-] 50 45 } condition: #a == 1 and @a[1] == 2 and !a[1] == 504 }")
        self.assertEqual([m.rule for m in yara.scan(rs, data)], ["j"])

    def test_dot_star_is_bounded_by_the_scan_limit(self):
        started = time.process_time()      # this process's CPU time: a loaded machine does not count against it
        found = self.scan(r"rule d { strings: $a = /abc.*xyz/s condition: $a }", b"xyz" + b"abc" * (400 << 10))
        self.assertLess(time.process_time() - started, 10)
        self.assertEqual(found, [])

    def test_big_files_skip_the_gram_index(self):
        data = random_bytes(5 << 20, seed=9) + b"NeedleHere"
        (found, mb) = peak_mb(lambda: self.scan('rule n { strings: $a = "NeedleHere" $b = "NotThere" condition: $a and not $b }', data))
        self.assertEqual(found, ["n"])
        self.assertLess(mb, 64)                                     # the 4-gram set takes ~70 bytes per byte here

    def test_entropy_in_a_loop_reuses_the_counts(self):
        started = time.perf_counter()
        found = self.scan('import "math"\nrule e { condition: for all i in (0..30) : (math.entropy(0, filesize) > 7.9) }',
                             random_bytes(4 << 20, seed=4))
        self.assertLess(time.perf_counter() - started, 10)
        self.assertEqual(found, ["e"])

    def test_one_unreadable_rule_never_stops_the_file_loading(self):
        rs = yara.compile_text("rule a { strings: $a = { 4D [5-2] 5A } condition: $a }\n"
                               'rule b { condition: "x" matches /a{99999999999}/ }\n'
                               "rule c { condition: true }")
        self.assertEqual([r.name for r in rs.rules], ["c"])
        self.assertEqual([s[1] for s in rs.skipped], ["a", "b"])


class JsonRules(unittest.TestCase):
    def test_nested_unbounded_regex_fails_fast(self):
        with self.assertRaisesRegex(RuleError, "repeat inside a repeat"):
            parse_rules([{"id": "x", "regex": ["(a+)+b"]}], "t")
        with self.assertRaisesRegex(RuleError, "alternatives"):
            parse_rules([{"id": "x", "regex": ["(a|aa)+b"]}], "t")

    def test_bounded_repeats_still_load(self):
        self.assertEqual(len(parse_rules([{"id": "x", "regex": [r"(?:\d{1,3}\.){3}\d{1,3}", r"(\x00|\x01)+"]}], "t")), 1)


class IOCs(unittest.TestCase):
    def test_email_pattern_is_linear(self):
        started = time.perf_counter()
        self.assertEqual(iocs.find_iocs(iocs.extract_strings(b"a." * (256 << 10))), {})
        self.assertLess(time.perf_counter() - started, 10)          # 64 KB took ~50 s

    def test_emails_still_found(self):
        found = iocs.find_iocs(["mail ops.team+x@mail.example.org now", "b" * 64 + "@example.org",
                                "c" * 65 + "@example.org"])     # longer than RFC 5321 allows: not an address
        self.assertEqual(found["emails"], ["b" * 64 + "@example.org", "ops.team+x@mail.example.org"])

    def test_string_extraction_stops_at_its_limit(self):
        data = b"abcde\0" * (4 << 20)
        (strings, mb) = peak_mb(lambda: iocs.extract_strings(data))
        self.assertEqual(len(strings), 100_000)
        self.assertLess(mb, 40)


class OutputSafety(unittest.TestCase):
    def hostile_result(self):
        res = ScanResult("dir/a\x1b]0;pwned\x07\nfake\u202etxt.exe", 10, "PE executable", {"sha256": "0" * 64}, 1.0)
        res.findings.append(Finding("Packer section names", "UPX0, \x1b[8mhidden", 20))
        res.pe = {"machine": "x64", "import_count": 0, "sections": [{"name": "\x1b[2J", "flags": "RWX"}]}
        res.iocs = {"urls": ["http://example.com/\u200bx"]}
        res.limits = ["import table: \x1b[31mred"]
        return res

    def test_terminal_escapes_from_the_sample_are_shown_escaped(self):
        out = report.render_text([self.hostile_result()], 0, report.Style(True), report.UNICODE, verbose=True)
        for bad in ("\x1b]0;", "\x07", "\x1b[8m", "\x1b[2J", "\x1b[31m", "\u202e", "\u200b", "\nfake"):
            self.assertNotIn(bad, out)
        self.assertIn("a\\x1b]0;pwned\\x07\\x0afake\\u202etxt.exe", out)
        self.assertIn("\x1b[1;31m", out)                            # kira-scan's own colours still pass

    def test_json_keeps_schema_1_fields_and_escapes(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "a.exe"
            p.write_bytes(make_pe([("\x1b[8m", RWX, b"\x90" * 64)]))
            code, out, _ = run_cli(p, "--json")
        doc = json.loads(out)
        self.assertEqual((doc["schema_version"], code), (2, 0))
        r = doc["results"][0]
        for key in ("path", "size", "filetype", "hashes", "entropy", "findings", "iocs", "pe", "virustotal",
                    "elapsed_ms", "score", "verdict"):
            self.assertIn(key, r)
        self.assertEqual(r["limits"], [])
        self.assertNotIn("\x1b", out)


class VirusTotalAnswers(unittest.TestCase):
    def test_hostile_answers_summarize_without_crashing(self):
        for doc in ([], {"data": []}, {"data": {"attributes": {"last_analysis_stats": {"malicious": "9", "x": None}}}},
                    {"data": {"attributes": {"popular_threat_classification": {"suggested_threat_label": ["x"]}}}}):
            self.assertEqual(virustotal.summarize(doc), {"malicious": 0, "suspicious": 0, "engines": 0, "label": None})

    def test_oversized_or_broken_answer_is_an_error(self):
        for body in (b" " * (virustotal.MAX_ANSWER + 1), b"{not json"):
            resp = mock.MagicMock()
            resp.__enter__.return_value.read.side_effect = lambda n, b=body: b[:n]
            with mock.patch("urllib.request.urlopen", return_value=resp), self.assertRaises(virustotal.VTError):
                virustotal.lookup("0" * 64, "k")


class FalsePositives(TempDir, unittest.TestCase):
    STUB = b"This program cannot be run in DOS mode"

    def titles(self, name, data):
        return {f.title for f in scan_file(self.write(name, data), RULES).findings}

    def test_quoted_stub_sentence_is_not_an_executable(self):
        doc = b"PE files start with a DOS stub that prints '" + self.STUB + b".' and exits.\n" * 3
        self.assertNotIn("Embedded executable", self.titles("notes.txt", doc))

    def test_mz_text_is_not_a_disguised_executable(self):
        self.assertEqual(self.titles("readme.txt", b"MZ-80 owners club: meeting notes\n" * 20), set())

    def test_real_embedded_pe_reports_where_it_is(self):
        inner = make_pe([(".text", RX, b"\x90" * 64)])
        inner = inner[:0x40] + self.STUB + b".\r\r\n$" + inner[0x40 + len(self.STUB) + 5:]
        res = scan_file(self.write("carrier.dat", b"\0" * 0x300 + inner), RULES)
        found = [f for f in res.findings if f.title == "Embedded executable"]
        self.assertEqual(found[0].detail, "1 DOS stub(s) inside the file, the embedded one(s) at 0x340")

    def test_renamed_real_pe_is_still_disguised(self):
        self.assertIn("Executable disguised by extension", self.titles("photo.jpg", make_pe([(".text", RX, b"\x90" * 64)])))


class CommandLine(TempDir, unittest.TestCase):
    def test_links_inside_a_folder_are_skipped(self):
        outside = self.write("outside.txt", "secret 8.8.8.8")
        tree = self.dir / "tree"
        tree.mkdir()
        (tree / "a.txt").write_text("hello")
        try:
            (tree / "link.txt").symlink_to(outside)
        except (OSError, NotImplementedError):
            self.skipTest("this account cannot create symbolic links")
        code, out, _ = run_cli(tree, "-r", "--json")
        self.assertEqual([Path(r["path"]).name for r in json.loads(out)["results"]], ["a.txt"])

    def test_max_size_must_be_positive(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            cli.main([str(self.write("a.txt", "x")), "--max-size", "-1"])

    def test_a_usage_error_exits_with_the_error_code(self):
        # before: argparse's 2, which is kira-scan's "malicious"
        a = str(self.write("a.txt", "x"))
        for args in ([a, "--bogus"], [a, "--max-size", "0"], []):
            err = io.StringIO()
            with self.subTest(args=args), redirect_stderr(err), self.assertRaises(SystemExit) as e:
                cli.main(args)
            self.assertEqual(e.exception.code, cli.EXIT_ERROR)
            self.assertIn("usage:", err.getvalue())
        with redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as e:
            cli.main(["--version"])
        self.assertEqual(e.exception.code, 0)

    def test_yara_timeout_flag_reaches_the_scan(self):
        rules = self.write("loop.yar", "rule loop { condition: for any i in (0..100000000) : (i == -1) }")
        started = time.monotonic()
        code, out, _ = run_cli(self.write("x.bin", b"x"), "--yara", rules, "--timeout", "1", "--json")
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(json.loads(out)["results"][0]["limits"],
                         ["YARA: time limit of 1 s reached, 1 of 1 rule(s) not evaluated"])

    def test_a_path_that_was_not_scanned_is_named_in_the_json(self):
        # before: only a stderr line, so a pipeline reading the JSON saw the other files and nothing missing
        good = self.write("a.txt", "hello")
        locked = self.write("b.txt", "hello")
        real = cli.scan_file
        def refuse(path, *a, **k):
            if path == locked:
                raise PermissionError(13, "Permission denied", str(path))
            return real(path, *a, **k)
        with mock.patch.object(cli, "scan_file", side_effect=refuse):
            code, out, err = run_cli(good, locked, self.dir / "nope.txt", "--json")
        doc = json.loads(out)
        self.assertEqual(code, 0)                                   # the file that was read decides, as before
        self.assertEqual([Path(r["path"]).name for r in doc["results"]], ["a.txt"])
        self.assertEqual([(Path(s["path"]).name, s["reason"]) for s in doc["skipped"]],
                         [("b.txt", "Permission denied"), ("nope.txt", "no such file or directory")])
        self.assertIn("b.txt: Permission denied", err)
        self.assertIn("no such file or directory", err)
        code, out, _ = run_cli(good, "--json")
        self.assertEqual(json.loads(out)["skipped"], [])


class SourceHygiene(unittest.TestCase):
    def test_no_invisible_or_bidi_characters_in_the_source(self):
        """Such characters are written as escapes: a literal U+202E in a security tool's source is the 'Trojan Source'
        trick, and GitHub flags the file."""
        bad = set(range(0x200B, 0x2010)) | {0x2028, 0x2029, 0xFEFF} | set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
        for path in list((ROOT / "kirascan").rglob("*.py")) + list((ROOT / "tests").rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            self.assertFalse([hex(ord(c)) for c in text if ord(c) in bad], path)


if __name__ == "__main__":
    unittest.main()
