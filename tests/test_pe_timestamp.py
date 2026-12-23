"""The COFF TimeDateStamp of a reproducible build is a hash, not a compile date.

Synthetic PEs only, built in memory by helpers.make_pe: a PE32+ whose debug directory (data directory 6) lists a
CodeView entry and a REPRO entry (IMAGE_DEBUG_TYPE_REPRO, 16), the same PE with only the CodeView entry, and
broken debug directories. Before this change every PE got a UTC "compiled" date, the hash of a reproducible
build included (95% of System32 here: research-eng docs/07-timeline-reliability.md)."""

import json
import struct
import tempfile
import unittest
from pathlib import Path

from helpers import RX, make_pe

from kirascan.pe import parse_pe
from kirascan.rules import load_builtin
from kirascan.scanner import scan_file

STAMP = 0x76338637          # a REPRO hash from that study; read as time_t it is a date in 2032
DEBUG_DIR = 0x58 + 112 + 6 * 8          # e_lfanew 0x40 + PE signature + COFF header, then data directory 6


def debug_entry(kind):
    return struct.pack("<IIHHIIII", 0, STAMP, 0, 0, kind, 0, 0, 0)       # IMAGE_DEBUG_DIRECTORY, 28 bytes


def pe_with_debug(entries, count=None, rva=0x2000):
    """Section 1 (.text) at 0x1000, section 2 (.rdata, the debug directory) at 0x2000."""
    blob = b"".join(debug_entry(k) for k in entries)
    data = bytearray(make_pe([(".text", RX, b"\xc3" * 32), (".rdata", 0x40000040, blob)], timestamp=STAMP))
    struct.pack_into("<II", data, DEBUG_DIR, rva, 28 * (len(entries) if count is None else count))
    return bytes(data)


class ReproTimestamp(unittest.TestCase):
    def test_a_repro_entry_means_no_compile_date(self):
        pe = parse_pe(pe_with_debug([2, 16]))
        self.assertTrue(pe.repro)
        self.assertIsNone(pe.compiled)
        d = pe.to_dict()
        self.assertIsNone(d["compiled"])
        self.assertEqual(d["timestamp"], STAMP)                       # the raw value stays available
        # observed (the entry) and inferred (what the format says it means) kept apart: the file controls the entry
        self.assertEqual(d["timestamp_kind"], "REPRO debug entry present: per the PE format a build hash, not a time")

    def test_without_a_repro_entry_the_output_is_unchanged(self):
        for data in (pe_with_debug([2]), make_pe([(".text", RX, b"\xc3" * 32)], timestamp=STAMP)):
            pe = parse_pe(data)
            self.assertEqual(pe.compiled, "2032-11-03 09:49:43 UTC")
            self.assertEqual(list(pe.to_dict()), ["machine", "compiled", "is_dll", "sections", "imported_dlls",
                                                  "import_count", "export_count"])

    def test_a_broken_debug_directory_is_read_within_bounds(self):
        cases = {"outside every section": pe_with_debug([16], rva=0x9000),
                 "size past the end of the file": pe_with_debug([2], count=0x7FFFFFF),
                 "too many entries, REPRO after the bound": pe_with_debug([2] * 64 + [16])}
        for name, data in cases.items():
            with self.subTest(name):
                pe = parse_pe(data)
                self.assertIsNotNone(pe)
                self.assertEqual(pe.compiled, "2032-11-03 09:49:43 UTC")
        self.assertIn("debug directory: 65 entries declared, the first 64 read",
                      parse_pe(cases["too many entries, REPRO after the bound"]).limits)

    def test_the_json_report_carries_it(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "repro.exe"
            p.write_bytes(pe_with_debug([2, 16]))
            res = scan_file(p, load_builtin())
        d = json.loads(json.dumps(res.to_dict()))["pe"]
        self.assertEqual((d["compiled"], d["timestamp"]), (None, STAMP))
        self.assertEqual(res.verdict, "clean")                        # no detection depends on it


if __name__ == "__main__":
    unittest.main()
