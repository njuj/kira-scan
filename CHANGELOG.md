# Changelog

## Unreleased

### Changed
- **Breaking for scripts that read the exit code:** a command-line usage error (an unknown flag, `--max-size 0`)
  exits `3`, the error code, instead of argparse's `2`, which reads as malicious. The message is argparse's, as before.
- **Breaking for scripts that read the exit code:** an unexpected error ended with Python's exit code 1, which reads
  as suspicious. It now exits `3`, the error code, with the traceback (escaped) on stderr.

### Security
- Text from a sample, a file name or a rule (paths, section names, rule descriptions, IOCs, limits) is escaped for
  the terminal by Unicode category, not by a list of ranges: every control (Cc), format (Cf: bidi marks, zero-width
  and tag characters, U+00AD, U+061C), line or paragraph separator (Zl, Zp), lone surrogate (Cs) and code point
  unassigned in the running Python's Unicode (Cn) is shown as `\xNN`, `\uNNNN` or `\UNNNNNNNN`. Before, among
  others, tag characters, U+00AD, U+061C, lone surrogates and unassigned code points reached the terminal raw.
  Private-use characters stay as they are; JSON output is unchanged.
- An unexpected error (a bug) printed Python's traceback raw, and a traceback can quote the input. Every line of it
  is now escaped the same way.
- A usage error repeated the offending argument raw (`unrecognized arguments: ...`), and a file name can start with
  `-`. The message is now escaped; argparse's wording and exit code 2 are unchanged.

### Output
- JSON: for a PE whose debug directory has a REPRO entry (a reproducible build), `pe.compiled` is `null`, because
  the PE format makes the timestamp a build hash, not a time. The raw value is in `timestamp`, and `timestamp_kind`
  says that the entry was present and what the format says it means. The entry is part of the file, so a crafted PE
  can add one; the raw value stays. Without a REPRO entry the output is as before.
- JSON: a top-level `skipped` list names every path that was not scanned (missing, not a regular file, could not be
  read), each with a `reason`; it is empty when every file was read. Before, such a path was named on stderr only, so
  the JSON looked complete. Only a key is added: `schema_version` stays 2, and text output, stderr and exit codes
  are unchanged.

### Tests
- `test_dot_star_is_bounded_by_the_scan_limit` (10 s) and `test_several_short_jumps_are_linear` (5 s) measure this
  process's CPU time (`time.process_time`) instead of wall-clock time, with the same limits: on a loaded machine
  they failed although the scan was as fast as ever. The slow code they guard, put back, still fails them.

## 0.3.1

### Output
- Text output: the verdict symbols (check mark, bullet, warning sign, heavy X) are gone; the verdict word carries
  the level. JSON output is unchanged.

## 0.3.0

Hardening release: forged PE headers, hostile YARA rules and crafted inputs can no longer make kira-scan run for
hours, use gigabytes or stop the whole run; whatever a limit cuts is reported. All numbers below were measured on
synthetic inputs with `tracemalloc` and a wall clock (Python 3.12, Windows 11, one desktop machine; times varied by
up to 2x between runs on 0.2.0, so they are rounded); the tests in `tests/test_hardening.py` reproduce each case.

### Security
- **Forged section tables.** Each section's entropy was computed over its own copy of its bytes, so 96 sections all
  claiming the whole file counted it 96 times (a 4 MB file: 36–42 s, growing with the file size). Byte counts are now
  kept once per 64 KB block and shared by the whole-file entropy, every section and the YARA `math` module: the same
  file takes 0.7 s, and `math.entropy(0, filesize)` in a 31-step loop over 8 MB went from 16 s to 0.7 s.
- **Forged import tables.** 512 import descriptors sharing one 4,096-entry thunk array turned a 43 KB file into
  2,097,152 imports: 110 s and 727 MB to parse, 121 s and 1.7 GB for the scan, 173 s and 2.4 GB for YARA's
  `pe.imphash()` (after: 0.3 s and 1 MB, 0.5 s and 32 MB, 0.5 s and 3 MB). Each thunk entry is now read once, names
  pointing at the same bytes share one string, and an import
  table stops at 32,768 entries (the largest table among 920 System32 binaries has 1,276). A cut or shared table is
  reported as a limit; a descriptor that repeats entries is skipped, not the ones after it.
- **YARA index memory.** The 4-byte index held every distinct 4-byte window of the file in a set: 570 MB and 31–84 s
  for an 8 MB random (packed-looking) file, growing with the file up to the 32 MB default. It is now built for files
  up to 4 MB (at most ~290 MB); bigger files are searched directly (the same file: 8 MB, 0.01 s).
- **YARA rules that hang.** Each of these ran without end or for minutes, and now finishes or is refused with a
  reason:
  - unbounded hex jumps (`{ 4D [-] 5A [-] 50 }`) were one lazy regex that rescanned the file from every start
    (64 KB: 21–54 s, four times longer for every doubling); hex strings are now split at jumps longer than 200 bytes
    and the pieces chained by distance, as YARA does (64 KB: 0.06 s);
  - several variable jumps in one hex string (`{ 4D [0-200] 4D [0-200] 4D 5A }`) backtracked over every length of
    every jump: two jumps over 4 KB of `M` took 2 s, three did not finish in 100 s, and one regex search cannot be
    interrupted by the time limit. Such strings are now split at each variable jump too (three jumps over 64 KB:
    0.2 s); the pieces are found at every start, overlapping, as YARA reports them. A jump over 200 bytes inside
    alternatives (25 s over 64 KB) is refused, as YARA refuses it, and so are variable jumps inside alternatives
    whose lengths combine to more than 201 tries per start;
  - repeated alternatives that can match the same text (`(a|aa)+b`: 26 characters 0.1 s, 32 characters 1.2–3.3 s,
    about 1.7 times longer per character) are refused like nested repeats;
  - a regex in a `matches /…/` condition was not checked at all, and its subject is a file or section name from the
    sample: `filename matches /(a+)+b/` on a 30-character name took 100 s. Conditions now refuse unbounded repeats
    inside repeats and overlapping repeated alternatives (fixed counts such as `([0-9A-F]{4}-){3}`, used by
    signature-base, still load);
  - `for any i in (0..50000000)` built a list of 50 million numbers first and did not finish in 130 s; ranges stay
    lazy and a per-file `--timeout` (default 300 s) is checked before every string search and loop step;
  - regex matches are bounded at 4,096 bytes, YARA's own scan limit (`YR_RE_SCAN_LIMIT`), so `*`, `+` and `{n,}`
    cannot run past it from a start. This aligns the semantics with YARA; Python's engine already handled the simple
    `.*` probe (`/abc.*xyz/s` over 1 MB: 0.1 s before, 0.04 s after).
- **YARA rules that crashed the run.** A condition that raised in the evaluator (`math.abs("x")`) ended the whole
  kira-scan run with a traceback; a malformed rule (`{ 4D [5-2] 5A }`, a repeat count too large for Python) stopped
  the whole rule file from loading. Such a rule is now skipped or counted as not matching, with the reason in the
  limits, and the others still run. A 1,500-term `or` chain was silently evaluated as false (see Detection).
- **IOC extraction.** The e-mail pattern rescanned a long run like `a.a.a.` from every word boundary (16 KB: 3 s,
  64 KB: 21–50 s); the local part is now bounded at 64 characters, as RFC 5321 bounds it (64 KB: 0.1 s, 1 MB: 2 s).
  String extraction collected every string before keeping the first 100,000 (32 MB of short strings: 293 MB and
  16–33 s); it now stops at the limit (5 MB, 0.5 s).
- **Terminal injection.** File names, PE section names, rule descriptions and every other text from a sample or a
  rule were printed raw: a name could retitle the terminal (`ESC]0;`), hide text (`ESC[8m`), add a line or reverse
  itself with U+202E. They are now printed with control, bidi and zero-width characters escaped; JSON output was and
  is escaped by `json`.
- **Folders.** Links inside a scanned folder were followed, so a tree could make kira-scan read and report on files
  outside it; they are skipped. A device, FIFO or socket named on the command line is reported, not read.
- **VirusTotal answers** are read up to 4 MB; a malformed answer (wrong types, not JSON) is an error or no data,
  never a crash.
- `--max-size` must be greater than 0 (a negative value used to read the whole file) and `--timeout` at least 0.
- The right-to-left override check in `scanner.py` held a literal U+202E character; it is written as an escape, and
  a test keeps bidi and invisible characters out of the source.

### Detection
- **Regex pre-check false negatives.** The literal that every match of a regex must contain was computed wrongly
  when a character was optional or repeated: `/ab+cde/` required `abcde`, `/Zq*END/` required `ZEND`, so such a rule
  never matched. It now keeps only characters that every match holds (`cde`, `END`).
- **Embedded executable** needs a DOS stub as a linker writes it: an `MZ` header pointing at a `PE` signature, or the
  stub's own `.\r\r\n$` ending (what is left when a dropper wipes the header). The sentence quoted in a text file no
  longer counts. The detail now lists the offsets of the embedded stubs.
- **Executable disguised by extension** needs a real PE header, not a file that starts with the letters `MZ`.
- E-mail addresses with a local part longer than 64 characters are no longer reported (they are not addresses).
- YARA: a 1,500-term `or` chain was evaluated as nested calls and silently came out false past Python's recursion
  limit; `and`/`or` chains are now flat. `math.count` with a negative offset or a byte outside 0–255 is undefined,
  as in YARA, instead of counting from the end of the file or masking the byte.
- Regression check: 920 Windows 11 System32 binaries give the same verdicts, scores, entropies and PE tables as
  0.2.0; the only change is the added offsets in 4 "Embedded executable" details. signature-base (5,884 rules load,
  31 skipped, as in 0.2.0) over 237 files (80 of those binaries, 150 rule files, IOC lists and docs) gives the same
  173 YARA matches in the same 70 files.

### Known limitations
- One regex search is not interrupted: `--timeout` is checked between searches and loop steps, so a run ends after
  the search in progress. Python's `re` has no time limit of its own.
- The regex guard refuses the shapes known to be exponential; a polynomial pattern still costs up to 4,096 steps
  per start.
- Chained hex strings report one match per start of their first piece (the shortest continuation); YARA can report
  more overlapping matches in contrived cases, so `#a` can differ there.
- Files bigger than 4 MB have no YARA index: each string costs one direct search. All of signature-base over the
  first 32 MB of a real 230 MB Windows binary took 130 s and 2,397 MB (process peak) in 0.2.0, and takes 155 s and
  169 MB now, with the same result: large rule sets over large files are somewhat slower and use far less memory.
- The forged PE and import tables in the tests are hand-built headers, not real malware.

### Output
- JSON gains `schema_version: 2` and a per-result `limits` list (empty when the analysis is complete); every 0.2.0
  field is unchanged.
- The text report prints a `limit` line under a file whose analysis was cut short.
- New flag `--timeout SECONDS` (YARA time per file, default 300, 0 = no limit).
