"""Static triage of a single file: identify, hash, measure, match, score.

Scoring philosophy
------------------
* **anomalies** — structural red flags (packing, W+X sections, disguised
  extensions, destructive commands). Rarely present in legitimate software.
* **behaviors** — capabilities matched by rules (keyboard hooks, autorun keys,
  injection APIs). Plenty of legitimate software has them, so their combined
  weight is capped: capabilities alone can make a file *suspicious*, never
  *malicious*.
* **signatures** — YARA rules the user brings (``--yara``). A hit is someone's
  deliberate detection, so it counts in full, weighted by the rule's ``score``.
* **intel** — third-party reputation (VirusTotal).
"""

from __future__ import annotations

import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .entropy import ByteCounts
from .hashing import file_hashes
from .iocs import extract_strings, find_iocs
from .pe import PACKER_SECTIONS, parse_pe
from . import yara
from .rules import Rule

HIGH_ENTROPY = 7.2
BEHAVIOR_CAP = 60
DOS_STUB = b"This program cannot be run in DOS mode"
STUB_END = re.compile(rb"\.\r?\r?\n\$")
EXEC_EXTS = {".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".efi", ".drv", ".mui", ".node", ".pyd"}
DOUBLE_EXT = re.compile(
    r"\.(pdf|docx?|xlsx?|pptx?|txt|rtf|jpe?g|png|gif|zip|rar|mp[34])\.(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|ps1|lnk|hta)$",
    re.I)

MAGIC = [
    (b"MZ", "PE executable"),
    (b"\x7fELF", "ELF executable"),
    (b"%PDF", "PDF document"),
    (b"PK\x03\x04", "ZIP / OOXML archive"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE2 (legacy Office)"),
    (b"Rar!", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"\x1f\x8b", "GZIP archive"),
    (b"\x89PNG", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"#!", "script (shebang)"),
]
# Formats that are high-entropy by design; flagging them would be pure noise.
COMPRESSED = {"ZIP / OOXML archive", "RAR archive", "7-Zip archive", "GZIP archive", "PNG image", "JPEG image"}

RLO = "\u202e"       # right-to-left override, written as an escape: never a literal bidi character in source
YARA_SCORE = 70      # a rule without meta.score: a deliberate detection, enough for "malicious" alone
EXTERNALS = ("filename", "filepath", "extension", "filetype", "owner")

VERDICTS = ((70, "malicious"), (40, "suspicious"), (1, "low"), (0, "clean"))


@dataclass
class Finding:
    title: str
    detail: str
    score: int
    kind: str = "anomaly"  # anomaly | behavior | signature | intel
    source: str = "heuristic"


@dataclass
class ScanResult:
    path: str
    size: int
    filetype: str
    hashes: dict
    entropy: float
    findings: list[Finding] = field(default_factory=list)
    iocs: dict = field(default_factory=dict)
    pe: dict | None = None
    virustotal: dict | None = None
    elapsed_ms: float = 0.0
    limits: list[str] = field(default_factory=list)    # parts not analysed in full: the verdict may miss something

    @property
    def score(self) -> int:
        behaviors = sum(f.score for f in self.findings if f.kind == "behavior")
        others = sum(f.score for f in self.findings if f.kind != "behavior")
        return min(100, others + min(behaviors, BEHAVIOR_CAP))

    @property
    def verdict(self) -> str:
        return next(v for threshold, v in VERDICTS if self.score >= threshold)

    def to_dict(self) -> dict:
        return {**asdict(self), "score": self.score, "verdict": self.verdict}


def detect_type(data: bytes) -> str:
    for magic, name in MAGIC:
        if data.startswith(magic):
            return name
    if data and all(32 <= b < 127 or b in (9, 10, 13) for b in data[:512]):
        return "text"
    return "data"


def scan_file(path: Path, rules: list[Rule], max_bytes: int = 32 << 20, iocs: bool = True,
              yara_rules: "yara.RuleSet | None" = None, yara_timeout: float | None = None) -> ScanResult:
    start = time.perf_counter()
    with open(path, "rb") as f:
        data = f.read(max_bytes)

    counts = ByteCounts(data)
    res = ScanResult(str(path), path.stat().st_size, detect_type(data), file_hashes(path), round(counts.entropy(), 3))
    pe = parse_pe(data, counts)
    res.findings += _name_heuristics(path, pe)
    res.findings += _content_heuristics(data, res, pe)
    if pe is not None:
        res.limits += pe.limits

    content = (data, data.lower())
    # For PEs, API rules look at what the binary actually *uses* (imports it doesn't re-export),
    # not every string it contains: kernel32.dll exporting VirtualAllocEx says nothing about intent.
    imports = b"\0" + "\0".join(dict.fromkeys(pe.used_imports)).encode() + b"\0" if pe else None
    import_view = (imports, imports.lower()) if imports else None
    for rule in rules:
        by_imports = rule.scope == "imports" and pe is not None
        target = import_view if by_imports else content
        if target is None:
            continue
        hits = rule.match(*target, name_boundary=by_imports)
        if hits:
            kind = "anomaly" if rule.severity == "critical" else "behavior"
            res.findings.append(Finding(rule.description, ", ".join(hits), rule.score, kind, f"rule:{rule.id}"))

    if yara_rules is not None and yara_rules.rules:
        res.findings += _yara_findings(path, data, pe, yara_rules, yara_timeout, res.limits)

    if iocs:
        res.iocs = find_iocs(extract_strings(data))
    res.elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
    return res


def _yara_findings(path: Path, data: bytes, pe, rs: "yara.RuleSet", timeout: float | None, limits: list) -> list[Finding]:
    # the external variables THOR-style rule sets (signature-base) test, filled in for this file
    ext = {"filename": path.name, "filepath": str(path.parent), "extension": path.suffix.lower(),
           "filetype": ("DLL" if pe.is_dll else "EXE") if pe else "", "owner": ""}
    out = []
    for m in yara.scan(rs, data, ext, timeout=timeout, limits=limits):
        score = m.meta.get("score")
        score = max(0, min(100, score)) if isinstance(score, int) and not isinstance(score, bool) else YARA_SCORE
        where = ", ".join(f"{n} at 0x{off:x}" for n, off, _ in m.strings[:3])
        about = m.meta.get("description") or ""
        detail = "; ".join(x for x in (about, where) if x) or "condition matched"
        out.append(Finding(f"YARA rule {m.rule}", detail, score, "signature", f"yara:{Path(m.namespace).name}:{m.rule}"))
    return out


def _name_heuristics(path: Path, pe) -> list[Finding]:
    out = []
    if RLO in path.name:
        out.append(Finding("Right-to-left override in filename", "classic trick to hide the real extension", 50))
    if DOUBLE_EXT.search(path.name):
        out.append(Finding("Deceptive double extension", path.name, 40))
    if pe is not None and path.suffix.lower() not in EXEC_EXTS:      # a real PE header, not just "MZ" text
        out.append(Finding("Executable disguised by extension",
                           f"PE header inside a '{path.suffix or '(no extension)'}' file", 35))
    return out


def _compiled_stubs(data: bytes) -> list[int]:
    """Offsets of DOS stubs as a linker writes them: an MZ header in front that points at a PE signature, or the
    stub's own `.\\r\\r\\n$` ending (a header wiped by a dropper leaves that). The sentence quoted in a text is neither."""
    out, p = [], data.find(DOS_STUB)
    while p >= 0:
        m = data.rfind(b"MZ", max(0, p - 0x100), p)
        e = int.from_bytes(data[m + 0x3C:m + 0x40], "little") if m >= 0 else -1
        if (m >= 0 and data[m + e:m + e + 4] == b"PE\0\0") or STUB_END.match(data, p + len(DOS_STUB)):
            out.append(p)
        p = data.find(DOS_STUB, p + 1)
    return out


def _content_heuristics(data: bytes, res: ScanResult, pe) -> list[Finding]:
    out = []
    if len(data) >= 4096 and res.entropy >= HIGH_ENTROPY and res.filetype not in COMPRESSED:
        out.append(Finding("High entropy", f"{res.entropy:.2f} bits/byte, likely packed or encrypted", 15))

    stubs = _compiled_stubs(data)
    embedded = stubs[1:] if data.startswith(b"MZ") else stubs     # the file's own header has the first one
    if embedded:
        where = ", ".join(f"0x{p:x}" for p in embedded[:3]) + (" ..." if len(embedded) > 3 else "")
        out.append(Finding("Embedded executable", f"{len(stubs)} DOS stub(s) inside the file, the embedded one(s) at {where}", 25))

    if pe is None:
        return out
    res.pe = pe.to_dict()
    wx = [s.name for s in pe.sections if s.executable and s.writable]
    if wx:
        out.append(Finding("Writable + executable section", ", ".join(wx), 25))
    packed = [s.name for s in pe.sections if s.name in PACKER_SECTIONS]
    if packed:
        out.append(Finding("Packer section names", ", ".join(packed), 20))
    dense = [f"{s.name} ({s.entropy:.2f})" for s in pe.sections if s.executable and s.entropy >= HIGH_ENTROPY]
    if dense:
        out.append(Finding("High-entropy code section", ", ".join(dense), 20))
    if not pe.sections:
        out.append(Finding("PE without sections", "malformed or heavily obfuscated header", 15))
    # No "future compile timestamp" check on purpose: reproducible builds (/Brepro) put a
    # content hash in that field, so half of Windows itself would trip it.
    return out
