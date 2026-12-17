"""Walk a folder, apply the rules to each file and collect the findings."""

import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import deps, keys
from .catalog import FAMILIES, RISK_ORDER, priority, replacement
from .rules import CONFIG_NAMES, PEM, RULES, SCAN_EXTS

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", "__pycache__", ".tox",
             ".mypy_cache", ".pytest_cache", ".idea", ".vscode", "dist", "build", "target"}
MAX_SNIPPET = 160
MAX_LINE = 4000  # long minified lines are cut before matching
_LONG_B64 = re.compile(r"[A-Za-z0-9+/=]{40,}")
_ECC = "Elliptic curve (ECC)"
_PRIORITY_ORDER = {"P1": 0, "P2": 1, "OK": 2}


@dataclass
class Finding:
    file: str
    line: int
    family: str
    risk: str
    priority: str
    use: str
    rule: str
    snippet: str
    replace_with: str


@dataclass
class ScanResult:
    root: str
    files_scanned: int = 0
    files_skipped: int = 0
    findings: list = field(default_factory=list)
    libraries: list = field(default_factory=list)

    def to_dict(self):
        return {
            "root": self.root,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "findings": [asdict(f) for f in self.findings],
            "libraries": self.libraries,
        }


def file_kind(path: Path) -> str:
    """The extension the rules should treat this file as."""
    name = path.name.lower()
    if name in CONFIG_NAMES:
        return ".conf"
    return path.suffix.lower()


def clean(line: str) -> str:
    """Trim a line for the report and hide long base64 runs such as key material."""
    s = _LONG_B64.sub("[...]", line.strip())
    return s if len(s) <= MAX_SNIPPET else s[: MAX_SNIPPET - 3] + "..."


def make_finding(rel, line_no, family_name, rule_id, snippet, use=""):
    fam = FAMILIES[family_name]
    use = use or fam.use
    return Finding(rel, line_no, fam.name, fam.risk, priority(fam.risk, use), use, rule_id, snippet,
                   replacement(fam, use))


def scan_text(text: str, rel: str, kind: str) -> list:
    """Findings for one file's text. `kind` is the file's extension, as from file_kind()."""
    findings = []
    rules = [r for r in RULES if r.applies(kind)]
    for line_no, line in enumerate(text.splitlines(), 1):
        line = line[:MAX_LINE]
        hits = {}
        for rule in rules:
            if rule.family not in hits and rule.regex.search(line):
                hits[rule.family] = rule
        # A line naming ECDSA or ECDH already says how the curve is used.
        if _ECC in hits and ({"ECDSA", "ECDH"} & hits.keys()):
            del hits[_ECC]
        if not hits:
            continue
        snippet = clean(line)
        for family_name, rule in hits.items():
            findings.append(make_finding(rel, line_no, family_name, rule.id, snippet, rule.use))
    if kind in PEM or "-----BEGIN " in text:
        for line_no, family_name, snippet, use, rule_id in keys.scan_pem(text):
            findings.append(make_finding(rel, line_no, family_name, rule_id, clean(snippet), use))
    return findings


def _walk(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.endswith(".egg-info"))
        for name in sorted(filenames):
            yield Path(dirpath) / name


def _order(f: Finding):
    return _PRIORITY_ORDER[f.priority], RISK_ORDER.index(f.risk), f.family, f.file, f.line


def scan(root, max_bytes: int = 1_000_000) -> ScanResult:
    root = Path(root)
    result = ScanResult(root=root.resolve().name or str(root))
    paths = [root] if root.is_file() else _walk(root)
    for path in paths:
        kind = file_kind(path)
        manifest = deps.is_manifest(path.name)
        if kind not in SCAN_EXTS and not manifest:
            continue
        try:
            if path.stat().st_size > max_bytes:
                result.files_skipped += 1
                continue
            data = path.read_bytes()
        except OSError:
            result.files_skipped += 1
            continue
        if b"\x00" in data[:8192]:  # binary file
            result.files_skipped += 1
            continue
        text = data.decode("utf-8", errors="replace")
        rel = path.name if root.is_file() else path.relative_to(root).as_posix()
        result.files_scanned += 1
        if kind in SCAN_EXTS:
            result.findings.extend(scan_text(text, rel, kind))
        if manifest:
            result.libraries.extend(deps.find_libraries(text, rel, path.name))
    result.findings.sort(key=_order)
    return result
