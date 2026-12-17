"""Command line: qsscan PATH [--md FILE] [--json FILE] [--cbom FILE] [--fail-on LEVEL]"""

import argparse
import json
from pathlib import Path

from . import __version__
from .catalog import CB, ES, QV
from .report import console_summary, to_cbom, to_json, to_markdown
from .scanner import scan

FAIL_ON = {
    "none": set(),
    "broken": {CB, ES},
    "vulnerable": {QV, CB, ES},
}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="qsscan",
        description="Find quantum-vulnerable cryptography in a folder of code and config, "
                    "and map each finding to its NIST post-quantum replacement.",
    )
    parser.add_argument("path", help="folder or file to scan")
    parser.add_argument("--md", metavar="FILE", help="write a Markdown report")
    parser.add_argument("--json", metavar="FILE", help="write every finding as JSON")
    parser.add_argument("--cbom", metavar="FILE", help="write a CycloneDX 1.6 cryptography bill of materials")
    parser.add_argument("--fail-on", choices=sorted(FAIL_ON), default="none",
                        help="exit with code 1 when findings at this level exist (for CI)")
    parser.add_argument("--max-file-kb", type=int, default=1024, help="skip files larger than this (default 1024)")
    parser.add_argument("-q", "--quiet", action="store_true", help="don't print the summary")
    parser.add_argument("--version", action="version", version=f"qsscan {__version__}")
    args = parser.parse_args(argv)

    target = Path(args.path)
    if not target.exists():
        parser.error(f"path not found: {target}")

    result = scan(target, max_bytes=args.max_file_kb * 1024)
    if args.md:
        Path(args.md).write_text(to_markdown(result), encoding="utf-8")
    if args.json:
        Path(args.json).write_text(to_json(result), encoding="utf-8")
    if args.cbom:
        Path(args.cbom).write_text(json.dumps(to_cbom(result), indent=2), encoding="utf-8")
    if not args.quiet:
        print(console_summary(result))
    return 1 if any(f.risk in FAIL_ON[args.fail_on] for f in result.findings) else 0
