"""Turn a ScanResult into a console summary, JSON, Markdown or a CycloneDX 1.6 CBOM."""

import json
import re
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timezone

from . import __version__
from .catalog import ES, FAMILIES, QV, RISK_LABELS, RISK_ORDER


def _now():
    return datetime.now(timezone.utc)


def _slug(text):
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def counts(result):
    """{risk: (findings, files)}"""
    out = {}
    for risk in RISK_ORDER:
        hits = [f for f in result.findings if f.risk == risk]
        out[risk] = (len(hits), len({f.file for f in hits}))
    return out


def console_summary(result):
    c = counts(result)
    lines = [f"qsscan {__version__}: scanned {result.files_scanned} files in {result.root}"]
    for risk in RISK_ORDER:
        n, files = c[risk]
        lines.append(f"  {RISK_LABELS[risk]:<20} {n:>4} findings in {files} files")
    p1 = [f for f in result.findings if f.priority == "P1"]
    if p1:
        lines.append("Fix first (P1):")
        for family, n in Counter(f.family for f in p1).most_common():
            replace = Counter(f.replace_with for f in p1 if f.family == family).most_common(1)[0][0]
            lines.append(f"  {family}: {n} -> {replace}")
    return "\n".join(lines)


def to_json(result, scanned_at=None):
    payload = {"tool": "qsscan", "version": __version__,
               "scanned_at": (scanned_at or _now()).isoformat(timespec="seconds")}
    payload.update(result.to_dict())
    return json.dumps(payload, indent=2)


def _cell(text):
    return text.replace("|", "\\|").replace("`", "'")


def _group_table(findings):
    rows = ["| Algorithm | Findings | Files | Replace with |", "|---|---:|---:|---|"]
    by_family = defaultdict(list)
    for f in findings:
        by_family[f.family].append(f)
    for family, fs in sorted(by_family.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        replace = " / ".join(sorted({f.replace_with for f in fs}))
        rows.append(f"| {family} | {len(fs)} | {len({f.file for f in fs})} | {replace} |")
    return rows


def to_markdown(result, scanned_at=None):
    when = (scanned_at or _now()).strftime("%Y-%m-%d %H:%M UTC")
    c = counts(result)
    p1 = [f for f in result.findings if f.priority == "P1"]
    p2 = [f for f in result.findings if f.priority == "P2"]
    ok = [f for f in result.findings if f.priority == "OK"]
    out = [
        "# Quantum-safe readiness report",
        "",
        f"Folder: `{result.root}` | Files scanned: {result.files_scanned} | Scanned: {when} | qsscan {__version__}",
        "",
        "## Summary",
        "",
        "| Risk | Findings | Files |",
        "|---|---:|---:|",
    ]
    out += [f"| {RISK_LABELS[r]} | {c[r][0]} | {c[r][1]} |" for r in RISK_ORDER]
    out += [
        "",
        "## Fix first (P1)",
        "",
        "Key exchange and encryption come first. Data sent today with RSA or elliptic-curve key exchange can be "
        "recorded now and decrypted once a large quantum computer exists (\"harvest now, decrypt later\"). "
        "Broken algorithms and exposed keys are on this list too, because they're unsafe today.",
        "",
    ]
    out += _group_table(p1) if p1 else ["Nothing in this group."]
    out += [
        "",
        "## Plan next (P2)",
        "",
        "Signatures are less urgent than key exchange, since past logins can't be faked after the fact. "
        "Plan early for long-lived keys anyway, such as root certificates and code-signing keys.",
        "",
    ]
    out += _group_table(p2) if p2 else ["Nothing in this group."]
    out += ["", "## All findings", "", "| Priority | Algorithm | Location | Code | Replace with |", "|---|---|---|---|---|"]
    for f in p1 + p2:
        out.append(f"| {f.priority} | {f.family} | `{_cell(f.file)}:{f.line}` | `{_cell(f.snippet)}` "
                   f"| {f.replace_with} |")
    out += ["", "## Quantum-safe cryptography already in use", ""]
    if ok:
        out += ["| Algorithm | Location | Code |", "|---|---|---|"]
        out += [f"| {f.family} | `{_cell(f.file)}:{f.line}` | `{_cell(f.snippet)}` |" for f in ok]
    else:
        out.append("None found.")
    out += ["", "## Crypto libraries in dependency files", ""]
    if result.libraries:
        out += ["| Library | Ecosystem | File | Post-quantum algorithms |", "|---|---|---|---|"]
        out += [f"| {lib['library']} | {lib['ecosystem']} | `{lib['file']}:{lib['line']}` "
                f"| {'Yes' if lib['post_quantum'] else 'No'} |" for lib in result.libraries]
    else:
        out.append("None found.")
    out += [
        "",
        "## Limitations",
        "",
        "- Pattern matching, not a full code analysis. Crypto chosen at runtime or buried in compiled third-party "
        "code can be missed.",
        "- Commented-out code and test fixtures can appear as findings.",
        "- TLS settings come from config files only; live servers aren't contacted.",
        "",
    ]
    return "\n".join(out)


def to_cbom(result, scanned_at=None):
    """A CycloneDX 1.6 BOM with one cryptographic-asset component per algorithm family."""
    timestamp = (scanned_at or _now()).isoformat(timespec="seconds").replace("+00:00", "Z")
    by_family = defaultdict(list)
    for f in result.findings:
        by_family[f.family].append(f)
    components = []
    for family_name, fs in by_family.items():
        fam = FAMILIES[family_name]
        if fam.use == "key-material":
            crypto = {"assetType": "related-crypto-material",
                      "relatedCryptoMaterialProperties": {"type": "private-key" if fam.risk == ES else "unknown"}}
        else:
            algorithm = {"primitive": fam.primitive}
            if fam.risk == QV:
                algorithm["nistQuantumSecurityLevel"] = 0
            crypto = {"assetType": "algorithm", "algorithmProperties": algorithm}
        properties = [{"name": "qsscan:risk", "value": fam.risk}]
        if fam.replace_with:
            properties.append({"name": "qsscan:replace-with", "value": fam.replace_with})
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": "crypto-" + _slug(family_name),
            "name": family_name,
            "cryptoProperties": crypto,
            "evidence": {"occurrences": [{"location": f.file, "line": f.line, "additionalContext": f.snippet}
                                         for f in fs]},
            "properties": properties,
        })
    libraries = defaultdict(list)
    for lib in result.libraries:
        libraries[(lib["ecosystem"], lib["library"])].append(lib)
    for (eco, name), libs in libraries.items():
        components.append({
            "type": "library",
            "bom-ref": f"lib-{_slug(eco)}-{_slug(name)}",
            "name": name,
            "evidence": {"occurrences": [{"location": lib["file"], "line": lib["line"]} for lib in libs]},
            "properties": [{"name": "qsscan:ecosystem", "value": eco},
                           {"name": "qsscan:post-quantum", "value": str(libs[0]["post_quantum"]).lower()}],
        })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {"components": [{"type": "application", "name": "qsscan", "version": __version__}]},
            "component": {"type": "application", "bom-ref": "scanned-folder", "name": result.root},
        },
        "components": components,
    }
