"""Draw the README figures as SVG, in light and dark versions.

The findings chart is drawn from docs/sample-findings.json, so rerun this after
rescanning the example:  python tools/make_figures.py
"""

import json
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
FONT = "system-ui, -apple-system, 'Segoe UI', sans-serif"

THEMES = {
    "light": {"surface": "#ffffff", "ink": "#191919", "ink2": "#666666", "grid": "#e7e7e7",
              "axis": "#c2c2c2", "box": "#f9f9f9", "border": "#dcdcdc"},
    "dark": {"surface": "#191919", "ink": "#efefef", "ink2": "#9c9c9c", "grid": "#303030",
             "axis": "#474747", "box": "#0b0b0b", "border": "#3a3a3a"},
}
# Status colors (fixed in both themes); every use sits beside its text label.
STATUS = {"P1": "#dc3c3d", "P2": "#fbb315", "OK": "#0aac23"}
LEGEND = {"P1": "P1 fix first", "P2": "P2 plan next", "OK": "OK quantum-safe"}


def esc(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def text(x, y, s, size=13, fill="#000", weight=400, anchor="start", extra=""):
    return (f'<text x="{x:.1f}" y="{y:.1f}" font-family="{FONT}" font-size="{size}" font-weight="{weight}" '
            f'fill="{fill}" text-anchor="{anchor}"{extra}>{esc(s)}</text>')


def svg_open(w, h, title, desc):
    return [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" '
            f'role="img" aria-labelledby="t d">',
            f"<title id=\"t\">{esc(title)}</title>", f"<desc id=\"d\">{esc(desc)}</desc>"]


def end_rounded(x, y, w, h, r, fill):
    """A bar segment, square at the left and rounded at the data end."""
    return (f'<path d="M{x:.1f},{y:.1f} H{x + w - r:.1f} A{r},{r} 0 0 1 {x + w:.1f},{y + r:.1f} '
            f'V{y + h - r:.1f} A{r},{r} 0 0 1 {x + w - r:.1f},{y + h:.1f} H{x:.1f} Z" fill="{fill}"/>')


def findings_chart(theme):
    t = THEMES[theme]
    data = json.loads((DOCS / "sample-findings.json").read_text(encoding="utf-8"))
    counts = defaultdict(lambda: {"P1": 0, "P2": 0, "OK": 0})
    for f in data["findings"]:
        counts[f["family"]][f["priority"]] += 1
    rows = sorted(counts.items(), key=lambda kv: (-kv[1]["P1"], -kv[1]["P2"], -kv[1]["OK"], kv[0]))

    width, left, right = 900, 300, 840
    top, pitch, bar = 112, 36, 20
    plot_h = len(rows) * pitch
    height = top + plot_h + 62
    step = 2
    xmax = max(step, -(-max(sum(c.values()) for _, c in rows) // step) * step)
    sx = (right - left) / xmax

    summary = "; ".join(f"{fam}: " + ", ".join(f"{k} {c[k]}" for k in ("P1", "P2", "OK") if c[k]) for fam, c in rows)
    out = svg_open(width, height, "Example scan: findings by algorithm and priority", summary)
    out.append(f'<rect width="{width}" height="{height}" fill="{t["surface"]}"/>')
    out.append(text(24, 36, "Example scan: findings by algorithm", 17, t["ink"], 600))
    out.append(text(24, 58, f"examples/small-shop-app, {data['files_scanned']} files, "
                            f"{len(data['findings'])} findings", 13, t["ink2"]))
    x = 24
    for key in ("P1", "P2", "OK"):
        out.append(f'<rect x="{x}" y="76" width="12" height="12" rx="3" fill="{STATUS[key]}"/>')
        out.append(text(x + 18, 87, LEGEND[key], 13, t["ink2"]))
        x += 18 + 7.2 * len(LEGEND[key]) + 28

    for v in range(0, xmax + 1, step):
        gx = left + v * sx
        color = t["axis"] if v == 0 else t["grid"]
        out.append(f'<line x1="{gx:.1f}" y1="{top - 6}" x2="{gx:.1f}" y2="{top + plot_h}" stroke="{color}" '
                   f'stroke-width="1"/>')
        out.append(text(gx, top + plot_h + 20, v, 12, t["ink2"], anchor="middle",
                        extra=' style="font-variant-numeric: tabular-nums"'))
    out.append(text((left + right) / 2, top + plot_h + 44, "Findings", 12, t["ink2"], anchor="middle"))

    for i, (family, c) in enumerate(rows):
        y = top + i * pitch + (pitch - bar) / 2
        out.append(text(left - 14, y + bar / 2 + 5, family, 14, t["ink"], anchor="end"))
        segments = [(k, c[k]) for k in ("P1", "P2", "OK") if c[k]]
        x0 = left
        for j, (key, value) in enumerate(segments):
            w = value * sx
            if j == len(segments) - 1:
                out.append(end_rounded(x0, y, w, bar, 4, STATUS[key]))
            else:  # 2px surface gap before the next segment
                out.append(f'<rect x="{x0:.1f}" y="{y:.1f}" width="{w - 2:.1f}" height="{bar}" '
                           f'fill="{STATUS[key]}"/>')
            x0 += w
        out.append(text(x0 + 8, y + bar / 2 + 5, sum(c.values()), 13, t["ink"], 600))
    out.append("</svg>")
    return "\n".join(out)


def flow_diagram(theme):
    t = THEMES[theme]
    width, height = 1000, 330
    out = svg_open(width, height, "How qsscan works",
                   "Code and config go into qsscan. Each finding is sorted into P1 fix first, P2 plan next "
                   "or OK quantum-safe, and written to a Markdown report, a JSON file and a CycloneDX CBOM.")
    out.append("<defs>"
               f'<marker id="arrow-{theme}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" '
               f'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{t["ink2"]}"/></marker></defs>')
    out.append(f'<rect width="{width}" height="{height}" fill="{t["surface"]}"/>')

    def box(x, y, w, h, title, lines, swatch=None):
        parts = [f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{t["box"]}" '
                 f'stroke="{t["border"]}" stroke-width="1"/>']
        tx = x + 16
        if swatch:
            parts.append(f'<rect x="{tx}" y="{y + 15}" width="12" height="12" rx="3" fill="{swatch}"/>')
            tx += 20
        parts.append(text(tx, y + 26, title, 15, t["ink"], 600))
        for k, line in enumerate(lines):
            parts.append(text(x + 16, y + 48 + 17 * k, line, 13, t["ink2"]))
        return parts

    def arrow(x1, y1, x2, y2):
        return (f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{t["ink2"]}" stroke-width="1.5" '
                f'marker-end="url(#arrow-{theme})"/>')

    out += box(24, 110, 220, 110, "Your code and config", ["Code in 9 languages", "Config and key files"])
    out += box(320, 110, 210, 110, "qsscan", ["Pattern rules per language", "Key and dependency checks"])
    lanes = [("P1", "Fix first", ["Key exchange, encryption,", "broken algorithms"]),
             ("P2", "Plan next", ["Signatures"]),
             ("OK", "Quantum-safe", ["ML-KEM, ML-DSA, hybrids"])]
    lane_x, lane_w, lane_h = 610, 220, 80
    for k, (key, title, lines) in enumerate(lanes):
        out += box(lane_x, 20 + k * 100, lane_w, lane_h, f"{key} {title}", lines, STATUS[key])
    out += box(874, 110, 112, 110, "Reports", ["report.md", "findings.json", "cbom.json"])

    out.append(arrow(244, 165, 316, 165))
    out.append(text(280, 155, "scan", 12, t["ink2"], anchor="middle"))
    for k in range(3):
        out.append(arrow(530, 165, lane_x - 4, 60 + k * 100))
    out.append(text(566, 148, "sort", 12, t["ink2"], anchor="middle"))
    for k in range(3):
        out.append(arrow(lane_x + lane_w, 60 + k * 100, 870, 140 + k * 25))
    out.append(text(848, 186, "write", 12, t["ink2"], anchor="middle"))
    out.append("</svg>")
    return "\n".join(out)


def main():
    for theme in THEMES:
        (DOCS / f"fig-flow-{theme}.svg").write_text(flow_diagram(theme), encoding="utf-8")
        (DOCS / f"fig-findings-{theme}.svg").write_text(findings_chart(theme), encoding="utf-8")
    print("wrote 4 figures to", DOCS)


if __name__ == "__main__":
    main()
