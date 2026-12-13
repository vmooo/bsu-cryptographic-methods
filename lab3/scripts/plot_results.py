#!/usr/bin/env python3
"""Generate dependency-free SVG plots from the lab3 experiment CSV files.

Usage: python3 scripts/plot_results.py [results-directory]
"""

from __future__ import annotations

import csv
import sys
from pathlib import Path


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def svg_header(width: int, height: int, title: str) -> list[str]:
    return [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="{width / 2}" y="28" text-anchor="middle" font-family="sans-serif" '
        f'font-size="18" font-weight="bold">{title}</text>',
    ]


def axis_label(x: float, y: float, text: str, anchor: str = "middle", rotate: int | None = None) -> str:
    transform = f' transform="rotate({rotate} {x} {y})"' if rotate is not None else ""
    return (
        f'<text x="{x}" y="{y}" text-anchor="{anchor}" font-family="sans-serif" '
        f'font-size="13"{transform}>{text}</text>'
    )


def histogram_svg(rows: list[dict[str, str]], title: str, ylabel: str) -> str:
    width, height = 900, 520
    left, right, top, bottom = 80, 30, 60, 80
    plot_w, plot_h = width - left - right, height - top - bottom
    counts = [int(row["count"]) for row in rows]
    labels = [f'{row["bin_low"]}-{row["bin_high"]}' for row in rows]
    max_count = max(counts) if counts else 1
    bar_w = plot_w / max(len(rows), 1)
    parts = svg_header(width, height, title)
    parts.append(f'<line x1="{left}" y1="{top + plot_h}" x2="{left + plot_w}" '
                 f'y2="{top + plot_h}" stroke="#333" stroke-width="1.5"/>')
    parts.append(f'<line x1="{left}" y1="{top}" x2="{left}" y2="{top + plot_h}" '
                 f'stroke="#333" stroke-width="1.5"/>')
    for tick in range(0, max_count + 1, max(1, max_count // 5)):
        y = top + plot_h - (tick / max_count) * plot_h
        parts.append(f'<line x1="{left - 4}" y1="{y}" x2="{left + plot_w}" y2="{y}" '
                     f'stroke="#e2e2e2" stroke-width="1"/>')
        parts.append(axis_label(left - 8, y + 4, str(tick), anchor="end"))
    for index, (count, label) in enumerate(zip(counts, labels)):
        x = left + index * bar_w + bar_w * 0.15
        h = (count / max_count) * plot_h
        y = top + plot_h - h
        parts.append(f'<rect x="{x:.2f}" y="{y:.2f}" width="{bar_w * 0.7:.2f}" '
                     f'height="{h:.2f}" fill="#2f6fb0"/>')
        if index % 2 == 0 or len(rows) <= 20:
            parts.append(axis_label(x + bar_w * 0.35, top + plot_h + 16, label,
                                    rotate=45 if len(rows) > 20 else None))
    parts.append(axis_label(left + plot_w / 2, height - 12, "Hamming distance (bits)"))
    parts.append(axis_label(20, top + plot_h / 2, ylabel, rotate=-90))
    parts.append("</svg>")
    return "\n".join(parts)


def grouped_bar_svg(rows: list[dict[str, str]], title: str, ylabel: str,
                    value_key: str) -> str:
    width, height = 900, 500
    left, right, top, bottom = 80, 30, 60, 80
    plot_w, plot_h = width - left - right, height - top - bottom
    modes = sorted({row["mode"] for row in rows}, key=lambda m: ["ECB", "CBC", "CFB", "OFB", "CTR"].index(m))
    sources = ["ciphertext", "iv"]
    colors = {"ciphertext": "#2f6fb0", "iv": "#d9822b"}
    values = {(row["mode"], row["error_source"]): float(row[value_key]) for row in rows}
    max_value = max(values.values()) if values else 1.0
    max_value = max(max_value, 1.0)
    group_w = plot_w / len(modes)
    bar_w = group_w * 0.32
    parts = svg_header(width, height, title)
    parts.append(f'<line x1="{left}" y1="{top + plot_h}" x2="{left + plot_w}" '
                 f'y2="{top + plot_h}" stroke="#333" stroke-width="1.5"/>')
    parts.append(f'<line x1="{left}" y1="{top}" x2="{left}" y2="{top + plot_h}" '
                 f'stroke="#333" stroke-width="1.5"/>')
    for tick in range(0, int(max_value) + 2, max(1, int(max_value) // 5)):
        y = top + plot_h - (tick / max_value) * plot_h
        parts.append(f'<line x1="{left - 4}" y1="{y}" x2="{left + plot_w}" y2="{y}" '
                     f'stroke="#e2e2e2" stroke-width="1"/>')
        parts.append(axis_label(left - 8, y + 4, str(tick), anchor="end"))
    for mode_index, mode in enumerate(modes):
        group_x = left + mode_index * group_w
        parts.append(axis_label(group_x + group_w / 2, top + plot_h + 24, mode))
        for source_index, source in enumerate(sources):
            value = values.get((mode, source), 0.0)
            h = (value / max_value) * plot_h
            x = group_x + group_w * 0.16 + source_index * bar_w
            parts.append(f'<rect x="{x:.2f}" y="{top + plot_h - h:.2f}" width="{bar_w:.2f}" '
                         f'height="{h:.2f}" fill="{colors[source]}"/>')
            parts.append(axis_label(x + bar_w / 2, top + plot_h - h - 5, f"{value:.1f}"))
    legend_x = left + plot_w - 170
    for index, source in enumerate(sources):
        y = top + 8 + index * 20
        parts.append(f'<rect x="{legend_x}" y="{y - 11}" width="12" height="12" fill="{colors[source]}"/>')
        parts.append(axis_label(legend_x + 18, y, source, anchor="start"))
    parts.append(axis_label(left + plot_w / 2, height - 12, "Mode"))
    parts.append(axis_label(20, top + plot_h / 2, ylabel, rotate=-90))
    parts.append("</svg>")
    return "\n".join(parts)


def per_block_svg(rows: list[dict[str, str]], title: str, ylabel: str) -> str:
    width, height = 1100, 520
    left, right, top, bottom = 80, 30, 60, 90
    plot_w, plot_h = width - left - right, height - top - bottom
    order = ["ECB", "CBC", "CFB", "OFB", "CTR"]
    groups = sorted(
        {(row["mode"], row["error_source"]) for row in rows},
        key=lambda group: (order.index(group[0]), group[1] != "ciphertext"),
    )
    blocks = sorted({int(row["block_index"]) for row in rows})
    colors = ["#2f6fb0", "#d9822b", "#3f9a4d", "#b03a48", "#7a5aa6"]
    values = {
        (row["mode"], row["error_source"], int(row["block_index"])): int(row["hamming_distance"])
        for row in rows
    }
    max_value = max(max(values.values(), default=1), 1)
    group_w = plot_w / len(groups)
    bar_w = group_w * 0.8 / len(blocks)
    parts = svg_header(width, height, title)
    parts.append(f'<line x1="{left}" y1="{top + plot_h}" x2="{left + plot_w}" '
                 f'y2="{top + plot_h}" stroke="#333" stroke-width="1.5"/>')
    parts.append(f'<line x1="{left}" y1="{top}" x2="{left}" y2="{top + plot_h}" '
                 f'stroke="#333" stroke-width="1.5"/>')
    for tick in range(0, max_value + 1, max(1, max_value // 5)):
        y = top + plot_h - (tick / max_value) * plot_h
        parts.append(f'<line x1="{left - 4}" y1="{y}" x2="{left + plot_w}" y2="{y}" '
                     f'stroke="#e2e2e2" stroke-width="1"/>')
        parts.append(axis_label(left - 8, y + 4, str(tick), anchor="end"))
    for group_index, (mode, source) in enumerate(groups):
        group_x = left + group_index * group_w
        parts.append(axis_label(group_x + group_w / 2, top + plot_h + 18,
                                f"{mode} / {source}", rotate=25))
        for block_index in blocks:
            value = values.get((mode, source, block_index), 0)
            h = (value / max_value) * plot_h
            x = group_x + group_w * 0.1 + block_index * bar_w
            parts.append(f'<rect x="{x:.2f}" y="{top + plot_h - h:.2f}" '
                         f'width="{bar_w * 0.85:.2f}" height="{h:.2f}" '
                         f'fill="{colors[block_index % len(colors)]}"/>')
    legend_x = left + plot_w - 240
    for index, block_index in enumerate(blocks):
        y = top + 8 + index * 20
        parts.append(f'<rect x="{legend_x}" y="{y - 11}" width="12" height="12" '
                     f'fill="{colors[block_index % len(colors)]}"/>')
        parts.append(axis_label(legend_x + 18, y, f"block {block_index}", anchor="start"))
    parts.append(axis_label(left + plot_w / 2, height - 10,
                            "Mode / error source (ciphertext bit 139, IV bit 42)"))
    parts.append(axis_label(20, top + plot_h / 2, ylabel, rotate=-90))
    parts.append("</svg>")
    return "\n".join(parts)


def main() -> int:
    results = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("experiments/results")
    if not results.is_dir():
        print(f"results directory not found: {results}", file=sys.stderr)
        return 1

    plaintext_rows = read_csv(results / "avalanche_plaintext_histogram.csv")
    key_rows = read_csv(results / "avalanche_key_histogram.csv")
    error_rows = read_csv(results / "error_propagation_summary.csv")
    block_rows = read_csv(results / "error_propagation_representative_blocks.csv")

    (results / "avalanche_plaintext_histogram.svg").write_text(
        histogram_svg(plaintext_rows, "Camellia-128 plaintext avalanche (1000 trials)",
                      "Number of trials"), encoding="utf-8")
    (results / "avalanche_key_histogram.svg").write_text(
        histogram_svg(key_rows, "Camellia-128 key avalanche (1000 trials)",
                      "Number of trials"), encoding="utf-8")
    (results / "error_propagation_bytes.svg").write_text(
        grouped_bar_svg(error_rows, "Ciphertext / IV error propagation: differing plaintext bytes",
                        "Differing bytes", "mean_differing_bytes"), encoding="utf-8")
    (results / "error_propagation_blocks.svg").write_text(
        grouped_bar_svg(error_rows, "Ciphertext / IV error propagation: affected blocks",
                        "Affected 16-byte blocks", "mean_affected_blocks"), encoding="utf-8")
    (results / "error_propagation_per_block.svg").write_text(
        per_block_svg(block_rows, "Representative error propagation per plaintext block",
                      "Hamming distance (bits)"), encoding="utf-8")
    print(f"wrote SVG plots to {results}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
