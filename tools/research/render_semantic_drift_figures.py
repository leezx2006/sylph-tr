"""Render deterministic, dependency-free SVG figures from drift analysis JSON."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any


FONT = "Inter,Segoe UI,Arial,sans-serif"
INK = "#172033"
MUTED = "#64748b"
GRID = "#dbe3ef"
BLUE = "#2563eb"
TEAL = "#0f9f8f"
AMBER = "#e99b20"
RED = "#d9485f"
PALE = "#f5f8fc"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value.rstrip() + "\n", encoding="utf-8", newline="\n")


def _svg(body: str, *, width: int, height: int, title: str, description: str) -> str:
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-labelledby="title desc">
  <title id="title">{title}</title>
  <desc id="desc">{description}</desc>
  <rect width="{width}" height="{height}" fill="#ffffff"/>
  <style>
    text {{ font-family: {FONT}; fill: {INK}; }}
    .muted {{ fill: {MUTED}; }}
    .small {{ font-size: 13px; }}
    .label {{ font-size: 15px; font-weight: 600; }}
    .title {{ font-size: 24px; font-weight: 700; }}
    .value {{ font-size: 22px; font-weight: 700; fill: #ffffff; }}
  </style>
{body}
</svg>'''


def _terminal_partition(data: dict[str, Any]) -> str:
    partition = data["mutant_terminal_partition"]
    segments = [
        ("Rejected by Typed DSL", int(partition["validity_killed"]), RED),
        ("Falsified by Tamarin", int(partition["property_falsified"]), AMBER),
        ("Verified but inadequate", int(partition["verified_inadequate"]), BLUE),
    ]
    total = sum(value for _, value, _ in segments)
    x, y, width, height = 60, 135, 1000, 82
    cursor = x
    parts = [
        '  <text x="60" y="58" class="title">Where semantic-drift mutants terminate</text>',
        '  <text x="60" y="87" class="muted label">Real Tamarin 1.12.0 · development suite · n=25 mutants</text>',
    ]
    for label, value, color in segments:
        segment_width = width * value / total
        parts.append(
            f'  <rect x="{cursor:.2f}" y="{y}" width="{segment_width:.2f}" height="{height}" fill="{color}"/>'
        )
        parts.append(
            f'  <text x="{cursor + segment_width / 2:.2f}" y="{y + 51}" text-anchor="middle" class="value">{value}</text>'
        )
        cursor += segment_width
    legend_y = 278
    for index, (label, value, color) in enumerate(segments):
        lx = 60 + index * 345
        parts.extend(
            [
                f'  <rect x="{lx}" y="{legend_y}" width="18" height="18" rx="3" fill="{color}"/>',
                f'  <text x="{lx + 28}" y="{legend_y + 15}" class="label">{label}</text>',
                f'  <text x="{lx + 28}" y="{legend_y + 38}" class="muted small">{value}/{total} ({100 * value / total:.0f}%)</text>',
            ]
        )
    parts.extend(
        [
            '  <rect x="60" y="355" width="1000" height="72" rx="10" fill="#eef4ff"/>',
            '  <text x="82" y="385" class="label">Key observation</text>',
            f'  <text x="82" y="411" class="small">{partition["verified_inadequate"]} mutants satisfy every generated lemma, yet fail the independent requirement contract.</text>',
            '  <text x="1060" y="468" text-anchor="end" class="muted small">Development mechanism evidence — not a natural-error prevalence estimate</text>',
        ]
    )
    return _svg(
        "\n".join(parts),
        width=1120,
        height=500,
        title="Terminal partition of semantic-drift mutants",
        description="Stacked bar showing six Typed DSL rejections, three Tamarin falsifications, and sixteen verified but semantically inadequate mutants.",
    )


def _paired_gate(data: dict[str, Any]) -> str:
    result = data["paired_gate_intervention"]
    gold = result["gold"]
    mutants = result["mutants"]
    groups = [
        ("Gold retained", int(gold["baseline_accepted"]), int(gold["gated_accepted"]), int(gold["cases"])),
        ("Mutants falsely accepted", int(mutants["baseline_false_accepted"]), int(mutants["gated_false_accepted"]), int(mutants["cases"])),
    ]
    chart_top, chart_bottom, max_value = 120, 420, 25
    scale = (chart_bottom - chart_top) / max_value
    parts = [
        '  <text x="60" y="54" class="title">Independent adequacy changes the decision</text>',
        '  <text x="60" y="83" class="muted label">Same candidate and same Tamarin result under both acceptance rules</text>',
    ]
    for tick in range(0, 26, 5):
        y = chart_bottom - tick * scale
        parts.extend(
            [
                f'  <line x1="95" y1="{y:.1f}" x2="1040" y2="{y:.1f}" stroke="{GRID}" stroke-width="1"/>',
                f'  <text x="80" y="{y + 5:.1f}" text-anchor="end" class="muted small">{tick}</text>',
            ]
        )
    centers = [350, 785]
    for center, (label, baseline, gated, denominator) in zip(centers, groups):
        for offset, value, color, name in (
            (-74, baseline, AMBER, "Prover-only"),
            (74, gated, TEAL, "+ adequacy gate"),
        ):
            h = value * scale
            x = center + offset - 48
            parts.append(
                f'  <rect x="{x}" y="{chart_bottom - h:.1f}" width="96" height="{h:.1f}" rx="5" fill="{color}"/>'
            )
            label_y = chart_bottom - h - 12 if value else chart_bottom - 12
            parts.append(
                f'  <text x="{center + offset}" y="{label_y:.1f}" text-anchor="middle" class="label">{value}/{denominator}</text>'
            )
            parts.append(
                f'  <text x="{center + offset}" y="450" text-anchor="middle" class="muted small">{name}</text>'
            )
        parts.append(
            f'  <text x="{center}" y="486" text-anchor="middle" class="label">{label}</text>'
        )
    parts.extend(
        [
            '  <rect x="95" y="520" width="945" height="65" rx="10" fill="#ecfdf8"/>',
            '  <text x="120" y="548" class="label">64 percentage-point reduction in mutant false acceptance</text>',
            '  <text x="120" y="572" class="muted small">Gold retention remains 6/6. This paired mutation result does not measure natural generation accuracy.</text>',
        ]
    )
    return _svg(
        "\n".join(parts),
        width=1120,
        height=620,
        title="Paired adequacy-gate intervention",
        description="Grouped bars show six of six gold cases accepted by both rules, while prover-only accepts sixteen of twenty-five mutants and the adequacy gate accepts zero.",
    )


def _factorial(data: dict[str, Any]) -> str:
    aggregate = data["factorial_2x2"]["aggregate_cells"]
    joint = aggregate["joint"]
    model_only = aggregate["model_only"]
    property_only = aggregate["property_only"]
    cells = [
        (230, 145, "No drift", "3/3 verify", "3/3 adequate", TEAL),
        (610, 145, "Property only", f'{property_only["static_pass"]}/{property_only["total"]} statically valid', "consistency catches it", RED),
        (230, 345, "Model only", f'{model_only["static_pass"]}/{model_only["total"]} statically valid', "consistency catches it", RED),
        (610, 345, "Joint drift", f'{joint["tamarin_verified"]}/{joint["total"]} verify', f'{joint["adequacy_pass"]}/{joint["total"]} adequate', BLUE),
    ]
    parts = [
        '  <text x="60" y="54" class="title">Why correlated drift evades internal consistency</text>',
        '  <text x="60" y="83" class="muted label">Payload-binding erasure across three protocol families</text>',
        '  <text x="145" y="235" text-anchor="middle" transform="rotate(-90 145 235)" class="label">Model-side binding</text>',
        '  <text x="555" y="580" text-anchor="middle" class="label">Property-side binding</text>',
        '  <text x="410" y="116" text-anchor="middle" class="muted small">preserved</text>',
        '  <text x="790" y="116" text-anchor="middle" class="muted small">erased</text>',
        '  <text x="190" y="238" text-anchor="end" class="muted small">preserved</text>',
        '  <text x="190" y="438" text-anchor="end" class="muted small">erased</text>',
    ]
    for x, y, heading, line1, line2, color in cells:
        parts.extend(
            [
                f'  <rect x="{x}" y="{y}" width="360" height="160" rx="12" fill="{PALE}" stroke="{color}" stroke-width="4"/>',
                f'  <rect x="{x}" y="{y}" width="10" height="160" rx="5" fill="{color}"/>',
                f'  <text x="{x + 35}" y="{y + 45}" class="label">{heading}</text>',
                f'  <text x="{x + 35}" y="{y + 82}" style="font-size:22px;font-weight:700;fill:{color}">{line1}</text>',
                f'  <text x="{x + 35}" y="{y + 116}" class="muted label">{line2}</text>',
            ]
        )
    parts.extend(
        [
            '  <path d="M 970 425 C 1030 425, 1030 325, 970 325" fill="none" stroke="#7c3aed" stroke-width="3" marker-end="url(#arrow)"/>',
            '  <defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" fill="#7c3aed"/></marker></defs>',
            '  <text x="1080" y="370" text-anchor="end" style="font-size:14px;font-weight:600;fill:#7c3aed">independent contract</text>',
            '  <text x="1080" y="392" text-anchor="end" class="muted small">restores the missing reference</text>',
            '  <text x="1080" y="615" text-anchor="end" class="muted small">Development mechanism evidence · no inferential p-value</text>',
        ]
    )
    return _svg(
        "\n".join(parts),
        width=1120,
        height=645,
        title="Two by two correlated drift mechanism",
        description="Single-sided payload erasure is rejected by consistency checks, while joint model and property erasure remains internally consistent and two of three cases verify despite zero satisfying the independent contract.",
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--analysis",
        type=Path,
        default=Path("artifacts/research/semantic-drift-extended-v2-analysis.json"),
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("artifacts/research/figures"),
    )
    args = parser.parse_args()
    data = json.loads(args.analysis.read_text(encoding="utf-8"))
    required = {
        "mutant_terminal_partition", "paired_gate_intervention", "factorial_2x2"
    }
    if not isinstance(data, dict) or not required.issubset(data):
        raise ValueError("analysis JSON is missing figure inputs")

    outputs = {
        "figure-1-terminal-partition.svg": _terminal_partition(data),
        "figure-2-paired-gate.svg": _paired_gate(data),
        "figure-3-correlated-drift-2x2.svg": _factorial(data),
    }
    for name, source in outputs.items():
        _write(args.output_dir / name, source)
    manifest = {
        "schema_version": "sylph-tr.semantic-drift-figures/1.0",
        "source": args.analysis.as_posix(),
        "source_sha256": _sha256(args.analysis),
        "source_semantic_result_sha256": data.get("source_semantic_result_sha256"),
        "figures": {
            name: _sha256(args.output_dir / name) for name in sorted(outputs)
        },
        "scope": "development mechanism evidence; not natural-generation accuracy",
    }
    _write(
        args.output_dir / "manifest.json",
        json.dumps(manifest, ensure_ascii=False, indent=2),
    )
    print(json.dumps(manifest, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
