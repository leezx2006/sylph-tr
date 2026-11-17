"""Static semantic-smell audit for LLM-generated Tamarin theories.

This is deliberately a pre-verifier triage tool, not a replacement for Tamarin.
It accepts .spthy files, CrypFormBench JSON bundles, or directories containing
either format and emits a machine-readable JSON report.
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Iterator


SEVERITY_WEIGHT = {"info": 0, "low": 1, "medium": 3, "high": 7, "critical": 12}
PSEUDO_SYNTAX = {
    "pseudo_types": r"(?im)^\s*(?:types?|sorts?|variables?|free variables?)\s*:",
    "pseudo_channels": r"(?im)^\s*channels?\s*:",
    "pseudo_adversary": r"(?im)^\s*(?:adversary|knowledge)\s*:",
    "imperative_control_flow": r"(?im)^\s*(?:if\b|else\b|where\b)",
}


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    message: str
    evidence: str = ""


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//.*?$", "", text, flags=re.M)


def find_longest_string(value: object) -> str | None:
    strings: list[str] = []

    def walk(node: object) -> None:
        if isinstance(node, str):
            strings.append(node)
        elif isinstance(node, dict):
            for child in node.values():
                walk(child)
        elif isinstance(node, list):
            for child in node:
                walk(child)

    walk(value)
    return max(strings, key=len) if strings else None


def artifacts_from_json(path: Path) -> Iterator[tuple[str, str, str]]:
    with path.open("r", encoding="utf-8") as handle:
        root = json.load(handle)

    def walk(node: object, trail: str = "") -> Iterator[tuple[str, str, str]]:
        if isinstance(node, dict):
            for key, value in node.items():
                next_trail = f"{trail}/{key}" if trail else str(key)
                if str(key).lower().endswith(".spthy"):
                    text = find_longest_string(value)
                    if text:
                        yield next_trail, text, str(path)
                else:
                    yield from walk(value, next_trail)
        elif isinstance(node, list):
            for index, value in enumerate(node):
                yield from walk(value, f"{trail}[{index}]")

    yield from walk(root)


def iter_artifacts(inputs: Iterable[Path]) -> Iterator[tuple[str, str, str]]:
    seen: set[Path] = set()
    for raw in inputs:
        candidates = raw.rglob("*") if raw.is_dir() else [raw]
        for path in candidates:
            if path in seen or not path.is_file():
                continue
            seen.add(path)
            suffix = path.suffix.lower()
            if suffix == ".spthy":
                yield path.name, path.read_text(encoding="utf-8"), str(path)
            elif suffix == ".json":
                try:
                    yield from artifacts_from_json(path)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    continue


def _event_names(block: str) -> set[str]:
    return set(re.findall(r"\b([A-Z][A-Za-z0-9_]*)\s*\(", block))


def audit_text(text: str) -> list[Finding]:
    clean = strip_comments(text)
    findings: list[Finding] = []

    def add(code: str, severity: str, message: str, evidence: str = "") -> None:
        findings.append(Finding(code, severity, message, evidence[:240]))

    for token in ("theory", "begin", "end"):
        if not re.search(rf"(?im)^\s*{token}\b", clean):
            add(f"missing_{token}", "high", f"Missing top-level '{token}' declaration.")

    for code, pattern in PSEUDO_SYNTAX.items():
        match = re.search(pattern, clean)
        if match:
            add(code, "high", "Likely pseudo-Tamarin syntax generated from another language.", match.group(0).strip())

    if not re.search(r"\bOut\s*\(", clean):
        add("no_network_output", "high", "No Out(...) fact: the modeled network/adversary interface may be absent.")
    if not re.search(r"\bIn\s*\(", clean):
        add("no_network_input", "medium", "No In(...) fact: the adversary-controlled receive path may be absent.")

    action_blocks = re.findall(r"--\s*\[(.*?)\]\s*(?:->|-->)", clean, flags=re.S)
    produced_events: set[str] = set()
    for block in action_blocks:
        produced_events |= _event_names(block)

    lemma_pattern = re.compile(
        r"(?ims)^\s*lemma\s+([^:\n]+?)\s*(?:\[[^\]]*\])?\s*:\s*(.*?)"
        r"(?=^\s*(?:lemma|rule|restriction|end)\b|\Z)"
    )
    lemmas = list(lemma_pattern.finditer(clean))
    if not lemmas:
        add("no_lemma", "high", "No parseable lemma found.")

    has_reachability = False
    for match in lemmas:
        name = match.group(1).strip().strip('"')
        body = match.group(2)
        if re.search(r"\bexists-trace\b", body, flags=re.I):
            has_reachability = True
        references = set(re.findall(r"\b([A-Z][A-Za-z0-9_]*)\s*\([^)]*\)\s*@", body))
        undefined = sorted(references - produced_events - {"K"})
        for event in undefined:
            add(
                "unreachable_lemma_event",
                "critical",
                f"Lemma '{name}' references event '{event}', but no rule action produces it; proof may be vacuous.",
                event,
            )
        if not references and not re.search(r"\bexists-trace\b", body, flags=re.I):
            add("lemma_without_trace_event", "high", f"Lemma '{name}' has no recognizable trace event.")
    if lemmas and not has_reachability:
        add("missing_reachability_lemma", "medium", "No exists-trace sanity lemma found; protocol/event reachability is unchecked.")

    fresh_names = set(re.findall(r"\bFr\s*\(\s*~([A-Za-z][A-Za-z0-9_]*)\s*\)", clean))
    tilde_names = set(re.findall(r"~([A-Za-z][A-Za-z0-9_]*)", clean))
    for name in sorted(tilde_names - fresh_names):
        add("fresh_without_source", "critical", f"Fresh variable '~{name}' is used but never sourced by Fr(~{name}).", f"~{name}")

    rule_pattern = re.compile(r"(?ims)^\s*rule\s+([^:\n]+)\s*:\s*(.*?)(?=^\s*(?:rule|lemma|restriction|end)\b|\Z)")
    for match in rule_pattern.finditer(clean):
        rule_name = match.group(1).strip()
        block = match.group(2)
        action = re.search(r"--\s*\[(.*?)\]\s*(?:->|-->)", block, flags=re.S)
        rhs = re.search(r"(?:->|-->)\s*\[(.*?)\]", block, flags=re.S)
        if not action or not rhs:
            continue
        action_text, rhs_text = action.group(1), rhs.group(1)
        for secret_kind in ("Secret", "SecretKey"):
            for term in re.findall(rf"\b{secret_kind}\s*\(\s*([^,\)]+)", action_text):
                normalized = re.escape(re.sub(r"\s+", "", term))
                rhs_compact = re.sub(r"\s+", "", rhs_text)
                if re.search(rf"\bOut\({normalized}\)", rhs_compact):
                    add(
                        "declared_secret_output",
                        "critical",
                        f"Rule '{rule_name}' both marks and directly outputs the same secret term.",
                        term.strip(),
                    )

        lhs = re.search(r"^\s*\[(.*?)\]\s*--", block, flags=re.S)
        if lhs:
            lhs_facts = [x for x in re.findall(r"(?<![!A-Za-z0-9_])([A-Z][A-Za-z0-9_]*\s*\([^\]]*?\))", lhs.group(1))]
            for fact in lhs_facts:
                compact_fact = re.sub(r"\s+", "", fact)
                if compact_fact in re.sub(r"\s+", "", rhs_text) and not fact.lstrip().startswith("!"):
                    add("linear_state_reproduced", "low", f"Rule '{rule_name}' reproduces a consumed fact; check replay/state-loop intent.", fact.strip())

    # Deduplicate identical signals generated by permissive regexes.
    return list(dict.fromkeys(findings))


def audit(inputs: Iterable[Path]) -> dict[str, object]:
    records = []
    counts: Counter[str] = Counter()
    severity_counts: Counter[str] = Counter()
    total_risk = 0
    for artifact_id, text, source in iter_artifacts(inputs):
        findings = audit_text(text)
        risk = sum(SEVERITY_WEIGHT[item.severity] for item in findings)
        total_risk += risk
        counts.update(item.code for item in findings)
        severity_counts.update(item.severity for item in findings)
        records.append(
            {
                "artifact_id": artifact_id,
                "source": source,
                "chars": len(text),
                "risk_score": risk,
                "findings": [asdict(item) for item in findings],
            }
        )
    return {
        "schema_version": "0.1.0",
        "method": "static-preverifier-triage",
        "limitations": "Heuristic signals only; run Tamarin and expert semantic review before drawing security conclusions.",
        "summary": {
            "artifacts": len(records),
            "artifacts_with_findings": sum(bool(item["findings"]) for item in records),
            "total_risk_score": total_risk,
            "severity_counts": dict(severity_counts),
            "finding_counts": dict(counts.most_common()),
        },
        "artifacts": records,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", nargs="+", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    report = audit(args.inputs)
    rendered = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered + "\n", encoding="utf-8")
    print(json.dumps(report["summary"], ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
