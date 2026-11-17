"""Command-line and CI entry point for the semantic-adequacy firewall."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Mapping

from .firewall import certify_tamarin_specification, render_firewall_audit_markdown


def _json_file(path: Path, label: str) -> Mapping[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, Mapping):
        raise ValueError(f"{label} must contain a JSON object")
    return value


def _resolve_text(request: Mapping[str, Any], inline: str, path_field: str, base: Path) -> str | None:
    value = request.get(inline)
    if isinstance(value, str):
        return value
    path_value = request.get(path_field)
    if isinstance(path_value, str) and path_value:
        path = (base / path_value).resolve()
        return path.read_text(encoding="utf-8")
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Certify a native Tamarin specification against an independent requirement contract."
    )
    parser.add_argument("--request", type=Path, required=True, help="JSON firewall request")
    parser.add_argument("--certificate", type=Path, required=True, help="output JSON certificate")
    parser.add_argument("--audit-report", type=Path, help="optional Markdown audit report")
    parser.add_argument(
        "--development-oracle",
        action="store_true",
        help="allow a non-adjudicated contract for development; publication_eligible remains false",
    )
    parser.add_argument(
        "--allow-nonpass",
        action="store_true",
        help="return exit code zero after writing a non-pass certificate",
    )
    args = parser.parse_args(argv)

    try:
        request_path = args.request.resolve()
        request = _json_file(request_path, "request")
        base = request_path.parent
        requirement_text = request.get("requirement_text")
        if not isinstance(requirement_text, str) or not requirement_text:
            raise ValueError("request.requirement_text must be non-empty text")
        contract = request.get("contract")
        if not isinstance(contract, Mapping):
            contract_path = request.get("contract_path")
            if not isinstance(contract_path, str) or not contract_path:
                raise ValueError("request must contain contract or contract_path")
            contract = _json_file((base / contract_path).resolve(), "contract")
        source = _resolve_text(request, "candidate_source", "candidate_path", base)
        if not isinstance(source, str) or not source.strip():
            raise ValueError("request must contain candidate_source or candidate_path")
        reference = _resolve_text(request, "reference_source", "reference_path", base)
        verifier_results = request.get("verifier_results")
        formal_evidence = request.get("formal_evidence")
        if not isinstance(formal_evidence, Mapping):
            evidence_path = request.get("formal_evidence_path")
            if isinstance(evidence_path, str) and evidence_path:
                formal_evidence = _json_file((base / evidence_path).resolve(), "formal evidence")
            else:
                formal_evidence = None
        oracle_evidence = request.get("oracle_evidence")
        if not isinstance(oracle_evidence, Mapping):
            oracle_path = request.get("oracle_evidence_path")
            if isinstance(oracle_path, str) and oracle_path:
                oracle_evidence = _json_file((base / oracle_path).resolve(), "oracle evidence")
            else:
                oracle_evidence = None
        certificate = certify_tamarin_specification(
            requirement_text=requirement_text,
            contract=contract,
            source=source,
            verifier_results=verifier_results if isinstance(verifier_results, Mapping) else None,
            formal_evidence=formal_evidence,
            reference_source=reference,
            candidate_label=str(request.get("candidate_label", "candidate.spthy")),
            require_candidate_blind=not args.development_oracle,
            oracle_evidence=oracle_evidence,
        )
        args.certificate.parent.mkdir(parents=True, exist_ok=True)
        args.certificate.write_text(
            json.dumps(certificate, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        if args.audit_report:
            args.audit_report.parent.mkdir(parents=True, exist_ok=True)
            args.audit_report.write_text(render_firewall_audit_markdown(certificate), encoding="utf-8")
        print(f"Semantic adequacy firewall: {certificate['decision'].upper()}")
        print(f"Certificate: {args.certificate}")
        if args.audit_report:
            print(f"Audit report: {args.audit_report}")
        return 0 if certificate["accepted"] or args.allow_nonpass else 3
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"semantic-adequacy firewall input error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
