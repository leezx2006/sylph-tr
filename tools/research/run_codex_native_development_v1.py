#!/usr/bin/env python3
"""Generate the frozen Paper-A development candidates with GPT-5.6 Sol.

Only the public candidate-free design is read. Each requirement receives
exactly one model call. Generation failures remain scheduled and are retained
in the denominator. Existing terminal records are immutable on resume.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
from typing import Any, Mapping

from sylph_tr.benchmark.codex_cli_provider import CodexCliProvider


ROOT = Path(__file__).resolve().parents[2]
SCHEMA_VERSION = "sylph-tr.codex-native-development-generation/1.0"
DEFAULT_DESIGN = ROOT / "benchmarks/semantic-drift/paper-a-development-32-v1-public.json"
DEFAULT_OUTPUT = ROOT / "artifacts/research/paper-a-codex-native-development-v1"


RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["model_spthy", "generation_notes", "modeling_assumptions"],
    "properties": {
        "model_spthy": {"type": "string", "minLength": 1},
        "generation_notes": {"type": "string"},
        "modeling_assumptions": {
            "type": "array",
            "items": {"type": "string"},
        },
    },
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def canonical_hash(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(
            value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    ).hexdigest()


def file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(
        json.dumps(value, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    os.replace(temporary, path)


def write_text(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(value, encoding="utf-8", newline="\n")
    os.replace(temporary, path)


def load_design(path: Path) -> dict[str, Any]:
    design = json.loads(path.read_text(encoding="utf-8"))
    requirements = design.get("requirements") if isinstance(design, Mapping) else None
    if not isinstance(requirements, list) or len(requirements) != 32:
        raise ValueError("the frozen development design must contain exactly 32 cases")
    case_ids: set[str] = set()
    families: set[str] = set()
    for row in requirements:
        if not isinstance(row, Mapping):
            raise ValueError("requirement rows must be objects")
        case_id = row.get("case_id")
        family = row.get("family")
        packet = row.get("input_packet")
        if (
            not isinstance(case_id, str)
            or not case_id
            or case_id in case_ids
            or not isinstance(family, str)
            or row.get("split") != "development"
            or not isinstance(packet, Mapping)
            or row.get("input_packet_sha256") != canonical_hash(packet)
        ):
            raise ValueError(f"invalid or unbound requirement row: {case_id}")
        case_ids.add(case_id)
        families.add(family)
    if len(families) < 8:
        raise ValueError("development design must cover at least eight protocol families")
    return dict(design)


def prompt_messages(row: Mapping[str, Any]) -> list[dict[str, str]]:
    packet = row["input_packet"]
    system = (
        "You generate security-protocol specifications directly in native Tamarin syntax. "
        "Return a single self-contained .spthy theory, not a DSL, explanation, Markdown fence, "
        "patch, or pseudocode. Do not use include files, process syntax, custom equations, or "
        "undeclared functions. Use standard Tamarin builtins only. Preserve every stated identity, "
        "session, payload, freshness, compromise, and temporal requirement. Include at least one "
        "honest exists-trace lemma and explicit security lemmas. Never claim that Tamarin verified it."
    )
    user = json.dumps(
        {
            "case_id": row["case_id"],
            "protocol_id": row["protocol_id"],
            "family": row["family"],
            "requirement": packet,
            "output_contract": {
                "model_spthy": "raw native Tamarin source only",
                "generation_notes": "brief modeling summary without a verification claim",
                "modeling_assumptions": "explicit assumptions introduced by the model",
            },
        },
        ensure_ascii=False,
        sort_keys=True,
    )
    return [{"role": "system", "content": system}, {"role": "user", "content": user}]


def validate_model_source(value: Any) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("model_spthy is empty")
    source = value.strip() + "\n"
    if "```" in source:
        raise ValueError("model_spthy contains a Markdown fence")
    if not source.lstrip().startswith("theory "):
        raise ValueError("model_spthy does not start with a Tamarin theory")
    if "\nbegin" not in source or not source.rstrip().endswith("end"):
        raise ValueError("model_spthy lacks the native begin/end envelope")
    return source


def git_snapshot() -> dict[str, Any]:
    def command(*args: str) -> str:
        completed = subprocess.run(
            ["git", *args],
            cwd=ROOT,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        return completed.stdout.strip()

    status = command("status", "--porcelain=v1")
    return {
        "head": command("rev-parse", "HEAD"),
        "branch": command("branch", "--show-current"),
        "dirty": bool(status),
        "status_sha256": hashlib.sha256(status.encode("utf-8")).hexdigest(),
    }


def build_manifest(
    *, design_path: Path, design: Mapping[str, Any], output: Path, model: str,
    reasoning_effort: str, cli_path: Path, records: list[dict[str, Any]],
) -> dict[str, Any]:
    by_case = {row["case_id"]: row for row in records}
    candidates: list[dict[str, Any]] = []
    for requirement in design["requirements"]:
        record = by_case.get(requirement["case_id"])
        if record is None:
            continue
        candidate = {
            "case_id": requirement["case_id"],
            "requirement_case_id": requirement["case_id"],
            "family": requirement["family"],
            "public_requirement_sha256": requirement["input_packet_sha256"],
            "generation_status": record["status"],
            "generation_record_sha256": record["record_sha256"],
        }
        if record["status"] == "succeeded":
            candidate.update(
                {
                    "filename": record["filename"],
                    "source_path": record["source_path"],
                    "source_sha256": record["source_sha256"],
                    "generation_notes": record["generation_notes"],
                    "modeling_assumptions": record["modeling_assumptions"],
                }
            )
        else:
            candidate["generation_error"] = record.get("error")
        candidates.append(candidate)
    manifest = {
        "schema_version": "sylph-tr.native-tamarin-generation-manifest/1.1",
        "generated_at_utc": utc_now(),
        "model": model,
        "reasoning_effort": reasoning_effort,
        "provider": "codex_app_cli",
        "runtime": {
            "cli_path": str(cli_path.resolve()),
            "cli_sha256": file_hash(cli_path.resolve()),
        },
        "source_design": {
            "path": design_path.resolve().relative_to(ROOT).as_posix(),
            "file_sha256": file_hash(design_path),
            "design_sha256": design.get("design_sha256"),
            "requirement_count": len(design["requirements"]),
            "family_count": len({row["family"] for row in design["requirements"]}),
            "split": "development",
        },
        "generation_mode": "direct_native_tamarin",
        "candidate_blind_attestation": {
            "attested": True,
            "public_inputs_used": [
                "case_id", "protocol_id", "family", "input_packet", "input_packet_sha256"
            ],
            "private_oracle_accessed": False,
            "private_contract_accessed": False,
            "contract_content_used": False,
            "protocol_dsl_used": False,
            "reference_candidate_used": False,
            "tamarin_result_claimed": False,
            "tools_allowed_to_generator": False,
            "statement": (
                "Each candidate was generated from one public development requirement only. "
                "The generator had no tool access and no candidate-independent contract, private "
                "oracle, reference candidate, or Tamarin result in context."
            ),
        },
        "scheduled": len(design["requirements"]),
        "completed_generation_records": len(records),
        "generation_succeeded": sum(row["status"] == "succeeded" for row in records),
        "generation_failed": sum(row["status"] == "failed" for row in records),
        "candidates": candidates,
        "code_snapshot": {
            "git": git_snapshot(),
            "provider_sha256": file_hash(ROOT / "src/sylph_tr/benchmark/codex_cli_provider.py"),
            "runner_sha256": file_hash(Path(__file__).resolve()),
        },
    }
    manifest["manifest_content_sha256"] = canonical_hash(manifest)
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--design", type=Path, default=DEFAULT_DESIGN)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--cli-path", type=Path, required=True)
    parser.add_argument("--model", default="gpt-5.6-sol")
    parser.add_argument("--reasoning-effort", default="low")
    parser.add_argument("--timeout-seconds", type=int, default=900)
    parser.add_argument("--preflight-only", action="store_true")
    args = parser.parse_args()

    design_path = args.design.resolve()
    if ROOT.resolve() not in design_path.parents:
        raise ValueError("design must be inside the repository")
    design = load_design(design_path)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    records_path = output / "generation-records.json"
    records = (
        json.loads(records_path.read_text(encoding="utf-8"))
        if records_path.is_file()
        else []
    )
    if not isinstance(records, list):
        raise ValueError("generation records must be a list")
    seen = {row["case_id"] for row in records if isinstance(row, Mapping)}
    if len(seen) != len(records):
        raise ValueError("generation records contain duplicate or malformed case IDs")

    preflight = {
        "schema_version": SCHEMA_VERSION,
        "checked_at": utc_now(),
        "status": "ready" if len(design["requirements"]) == 32 else "blocked",
        "design_path": design_path.relative_to(ROOT).as_posix(),
        "design_file_sha256": file_hash(design_path),
        "design_sha256": design.get("design_sha256"),
        "requirement_count": len(design["requirements"]),
        "family_count": len({row["family"] for row in design["requirements"]}),
        "cli_path": str(args.cli_path.resolve()),
        "cli_exists": args.cli_path.resolve().is_file(),
        "cli_sha256": file_hash(args.cli_path.resolve()) if args.cli_path.resolve().is_file() else None,
        "already_terminal": len(records),
        "remaining": len(design["requirements"]) - len(records),
        "model": args.model,
        "reasoning_effort": args.reasoning_effort,
    }
    write_json(output / "PREFLIGHT.json", preflight)
    if not preflight["cli_exists"]:
        raise FileNotFoundError(f"Codex CLI not found: {args.cli_path}")
    if args.preflight_only:
        print(json.dumps(preflight, ensure_ascii=False, indent=2))
        return 0

    provider = CodexCliProvider(
        cli_path=args.cli_path,
        artifacts_root=output / "provider-evidence",
        model=args.model,
        reasoning_effort=args.reasoning_effort,
    )
    provider._model_call_context.model_call_budget = 1
    for index, row in enumerate(design["requirements"], start=1):
        case_id = row["case_id"]
        if case_id in seen:
            continue
        print(f"[{index}/32] {case_id}", flush=True)
        provider._model_call_context.workflow_id = case_id
        provider._model_call_context.node = "native_candidate_generation"
        provider._model_call_context.purpose = "paper_a_development_candidate"
        provider._model_call_context.round_index = 0
        started_at = utc_now()
        try:
            result = provider.call_json(
                messages=prompt_messages(row),
                response_schema=RESPONSE_SCHEMA,
                timeout_seconds=args.timeout_seconds,
            )
            source = validate_model_source(result.get("model_spthy"))
            filename = f"{case_id}.spthy"
            source_path = output / "candidates" / filename
            write_text(source_path, source)
            ledger = provider._model_ledger_snapshot(case_id)
            record = {
                "case_id": case_id,
                "family": row["family"],
                "public_requirement_sha256": row["input_packet_sha256"],
                "status": "succeeded",
                "started_at": started_at,
                "completed_at": utc_now(),
                "filename": filename,
                "source_path": source_path.relative_to(ROOT).as_posix(),
                "source_sha256": file_hash(source_path),
                "generation_notes": str(result.get("generation_notes") or ""),
                "modeling_assumptions": list(result.get("modeling_assumptions") or []),
                "model_call_evidence_root_sha256": ledger["model_call_evidence_root_sha256"],
                "model_usage_summary": ledger["model_usage_summary"],
            }
        except Exception as exc:
            ledger = provider._model_ledger_snapshot(case_id)
            record = {
                "case_id": case_id,
                "family": row["family"],
                "public_requirement_sha256": row["input_packet_sha256"],
                "status": "failed",
                "started_at": started_at,
                "completed_at": utc_now(),
                "error": f"{type(exc).__name__}: {exc}",
                "model_call_evidence_root_sha256": ledger["model_call_evidence_root_sha256"],
                "model_usage_summary": ledger["model_usage_summary"],
            }
        record["record_sha256"] = canonical_hash(record)
        records.append(record)
        seen.add(case_id)
        write_json(records_path, records)
        write_json(
            output / "generation-manifest.json",
            build_manifest(
                design_path=design_path,
                design=design,
                output=output,
                model=args.model,
                reasoning_effort=args.reasoning_effort,
                cli_path=args.cli_path,
                records=records,
            ),
        )

    manifest = build_manifest(
        design_path=design_path,
        design=design,
        output=output,
        model=args.model,
        reasoning_effort=args.reasoning_effort,
        cli_path=args.cli_path,
        records=records,
    )
    write_json(output / "generation-manifest.json", manifest)
    print(
        json.dumps(
            {
                "scheduled": manifest["scheduled"],
                "generation_succeeded": manifest["generation_succeeded"],
                "generation_failed": manifest["generation_failed"],
                "output": str(output),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
