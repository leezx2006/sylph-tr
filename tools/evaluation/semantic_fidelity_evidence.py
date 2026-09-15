"""Generate evaluator keys and sign independently produced fidelity reports.

Keep the private key outside experiment output directories.  Experiment runners
receive only the generated trust store containing the public key.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
from typing import Any, Mapping

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.benchmark.paper_b_security_endpoint import (  # noqa: E402
    SEMANTIC_FIDELITY_TRUST_STORE_SCHEMA,
    make_semantic_fidelity_evidence,
    paper_b_property_bundle,
    semantic_fidelity_key_id,
)
from sylph_tr.benchmark.semantic_action_pipeline import (  # noqa: E402
    REQUIRED_SEMANTIC_FIDELITY_CHECKS,
    make_semantic_action_fidelity_evidence,
    semantic_action_fidelity_binding,
)
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan  # noqa: E402


def _write_private(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raise FileExistsError(f"refusing to overwrite private key: {path}")
    path.write_bytes(payload)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def generate(args: argparse.Namespace) -> int:
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    _write_private(args.private_key.resolve(), private_pem)
    trust_store = {
        "schema_version": SEMANTIC_FIDELITY_TRUST_STORE_SCHEMA,
        "evaluators": [
            {
                "evaluator": args.evaluator,
                "key_id": semantic_fidelity_key_id(private_key.public_key()),
                "public_key_pem": public_pem,
            }
        ],
    }
    args.trust_store.resolve().parent.mkdir(parents=True, exist_ok=True)
    args.trust_store.resolve().write_text(
        json.dumps(trust_store, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return 0


def sign(args: argparse.Namespace) -> int:
    source = args.source.resolve().read_text(encoding="utf-8")
    task = json.loads(args.task.resolve().read_text(encoding="utf-8"))
    report = json.loads(args.report.resolve().read_text(encoding="utf-8"))
    if not isinstance(task, Mapping) or not isinstance(report, Mapping):
        raise ValueError("task and report must be JSON objects")
    if report.get("evaluator") != args.evaluator:
        raise ValueError("report evaluator does not match --evaluator")
    candidate_sha256 = hashlib.sha256(source.encode("utf-8")).hexdigest()
    if report.get("candidate_sha256") != candidate_sha256:
        raise ValueError("report candidate hash does not match source")
    checks = report.get("checks")
    if not isinstance(checks, Mapping):
        raise ValueError("report checks must be an object")
    report_bytes = args.report.resolve().read_bytes()
    evidence = make_semantic_fidelity_evidence(
        source,
        paper_b_property_bundle(task),
        checks={str(key): value is True for key, value in checks.items()},
        evaluator=args.evaluator,
        signing_private_key=args.private_key.resolve().read_bytes(),
        evaluation_report_sha256=hashlib.sha256(report_bytes).hexdigest(),
    )
    args.output.resolve().parent.mkdir(parents=True, exist_ok=True)
    args.output.resolve().write_text(
        json.dumps(evidence, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return 0


def sign_semantic_action(args: argparse.Namespace) -> int:
    environment = json.loads(args.requirement_environment.resolve().read_text(encoding="utf-8"))
    plan = json.loads(args.semantic_action_plan.resolve().read_text(encoding="utf-8"))
    report_path = args.report.resolve()
    report = json.loads(report_path.read_text(encoding="utf-8"))
    if not isinstance(environment, Mapping) or not isinstance(plan, Mapping) or not isinstance(report, Mapping):
        raise ValueError("requirement environment, Semantic Action Plan, and report must be JSON objects")
    projection = compile_semantic_action_plan(plan, environment)
    binding = semantic_action_fidelity_binding(projection)
    if report.get("evaluator") != args.evaluator:
        raise ValueError("report evaluator does not match --evaluator")
    report_binding = report.get("binding")
    if not isinstance(report_binding, Mapping) or dict(report_binding) != binding:
        raise ValueError("report binding does not match the deterministic candidate artifacts")
    checks = report.get("checks")
    if not isinstance(checks, Mapping):
        raise ValueError("report checks must be an object")
    if set(checks) != set(REQUIRED_SEMANTIC_FIDELITY_CHECKS):
        raise ValueError("report checks must exactly match the semantic-action fidelity contract")
    evidence = make_semantic_action_fidelity_evidence(
        binding,
        checks={str(name): value is True for name, value in checks.items()},
        evaluator=args.evaluator,
        signing_private_key=args.private_key.resolve().read_bytes(),
        evaluation_report_sha256=hashlib.sha256(report_path.read_bytes()).hexdigest(),
    )
    args.output.resolve().parent.mkdir(parents=True, exist_ok=True)
    args.output.resolve().write_text(
        json.dumps(evidence, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    keygen = commands.add_parser("generate-key")
    keygen.add_argument("--evaluator", required=True)
    keygen.add_argument("--private-key", type=Path, required=True)
    keygen.add_argument("--trust-store", type=Path, required=True)
    keygen.set_defaults(handler=generate)
    signer = commands.add_parser("sign")
    signer.add_argument("--evaluator", required=True)
    signer.add_argument("--private-key", type=Path, required=True)
    signer.add_argument("--source", type=Path, required=True)
    signer.add_argument("--task", type=Path, required=True)
    signer.add_argument("--report", type=Path, required=True)
    signer.add_argument("--output", type=Path, required=True)
    signer.set_defaults(handler=sign)
    action_signer = commands.add_parser("sign-semantic-action")
    action_signer.add_argument("--evaluator", required=True)
    action_signer.add_argument("--private-key", type=Path, required=True)
    action_signer.add_argument("--requirement-environment", type=Path, required=True)
    action_signer.add_argument("--semantic-action-plan", type=Path, required=True)
    action_signer.add_argument("--report", type=Path, required=True)
    action_signer.add_argument("--output", type=Path, required=True)
    action_signer.set_defaults(handler=sign_semantic_action)
    args = parser.parse_args()
    return int(args.handler(args))


if __name__ == "__main__":
    raise SystemExit(main())
