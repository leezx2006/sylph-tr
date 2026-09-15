"""Run a reproducible real-Tamarin smoke test of the Semantic Action pipeline.

This intentionally does not manufacture semantic-fidelity evidence.  A valid
run must therefore reach ``semantic_fidelity_required`` only after every rule
is sealed and the executability and authentication lemmas are verified.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
SOURCE_ROOT = REPOSITORY_ROOT / "src"
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))

from sylph_tr.benchmark.semantic_action_pipeline import (
    SemanticActionPipelineConfig,
    run_semantic_action_pipeline,
)
from sylph_tr.generation.semantic_action_plan import (
    REQUIREMENT_ENVIRONMENT_VERSION,
    SEMANTIC_ACTION_PLAN_VERSION,
)
from sylph_tr.generation.signature_operator_search import (
    synthesize_signature_operator_graph,
)


def _atomic(kind: str) -> dict[str, str]:
    return {"kind": kind}


def signed_challenge_environment() -> dict[str, Any]:
    transcript = _atomic("Transcript")
    return {
        "schema_version": REQUIREMENT_ENVIRONMENT_VERSION,
        "protocol_id": "SignedChallenge",
        "roles": [
            {"id": "Alice", "initial_values": []},
            {"id": "Bob", "initial_values": []},
        ],
        "values": [
            {"id": "alice_id", "type": _atomic("Agent"), "creator": None, "public": True},
            {"id": "bob_id", "type": _atomic("Agent"), "creator": None, "public": True},
            {"id": "challenge", "type": _atomic("Challenge"), "creator": "Bob", "public": False},
            {"id": "auth_transcript", "type": transcript, "creator": None, "public": False},
            {
                "id": "alice_signature",
                "type": {"kind": "Signature", "signer": "Alice", "message_type": transcript},
                "creator": None,
                "public": False,
            },
            {
                "id": "verified_auth",
                "type": {"kind": "Verified", "message_type": transcript},
                "creator": None,
                "public": False,
            },
        ],
        "keys": [
            {
                "id": "alice_sk",
                "kind": "signing_private",
                "owner": "Alice",
                "owners": [],
                "trust_source": "initial",
            },
            {
                "id": "alice_pk",
                "kind": "verification_public",
                "owner": "Alice",
                "owners": [],
                "trust_source": "registered",
            },
        ],
        "messages": [
            {
                "id": "ChallengeMessage",
                "sender": "Bob",
                "receiver": "Alice",
                "fields": ["challenge"],
            },
            {
                "id": "AuthenticationMessage",
                "sender": "Alice",
                "receiver": "Bob",
                "fields": ["alice_signature"],
            },
        ],
        "states": [
            {
                "id": "PendingChallenge",
                "owner": "Bob",
                "access_roles": ["Bob"],
                "persistent": False,
                "initial": False,
                "fields": ["challenge"],
            }
        ],
        "events": [
            {
                "id": "AliceRunning",
                "kind": "running",
                "arguments": ["alice_id", "bob_id", "challenge", "auth_transcript"],
                "guard_verified": [],
            },
            {
                "id": "BobCommit",
                "kind": "commit",
                "arguments": ["alice_id", "bob_id", "challenge", "auth_transcript"],
                "guard_verified": ["verified_auth"],
            },
        ],
        "security_goals": [
            {
                "id": "InjectiveAgreement",
                "kind": "injective_agreement",
                "running_event": "AliceRunning",
                "commit_event": "BobCommit",
                "secret_ref": None,
            }
        ],
    }


def signed_challenge_plan() -> dict[str, Any]:
    return {
        "schema_version": SEMANTIC_ACTION_PLAN_VERSION,
        "protocol_id": "SignedChallenge",
        "steps": [
            {
                "step_id": "BobChallenge",
                "role": "Bob",
                "operations": [
                    {"kind": "fresh_value", "value_ref": "challenge"},
                    {"kind": "create_state", "state_id": "PendingChallenge"},
                    {"kind": "send_message", "message_id": "ChallengeMessage"},
                ],
            },
            {
                "step_id": "AliceResponse",
                "role": "Alice",
                "operations": [
                    {"kind": "receive_message", "message_id": "ChallengeMessage"},
                    {
                        "kind": "build_transcript",
                        "output_ref": "auth_transcript",
                        "components": ["alice_id", "bob_id", "challenge"],
                    },
                    {
                        "kind": "sign_registered",
                        "key_ref": "alice_sk",
                        "message_ref": "auth_transcript",
                        "output_ref": "alice_signature",
                    },
                    {"kind": "emit_running", "event_id": "AliceRunning"},
                    {"kind": "send_message", "message_id": "AuthenticationMessage"},
                ],
            },
            {
                "step_id": "BobAccept",
                "role": "Bob",
                "operations": [
                    {"kind": "consume_state", "state_id": "PendingChallenge"},
                    {"kind": "receive_message", "message_id": "AuthenticationMessage"},
                    {
                        "kind": "build_transcript",
                        "output_ref": "auth_transcript",
                        "components": ["alice_id", "bob_id", "challenge"],
                    },
                    {
                        "kind": "verify_registered_signature",
                        "key_ref": "alice_pk",
                        "message_ref": "auth_transcript",
                        "signature_ref": "alice_signature",
                        "output_ref": "verified_auth",
                    },
                    {"kind": "emit_commit", "event_id": "BobCommit"},
                    {"kind": "terminate"},
                ],
            },
        ],
    }


def signed_challenge_operator_environment() -> dict[str, Any]:
    """Add only the closed semantic relations consumed by the operator composer."""

    environment = signed_challenge_environment()
    environment["semantic_relations"] = {
        "transcripts": {
            "auth_transcript": ["alice_id", "bob_id", "challenge"]
        },
        "hash_bindings": {},
        "authentications": {
            "verified_auth": {
                "kind": "signature",
                "producer_role": "Alice",
                "verifier_role": "Bob",
                "message_ref": "auth_transcript",
                "evidence_ref": "alice_signature"
            }
        },
        "dh_exchanges": {}
    }
    return environment


def _write_json(path: Path, value: Any) -> None:
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tamarin", default="tools/environment/tamarin-wsl.cmd")
    parser.add_argument(
        "--artifact-dir",
        type=Path,
        default=Path("artifacts/semantic-action-pipeline-20260901"),
    )
    parser.add_argument("--run-id", default="real-tamarin-no-fidelity")
    parser.add_argument("--rule-seal-timeout", type=float, default=180.0)
    parser.add_argument("--static-timeout", type=float, default=180.0)
    parser.add_argument("--proof-timeout", type=float, default=180.0)
    parser.add_argument(
        "--executable-operator",
        action="store_true",
        help="compose the plan with host-owned executable operators",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    operator_composition = None
    if args.executable_operator:
        source_environment = signed_challenge_operator_environment()
        operator_composition = synthesize_signature_operator_graph(
            source_environment
        )
        if operator_composition.get("supported") is not True:
            raise SystemExit(
                "operator composition failed: "
                + json.dumps(
                    operator_composition.get("diagnostics", []),
                    ensure_ascii=False,
                )
            )
        environment = operator_composition["augmented_requirement_environment"]
        plan = operator_composition["semantic_action_plan"]
    else:
        environment = signed_challenge_environment()
        plan = signed_challenge_plan()
    run_dir = args.artifact_dir / args.run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    _write_json(run_dir / "requirement-environment.json", environment)
    _write_json(run_dir / "semantic-action-plan.json", plan)
    if operator_composition is not None:
        _write_json(run_dir / "operator-composition.json", operator_composition)
    result = run_semantic_action_pipeline(
        run_id=args.run_id,
        requirement_environment=environment,
        semantic_action_plan=plan,
        operator_composition=operator_composition,
        config=SemanticActionPipelineConfig(
            tamarin=args.tamarin,
            artifact_dir=args.artifact_dir,
            rule_seal_timeout_seconds=args.rule_seal_timeout,
            static_timeout_seconds=args.static_timeout,
            proof_timeout_seconds=args.proof_timeout,
        ),
    )
    result_path = run_dir / "result.json"
    manifest = {
        "schema_version": "sylph-tr.semantic-action-real-smoke-manifest/1.0",
        "run_id": args.run_id,
        "tamarin": args.tamarin,
        "generation_mode": (
            "signature_operator_graph_search"
            if args.executable_operator
            else "legacy_handwritten_plan"
        ),
        "result_path": str(result_path),
        "result_file_sha256": hashlib.sha256(result_path.read_bytes()).hexdigest(),
        "status": result.get("status"),
        "accepted": result.get("accepted") is True,
        "semantic_fidelity_passed": result.get("semantic_fidelity_passed") is True,
        "executability_proved": result.get("executability_proved") is True,
        "security_goal_proved": result.get("security_goal_proved") is True,
        "operator_ids": (
            list(operator_composition.get("operator_ids", []))
            if operator_composition is not None
            else []
        ),
        "operator_action_provenance_count": len(
            result.get("typed_action_ir", {}).get("operator_action_provenance", [])
        ),
        "interpretation": (
            "Real-Tamarin verifier smoke. Absence of independent semantic-fidelity "
            "evidence is expected and must prevent strict acceptance."
        ),
    }
    _write_json(run_dir / "run-manifest.json", manifest)
    print(json.dumps(manifest, ensure_ascii=False, indent=2))
    expected = (
        result.get("status") == "semantic_fidelity_required"
        and result.get("executability_proved") is True
        and result.get("security_goal_proved") is True
        and result.get("semantic_fidelity_passed") is False
        and result.get("accepted") is False
    )
    return 0 if expected else 1


if __name__ == "__main__":
    raise SystemExit(main())
