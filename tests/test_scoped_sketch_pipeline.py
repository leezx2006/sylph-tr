import copy
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile

from sylph_tr.generation import (
    RuleSealConfig,
    compile_protocol_sketch,
    elaborate_scoped_protocol_ir,
    seal_compiled_protocol_rules,
)
from sylph_tr.generation.scoped_protocol_ir import _receive_bindings
from sylph_tr.generation.protocol_rule_sealer import _checkpoint_filename


ROOT = Path(__file__).resolve().parents[1]
FAKE_TAMARIN = ROOT / "tests" / "fake_tamarin.py"


def fake_tamarin_adapter(directory: Path) -> Path:
    if os.name == "nt":
        adapter = directory / "fake_tamarin.cmd"
        adapter.write_text(
            f'@echo off\r\n"{sys.executable}" "{FAKE_TAMARIN}" %*\r\n',
            encoding="utf-8",
        )
        return adapter
    adapter = directory / "fake_tamarin"
    shutil.copy2(FAKE_TAMARIN, adapter)
    adapter.chmod(adapter.stat().st_mode | stat.S_IXUSR)
    return adapter


def test_elaborator_emits_rule_local_typed_provenance() -> None:
    compiled = compile_protocol_sketch("signed_delivery/v1", {})

    scoped = compiled["scoped_ir"]

    assert scoped["derivability"]["passed"] is True
    bob = next(row for row in scoped["rules"] if row["transition_id"] == "bob_receive")
    payload = next(row for row in bob["context"] if row["symbol"] == "Payload")
    assert payload["term_ref"] == "Step_bob_receive::Payload"
    assert payload["type"] == "nonce"
    assert payload["origin"] == "received"
    assert any(
        row["term_ref"] == payload["term_ref"] and row["purpose"] == "event"
        for row in bob["uses"]
    )


def test_opaque_receive_cannot_invent_hidden_value() -> None:
    compiled = compile_protocol_sketch("signed_delivery/v1", {})
    broken = copy.deepcopy(compiled["protocol_dsl"])
    bob = next(row for row in broken["transitions"] if row["id"] == "bob_receive")
    bob["receive"] = {
        "kind": "hash",
        "term": {"kind": "variable", "name": "Payload", "type": "nonce"},
    }

    scoped = elaborate_scoped_protocol_ir(
        broken,
        rule_ast=compiled["rule_ast"],
        tamarin_plan=compiled["tamarin_plan"],
        protocol_dsl_sha256="0" * 64,
        model_sha256="1" * 64,
    )

    assert scoped["derivability"]["passed"] is False
    assert "derivability.noninvertible_receive_binding" in {
        row["code"] for row in scoped["derivability"]["violations"]
    }


def test_only_revealing_signing_exposes_the_signed_message() -> None:
    message = {"kind": "variable", "name": "payload", "type": "message"}
    key = {"kind": "long_term_private_key", "key_id": "signer"}

    ordinary_readable, ordinary_hidden = _receive_bindings(
        {"kind": "signature", "message": message, "key": key},
        path="receive",
        already_bound=set(),
        available_keys=set(),
    )
    revealing_readable, revealing_hidden = _receive_bindings(
        {"kind": "revealing_signature", "message": message, "key": key},
        path="receive",
        already_bound=set(),
        available_keys=set(),
    )

    assert ordinary_readable == []
    assert ordinary_hidden == [("payload", "receive.message")]
    assert revealing_readable == [("payload", "message", "receive.message")]
    assert revealing_hidden == []


def test_sid_inside_unopenable_ciphertext_is_rejected_before_tamarin() -> None:
    compiled = compile_protocol_sketch("signed_delivery/v1", {})
    broken = copy.deepcopy(compiled["protocol_dsl"])
    broken["terms"].append({"id": "sid", "type": "session_id", "owner": "Alice"})
    bob = next(row for row in broken["transitions"] if row["id"] == "bob_receive")
    bob["receive"] = {
        "kind": "asymmetric_encrypt",
        "message": {
            "kind": "variable",
            "name": "sid",
            "type": "session_id",
        },
        "key": {"kind": "public_key", "key_id": "alice_signing"},
    }

    scoped = elaborate_scoped_protocol_ir(
        broken,
        rule_ast=compiled["rule_ast"],
        tamarin_plan=compiled["tamarin_plan"],
        protocol_dsl_sha256="2" * 64,
        model_sha256="3" * 64,
    )

    hidden = [
        row
        for row in scoped["derivability"]["violations"]
        if row["code"] == "derivability.noninvertible_receive_binding"
    ]
    assert any(row["facts"].get("variable") == "sid" for row in hidden)


def test_every_elaborated_rule_is_tamarin_sealed_before_final_proof() -> None:
    compiled = compile_protocol_sketch("signed_delivery/v1", {})
    with tempfile.TemporaryDirectory() as temp_name:
        root = Path(temp_name)
        report = seal_compiled_protocol_rules(
            compiled,
            RuleSealConfig(
                tamarin=str(fake_tamarin_adapter(root)),
                artifact_dir=root / "seals",
                timeout_seconds=5,
            ),
        )

        assert report["passed"] is True
        assert report["expected_rule_count"] == 3
        assert report["sealed_rule_count"] == 3
        assert all(row["accepted"] for row in report["checkpoints"])
        assert all(Path(row["source_path"]).is_file() for row in report["checkpoints"])


def test_rule_sealer_never_invokes_tamarin_after_local_rejection() -> None:
    compiled = copy.deepcopy(compile_protocol_sketch("signed_delivery/v1", {}))
    compiled["scoped_ir"]["derivability"] = {
        "passed": False,
        "violations": [{"code": "derivability.unbound_use"}],
    }
    with tempfile.TemporaryDirectory() as temp_name:
        report = seal_compiled_protocol_rules(
            compiled,
            RuleSealConfig(
                tamarin="definitely-not-a-tamarin-binary",
                artifact_dir=Path(temp_name),
            ),
        )

    assert report["passed"] is False
    assert report["status"] == "local_derivability_rejected"
    assert report["tamarin_invoked"] is False


def test_rule_seal_checkpoint_filename_is_portable_and_hash_bound() -> None:
    long_name = (
        "SetupLtk_ThreeMessageLoginConfirmation"
        "AuthenticationSigningPrivateKey"
    )

    filename = _checkpoint_filename(3, long_name)

    assert len(filename) <= 48
    assert filename.startswith("003-")
    assert filename.endswith(".spthy")
    assert filename == _checkpoint_filename(3, long_name)
    assert filename != _checkpoint_filename(3, long_name + "Other")
