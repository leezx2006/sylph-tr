"""Exercise the V8 release entry point without model downloads or a GPU."""
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("v8_runner", ROOT / "deploy/v8/run.py")
v8 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v8)


def example():
    path = ROOT / "examples/lora-v8"
    return [path / (key + ".json") for key in v8.KEYS[:2]]


def test_pack_uses_registered_manual_fragments_and_roundtrips(tmp_path):
    db_path = tmp_path / "rag.sqlite3"
    with sqlite3.connect(db_path) as connection:
        connection.execute("CREATE TABLE chunks (chunk_id TEXT, source_path TEXT, title TEXT, text TEXT)")
        for i, (_, file, title, _) in enumerate(v8.MANUAL):
            connection.execute("INSERT INTO chunks VALUES (?, ?, ?, ?)",
                               (f"r{i}", f"{v8.MANUAL_DIR}/{file}", title, "manual excerpt // prose"))
            connection.execute("INSERT INTO chunks VALUES (?, ?, ?, ?)",
                               ("unrelated", f"another-source/{file}", title, "different source"))
    requirement, action = example()
    output = tmp_path / "packet.json"
    args = ["pack", "--requirements", str(requirement), "--actions", str(action), "--out", str(output)]
    assert v8.main([*args, "--index", str(db_path)]) == 0
    packet = v8.read_json(output)
    assert packet[v8.KEYS[0]] == v8.read_json(requirement)
    assert packet[v8.KEYS[1]] == v8.read_json(action)
    context = packet["rag_context"]
    refs = [row["reference"] for row in context["references"]]
    assert {r["chunk_id"] for r in refs} == {"r0", "r1", "r2"}
    assert all(r["code"] == "manual excerpt" for r in refs)
    rag = tmp_path / "rag.json"
    rag.write_text(json.dumps(context), encoding="utf-8")
    assert v8.main([*args, "--rag", str(rag)]) == 0
    assert v8.read_json(output) == packet
    rag.write_text(json.dumps({**context, "authority": "authoritative"}), encoding="utf-8")
    assert v8.main([*args, "--rag", str(rag)]) == 2
    assert v8.read_json(output) == packet


def test_mixed_protocols_and_missing_adapter_bytes_fail(tmp_path):
    requirement, action = map(v8.read_json, example())
    with pytest.raises(ValueError, match="same protocol"):
        v8.check_plans(requirement, {**action, "protocol_id": "Other"})
    weight = tmp_path / "adapter_model.safetensors"
    record = {"bytes": 4, "sha256": hashlib.sha256(b"okay").hexdigest()}
    with pytest.raises(ValueError, match="length"):
        v8._file_identity(weight, record)
    weight.write_bytes(b"fail")
    with pytest.raises(ValueError, match="SHA-256"):
        v8._file_identity(weight, record)
    weight.write_bytes(b"okay")
    v8._file_identity(weight, record)


@pytest.mark.parametrize(("reason", "exit_code"), [("stop", 0), ("length", 3)])
def test_generation_saves_exact_candidate_and_reports_truncation(tmp_path, monkeypatch, reason, exit_code):
    requirement, action = map(v8.read_json, example())
    context = {"authority": "untrusted_reference_only", "references": []}
    packet = dict(zip(v8.KEYS, (requirement, action, context)))
    req = tmp_path / "request.json"
    req.write_text(json.dumps(packet), encoding="utf-8")
    output = tmp_path / "candidate.spthy"
    candidate = "theory Fixture\nbegin\nend\n"

    def fake_generate(request, base, adapter, budget):
        assert request == packet and budget == 128
        assert base == tmp_path and adapter == tmp_path
        return candidate, {"finish_reason": reason}

    monkeypatch.setattr(v8, "generate", fake_generate)
    assert v8.main(["generate", "--request", str(req), "--base", str(tmp_path),
                    "--adapter", str(tmp_path), "--max-new-tokens", "128", "--out", str(output)]) == exit_code
    assert output.read_bytes() == candidate.encode()


def test_recorded_request_budget():
    requirement, action = map(v8.read_json, example())
    context = {"authority": "untrusted_reference_only", "references": []}
    packet = dict(zip(v8.KEYS, (requirement, action, context)))
    v8.validate_request({**packet, "max_new_tokens": 2304})
    with pytest.raises(ValueError, match="max_new_tokens"):
        v8.validate_request({**packet, "max_new_tokens": True})
