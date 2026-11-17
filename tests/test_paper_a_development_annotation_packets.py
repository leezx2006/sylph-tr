from __future__ import annotations

import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def _load():
    spec = importlib.util.spec_from_file_location(
        "build_dev_annotation",
        ROOT / "tools/research/build_paper_a_development_annotation_packets.py",
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_development_annotation_packets_are_candidate_blind(tmp_path: Path) -> None:
    module = _load()
    status = module.build_packets(
        ROOT / "benchmarks/semantic-drift/paper-a-development-32-v1-public.json",
        tmp_path,
    )
    assert status["status"] == "BLOCKED_PENDING_TWO_HUMANS"
    assert status["candidate_artifacts_in_packets"] is False
    assert status["same_agent_impersonation_permitted"] is False
    a = json.loads((tmp_path / "annotator-a/packet-index.json").read_text(encoding="utf-8"))
    b = json.loads((tmp_path / "annotator-b/packet-index.json").read_text(encoding="utf-8"))
    assert len(a) == len(b) == 32
    assert [row["packet_id"] for row in a] != [row["packet_id"] for row in b]
    for packet_path in (tmp_path / "annotator-a/packets").glob("*.json"):
        packet = json.loads(packet_path.read_text(encoding="utf-8"))
        assert packet["blindness_policy"]["candidate_artifacts_in_packet"] is False
        assert not {"candidate", "model_spthy", "tamarin_output"}.intersection(packet)
