"""Review assembly CLI must require externally pinned files and new output."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path

from unit.test_rag_reviewed_release_assembly import ROOT, _inputs


SCRIPT = ROOT / "tools/rag/assemble_reviewed_release_candidate.py"
TEMPLATE_SCRIPT = ROOT / "tools/rag/make_card_review_decisions_template.py"


def _cli():
    spec = importlib.util.spec_from_file_location("assemble_reviewed_release_cli", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _write(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _args(tmp_path):
    payloads = dict(zip(("packet", "catalog", "source-ledger", "decisions", "host-policy"),
                        _inputs()))
    args = []
    for name, value in payloads.items():
        path = tmp_path / f"{name}.json"
        digest = _write(path, value)
        args += [f"--{name}", str(path), f"--expected-{name}-sha256", digest]
    args += ["--repository-root", str(ROOT), "--release-id", "synthetic-contract",
             "--release", str(tmp_path / "release.json")]
    return args


def test_cli_writes_only_a_new_structurally_valid_candidate(tmp_path):
    cli = _cli()
    args = _args(tmp_path)
    assert cli.main(args) == 0
    release = json.loads((tmp_path / "release.json").read_text(encoding="utf-8"))
    assert release["schema_version"] == "sylph-tr.reviewed-public-release/2.0"
    assert len(release["documents"]) == 1
    assert cli.main(args) == 2


def test_cli_rejects_changed_review_decisions_before_output(tmp_path):
    cli = _cli()
    args = _args(tmp_path)
    path = tmp_path / "decisions.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["cards"][0]["claim_review"]["claims"][0]["decision"] = "unassessed"
    _write(path, payload)
    assert cli.main(args) == 2
    assert not (tmp_path / "release.json").exists()


def test_template_cli_writes_only_blank_nonadmitted_decisions(tmp_path):
    spec = importlib.util.spec_from_file_location("card_decision_template_cli", TEMPLATE_SCRIPT)
    cli = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli)
    packet = _inputs()[0]
    path = tmp_path / "packet.json"
    digest = _write(path, packet)
    args = ["--packet", str(path), "--expected-packet-sha256", digest,
            "--template", str(tmp_path / "blank-decisions.json")]
    assert cli.main(args) == 0
    blank = json.loads((tmp_path / "blank-decisions.json").read_text(encoding="utf-8"))
    assert len(blank["cards"]) == 53
    assert all(row["disposition"] == "unassessed" for row in blank["cards"])
    assert cli.main(args) == 2
