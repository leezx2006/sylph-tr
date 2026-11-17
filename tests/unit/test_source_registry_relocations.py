from __future__ import annotations

import json
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[2]


def test_existing_primary_git_sources_use_their_verified_pinned_locations() -> None:
    registry = json.loads((ROOT / "knowledge_base/source_registry.json").read_text(encoding="utf-8"))
    by_name = {row["name"]: row for row in registry["sources"]}
    destinations = {
        "Tamarin Prover official repository": "tamarin-prover-official",
        "CrypFormBench": "crypformbench",
        "Bluetooth pairing formal verification": "bluetooth-pairing-formal-verification",
        "SoundVerification WireGuard": "soundverification-wireguard",
        "OpenID4VCI holder-binding confusion formal analysis": "openid4vci-holder-binding",
        "TamRL case studies": "tamrl",
    }
    for name, directory in destinations.items():
        row = by_name[name]
        assert row["local_path"] == f"knowledge_base/protocol_census/sources/{directory}"
        path = ROOT / row["local_path"]
        assert path.is_dir()
        result = subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"],
                                check=True, capture_output=True, text=True)
        assert result.stdout.strip() == row["revision"]
    manual = by_name["Tamarin manual"]
    assert manual["local_path"] == "knowledge_base/protocol_census/sources/tamarin-prover-official/manual"
    assert (ROOT / manual["local_path"] / "src/001_introduction.md").is_file()
    assert manual["revision"] == by_name["Tamarin Prover official repository"]["revision"]
