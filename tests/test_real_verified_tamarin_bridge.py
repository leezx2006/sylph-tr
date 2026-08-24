from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
import uuid

from sylph_tr.adequacy import (
    assess_tamarin_source_adequacy,
    build_tamarin_proof_evidence,
    certify_tamarin_specification,
    verify_firewall_certificate,
)

from tests.test_verified_tamarin_bridge import _contract, _evidence, _source, _typed_units
from tests.test_semantic_firewall import _adjudicated_artifacts


ROOT = Path(__file__).resolve().parents[1]
IDENTITY = ROOT / ".vm_tamarin_ed25519"
REMOTE = "leezx@127.0.0.1"
PORT = "2222"
TAMARIN = "/home/leezx/.local/opt/tamarin-1.12.0/tamarin-prover"


@unittest.skipUnless(
    os.environ.get("RUN_REAL_TAMARIN_BRIDGE") == "1" and IDENTITY.is_file(),
    "set RUN_REAL_TAMARIN_BRIDGE=1 with the local Tamarin VM available",
)
class RealVerifiedTamarinBridgeTests(unittest.TestCase):
    def _run(self, command: list[str], timeout: int = 150) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            command,
            cwd=ROOT,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )

    def test_real_tamarin_transcripts_feed_the_formal_gate(self) -> None:
        units = _typed_units()
        source = _source(units)
        task = "verified-bridge-" + uuid.uuid4().hex[:12]
        remote_dir = f"/home/leezx/.local/state/sylph-tr/{task}"
        common = [
            "-i",
            str(IDENTITY),
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=accept-new",
        ]
        setup = self._run(["ssh", *common, "-p", PORT, REMOTE, f"mkdir -p -- {remote_dir}"])
        self.assertEqual(setup.returncode, 0, setup.stderr)
        try:
            with tempfile.TemporaryDirectory(prefix="sylph-tr-verified-bridge-") as directory:
                local = Path(directory) / "candidate.spthy"
                local.write_text(source, encoding="utf-8", newline="\n")
                copied = self._run(
                    ["scp", *common, "-P", PORT, str(local), f"{REMOTE}:{remote_dir}/candidate.spthy"]
                )
                self.assertEqual(copied.returncode, 0, copied.stderr)

            version_result = self._run(["ssh", *common, "-p", PORT, REMOTE, f"{TAMARIN} --version"])
            self.assertEqual(version_result.returncode, 0, version_result.stderr)
            version_match = re.search(r"Tamarin version\s+([^\r\n]+)", version_result.stdout)
            self.assertIsNotNone(version_match)
            tamarin_version = str(version_match.group(1)).strip()

            hash_result = self._run(["ssh", *common, "-p", PORT, REMOTE, f"sha256sum {TAMARIN}"])
            self.assertEqual(hash_result.returncode, 0, hash_result.stderr)
            prover_sha256 = hash_result.stdout.split()[0].lower()
            self.assertRegex(prover_sha256, r"[0-9a-f]{64}\Z")

            proofs = []
            for lemma, quantifier in (
                ("exists_commit", "exists-trace"),
                ("freshness_origin", "all-traces"),
            ):
                remote_command = (
                    f"timeout 120s {TAMARIN} {remote_dir}/candidate.spthy "
                    f"--quit-on-warning --prove={lemma}"
                )
                result = self._run(["ssh", *common, "-p", PORT, REMOTE, remote_command])
                combined = result.stdout + "\n" + result.stderr
                self.assertEqual(result.returncode, 0, combined)
                self.assertRegex(
                    combined,
                    rf"(?m)^\s*{re.escape(lemma)}\s+\({re.escape(quantifier)}\):\s+verified\b",
                )
                proofs.append(
                    build_tamarin_proof_evidence(
                        source=source,
                        result={
                            "lemma": lemma,
                            "trace_quantifier": quantifier,
                            "status": "verified",
                            "return_code": result.returncode,
                            "steps": None,
                            "command": [
                                "ssh",
                                REMOTE,
                                f"{TAMARIN}",
                                "candidate.spthy",
                                "--quit-on-warning",
                                f"--prove={lemma}",
                            ],
                            "stdout": result.stdout,
                            "stderr": result.stderr,
                            "output_truncated": False,
                        },
                        tamarin_version=tamarin_version,
                        prover_sha256=prover_sha256,
                    )
                )

            evidence = _evidence(source, units)
            evidence["proofs"] = proofs
            certificate = assess_tamarin_source_adequacy(
                source,
                _contract(),
                formal_evidence=evidence,
            )
            self.assertTrue(certificate["adequacy_passed"])
            bridge = certificate["formal_bridge_reports"][0]
            self.assertEqual(bridge["verdict"], "pass")
            self.assertEqual(
                prover_sha256,
                "9d3fcbaa65aeea244cff5b8074338d129427161cc8b02e5aee72d30ee072acc9",
            )
            self.assertEqual(hashlib.sha256(source.encode("utf-8")).hexdigest(), bridge["candidate_source_sha256"])

            adjudicated = _adjudicated_artifacts()
            firewall_contract = adjudicated["contract"]
            firewall_evidence = _evidence(source, units)
            firewall_evidence["proofs"] = proofs
            firewall = certify_tamarin_specification(
                requirement_text=firewall_contract["requirement_text"],
                contract=firewall_contract,
                source=source,
                formal_evidence=firewall_evidence,
                oracle_evidence=adjudicated["oracle_evidence"],
            )
            self.assertEqual("pass", firewall["decision"])
            self.assertTrue(firewall["accepted"])
            self.assertTrue(firewall["publication_eligible"])
            self.assertTrue(verify_firewall_certificate(firewall)["passed"])
        finally:
            cleanup = self._run(["ssh", *common, "-p", PORT, REMOTE, f"rm -r -- {remote_dir}"])
            self.assertEqual(cleanup.returncode, 0, cleanup.stderr)


if __name__ == "__main__":
    unittest.main()
