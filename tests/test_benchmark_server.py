from __future__ import annotations

import base64
import io
import json
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from sylph_tr.benchmark.server import BenchmarkApiRuntime, BenchmarkApiServer


ROOT = Path(__file__).resolve().parents[1]
FAKE_TAMARIN = ROOT / "tests" / "fake_tamarin.py"
SMOKE_CASE = ROOT / "benchmark" / "cases" / "smoke_executable"


class BenchmarkApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temp_dir = tempfile.TemporaryDirectory()
        temp_root = Path(cls.temp_dir.name)
        cls.artifacts_root = temp_root / "artifacts"
        if sys.platform == "win32":
            cls.tamarin = temp_root / "tamarin-prover.cmd"
            cls.tamarin.write_text(
                f'@echo off\r\n"{sys.executable}" "{FAKE_TAMARIN}" %*\r\n',
                encoding="utf-8",
            )
        else:
            cls.tamarin = temp_root / "tamarin-prover"
            cls.tamarin.write_text(
                f"#!/bin/sh\nexec {sys.executable!r} {str(FAKE_TAMARIN)!r} \"$@\"\n",
                encoding="utf-8",
            )
            cls.tamarin.chmod(0o755)

        runtime = BenchmarkApiRuntime(
            repository_root=ROOT,
            cases_path=SMOKE_CASE,
            artifacts_root=cls.artifacts_root,
            tamarin=str(cls.tamarin),
            allowed_origins=frozenset({"https://console.example"}),
        )
        cls.server = BenchmarkApiServer(("127.0.0.1", 0), runtime)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)
        cls.temp_dir.cleanup()

    def request(
        self,
        path: str,
        *,
        method: str = "GET",
        payload: dict | None = None,
        origin: str = "https://console.example",
        client_header: bool = False,
    ) -> tuple[int, dict, object]:
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        headers = {"Origin": origin}
        if payload is not None:
            headers["Content-Type"] = "application/json"
        if client_header:
            headers["X-Sylph-TR-Client"] = "benchmark-console"
        request = Request(
            f"{self.base_url}{path}",
            data=data,
            headers=headers,
            method=method,
        )
        try:
            response = urlopen(request, timeout=10)
        except HTTPError as exc:
            response = exc
        return response.status, json.loads(response.read()), response.headers

    def test_health_checks_full_backend_chain(self) -> None:
        status, payload, headers = self.request("/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(payload["status"], "ok")
        self.assertTrue(payload["checks"]["api"]["ok"])
        self.assertTrue(payload["checks"]["sylph_tr"]["ok"])
        self.assertTrue(payload["checks"]["tamarin"]["ok"])
        self.assertTrue(payload["checks"]["corpus"]["ok"])
        self.assertTrue(payload["capabilities"]["generic_check"])
        self.assertEqual(
            payload["capabilities"]["derivcheck_timeout_seconds"],
            30,
        )
        self.assertEqual(
            headers["Access-Control-Allow-Origin"],
            "https://console.example",
        )

    def test_rejects_untrusted_browser_origin(self) -> None:
        status, payload, _ = self.request(
            "/api/health",
            origin="https://untrusted.example",
        )
        self.assertEqual(status, 403)
        self.assertEqual(payload["error"], "origin_not_allowed")

    def test_starts_and_returns_benchmark_result(self) -> None:
        status, started, _ = self.request(
            "/api/runs",
            method="POST",
            payload={"include_variants": False, "timeout_seconds": 10, "jobs": 1},
            client_header=True,
        )
        self.assertEqual(status, 202)
        job_id = started["job_id"]

        completed = None
        for _ in range(100):
            status, current, _ = self.request(f"/api/runs/{job_id}")
            self.assertEqual(status, 200)
            if current["state"] in {"succeeded", "failed"}:
                completed = current
                break
            time.sleep(0.05)

        self.assertIsNotNone(completed)
        self.assertEqual(completed["state"], "succeeded")
        self.assertEqual(completed["summary"]["summary"]["total_cases"], 1)
        self.assertEqual(len(completed["results"]), 1)

    def wait_for_job(self, job_id: str) -> dict:
        completed = None
        for _ in range(100):
            status, current, _ = self.request(f"/api/runs/{job_id}")
            self.assertEqual(status, 200)
            if current["state"] in {"succeeded", "failed"}:
                completed = current
                break
            time.sleep(0.05)
        self.assertIsNotNone(completed)
        return completed

    def test_evaluates_uploaded_single_file_candidate(self) -> None:
        candidate = (SMOKE_CASE / "reference.spthy").read_bytes()
        status, started, _ = self.request(
            "/api/candidate-runs",
            method="POST",
            payload={
                "case_id": "smoke_executable",
                "candidate": {
                    "name": "generated.spthy",
                    "content_base64": base64.b64encode(candidate).decode("ascii"),
                },
                "timeout_seconds": 10,
                "jobs": 1,
            },
            client_header=True,
        )
        self.assertEqual(status, 202)
        completed = self.wait_for_job(started["job_id"])
        self.assertEqual(completed["state"], "succeeded")
        self.assertEqual(completed["mode"], "candidate")
        self.assertEqual(completed["case_id"], "smoke_executable")
        self.assertEqual(completed["summary"]["summary"]["total_cases"], 1)
        self.assertEqual(len(completed["results"]), 1)
        self.assertFalse(
            (self.artifacts_root / started["job_id"] / "candidates").exists()
        )

    def test_evaluates_uploaded_modular_zip_candidate(self) -> None:
        archive_buffer = io.BytesIO()
        with zipfile.ZipFile(archive_buffer, "w") as archive:
            archive.writestr(
                "generated/main.spthy",
                (SMOKE_CASE / "reference.spthy").read_bytes(),
            )
        status, started, _ = self.request(
            "/api/candidate-runs",
            method="POST",
            payload={
                "case_id": "smoke_executable",
                "candidate": {
                    "name": "generated.zip",
                    "content_base64": base64.b64encode(
                        archive_buffer.getvalue()
                    ).decode("ascii"),
                },
                "timeout_seconds": 10,
                "jobs": 1,
            },
            client_header=True,
        )
        self.assertEqual(status, 202)
        completed = self.wait_for_job(started["job_id"])
        self.assertEqual(completed["state"], "succeeded")
        self.assertEqual(completed["summary"]["summary"]["passed_cases"], 1)

    def test_checks_generic_candidate_without_benchmark_case(self) -> None:
        candidate = b"""theory GenericCandidate
begin

rule Create:
  [ Fr(~value) ]
  --[ Created(~value) ]->
  [ Out(~value) ]

lemma HasTrace:
  exists-trace
  "Ex value #i. Created(value) @ i"

lemma CreatedValuesMayBeKnown:
  "All value #i. Created(value) @ i ==> not (K(value) @ i)"

end
"""
        status, started, _ = self.request(
            "/api/checks",
            method="POST",
            payload={
                "candidate": {
                    "name": "unrelated_protocol.spthy",
                    "content_base64": base64.b64encode(candidate).decode("ascii"),
                },
                "timeout_seconds": 10,
            },
            client_header=True,
        )
        self.assertEqual(status, 202)
        completed = self.wait_for_job(started["job_id"])
        self.assertEqual(completed["state"], "succeeded")
        self.assertEqual(completed["mode"], "generic")
        self.assertIsNone(completed["case_id"])
        self.assertEqual(
            len(completed["summary"]["metadata"]["declared_lemmas"]),
            2,
        )
        stages = completed["results"][0]["stages"]
        self.assertEqual(
            [stage["observed_status"] for stage in stages],
            ["passed", "verified", "verified"],
        )
        self.assertFalse(
            (self.artifacts_root / started["job_id"] / "candidates").exists()
        )

    def test_rejects_zip_path_traversal(self) -> None:
        archive_buffer = io.BytesIO()
        with zipfile.ZipFile(archive_buffer, "w") as archive:
            archive.writestr("../main.spthy", "theory Unsafe begin end")
        status, payload, _ = self.request(
            "/api/candidate-runs",
            method="POST",
            payload={
                "case_id": "smoke_executable",
                "candidate": {
                    "name": "unsafe.zip",
                    "content_base64": base64.b64encode(
                        archive_buffer.getvalue()
                    ).decode("ascii"),
                },
            },
            client_header=True,
        )
        self.assertEqual(status, 400)
        self.assertEqual(payload["error"], "invalid_request")
        self.assertIn("不安全路径", payload["message"])


if __name__ == "__main__":
    unittest.main()
