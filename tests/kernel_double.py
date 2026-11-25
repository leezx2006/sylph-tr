"""Explicit synthetic kernel transport for offline control-flow tests.

No theorem evidence is produced here. The real_lean integration tests must use
the installed Lean process and cannot use this object. Source/model checks in
the canonical adapter still execute normally when this transport is injected.
"""
import hashlib

from sylph_tr.hashing import canonical_sha256


class SyntheticKernel:
    def checker_identity(self):
        body = {"schema_version": "synthetic-kernel-identity/1", "scope": "test_double_not_a_formal_proof"}
        return {**body, "identity_sha256": canonical_sha256(body)}

    def evaluate_bool_checked(self, declarations, expression, *, cancelled=None):
        if cancelled and cancelled():
            from sylph_tr.runtime.workflow.task_runtime import TaskCancelledError
            raise TaskCancelledError("synthetic kernel transport cancelled")
        source = ("import Lean\nimport SylphTRFormal\nopen SylphTRFormal\n\n"
                  f"{declarations}\n\n"
                  '#eval ("SYLPH_TR_LEAN_VERSION:" ++ Lean.versionString)\n'
                  f"#eval {expression}\n")
        digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
        return {"status": "checked", "value": True, "probe_sha256": digest,
                "checker_identity": self.checker_identity(),
                "execution": {"status": "checked", "kernel_process_calls": 0,
                              "probe_sha256": digest, "return_code": 0,
                              "scope": "synthetic_transport_no_lean_execution"}}

    def verify_certificate_checked(self, state, certificate, *, cancelled=None, timeout_seconds=None):
        from sylph_tr.generation.stable_certificates import verify_stable_certificate
        from sylph_tr.verification.lean_kernel_client import _lean_state, _lean_certificate
        result = self.evaluate_bool_checked(
            f"def probeState : PartialTheory := {_lean_state(state)}\n"
            f"def probeCertificate : StableErrorCert := {_lean_certificate(state, certificate)}",
            "verifyStableErrorCert probeState probeCertificate", cancelled=cancelled)
        result["value"] = verify_stable_certificate(state, certificate)
        return result


def synthetic_report(projection, environment, plan):
    from sylph_tr.verification.canonical_kernel_bridge import check_canonical_kernel
    report = check_canonical_kernel(projection, environment, plan, kernel=SyntheticKernel())
    assert report["status"] in {"passed", "unsupported"}, report
    return report
