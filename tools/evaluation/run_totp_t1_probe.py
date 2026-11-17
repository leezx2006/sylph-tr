"""Run a bounded ideal-OTP Tamarin probe and its replay negative control."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256


LEMMA_NAMES = (
    "HonestCurrentReachable", "PreviousStepReachable", "NextStepAfterSuccessReachable",
    "AtMostOneAcceptancePerCredentialStep", "StepS0ExpiredAtS2", "UniqueSecretPerProver",
    "OneProvisioningPerProver", "GenerationHasProverCredential", "AcceptanceHasVerifierCredential",
)
TARGET = "AtMostOneAcceptancePerCredentialStep"
FOLDER = Path("artifacts/layer1-handoff-20260923")
POSITIVE = "totp-t1-ideal-window-v2.spthy"
NEGATIVE = "totp-t1-broken-replay-v2.spthy"
MATRIX = "rfc-model-gate-matrix-v1.json"
_NEEDLE = "    Unused(v, c, t), In(otp(k, t))"
_RESULT = re.compile(r"^  ([A-Za-z][A-Za-z0-9_]*) \((exists-trace|all-traces)\): "
                     r"(verified|falsified - found trace|analysis incomplete) \((\d+) steps\)$", re.M)


def _hash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _expected_negative(positive):
    if positive.count(_NEEDLE) != 1 or positive.count("theory TotpT1IdealWindowV2") != 1:
        raise ValueError("positive theory does not have the declared one-time gate")
    return positive.replace("theory TotpT1IdealWindowV2", "theory TotpT1BrokenReplayV2", 1).replace(
        _NEEDLE, "    In(otp(k, t))", 1)


def _ensure_negative(root):
    folder = root / FOLDER
    expected = _expected_negative((folder / POSITIVE).read_text(encoding="utf8"))
    path = folder / NEGATIVE
    if path.exists() and path.read_text(encoding="utf8") != expected:
        raise ValueError("existing negative control differs from its one-gate mutation")
    if not path.exists():
        path.write_text(expected, encoding="utf8")


def _models(root):
    folder = root / FOLDER
    positive = (folder / POSITIVE).read_text(encoding="utf8")
    negative = (folder / NEGATIVE).read_text(encoding="utf8")
    if negative != _expected_negative(positive):
        raise ValueError("negative theory must remove only the declared one-time resource")
    return folder


def _matrix(root):
    matrix = json.loads((root / FOLDER / MATRIX).read_text(encoding="utf8"))
    if matrix["matrix_sha256"] != canonical_sha256({
            key: value for key, value in matrix.items() if key != "matrix_sha256"}):
        raise ValueError("source matrix checksum differs")
    if matrix["cases"]["rfc6238_fragment"]["model_profiles"]["T1"]["status"] != "proposed_not_implemented":
        raise ValueError("source matrix does not describe the T1 development scope")
    return matrix


def _tamarin(executable=None):
    if executable:
        return str(executable)
    configured = os.environ.get("TAMARIN_PROVER")
    if configured:
        return configured
    if sys.platform == "win32":
        bridge = ROOT / "tools/environment/tamarin-wsl.cmd"
        if bridge.is_file() and shutil.which("wsl.exe"):
            return str(bridge)
    found = shutil.which("tamarin-prover")
    if not found:
        raise ValueError("real tamarin-prover is unavailable")
    return found


def _invoke(executable, args, root):
    result = subprocess.run([executable, *args], cwd=root, capture_output=True,
                            text=True, encoding="utf8", errors="replace", timeout=120)
    if result.returncode != 0:
        raise ValueError(f"real Tamarin exited {result.returncode}: {result.stderr[-800:]}")
    return result.stdout


def _summary(output):
    section = output.rsplit("summary of summaries:", 1)
    if len(section) != 2:
        raise ValueError("real Tamarin did not emit a proof summary")
    rows = {name: {"quantifier": quantifier, "result": result, "steps": int(steps)}
            for name, quantifier, result, steps in _RESULT.findall(section[1])}
    if set(rows) != set(LEMMA_NAMES):
        raise ValueError("Tamarin result omitted or added a declared lemma")
    return rows


def run_probe(root=ROOT, *, executable=None):
    _ensure_negative(root)
    folder = _models(root)
    matrix = _matrix(root)
    tool = _tamarin(executable)
    version = next((line for line in _invoke(tool, ["--version"], root).splitlines()
                    if line.startswith("tamarin-prover ")), None)
    if not version:
        raise ValueError("real Tamarin version could not be identified")
    positive = _summary(_invoke(tool, [str((FOLDER / POSITIVE)).replace("\\", "/"),
                                       "--prove", "--quit-on-warning"], root))
    negative = _summary(_invoke(tool, [str((FOLDER / NEGATIVE)).replace("\\", "/"),
                                       f"--prove={TARGET}", "--quit-on-warning"], root))
    if any(row["result"] != "verified" for row in positive.values()):
        raise ValueError("at least one T1 lemma is unproved or falsified")
    if negative[TARGET]["result"] != "falsified - found trace":
        raise ValueError("replay negative control did not find an attack trace")
    body = {
        "schema_version": "sylph-tr.totp-t1-bounded-proof/2.0",
        "status": "bounded_ideal_otp_development_probe",
        "tamarin_version": version,
        "source_matrix_sha256": matrix["matrix_sha256"],
        "rfc6238_parent_source_sha256": matrix["cases"]["rfc6238_fragment"]["parent_source_sha256"],
        "positive_theory_sha256": _hash(folder / POSITIVE),
        "negative_theory_sha256": _hash(folder / NEGATIVE),
        "positive_lemmas": positive,
        "negative_control": {"lemma": TARGET, **negative[TARGET]},
        "model_scope": "distinct_prover_and_verifier_three_abstract_steps_current_plus_previous_ideal_collision_free_otp",
        "excluded_scope": ["numeric_unix_time", "HOTP_truncation", "finite_digit_collisions",
                           "online_guessing", "clock_drift", "provisioning_protocol"],
        "runtime_admission_granted": False,
        "normal_generation_eligible": False,
        "semantic_fidelity_verified": False,
        "security_verified_for_full_rfc": False,
        "model_calls": 0,
        "prover_calls": 2,
    }
    return {**body, "evidence_sha256": canonical_sha256(body)}


def validate_report(report, root=ROOT):
    folder = _models(root)
    matrix = _matrix(root)
    if (not isinstance(report, dict) or report.get("evidence_sha256") != canonical_sha256({
            key: value for key, value in report.items() if key != "evidence_sha256"})
            or report.get("schema_version") != "sylph-tr.totp-t1-bounded-proof/2.0"
            or report.get("runtime_admission_granted") is not False
            or report.get("semantic_fidelity_verified") is not False
            or report.get("security_verified_for_full_rfc") is not False
            or report.get("source_matrix_sha256") != matrix["matrix_sha256"]):
        raise ValueError("proof report checksum or authority differs")
    if (report.get("positive_theory_sha256") != _hash(folder / POSITIVE)
            or report.get("negative_theory_sha256") != _hash(folder / NEGATIVE)):
        raise ValueError("proof report theory hash differs")
    if (set(report.get("positive_lemmas", {})) != set(LEMMA_NAMES)
            or any(row.get("result") != "verified" for row in report["positive_lemmas"].values())
            or report.get("negative_control", {}).get("result") != "falsified - found trace"):
        raise ValueError("proof report lacks a complete positive or negative-control result")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tamarin", default=None)
    parser.add_argument("--output", type=Path, default=ROOT / FOLDER / "totp-t1-ideal-window-v2-proof.json")
    args = parser.parse_args()
    report = validate_report(run_probe(executable=args.tamarin))
    content = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output.exists() and args.output.read_text(encoding="utf8") != content:
        raise ValueError("existing proof report differs; choose a new versioned output")
    if not args.output.exists():
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(content, encoding="utf8")
    print(json.dumps({"verified_lemmas": len(report["positive_lemmas"]),
                      "negative_control": report["negative_control"]["result"],
                      "prover_calls": report["prover_calls"], "output": str(args.output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
