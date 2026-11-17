"""Reprove bounded ideal TOTP with reusable prover identities and two mutants."""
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


FOLDER = Path("artifacts/layer1-handoff-20260923")
POSITIVE = "totp-t1-stable-prover-v3.spthy"
NEGATIVE = {
    "replay": "totp-t1-stable-prover-replay-v3.spthy",
    "reprovisioning": "totp-t1-stable-prover-reprovision-v3.spthy",
}
TARGETS = {"replay": "AtMostOneAcceptancePerCredentialStep",
           "reprovisioning": "OneProvisioningPerProver"}
LEMMA_NAMES = {
    "HonestCurrentReachable", "TwoStableProversProvisioned", "OneProverGeneratesAcrossSteps",
    "PreviousStepReachable", "NextStepAfterSuccessReachable",
    "AtMostOneAcceptancePerCredentialStep", "StepS0ExpiredAtS2", "UniqueSecretPerProver",
    "OneProvisioningPerProver", "GenerationHasProverCredential", "AcceptanceHasVerifierCredential",
}
_RESULT = re.compile(r"^  ([A-Za-z][A-Za-z0-9_]*) \((exists-trace|all-traces)\): "
                     r"(verified|falsified - found trace|analysis incomplete) \((\d+) steps\)$", re.M)
_REPLAY_NEEDLE = "    Unused(v, c, t), In(otp(k, t))"
_REGISTRATION_NEEDLE = "  [ Unprovisioned(p), !Eligible(p), Fr(~c), Fr(~k)"


def _sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _mutant(text, kind):
    if text.count("theory TotpT1StableProverV3") != 1:
        raise ValueError("positive theory name is not the expected version")
    if kind == "replay":
        before, after = _REPLAY_NEEDLE, "    In(otp(k, t))"
    elif kind == "reprovisioning":
        before, after = _REGISTRATION_NEEDLE, "  [ !Eligible(p), Fr(~c), Fr(~k)"
    else:
        raise ValueError("unknown mutant")
    if text.count(before) != 1:
        raise ValueError("positive theory does not have the declared " + kind + " gate")
    return text.replace("theory TotpT1StableProverV3", "theory TotpT1StableProver" +
                        ("Replay" if kind == "replay" else "Reprovision") + "V3", 1).replace(before, after, 1)


def _models(root, *, create=False):
    folder = root / FOLDER
    positive = (folder / POSITIVE).read_text(encoding="utf8")
    for kind, name in NEGATIVE.items():
        expected = _mutant(positive, kind)
        path = folder / name
        if create and not path.exists():
            path.write_text(expected, encoding="utf8")
        if path.read_text(encoding="utf8") != expected:
            raise ValueError(kind + " mutant differs from its one-gate mutation")
    return folder


def _matrix(root):
    matrix = json.loads((root / FOLDER / "rfc-model-gate-matrix-v1.json").read_text(encoding="utf8"))
    if matrix["matrix_sha256"] != canonical_sha256({k: v for k, v in matrix.items() if k != "matrix_sha256"}):
        raise ValueError("source matrix checksum differs")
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
                            text=True, encoding="utf8", errors="replace", timeout=180)
    if result.returncode != 0:
        raise ValueError(f"real Tamarin exited {result.returncode}: {result.stderr[-800:]}")
    return result.stdout


def _summary(output, expected):
    section = output.rsplit("summary of summaries:", 1)
    if len(section) != 2:
        raise ValueError("real Tamarin did not emit a proof summary")
    rows = {name: {"quantifier": quantifier, "result": result, "steps": int(steps)}
            for name, quantifier, result, steps in _RESULT.findall(section[1])}
    if set(rows) != set(expected):
        raise ValueError("Tamarin result omitted or added a declared lemma")
    return rows


def run_probe(root=ROOT, *, executable=None):
    folder = _models(root, create=True)
    matrix = _matrix(root)
    tool = _tamarin(executable)
    version = next((line for line in _invoke(tool, ["--version"], root).splitlines()
                    if line.startswith("tamarin-prover ")), None)
    if not version:
        raise ValueError("real Tamarin version could not be identified")
    positive = _summary(_invoke(tool, [str(FOLDER / POSITIVE).replace("\\", "/"),
                                      "--prove", "--quit-on-warning"], root), LEMMA_NAMES)
    controls = {}
    for kind, name in NEGATIVE.items():
        target = TARGETS[kind]
        rows = _summary(_invoke(tool, [str(FOLDER / name).replace("\\", "/"),
                                       "--prove=" + target, "--quit-on-warning"], root), LEMMA_NAMES)
        controls[kind] = {"lemma": target, **rows[target]}
    if any(row["result"] != "verified" for row in positive.values()):
        raise ValueError("at least one stable-prover lemma is unproved or falsified")
    if any(row["result"] != "falsified - found trace" for row in controls.values()):
        raise ValueError("one of the negative controls did not find an attack trace")
    body = {
        "schema_version": "sylph-tr.totp-t1-stable-prover-proof/3.0",
        "status": "bounded_ideal_otp_stable_prover_development_probe",
        "tamarin_version": version,
        "source_matrix_sha256": matrix["matrix_sha256"],
        "rfc6238_parent_source_sha256": matrix["cases"]["rfc6238_fragment"]["parent_source_sha256"],
        "positive_theory_sha256": _sha256(folder / POSITIVE),
        "negative_theory_sha256": {kind: _sha256(folder / name) for kind, name in NEGATIVE.items()},
        "positive_lemmas": positive,
        "negative_controls": controls,
        "model_scope": "two_stable_provers_one_verifier_one_bootstrap_three_abstract_steps_ideal_collision_free_otp",
        "bootstrap_assumption": "one trusted registration-right issuance for each of two fixed prover identities",
        "excluded_scope": ["numeric_unix_time", "HOTP_truncation", "finite_digit_collisions",
                           "online_guessing", "clock_drift", "provisioning_protocol"],
        "runtime_admission_granted": False,
        "normal_generation_eligible": False,
        "semantic_fidelity_verified": False,
        "security_verified_for_full_rfc": False,
        "model_calls": 0,
        "prover_calls": 3,
    }
    return {**body, "evidence_sha256": canonical_sha256(body)}


def validate_report(report, root=ROOT):
    folder = _models(root)
    matrix = _matrix(root)
    if (not isinstance(report, dict)
            or report.get("evidence_sha256") != canonical_sha256({k: v for k, v in report.items() if k != "evidence_sha256"})
            or report.get("schema_version") != "sylph-tr.totp-t1-stable-prover-proof/3.0"
            or report.get("runtime_admission_granted") is not False
            or report.get("semantic_fidelity_verified") is not False
            or report.get("security_verified_for_full_rfc") is not False
            or report.get("source_matrix_sha256") != matrix["matrix_sha256"]):
        raise ValueError("proof report checksum or authority differs")
    if (report.get("positive_theory_sha256") != _sha256(folder / POSITIVE)
            or report.get("negative_theory_sha256") != {kind: _sha256(folder / name) for kind, name in NEGATIVE.items()}):
        raise ValueError("proof report theory hash differs")
    if (set(report.get("positive_lemmas", {})) != LEMMA_NAMES
            or any(row.get("result") != "verified" for row in report["positive_lemmas"].values())
            or set(report.get("negative_controls", {})) != set(NEGATIVE)
            or any(report["negative_controls"][kind].get("lemma") != TARGETS[kind]
                   or report["negative_controls"][kind].get("result") != "falsified - found trace" for kind in NEGATIVE)):
        raise ValueError("proof report lacks a complete positive or negative-control result")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tamarin", default=None)
    parser.add_argument("--output", type=Path, default=ROOT / FOLDER / "totp-t1-stable-prover-v3-proof.json")
    args = parser.parse_args()
    report = validate_report(run_probe(executable=args.tamarin))
    content = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output.exists() and args.output.read_text(encoding="utf8") != content:
        raise ValueError("existing proof report differs; choose a new versioned output")
    if not args.output.exists():
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(content, encoding="utf8")
    print(json.dumps({"verified_lemmas": len(report["positive_lemmas"]),
                      "negative_controls": {k: v["result"] for k, v in report["negative_controls"].items()},
                      "prover_calls": report["prover_calls"], "output": str(args.output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
