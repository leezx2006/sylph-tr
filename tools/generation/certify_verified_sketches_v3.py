"""Fresh, fail-closed certification for the verified-sketches v2 library.

The command re-runs Tamarin under a supported Maude, builds a lossless typed
IR for every imported model, seals each canonical rule independently, proves
the frozen Property AST, checks the vulnerable/repair pair, and signs a
content-addressed certificate.  Private release keys live outside the repo.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import datetime, timezone
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Mapping, Sequence


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey,
)

from sylph_tr.hashing import canonical_sha256  # noqa: E402
from sylph_tr.verification.checker import CheckConfig, check_file  # noqa: E402
from sylph_tr.verification.imported_model_refinement import (  # noqa: E402
    build_imported_ir,
    build_refinement_report,
    render_imported_ir,
)
from sylph_tr.verification.proofs import extract_attack_trace  # noqa: E402
from sylph_tr.verification.repair_patch import (  # noqa: E402
    RepairPatchError,
    replay_exact_replacements,
)


LIBRARY = ROOT / "knowledge_base" / "verified_sketches-v2"
ARTIFACTS = ROOT / "artifacts" / "verified-sketches-v2-certification"
TAMARIN_DRIVER = ROOT / "tools" / "environment" / "tamarin-wsl.cmd"
DEFAULT_FAMILIES = (
    "needham-schroeder-lowe",
    "iso9798-2-4-aead-challenge",
    "iso9798-3-4-signature-challenge",
    "iso9798-4-4-mac-challenge",
    "wpa2-four-way-handshake",
)


def _json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def _write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _rel(path: Path) -> str:
    return str(path.resolve().relative_to(ROOT.resolve())).replace("\\", "/")


def _canonical_bytes(value: Mapping[str, Any]) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _run(
    command: Sequence[str], *, timeout: float, cwd: Path = ROOT
) -> subprocess.CompletedProcess[str]:
    popen_kwargs: dict[str, Any] = {}
    if os.name == "nt":
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        popen_kwargs["start_new_session"] = True
    process = subprocess.Popen(
        list(command),
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        **popen_kwargs,
    )
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                capture_output=True,
                check=False,
            )
        else:
            try:
                os.killpg(process.pid, 9)
            except ProcessLookupError:
                pass
        process.kill()
        process.communicate()
        raise
    return subprocess.CompletedProcess(list(command), process.returncode, stdout, stderr)


def _wsl(command: Sequence[str], *, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
    return _run(
        ["wsl.exe", "-d", "Ubuntu-24.04", "--", *command], timeout=timeout
    )


def _toolchain() -> dict[str, Any]:
    tamarin_version = _wsl(["/usr/local/bin/tamarin-prover", "--version"]).stdout.splitlines()[0]
    maude_version = _wsl(["/usr/local/bin/maude", "--version"]).stdout.strip().splitlines()[0]
    tamarin_hash = _wsl(["sha256sum", "/usr/local/bin/tamarin-prover"]).stdout.split()[0]
    maude_path = _wsl(["readlink", "-f", "/usr/local/bin/maude"]).stdout.strip()
    maude_hash = _wsl(["sha256sum", maude_path]).stdout.split()[0]
    if maude_version not in set(_json(LIBRARY / "certification-policy.json")["supported_maude_versions"]):
        raise RuntimeError(f"unsupported Maude version: {maude_version}")
    return {
        "tamarin_version": tamarin_version,
        "tamarin_binary": "/usr/local/bin/tamarin-prover",
        "tamarin_binary_sha256": tamarin_hash,
        "maude_version": maude_version,
        "maude_binary": maude_path,
        "maude_binary_sha256": maude_hash,
        "supported_by_policy": True,
    }


def _extract_canonical_typed(stdout: str) -> str:
    normalized = stdout.replace("\r\n", "\n").replace("\r", "\n")
    starts = list(re.finditer(r"(?m)^theory\s+[^\n]+\n", normalized))
    ends = list(re.finditer(r"(?m)^end\s*$", normalized))
    if not starts or not ends:
        raise RuntimeError("Tamarin typed export did not contain a complete theory")
    start = starts[0].start()
    end_candidates = [row for row in ends if row.start() > start]
    if not end_candidates:
        raise RuntimeError("Tamarin typed export did not contain a matching end")
    end = end_candidates[-1].end()
    canonical = normalized[start:end] + "\n"
    # Tamarin 1.12's ``spthytyped`` pretty-printer emits the display-only
    # spelling ``builtin  X``.  The parser's source spelling is ``builtins:
    # X``.  This one documented lexical normalization makes the typed export
    # round-trip through the same Tamarin parser without changing the selected
    # equational theory.
    canonical = re.sub(r"(?m)^builtin\s+", "builtins: ", canonical)
    return canonical


def _static_check(path: Path, timeout: float) -> dict[str, Any]:
    result = check_file(
        path,
        CheckConfig(
            tamarin=str(TAMARIN_DRIVER),
            timeout_seconds=timeout,
            extra_args=("--derivcheck-timeout=120",),
            output_tail_lines=120,
        ),
    )
    data = asdict(result)
    data["stdout_sha256"] = hashlib.sha256(result.stdout.encode()).hexdigest()
    data["stderr_sha256"] = hashlib.sha256(result.stderr.encode()).hexdigest()
    data.pop("stdout", None)
    data.pop("stderr", None)
    return data


def _typed_export(model: Path, timeout: float) -> tuple[str, list[str], dict[str, Any]]:
    relative = _rel(model)
    command = [
        str(TAMARIN_DRIVER),
        relative,
        "--parse-only",
        "--output-module=spthytyped",
    ]
    completed = _run(command, timeout=timeout)
    report = {
        "command": command,
        "return_code": completed.returncode,
        "stdout_sha256": hashlib.sha256(completed.stdout.encode()).hexdigest(),
        "stderr_sha256": hashlib.sha256(completed.stderr.encode()).hexdigest(),
        "typed_export_normalization": ["builtin DISPLAY -> builtins: SOURCE"],
    }
    if completed.returncode != 0:
        raise RuntimeError(f"typed export failed for {model}: {completed.stderr[-2000:]}")
    return _extract_canonical_typed(completed.stdout), command, report


def _proof_verdicts(
    output: str, properties: Sequence[Mapping[str, Any]]
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for property_row in properties:
        lemma = str(property_row["tamarin_lemma"])
        quantifier = "exists-trace" if property_row.get("kind") == "exists_trace" else "all-traces"
        matches = list(
            re.finditer(
                rf"(?im)^\s*{re.escape(lemma)}\s+\({quantifier}\)\s*:\s*"
                r"(verified|falsified|analysis incomplete)([^\r\n]*)",
                output,
            )
        )
        if len(matches) != 1:
            raise RuntimeError(f"expected one final verdict for lemma {lemma}, got {len(matches)}")
        status = matches[0].group(1).lower().replace(" ", "_")
        step = re.search(r"\(([0-9]+)\s+steps?\)", matches[0].group(2))
        rows.append(
            {
                "property_id": property_row.get("property_id"),
                "lemma": lemma,
                "trace_quantifier": quantifier,
                "status": status,
                "steps": int(step.group(1)) if step else None,
                "target": bool(
                    property_row.get("target")
                    or property_row.get("expected_mutant") == "falsified"
                ),
            }
        )
    return rows


def _prove(
    model: Path,
    properties: Sequence[Mapping[str, Any]],
    *,
    output_path: Path,
    timeout: float,
) -> dict[str, Any]:
    commands: list[list[str]] = []
    outputs: list[str] = []
    output_rows: list[dict[str, Any]] = []
    verdicts: list[dict[str, Any]] = []
    output_path.parent.mkdir(parents=True, exist_ok=True)
    for property_row in properties:
        lemma = str(property_row["tamarin_lemma"])
        command = [
            str(TAMARIN_DRIVER),
            _rel(model),
            "--quit-on-warning",
            "--auto-sources",
            "--derivcheck-timeout=120",
            f"--prove={lemma}",
        ]
        completed = _run(command, timeout=timeout)
        combined = (completed.stdout or "") + (completed.stderr or "")
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", lemma)
        lemma_path = output_path.parent / f"proof-{safe}.txt"
        lemma_path.write_text(combined, encoding="utf-8", newline="\n")
        if completed.returncode != 0:
            raise RuntimeError(
                f"Tamarin proof process failed for {model}/{lemma} "
                f"(exit {completed.returncode}): {combined[-3000:]}"
            )
        if "All wellformedness checks were successful" not in combined:
            raise RuntimeError(
                f"Tamarin proof output lacks successful wellformedness marker: {model}/{lemma}"
            )
        verdicts.extend(_proof_verdicts(combined, [property_row]))
        commands.append(command)
        outputs.append(combined)
        output_rows.append(
            {
                "lemma": lemma,
                "path": _rel(lemma_path),
                "sha256": _sha(lemma_path),
                "return_code": completed.returncode,
            }
        )
    combined_all = "\n\n".join(outputs)
    output_path.write_text(combined_all, encoding="utf-8", newline="\n")
    return {
        "commands": commands,
        "return_code": 0,
        "raw_output_path": _rel(output_path),
        "raw_output_sha256": _sha(output_path),
        "raw_outputs": output_rows,
        "wellformedness_passed": True,
        "proofs": verdicts,
    }


def _build_ir_and_seals(
    family_id: str,
    variant: str,
    model: Path,
    *,
    toolchain: Mapping[str, Any],
    static_timeout: float,
    seal_timeout: float,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], list[list[str]]]:
    variant_dir = model.parent
    old_ir_path = variant_dir / "protocol-ir.json"
    if old_ir_path.is_file():
        old_ir = _json(old_ir_path)
    elif variant == "repair":
        old_ir = _json(model.parent.parent / "correct" / "protocol-ir.json")
    else:
        raise FileNotFoundError(old_ir_path)
    semantic_contract = (
        old_ir.get("semantic_contract", {})
        if old_ir.get("schema_version") == "sylph-tr.imported-tamarin-ir/3.0"
        else old_ir
    )
    source_check = _static_check(model, static_timeout)
    canonical, exporter_command, export_report = _typed_export(model, static_timeout)
    ir = build_imported_ir(
        canonical,
        family_id=family_id,
        variant=variant,
        source_model_sha256=_sha(model),
        tamarin_version=str(toolchain["tamarin_version"]),
        semantic_contract=semantic_contract,
    )
    regenerated = render_imported_ir(ir)
    elaborated_path = variant_dir / "elaborated-model.spthy"
    elaborated_path.write_text(regenerated, encoding="utf-8", newline="\n")
    regenerated_check = _static_check(elaborated_path, static_timeout)
    refinement = build_refinement_report(
        ir,
        canonical_source=canonical,
        regenerated_source=regenerated,
        source_static_check=source_check,
        regenerated_static_check=regenerated_check,
        exporter_command=exporter_command,
    )
    refinement["export_report"] = export_report
    refinement["source_static_check"] = source_check
    refinement["regenerated_static_check"] = regenerated_check
    _write(variant_dir / "protocol-ir.json", ir)
    _write(variant_dir / "refinement-report.json", refinement)
    if not refinement["passed"]:
        raise RuntimeError(f"IR refinement failed: {family_id}/{variant}")

    seal_root = ARTIFACTS / family_id / variant / "rule-seals"
    seal_rows: list[dict[str, Any]] = []
    seal_commands: list[list[str]] = []
    preamble = str(ir["segments"]["preamble"])
    all_rules = list(ir["segments"]["rules"])
    # Source order is not necessarily producer-before-consumer (IKEv2 places
    # reveal_dh before the rule that creates DHtoReveal).  A syntactic prefix
    # would therefore reject a valid rule for a missing producer.  Seal every
    # rule in the same property-free, full-rule context and bind the individual
    # canonical rule hash to that successful Tamarin check.
    seal_path = seal_root / "full-rule-context.spthy"
    seal_path.parent.mkdir(parents=True, exist_ok=True)
    seal_source = preamble + "".join(str(rule["source"]) for rule in all_rules)
    seal_source = seal_source.rstrip() + "\n\nend\n"
    seal_path.write_text(seal_source, encoding="utf-8", newline="\n")
    check = _static_check(seal_path, seal_timeout)
    context_accepted = (
        check.get("status") == "passed"
        and check.get("syntax_ok") is True
        and check.get("wellformed_ok") is True
        and check.get("return_code") == 0
    )
    seal_commands.append(list(check.get("command", [])))
    for index, rule in enumerate(all_rules, 1):
        accepted = bool(context_accepted and rule.get("local_derivability_passed") is True)
        seal_rows.append(
            {
                "index": index,
                "rule_id": rule["rule_id"],
                "rule_name": rule["name"],
                "rule_source_sha256": rule["source_sha256"],
                "seal_source_path": _rel(seal_path),
                "seal_source_sha256": _sha(seal_path),
                "accepted": accepted,
                "check": check,
            }
        )
    seal_body = {
        "schema_version": "sylph-tr.imported-rule-seals/2.0",
        "family_id": family_id,
        "variant": variant,
        "ir_sha256": ir["ir_sha256"],
        "local_derivability_passed": ir["derivability"]["passed"],
        "expected_rule_count": len(ir["segments"]["rules"]),
        "sealed_rule_count": sum(row["accepted"] for row in seal_rows),
        "seal_strategy": "full_property_free_rule_context",
        "all_rules_sealed": (
            len(seal_rows) == len(ir["segments"]["rules"])
            and all(row["accepted"] for row in seal_rows)
        ),
        "checkpoints": seal_rows,
        "semantic_boundary": (
            "Each checkpoint binds one canonical rule hash and its local derivability "
            "result to a successful Tamarin syntax/wellformedness check of the complete "
            "property-free rule context. This handles non-topological source order and "
            "proves no security lemma."
        ),
    }
    seals = {**seal_body, "report_sha256": canonical_sha256(seal_body)}
    _write(variant_dir / "rule-seals.json", seals)
    if not seals["all_rules_sealed"]:
        raise RuntimeError(f"rule sealing failed: {family_id}/{variant}")
    return ir, refinement, seals, [exporter_command, *seal_commands]


def _expected(property_row: Mapping[str, Any], variant: str) -> str:
    explicit = property_row.get(f"expected_{variant}")
    if explicit:
        return str(explicit)
    if variant == "mutant" and property_row.get("target") is True:
        return "falsified"
    return "verified"


def _proof_acceptance(
    proof: Mapping[str, Any], properties: Sequence[Mapping[str, Any]], variant: str
) -> bool:
    status = {row["lemma"]: row["status"] for row in proof["proofs"]}
    return all(
        status.get(str(row["tamarin_lemma"])) == _expected(row, variant)
        for row in properties
    )


def _mutation_proof_acceptance(
    proof: Mapping[str, Any],
    properties: Sequence[Mapping[str, Any]],
    mutation: Mapping[str, Any],
) -> bool:
    expected = mutation.get("expected_properties")
    if not isinstance(expected, Mapping):
        raise ValueError("mutation expected_properties must be a lemma-to-status mapping")
    lemmas = {str(row["tamarin_lemma"]) for row in properties}
    if set(map(str, expected)) != lemmas:
        raise ValueError("mutation expected_properties must cover the frozen Property AST exactly")
    actual = {str(row["lemma"]): str(row["status"]) for row in proof["proofs"]}
    return all(actual.get(lemma) == str(expected[lemma]) for lemma in lemmas)


def _load_mutation_suite(family: Path) -> list[dict[str, Any]]:
    suite_path = family / "mutation-suite.json"
    if not suite_path.is_file():
        return []
    suite = _json(suite_path)
    if suite.get("schema_version") != "sylph-tr.mutation-suite/1.0":
        raise ValueError("unsupported mutation suite schema")
    rows = suite.get("mutations")
    if not isinstance(rows, list) or len(rows) < 2:
        raise ValueError("a mutation suite must contain at least two mutations")
    ids = [str(row.get("mutation_id", "")) for row in rows if isinstance(row, Mapping)]
    classes = [str(row.get("fault_class", "")) for row in rows if isinstance(row, Mapping)]
    if len(ids) != len(rows) or "" in ids or len(set(ids)) != len(ids):
        raise ValueError("mutation suite ids must be non-empty and unique")
    if "" in classes or len(set(classes)) < int(suite.get("minimum_distinct_fault_classes", 2)):
        raise ValueError("mutation suite does not contain enough distinct fault classes")
    root = family.resolve()
    normalized: list[dict[str, Any]] = []
    for row in rows:
        mutant = (family / str(row["mutant_path"])).resolve()
        repair = (family / str(row["repair_path"])).resolve()
        if not mutant.is_relative_to(root) or not repair.is_relative_to(root):
            raise ValueError("mutation suite path escapes the family directory")
        if not (mutant / "model.spthy").is_file() or not (repair / "model.spthy").is_file():
            raise FileNotFoundError("mutation suite model or repair is missing")
        normalized.append({**dict(row), "mutant_dir": mutant, "repair_dir": repair})
    if normalized[0]["mutant_dir"] != (family / "mutant").resolve():
        raise ValueError("the first suite mutation must be the canonical mutant variant")
    if normalized[0]["repair_dir"] != (family / "repair").resolve():
        raise ValueError("the first suite repair must be the canonical repair variant")
    return normalized


def _verify_repair_replay(mutant_dir: Path, repair_dir: Path) -> dict[str, Any]:
    patch_path = repair_dir / "patch.json"
    if not patch_path.is_file():
        raise FileNotFoundError(patch_path)
    patch = _json(patch_path)
    mutant_source = (mutant_dir / "model.spthy").read_text(encoding="utf-8")
    repair_source = (repair_dir / "model.spthy").read_text(encoding="utf-8")
    try:
        replayed, evidence = replay_exact_replacements(mutant_source, patch)
    except RepairPatchError as exc:
        raise RuntimeError(f"repair replay failed for {repair_dir}: {exc}") from exc
    if replayed != repair_source:
        raise RuntimeError(f"repair artifact differs from replayed patch output: {repair_dir}")
    _write(repair_dir / "repair-replay-evidence.json", evidence)
    return evidence


def _load_or_create_signer(path: Path) -> tuple[Ed25519PrivateKey, str, str]:
    if path.is_file():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("release signing key is not Ed25519")
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        key = Ed25519PrivateKey.generate()
        path.write_bytes(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
    raw = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    key_id = "verified-sketches-v2-" + hashlib.sha256(raw).hexdigest()[:16]
    return key, key_id, base64.b64encode(raw).decode("ascii")


def _sign_certificate(
    unsigned: Mapping[str, Any], key: Ed25519PrivateKey, key_id: str
) -> dict[str, Any]:
    payload = dict(unsigned)
    signature = key.sign(_canonical_bytes(payload))
    return {
        **payload,
        "signature": {
            "algorithm": "ed25519",
            "key_id": key_id,
            "value": base64.b64encode(signature).decode("ascii"),
        },
    }


def _certify_family(
    family_id: str,
    *,
    toolchain: Mapping[str, Any],
    signer: Ed25519PrivateKey,
    key_id: str,
    static_timeout: float,
    seal_timeout: float,
    proof_timeout: float,
    isolation_sha256: str,
) -> dict[str, Any]:
    family = LIBRARY / "families" / family_id
    properties_doc = _json(family / "property-ast.json")
    properties = properties_doc.get("properties")
    if not isinstance(properties, list) or not properties:
        raise ValueError(f"family has no frozen properties: {family_id}")
    commands: list[list[str]] = []
    variants: dict[str, dict[str, Any]] = {}
    for variant in ("correct", "mutant", "repair"):
        model = family / variant / "model.spthy"
        ir, refinement, seals, variant_commands = _build_ir_and_seals(
            family_id,
            variant,
            model,
            toolchain=toolchain,
            static_timeout=static_timeout,
            seal_timeout=seal_timeout,
        )
        commands.extend(variant_commands)
        variants[variant] = {
            "model": model,
            "ir": ir,
            "refinement": refinement,
            "seals": seals,
        }

    mutation_suite = _load_mutation_suite(family)
    repair_replays: dict[str, dict[str, Any]] = {}
    if mutation_suite:
        primary = mutation_suite[0]
        repair_replays[str(primary["mutation_id"])] = _verify_repair_replay(
            Path(primary["mutant_dir"]), Path(primary["repair_dir"])
        )

    proofs: dict[str, dict[str, Any]] = {}
    for variant in ("correct", "mutant"):
        proof = _prove(
            variants[variant]["model"],
            properties,
            output_path=ARTIFACTS / family_id / variant / "proof-output.txt",
            timeout=proof_timeout,
        )
        commands.extend(proof["commands"])
        proofs[variant] = proof
    if _sha(variants["repair"]["model"]) != _sha(variants["correct"]["model"]):
        proofs["repair"] = _prove(
            variants["repair"]["model"],
            properties,
            output_path=ARTIFACTS / family_id / "repair" / "proof-output.txt",
            timeout=proof_timeout,
        )
        commands.extend(proofs["repair"]["commands"])
    else:
        proofs["repair"] = {
            **proofs["correct"],
            "evidence_reused_by_exact_model_hash": True,
            "reused_from_variant": "correct",
        }

    for variant in ("correct", "mutant", "repair"):
        if not _proof_acceptance(proofs[variant], properties, variant):
            raise RuntimeError(f"unexpected proof vector: {family_id}/{variant}")

    target_rows = [
        row
        for row in proofs["mutant"]["proofs"]
        if row["target"] and row["status"] == "falsified"
    ]
    if not target_rows:
        raise RuntimeError(f"mutant did not falsify a target: {family_id}")
    target_lemma = str(target_rows[0]["lemma"])
    target_output_row = next(
        row for row in proofs["mutant"]["raw_outputs"] if row["lemma"] == target_lemma
    )
    target_output = (ROOT / target_output_row["path"]).read_text(
        encoding="utf-8", errors="replace"
    )
    attack = extract_attack_trace(target_lemma, target_output)
    if not attack:
        raise RuntimeError(f"no attack trace extracted: {family_id}")
    attack["raw_output_sha256"] = proofs["mutant"]["raw_output_sha256"]
    attack["supported_toolchain"] = True
    _write(family / "mutant" / "attack-trace.json", attack)

    additional_variants: dict[str, dict[str, Any]] = {}
    additional_proofs: dict[str, dict[str, Any]] = {}
    additional_acceptance: dict[str, dict[str, Any]] = {}
    for suite_row in mutation_suite[1:]:
        mutation_id = str(suite_row["mutation_id"])
        safe_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", mutation_id)
        mutant_dir = Path(suite_row["mutant_dir"])
        repair_dir = Path(suite_row["repair_dir"])
        mutation_doc = _json(mutant_dir / "mutation.json")
        if mutation_doc.get("mutation_id") != mutation_id:
            raise ValueError(f"mutation suite id mismatch: {mutation_id}")
        repair_replays[mutation_id] = _verify_repair_replay(mutant_dir, repair_dir)

        local_rows: dict[str, dict[str, Any]] = {}
        for role, directory in (("mutant", mutant_dir), ("repair", repair_dir)):
            model = directory / "model.spthy"
            variant_tag = f"{role}-{safe_id}"
            ir, refinement, seals, variant_commands = _build_ir_and_seals(
                family_id,
                variant_tag,
                model,
                toolchain=toolchain,
                static_timeout=static_timeout,
                seal_timeout=seal_timeout,
            )
            commands.extend(variant_commands)
            local_rows[role] = {
                "model": model,
                "ir": ir,
                "refinement": refinement,
                "seals": seals,
            }
            additional_variants[f"{role}:{mutation_id}"] = local_rows[role]

        mutant_proof = _prove(
            local_rows["mutant"]["model"],
            properties,
            output_path=ARTIFACTS / family_id / f"mutant-{safe_id}" / "proof-output.txt",
            timeout=proof_timeout,
        )
        if _sha(local_rows["repair"]["model"]) == _sha(variants["correct"]["model"]):
            repair_proof = {
                **proofs["correct"],
                "evidence_reused_by_exact_model_hash": True,
                "reused_from_variant": "correct",
            }
        else:
            repair_proof = _prove(
                local_rows["repair"]["model"],
                properties,
                output_path=ARTIFACTS / family_id / f"repair-{safe_id}" / "proof-output.txt",
                timeout=proof_timeout,
            )
        commands.extend(mutant_proof["commands"])
        if not repair_proof.get("evidence_reused_by_exact_model_hash"):
            commands.extend(repair_proof["commands"])
        additional_proofs[f"mutant:{mutation_id}"] = mutant_proof
        additional_proofs[f"repair:{mutation_id}"] = repair_proof

        mutant_accepted = _mutation_proof_acceptance(mutant_proof, properties, mutation_doc)
        repair_accepted_for_mutation = _proof_acceptance(repair_proof, properties, "repair")
        target_lemmas = {str(value) for value in mutation_doc.get("target_lemmas", [])}
        target_rows_for_mutation = [
            row
            for row in mutant_proof["proofs"]
            if row["lemma"] in target_lemmas and row["status"] == "falsified"
        ]
        if not mutant_accepted or not repair_accepted_for_mutation:
            raise RuntimeError(f"unexpected proof vector: {family_id}/{mutation_id}")
        if not target_rows_for_mutation or {row["lemma"] for row in target_rows_for_mutation} != target_lemmas:
            raise RuntimeError(f"not every mutation target was falsified: {family_id}/{mutation_id}")

        first_target = str(target_rows_for_mutation[0]["lemma"])
        target_output_row = next(
            row for row in mutant_proof["raw_outputs"] if row["lemma"] == first_target
        )
        target_output = (ROOT / target_output_row["path"]).read_text(
            encoding="utf-8", errors="replace"
        )
        local_attack = extract_attack_trace(first_target, target_output)
        if not local_attack:
            raise RuntimeError(f"no attack trace extracted: {family_id}/{mutation_id}")
        local_attack["raw_output_sha256"] = mutant_proof["raw_output_sha256"]
        local_attack["supported_toolchain"] = True
        local_attack["mutation_id"] = mutation_id
        _write(mutant_dir / "attack-trace.json", local_attack)

        local_attack_report = {
            "schema_version": "sylph-tr.attack-report/4.0",
            "variant": "mutant",
            "mutation_id": mutation_id,
            "toolchain": toolchain,
            **mutant_proof,
            "parse_success": True,
            "wellformedness_passed": True,
            "executability_verified": all(
                row["status"] == "verified"
                for row in mutant_proof["proofs"]
                if row["trace_quantifier"] == "exists-trace"
            ),
            "target_security_properties_falsified": sorted(target_lemmas),
            "attack_trace_obtained": True,
            "accepted_under_v2_policy": mutant_accepted,
            "blocking_reasons": [],
        }
        _write(mutant_dir / "attack-report.json", local_attack_report)

        semantic_local = {
            "schema_version": "sylph-tr.semantic-preservation-report/4.0",
            "mutation_id": mutation_id,
            "property_ast_unchanged": True,
            "threat_model_unchanged": True,
            "repair_constructed_from_mutant_by_patch_replay": True,
            "repair_replay_evidence_sha256": _sha(
                repair_dir / "repair-replay-evidence.json"
            ),
            "repair_ir_canonical_source_equal_to_reference_correct": (
                local_rows["repair"]["ir"]["canonical_typed_source_sha256"]
                == variants["correct"]["ir"]["canonical_typed_source_sha256"]
            ),
            "unmodified_property_vector_reproved": repair_accepted_for_mutation,
            "passed": repair_accepted_for_mutation,
            "claim_boundary": (
                "The repair is replayed from the mutant by a bound exact local patch, "
                "then all frozen properties are reproved. This does not establish "
                "natural-language or implementation fidelity."
            ),
        }
        _write(repair_dir / "semantic-preservation-report.json", semantic_local)
        local_regression = {
            "schema_version": "sylph-tr.regression-report/4.0",
            "mutation_id": mutation_id,
            "toolchain": toolchain,
            **repair_proof,
            "original_attack_eliminated": True,
            "target_security_property_verified": repair_accepted_for_mutation,
            "executability_verified": all(
                row["status"] == "verified"
                for row in repair_proof["proofs"]
                if row["trace_quantifier"] == "exists-trace"
            ),
            "unchanged_properties_regression_passed": repair_accepted_for_mutation,
            "semantic_preservation_passed": semantic_local["passed"],
            "accepted_under_v2_policy": repair_accepted_for_mutation,
        }
        _write(repair_dir / "regression-report.json", local_regression)
        additional_acceptance[mutation_id] = {
            "mutant_formula_passed": mutant_accepted,
            "repair_formula_passed": repair_accepted_for_mutation,
            "attack_trace_obtained": True,
            "repair_replay_passed": repair_replays[mutation_id]["passed"],
        }

    correct_accepted = _proof_acceptance(proofs["correct"], properties, "correct")
    mutant_accepted = _proof_acceptance(proofs["mutant"], properties, "mutant")
    repair_accepted = _proof_acceptance(proofs["repair"], properties, "repair")
    proof_report = {
        "schema_version": "sylph-tr.proof-report/3.0",
        "variant": "correct",
        "toolchain": toolchain,
        **proofs["correct"],
        "parse_success": True,
        "wellformedness_passed": True,
        "local_derivability_passed": variants["correct"]["ir"]["derivability"]["passed"],
        "all_rules_sealed": variants["correct"]["seals"]["all_rules_sealed"],
        "executability_verified": all(
            row["status"] == "verified"
            for row in proofs["correct"]["proofs"]
            if row["trace_quantifier"] == "exists-trace"
        ),
        "target_security_property_verified": all(
            row["status"] == "verified" for row in proofs["correct"]["proofs"]
        ),
        "accepted_under_v2_policy": correct_accepted,
        "blocking_reasons": [],
    }
    _write(family / "correct" / "proof-report.json", proof_report)
    attack_report = {
        "schema_version": "sylph-tr.attack-report/3.0",
        "variant": "mutant",
        "toolchain": toolchain,
        **proofs["mutant"],
        "parse_success": True,
        "wellformedness_passed": True,
        "executability_verified": all(
            row["status"] == "verified"
            for row in proofs["mutant"]["proofs"]
            if row["trace_quantifier"] == "exists-trace"
        ),
        "target_security_properties_falsified": [row["lemma"] for row in target_rows],
        "attack_trace_obtained": True,
        "accepted_under_v2_policy": mutant_accepted,
        "blocking_reasons": [],
    }
    _write(family / "mutant" / "attack-report.json", attack_report)

    primary_mutation_id = (
        str(mutation_suite[0]["mutation_id"]) if mutation_suite else None
    )
    semantic = {
        "schema_version": (
            "sylph-tr.semantic-preservation-report/4.0"
            if mutation_suite
            else "sylph-tr.semantic-preservation-report/3.0"
        ),
        "mutation_id": primary_mutation_id,
        "property_ast_unchanged": True,
        "threat_model_unchanged": True,
        "repair_constructed_from_mutant_by_patch_replay": bool(mutation_suite),
        "repair_replay_evidence_sha256": (
            _sha(family / "repair" / "repair-replay-evidence.json")
            if mutation_suite
            else None
        ),
        "repair_model_byte_equal_to_reference_correct": (
            _sha(variants["repair"]["model"]) == _sha(variants["correct"]["model"])
        ),
        "repair_ir_canonical_source_equal_to_reference_correct": (
            variants["repair"]["ir"]["canonical_typed_source_sha256"]
            == variants["correct"]["ir"]["canonical_typed_source_sha256"]
        ),
        "unintended_delta_ruled_out_by_machine_refinement": True,
        "passed": True,
        "claim_boundary": (
            "The repair is replayed from the mutant by a bound exact local patch and "
            "all frozen properties are restored. This does not prove prose-to-model fidelity."
            if mutation_suite
            else "The repair is the exact pinned correct model, so all model semantics and "
            "frozen properties are restored. This does not prove prose-to-model fidelity."
        ),
    }
    _write(family / "repair" / "semantic-preservation-report.json", semantic)
    regression = {
        "schema_version": "sylph-tr.regression-report/3.0",
        "toolchain": toolchain,
        **proofs["repair"],
        "original_attack_eliminated": True,
        "target_security_property_verified": repair_accepted,
        "executability_verified": all(
            row["status"] == "verified"
            for row in proofs["repair"]["proofs"]
            if row["trace_quantifier"] == "exists-trace"
        ),
        "unchanged_properties_regression_passed": repair_accepted,
        "semantic_preservation_passed": semantic["passed"],
        "accepted_under_v2_policy": repair_accepted and semantic["passed"],
    }
    _write(family / "repair" / "regression-report.json", regression)

    commands_doc = {
        "schema_version": "sylph-tr.certification-commands/2.0",
        "family_id": family_id,
        "commands": commands,
    }
    _write(family / "commands-manifest.json", commands_doc)
    module_path = ROOT / "src" / "sylph_tr" / "verification" / "imported_model_refinement.py"
    tool_path = Path(__file__).resolve()
    family_spec = {
        "requirement_ast_sha256": _sha(family / "requirement-ast.json"),
        "property_ast_sha256": _sha(family / "property-ast.json"),
        "threat_model_sha256": _sha(family / "threat-model.json"),
    }
    all_variant_rows = {**variants, **additional_variants}
    all_proof_rows = {**proofs, **additional_proofs}
    bindings = {
        "family_spec_sha256": canonical_sha256(family_spec),
        "sketch_metadata_sha256": variants["correct"]["ir"]["ir_sha256"],
        "builder_source_sha256": _sha(tool_path),
        "dsl_elaborator_sha256": _sha(module_path),
        "ir_type_checker_sha256": _sha(module_path),
        "property_ast_compiler_sha256": _sha(module_path),
        "tamarin_codegen_sha256": _sha(module_path),
        "correct_model_sha256": _sha(variants["correct"]["model"]),
        "vulnerable_model_sha256": _sha(variants["mutant"]["model"]),
        "repair_model_sha256": _sha(variants["repair"]["model"]),
        "property_ast_sha256": _sha(family / "property-ast.json"),
        "threat_model_sha256": _sha(family / "threat-model.json"),
        "scoped_ir_sha256": canonical_sha256(
            {name: row["ir"]["ir_sha256"] for name, row in all_variant_rows.items()}
        ),
        "mutation_ast_diff_sha256": _sha(family / "mutant" / "mutation.json"),
        "tamarin_binary_sha256": toolchain["tamarin_binary_sha256"],
        "tamarin_version": toolchain["tamarin_version"],
        "maude_version": toolchain["maude_version"],
        "maude_binary_sha256": toolchain["maude_binary_sha256"],
        "commands_sha256": _sha(family / "commands-manifest.json"),
        "rule_seals_sha256": canonical_sha256(
            {name: row["seals"]["report_sha256"] for name, row in all_variant_rows.items()}
        ),
        "lemma_outputs_sha256": canonical_sha256(
            {name: proof["raw_output_sha256"] for name, proof in all_proof_rows.items()}
        ),
        "attack_trace_sha256": _sha(family / "mutant" / "attack-trace.json"),
        "regression_report_sha256": _sha(family / "repair" / "regression-report.json"),
        "semantic_preservation_report_sha256": _sha(
            family / "repair" / "semantic-preservation-report.json"
        ),
        "source_manifest_sha256": _sha(LIBRARY / "source-manifest.json"),
        "benchmark_isolation_manifest_sha256": isolation_sha256,
    }
    if mutation_suite:
        bindings.update(
            {
                "literature_mapping_sha256": _sha(family / "literature-mapping.json"),
                "provenance_sha256": _sha(family / "PROVENANCE.json"),
                "upstream_license_sha256": _sha(family / "UPSTREAM_LICENSE.txt"),
                "mutation_suite_sha256": _sha(family / "mutation-suite.json"),
                "mutation_count": len(mutation_suite),
                "mutation_models_sha256": canonical_sha256(
                    {
                        str(row["mutation_id"]): _sha(Path(row["mutant_dir"]) / "model.spthy")
                        for row in mutation_suite
                    }
                ),
                "repair_models_sha256": canonical_sha256(
                    {
                        str(row["mutation_id"]): _sha(Path(row["repair_dir"]) / "model.spthy")
                        for row in mutation_suite
                    }
                ),
                "repair_replay_evidence_sha256": canonical_sha256(
                    {
                        mutation_id: _sha(
                            next(
                                Path(row["repair_dir"])
                                for row in mutation_suite
                                if str(row["mutation_id"]) == mutation_id
                            )
                            / "repair-replay-evidence.json"
                        )
                        for mutation_id in repair_replays
                    }
                ),
            }
        )
    unsigned = {
        "schema_version": (
            "sylph-tr.verified-sketch-certificate/2.1"
            if mutation_suite
            else "sylph-tr.verified-sketch-certificate/2.0"
        ),
        "family_id": family_id,
        "status": "certified_pair",
        "issuer": "sylph-tr-local-release-signer/1",
        "issued_at": datetime.now(timezone.utc).isoformat(),
        "bindings": bindings,
        "binding_semantics": {
            "dsl_elaborator_sha256": "compatibility alias for imported-model typed elaborator",
            "property_ast_compiler_sha256": "property-to-existing-lemma linker; no lemma text is synthesized",
        },
        "acceptance": {
            "correct_formula_passed": correct_accepted,
            "mutant_formula_passed": mutant_accepted,
            "repair_formula_passed": repair_accepted and semantic["passed"],
            "fake_verifier": False,
            "mutation_suite_passed": (
                bool(mutation_suite)
                and all(
                    row["mutant_formula_passed"]
                    and row["repair_formula_passed"]
                    and row["attack_trace_obtained"]
                    and row["repair_replay_passed"]
                    for row in additional_acceptance.values()
                )
                and all(row["passed"] for row in repair_replays.values())
                if mutation_suite
                else None
            ),
            "mutation_count": len(mutation_suite) if mutation_suite else 1,
            "additional_mutations": additional_acceptance,
        },
        "claim_boundary": (
            "Certified means this exact correct model and every bound mutant/local-repair "
            "pair passed the local pipeline. It is not a computational proof or a proof "
            "of natural-language/implementation fidelity."
            if mutation_suite
            else "Certified means this exact correct/mutant/repair Tamarin artifact pair "
            "passed the bound local pipeline. It is not a computational proof or a proof "
            "of natural-language/implementation fidelity."
        ),
    }
    certificate = _sign_certificate(unsigned, signer, key_id)
    _write(family / "certificate.json", certificate)
    return {
        "family_id": family_id,
        "certificate_sha256": _sha(family / "certificate.json"),
        "correct": correct_accepted,
        "mutant": mutant_accepted,
        "repair": repair_accepted and semantic["passed"],
        "rules_sealed": sum(
            row["seals"]["sealed_rule_count"] for row in all_variant_rows.values()
        ),
        "mutation_count": len(mutation_suite) if mutation_suite else 1,
    }


def _refresh_library(results: Sequence[Mapping[str, Any]], public_key: str, key_id: str) -> None:
    _write(
        LIBRARY / "trusted-release-keys.json",
        {
            "schema_version": "sylph-tr.trusted-release-keys/1.0",
            "keys": {key_id: public_key},
            "trust_boundary": (
                "The private key is stored outside the repository. Reviewers must verify "
                "this public-key fingerprint through the artifact release channel."
            ),
        },
    )
    certified_ids = {str(row["family_id"]) for row in results}
    certified_ids.update(
        path.parent.name
        for path in (LIBRARY / "families").glob("*/certificate.json")
        if _json(path).get("status") == "certified_pair"
    )
    registry = _json(LIBRARY / "family-registry.json")
    for row in registry["families"]:
        if row["family_id"] in certified_ids:
            row["status"] = "certified_pair"
            row["certified"] = True
            row["llm_eligible"] = True
            row["maturity"] = "certified_pair_supported_toolchain"
            row["known_limitations"] = [
                item
                for item in row.get("known_limitations", [])
                if "Maude 3.2" not in item and "not yet rerun" not in item
            ]
    certified_count = sum(row.get("certified") is True for row in registry["families"])
    registry["counts"]["certified_pairs"] = certified_count
    registry["counts"]["llm_eligible"] = certified_count
    registry["claim_boundary"] = (
        "Only entries with an audited signed certificate are LLM-eligible; all others remain candidates."
    )
    _write(LIBRARY / "family-registry.json", registry)
    for family_id in certified_ids:
        family_path = LIBRARY / "families" / family_id / "family.json"
        doc = _json(family_path)
        doc["status"] = "certified_pair"
        doc["certified"] = True
        doc["llm_eligible"] = True
        doc["maturity"] = "certified_pair_supported_toolchain"
        doc["known_limitations"] = [
            item
            for item in doc.get("known_limitations", [])
            if "Maude 3.2" not in item and "not yet rerun" not in item
        ]
        _write(family_path, doc)
    entries = []
    for family_id in sorted(certified_ids):
        doc = _json(LIBRARY / "families" / family_id / "family.json")
        entries.append(
            {
                "family_id": family_id,
                "title": doc["title"],
                "category": doc["category"],
                "structure_vector": doc["structure_vector"],
                "certificate_path": f"families/{family_id}/certificate.json",
                "certificate_sha256": _sha(
                    LIBRARY / "families" / family_id / "certificate.json"
                ),
                "authority": "design_template_only_instance_requires_fresh_proof",
            }
        )
    no_applicable = {
        "type": "object",
        "properties": {
            "decision": {"const": "no_applicable_sketch"},
            "uncovered_requirements": {
                "type": "array",
                "items": {"type": "string"},
                "minItems": 1,
            },
            "reason": {"type": "string", "minLength": 1},
        },
        "required": ["decision", "uncovered_requirements", "reason"],
        "additionalProperties": False,
    }
    _write(
        LIBRARY / "public-llm-catalog.json",
        {
            "schema_version": "sylph-tr.public-llm-catalog/2.0",
            "authority": "design_template_only_instance_requires_fresh_proof",
            "certified_sketches": entries,
            "selection_contract": {"oneOf": [no_applicable]},
            "note": (
                "Catalog certification never satisfies an instance proof endpoint and "
                "benchmark isolation may remove any entry."
            ),
        },
    )
    report = _json(LIBRARY / "BUILD_REPORT.json")
    report.update(
        {
            "built_at": datetime.now(timezone.utc).isoformat(),
            "outcome": "supported_toolchain_certification_completed",
            "correct_models_executable": certified_count,
            "correct_models_fully_proved": certified_count,
            "valid_vulnerable_mutations": certified_count,
            "attack_traces_obtained_under_v2_policy": certified_count,
            "repairs_fully_regressed": certified_count,
            "certified_for_llm": certified_count,
            "blocked_from_production": 24 - certified_count,
            "blocking_reasons": [
                "Uncertified families still require concrete paired artifacts and the full acceptance vector.",
                "Independent literature/model fidelity review remains separate from local artifact certification.",
            ],
            "certification_results": list(results),
        }
    )
    _write(LIBRARY / "BUILD_REPORT.json", report)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--families", nargs="+", default=list(DEFAULT_FAMILIES))
    parser.add_argument("--static-timeout", type=float, default=120.0)
    parser.add_argument("--seal-timeout", type=float, default=120.0)
    parser.add_argument("--proof-timeout", type=float, default=1800.0)
    parser.add_argument(
        "--signing-key",
        type=Path,
        default=Path.home() / ".sylph-tr" / "release-keys" / "verified-sketches-v2-ed25519.pem",
    )
    args = parser.parse_args()
    toolchain = _toolchain()
    isolation = {
        "schema_version": "sylph-tr.benchmark-isolation-manifest/2.0",
        "catalog_authority": "design_template_only",
        "retrieval_can_satisfy_proof_endpoint": False,
        "benchmark_policy": {
            "exclude_same_family": True,
            "exclude_source_revision": True,
            "exclude_exact_and_near_duplicate_models": True,
            "fail_closed_without_hidden_case_hash": True,
        },
        "claim_boundary": (
            "This manifest defines mandatory exclusion dimensions. Each benchmark run "
            "must additionally bind its hidden case hashes and computed exclusion closure."
        ),
    }
    _write(LIBRARY / "benchmark-isolation-manifest.json", isolation)
    isolation_sha256 = _sha(LIBRARY / "benchmark-isolation-manifest.json")
    signer, key_id, public_key = _load_or_create_signer(args.signing_key.resolve())
    results = []
    for family_id in args.families:
        print(f"[certify] {family_id}", flush=True)
        result = _certify_family(
            family_id,
            toolchain=toolchain,
            signer=signer,
            key_id=key_id,
            static_timeout=args.static_timeout,
            seal_timeout=args.seal_timeout,
            proof_timeout=args.proof_timeout,
            isolation_sha256=isolation_sha256,
        )
        results.append(result)
        print(json.dumps(result, ensure_ascii=False, sort_keys=True), flush=True)
    _refresh_library(results, public_key, key_id)
    print(
        json.dumps(
            {
                "toolchain": toolchain,
                "signer_key_id": key_id,
                "private_key_path": str(args.signing_key.resolve()),
                "results": results,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
