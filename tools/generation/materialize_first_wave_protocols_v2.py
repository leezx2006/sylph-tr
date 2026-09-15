"""Materialize three structurally distinct, literature-pinned protocol pairs.

The source transformations are deliberately small and recorded in PROVENANCE:

* Bluetooth replaces the upstream non-subterm-convergent ad-hoc DH equation
  with Tamarin's built-in Diffie-Hellman theory.
* OpenID4VCI selects one upstream conditional configuration and abstracts the
  probabilistic-encryption randomness that the receiving wallet cannot derive.
  The holder-binding rules and target lemma are otherwise unchanged.
* IKEv2 keeps the upstream correct model verbatim.  Its benchmark mutant removes
  exactly the responder-side persistent identity-to-public-key binding premise.

No generated pair is marked certified here.  Certification is a separate,
fail-closed command that must run Tamarin and bind its outputs.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import shutil
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
LIB = ROOT / "knowledge_base" / "verified_sketches-v2"
SOURCES = ROOT / "knowledge_base" / "protocol_census" / "sources"


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(value, str):
        path.write_text(value.replace("\r\n", "\n"), encoding="utf-8", newline="\n")
    else:
        path.write_text(
            json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
            newline="\n",
        )


def _select_define(source: str, selected: str) -> str:
    """Resolve the upstream's flat #ifdef blocks without invoking a C preprocessor."""

    output: list[str] = []
    enabled = True
    stack: list[bool] = []
    for line in source.splitlines(keepends=True):
        match = re.match(r"\s*#ifdef\s+([A-Za-z0-9_]+)\s*$", line)
        if match:
            stack.append(enabled)
            enabled = enabled and match.group(1) == selected
            continue
        if re.match(r"\s*#endif\s*$", line):
            if not stack:
                raise ValueError("unmatched #endif")
            enabled = stack.pop()
            continue
        if enabled:
            output.append(line)
    if stack:
        raise ValueError("unterminated #ifdef")
    return "".join(output)


def _bluetooth_strict(source: str, theory: str) -> str:
    source = re.sub(r"(?m)^theory\s+\S+", f"theory {theory}", source, count=1)
    source = source.replace(
        "builtins: multiset, symmetric-encryption",
        "builtins: multiset, symmetric-encryption, diffie-hellman",
    )
    source = source.replace(
        "functions: MAC/2, h/1, split1/1, split2/1, merge/2,\n"
        "           dhs/1, dhp/1, dha/2, dhb/2 ",
        "functions: MAC/2, h/1, split1/1, split2/1, merge/2 ",
    )
    source = source.replace(
        "equations: merge(split1(v), split2(v)) = v,  // bitsplit equation theory\n"
        "           dha(a, dhp(b)) = dhb(b, dhp(a)) // Diffie Hellman equation theory",
        "equations: merge(split1(v), split2(v)) = v  // bitsplit equation theory",
    )
    source = re.sub(r"\bdhp\(([^()]+)\)", r"('g'^\1)", source)
    source = re.sub(r"\bdha\(([^,()]+),\s*([^()]+)\)", r"(\2^\1)", source)
    source = re.sub(r"\bdhb\(([^,()]+),\s*([^()]+)\)", r"(\2^\1)", source)
    executable = re.sub(r"/\*.*?\*/|//[^\n]*", "", source, flags=re.DOTALL)
    if re.search(r"\b(?:dha|dhb|dhp|dhs)\(", executable):
        raise ValueError("Bluetooth DH normalization left an ad-hoc DH application")
    return source


def _openid_variant(source: str, selected: str, theory: str) -> str:
    source = _select_define(source, selected)
    source = re.sub(r"(?m)^theory\s+\S+", f"theory {theory}", source, count=1)
    source = source.replace(
        "builtins: signing, hashing",
        "builtins: signing, hashing, asymmetric-encryption",
    )
    source = source.replace(
        "functions:  penc/3, pdec/2\n"
        "equations:  pdec(penc(m, pk(k), r), k) = m\n\n",
        "",
    )
    source = source.replace(
        "penc(<'cred-resp', cred>, pk(~skE), rResp)",
        "aenc(<'cred-resp', cred>, pk(~skE))",
    )
    source = source.replace(
        "penc(<'cred-resp', cred>, pkE, ~rResp)",
        "aenc(<'cred-resp', cred>, pkE)",
    )
    source = source.replace("      Fr(~rResp) ]", "      ]")
    source = source.replace("a1_holder_continuity_fixed", "a1_holder_continuity")
    source = source.replace("a1_holder_continuity_vuln", "a1_holder_continuity")
    if "penc(" in source or "rResp" in source:
        raise ValueError("OpenID4VCI encryption normalization was incomplete")
    return source


def _base_ir(family_id: str, variant: str, source_mapping: list[dict[str, str]]) -> dict[str, Any]:
    return {
        "schema_version": "sylph-tr.protocol-ir-contract/2.0",
        "family_id": family_id,
        "variant": variant,
        "source_mapping": source_mapping,
        "authority": "imported_literature_pinned_model_requires_fresh_tamarin_certification",
        "semantic_boundary": (
            "This contract records the imported symbolic model. It does not by itself "
            "establish prose-to-model or implementation-to-model fidelity."
        ),
    }


def _common_docs(
    family_id: str,
    *,
    roles: list[str],
    messages: list[str],
    assumptions: list[str],
    goals: list[str],
    source_id: str,
    section: str,
    mutation: str,
    out_of_scope: list[str],
) -> None:
    family = LIB / "families" / family_id
    _write(
        family / "requirement-ast.json",
        {
            "schema_version": "sylph-tr.requirement-ast/2.0",
            "family_id": family_id,
            "roles": [{"id": role} for role in roles],
            "messages": [{"step": i + 1, "term": row} for i, row in enumerate(messages)],
            "cryptographic_assumptions": assumptions,
            "security_goals": goals,
            "source_mapping": [{"source_id": source_id, "exact_section": section}],
        },
    )
    _write(
        family / "threat-model.json",
        {
            "schema_version": "sylph-tr.threat-model/2.0",
            "family_id": family_id,
            "frozen_for_pair": True,
            "network": "Dolev-Yao attacker controls network delivery and symbolic term construction",
            "mutation_fault": mutation,
            "out_of_scope": out_of_scope,
        },
    )


def _materialize_bluetooth() -> None:
    family_id = "bluetooth-secure-connections-passkey"
    family = LIB / "families" / family_id
    src_root = SOURCES / "bluetooth-pairing-formal-verification"
    correct_src = src_root / "patched" / "patched.spthy"
    mutant_src = src_root / "vulnerable" / "a1.spthy"
    correct = _bluetooth_strict(correct_src.read_text(encoding="utf-8"), "Bluetooth_SC_Patched_Strict")
    mutant = _bluetooth_strict(mutant_src.read_text(encoding="utf-8"), "Bluetooth_SC_A1_Strict")
    for variant, model in (("correct", correct), ("mutant", mutant), ("repair", correct)):
        _write(family / variant / "model.spthy", model)
        _write(
            family / variant / "protocol-ir.json",
            _base_ir(
                family_id,
                variant,
                [{"source_id": "ndss23-bluetooth", "section": "patched/patched.spthy or vulnerable/a1.spthy"}],
            ),
        )
    _write(
        family / "property-ast.json",
        {
            "schema_version": "sylph-tr.property-ast/2.0",
            "family_id": family_id,
            "frozen_for_pair": True,
            "properties": [
                {
                    "property_id": "honest_numeric_comparison_execution",
                    "kind": "exists_trace",
                    "tamarin_lemma": "honestRun_NC",
                    "expected_correct": "verified",
                    "expected_mutant": "verified",
                },
                {
                    "property_id": "method_confusion_data_theft",
                    "kind": "all_traces",
                    "tamarin_lemma": "data_steal_from_A",
                    "expected_correct": "verified",
                    "expected_mutant": "falsified",
                    "target": True,
                },
            ],
            "semantic_gap": "The strict model preserves the upstream symbolic message flow while using Tamarin's supported DH theory.",
        },
    )
    _write(
        family / "mutant" / "mutation.json",
        {
            "schema_version": "sylph-tr.mutation/2.0",
            "mutation_id": "upstream-a1-method-confusion",
            "classification": "reported_upstream_attack_model",
            "single_semantic_fault": "pairing method confusion permits attacker-controlled peer state",
            "ground_truth": "upstream vulnerable/a1.spthy and its annotated attack trace",
        },
    )
    _write(
        family / "repair" / "patch.json",
        {
            "schema_version": "sylph-tr.patch/2.0",
            "patch_id": "restore-upstream-patched-model",
            "operation": "replace mutant with the pinned upstream patched model after strict DH normalization",
        },
    )
    _common_docs(
        family_id,
        roles=["DeviceA", "DeviceB", "User"],
        messages=["public-key exchange", "20-round passkey commitments", "nonce exchange", "DHKey checks", "encrypted data confirmation"],
        assumptions=["Tamarin built-in Diffie-Hellman", "symbolic HMAC and commitments", "fresh per-session passkey"],
        goals=["honest pairing execution", "method-binding authentication", "data-injection and data-theft resistance"],
        source_id="ndss23-bluetooth",
        section="vulnerable/a1.spthy and patched/patched.spthy",
        mutation="reported A1 method-confusion model",
        out_of_scope=["Bluetooth implementation side channels", "computational curve security", "radio-layer timing"],
    )
    _write(
        family / "PROVENANCE.json",
        {
            "schema_version": "sylph-tr.provenance/2.0",
            "family_id": family_id,
            "upstream_revision": "af6cb0be306aad98a201705942f81cd80b6075f6",
            "upstream_correct_sha256": _sha(correct_src),
            "upstream_mutant_sha256": _sha(mutant_src),
            "normalization": "ad-hoc dha/dhb/dhp equation replaced by Tamarin built-in diffie-hellman exponentiation",
            "claim_boundary": "No claim of byte-level equivalence; rule/message mapping is reviewable in the generated diff.",
        },
    )
    shutil.copyfile(src_root / "LICENSE", family / "UPSTREAM_LICENSE.txt")


def _materialize_openid() -> None:
    family_id = "openid4vci-holder-binding"
    family = LIB / "families" / family_id
    src_root = SOURCES / "openid4vci-holder-binding"
    source_path = src_root / "OID4VCI_A1_IAE_holder_binding.spthy"
    upstream = source_path.read_text(encoding="utf-8")
    correct = _openid_variant(upstream, "FIXED", "OID4VCI_A1_Fixed_Strict")
    mutant = _openid_variant(upstream, "VULNERABLE", "OID4VCI_A1_Vulnerable_Strict")
    for variant, model in (("correct", correct), ("mutant", mutant), ("repair", correct)):
        _write(family / variant / "model.spthy", model)
        _write(family / variant / "protocol-ir.json", _base_ir(family_id, variant, [{"source_id": "openid4vci-holder-binding", "section": f"-{('D' + ('FIXED' if variant != 'mutant' else 'VULNERABLE'))}"}]))
    _write(
        family / "property-ast.json",
        {
            "schema_version": "sylph-tr.property-ast/2.0",
            "family_id": family_id,
            "frozen_for_pair": True,
            "properties": [
                {"property_id": "executability", "kind": "exists_trace", "tamarin_lemma": "exec_honest_iae_flow", "expected_correct": "verified", "expected_mutant": "verified"},
                {"property_id": "holder_key_continuity", "kind": "all_traces", "tamarin_lemma": "a1_holder_continuity", "expected_correct": "verified", "expected_mutant": "falsified", "target": True},
            ],
            "semantic_gap": "Probability coins of response encryption are abstracted; the holder-binding state and equality check are unchanged.",
        },
    )
    _write(family / "mutant" / "mutation.json", {"schema_version": "sylph-tr.mutation/2.0", "mutation_id": "oid4vci-a1-holder-binding", "classification": "upstream_configuration", "single_semantic_fault": "credential proof key is not required to equal the accepted presentation holder key"})
    _write(family / "repair" / "patch.json", {"schema_version": "sylph-tr.patch/2.0", "patch_id": "holder-key-continuity", "operation": "restore Eq(pkH_cred, pkH_pres) at credential issuance"})
    _common_docs(
        family_id,
        roles=["Wallet", "CredentialIssuer", "PrerequisiteIssuer"],
        messages=["IAE presentation request", "holder-bound VP", "session-bound access token", "holder key proof", "encrypted credential response"],
        assumptions=["symbolic signatures", "unforgeable opaque session token", "symbolic public-key encryption"],
        goals=["honest issuance execution", "presentation-to-issued-credential holder-key continuity"],
        source_id="openid4vci-holder-binding",
        section="FIXED and VULNERABLE configurations",
        mutation="missing pkH_cred = pkH_pres issuance check",
        out_of_scope=["TLS implementation", "JWT parsing ambiguity", "privacy and unlinkability"],
    )
    _write(family / "PROVENANCE.json", {"schema_version": "sylph-tr.provenance/2.0", "family_id": family_id, "upstream_revision": "8971275293bc75d3a5c7e441c7f73e4e5835a5b3", "upstream_sha256": _sha(source_path), "normalization": ["resolve upstream configuration conditionals", "replace probabilistic penc/3 response with built-in aenc/2 to remove an underivable unused randomness variable", "normalize pair-specific holder-continuity lemma name"], "claim_boundary": "The encryption normalization is property-independent for the frozen holder-continuity goal; broader equivalence is not claimed."})
    shutil.copyfile(src_root / "LICENSE", family / "UPSTREAM_LICENSE.txt")


def _materialize_ikev2() -> None:
    family_id = "ikev2"
    family = LIB / "families" / family_id
    src_root = SOURCES / "tamarin-ikev2"
    source_path = src_root / "ikev2-full-model.spthy"
    correct = source_path.read_text(encoding="utf-8")
    mutant, substitutions = re.subn(
        r"(?m)^(\s*), !PubKey\(\$R, pkR\)\s*$",
        r"\1, In(<$R, pkR>)",
        correct,
        count=1,
    )
    if substitutions != 1:
        raise ValueError("IKEv2 identity-key mutation did not match exactly once")
    mutant = re.sub(r"(?m)^theory\s+IKEv2", "theory IKEv2_IdentityKey_Unbound", mutant, count=1)
    for variant, model in (("correct", correct), ("mutant", mutant), ("repair", correct)):
        _write(family / variant / "model.spthy", model)
        _write(family / variant / "protocol-ir.json", _base_ir(family_id, variant, [{"source_id": "ikev2-models", "section": "ikev2-full-model.spthy"}]))
    _write(
        family / "property-ast.json",
        {
            "schema_version": "sylph-tr.property-ast/2.0",
            "family_id": family_id,
            "frozen_for_pair": True,
            "properties": [
                {"property_id": "executability", "kind": "exists_trace", "tamarin_lemma": "exists_session", "expected_correct": "verified", "expected_mutant": "verified"},
                {"property_id": "initiator_agreement", "kind": "all_traces", "tamarin_lemma": "agreement_i", "expected_correct": "verified", "expected_mutant": "falsified", "target": True},
                {"property_id": "session_key_secrecy", "kind": "all_traces", "tamarin_lemma": "key_secrecy", "expected_correct": "verified", "expected_mutant": "falsified"},
            ],
            "semantic_gap": "This is the pinned Minimal-IKEv2 symbolic model, not the complete implementation or all RFC extensions.",
        },
    )
    _write(family / "mutant" / "mutation.json", {"schema_version": "sylph-tr.mutation/2.0", "mutation_id": "ikev2-initiator-peer-key-unbound", "classification": "injected_benchmark_fault", "single_semantic_fault": "replace the initiator's authenticated !PubKey($R, pkR) lookup with attacker-controlled In(<$R, pkR>) before responder-signature verification"})
    _write(family / "repair" / "patch.json", {"schema_version": "sylph-tr.patch/2.0", "patch_id": "restore-responder-key-binding", "operation": "restore !PubKey($R, pkR) premise in IKE_AUTH_COMPLETE"})
    _common_docs(
        family_id,
        roles=["Initiator", "Responder"],
        messages=["IKE_SA_INIT request", "IKE_SA_INIT response", "encrypted IKE_AUTH initiator", "encrypted IKE_AUTH responder", "Child-SA confirmation"],
        assumptions=["Tamarin built-in Diffie-Hellman", "symbolic signatures", "symbolic symmetric encryption and HMAC"],
        goals=["honest SA establishment", "initiator agreement", "session-key secrecy"],
        source_id="ikev2-models",
        section="ikev2-full-model.spthy",
        mutation="initiator verifies an attacker-supplied responder public key",
        out_of_scope=["full RFC 7296 payload set", "DoS/cookies", "implementation side channels"],
    )
    _write(family / "PROVENANCE.json", {"schema_version": "sylph-tr.provenance/2.0", "family_id": family_id, "upstream_revision": "8e50f50da64e6b472a316d03af172c9c12107f7b", "upstream_sha256": _sha(source_path), "correct_model_transform": "none except line-ending normalization", "mutation": "one initiator-side persistent responder public-key binding premise replaced by attacker input", "reality_claim": "injected evaluation fault; not a claim of a vulnerability in IKEv2"})
    shutil.copyfile(src_root / "LICENSE", family / "UPSTREAM_LICENSE.txt")


def main() -> int:
    _materialize_bluetooth()
    _materialize_openid()
    _materialize_ikev2()
    print(json.dumps({"materialized": ["bluetooth-secure-connections-passkey", "openid4vci-holder-binding", "ikev2"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
