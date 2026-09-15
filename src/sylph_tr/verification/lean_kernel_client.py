"""Runtime bridge to the Lean-proved direct construction boundary.

Only numeric, closed constructors are emitted into a temporary probe. Model
text and Tamarin identifiers never enter Lean source. The bridge is intended
for Seal, stable rejection, and Finish checkpoints rather than token-level use.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import Iterable

from sylph_tr.generation.direct_tamarin_state import DirectTamarinState
from sylph_tr.generation.direct_tamarin_types import App1Term
from sylph_tr.generation.direct_tamarin_types import App2Term
from sylph_tr.generation.direct_tamarin_types import FactKind
from sylph_tr.generation.direct_tamarin_types import FactOccurrence
from sylph_tr.generation.direct_tamarin_types import PairTerm
from sylph_tr.generation.direct_tamarin_types import PublicConstantTerm
from sylph_tr.generation.direct_tamarin_types import RuleFragment
from sylph_tr.generation.direct_tamarin_types import RulePosition
from sylph_tr.generation.direct_tamarin_types import TamSort
from sylph_tr.generation.direct_tamarin_types import TamTerm
from sylph_tr.generation.direct_tamarin_types import VariableTerm
from sylph_tr.generation.stable_certificates import StableCertificate
from sylph_tr.generation.stable_certificates import StableCertificateKind


class LeanKernelError(RuntimeError):
    """The proved kernel could not be executed or disagreed with the adapter."""


def _lean_bool(value: bool) -> str:
    return "true" if value else "false"


def _lean_sort(sort: TamSort) -> str:
    return {
        TamSort.MESSAGE: ".msg",
        TamSort.FRESH: ".fresh",
        TamSort.PUBLIC: ".pub",
        TamSort.NAT: ".nat",
        TamSort.TIME: ".time",
    }[sort]


def _lean_kind(kind: FactKind) -> str:
    return {
        FactKind.ORDINARY: ".ordinary",
        FactKind.FRESH: ".fresh",
        FactKind.INPUT: ".input",
        FactKind.OUTPUT: ".output",
    }[kind]


def _lean_position(position: RulePosition) -> str:
    return {
        RulePosition.PREMISE: ".premise",
        RulePosition.ACTION: ".action",
        RulePosition.CONCLUSION: ".conclusion",
    }[position]


def _lean_term(term: TamTerm) -> str:
    if isinstance(term, VariableTerm):
        return f".var {term.binder_id} {_lean_sort(term.sort)}"
    if isinstance(term, PublicConstantTerm):
        return f".publicConst {term.constant_id}"
    if isinstance(term, PairTerm):
        return f".pair ({_lean_term(term.left)}) ({_lean_term(term.right)})"
    if isinstance(term, App1Term):
        return f".app1 {term.function_id} ({_lean_term(term.argument)})"
    if isinstance(term, App2Term):
        return f".app2 {term.function_id} ({_lean_term(term.left)}) ({_lean_term(term.right)})"
    raise LeanKernelError(f"unsupported term projection: {type(term)!r}")


def _lean_list(values: Iterable[str]) -> str:
    return "[" + ", ".join(values) + "]"


def _lean_occurrence(occurrence: FactOccurrence) -> str:
    signature = occurrence.signature
    return (
        "{ rule := "
        f"{occurrence.rule_id}, position := {_lean_position(occurrence.position)}, "
        "fact := { signature := { name := "
        f"{signature.fact_id}, arity := {signature.arity}, "
        f"persistent := {_lean_bool(signature.persistent)}, kind := {_lean_kind(signature.kind)}"
        " }, arguments := "
        f"{_lean_list(_lean_term(term) for term in occurrence.arguments)} }} }}"
    )


def _lean_state(state: DirectTamarinState) -> str:
    facts = state.committed_facts
    binders = (
        f"({rule.rule_id}, {binder.binder_id})"
        for rule in state.sealed_rules
        for binder in rule.binders
    )
    obligations = (str(index) for index, _ in enumerate(state.open_obligations))
    return (
        "{ committedFacts := "
        f"{_lean_list(_lean_occurrence(row) for row in facts)}, "
        f"binders := {_lean_list(binders)}, "
        f"sealedRules := {_lean_list(str(row.rule_id) for row in state.sealed_rules)}, "
        f"holes := {state.holes}, "
        f"openObligations := {_lean_list(obligations)} }}"
    )


def _lean_fragment(fragment: RuleFragment) -> str:
    return (
        f"{{ rule := {fragment.rule_id}, "
        f"binders := {_lean_list(str(row.binder_id) for row in fragment.binders)}, "
        f"facts := {_lean_list(_lean_occurrence(row) for row in fragment.facts)} }}"
    )


def _lean_contract(state: DirectTamarinState) -> str:
    requirements = (
        f"{{ name := {row.fact_id}, arity := {row.arity} }}"
        for row in state.required_actions
    )
    return f"{{ requiredActions := {_lean_list(requirements)} }}"


def _lean_certificate(state: DirectTamarinState, certificate: StableCertificate) -> str:
    facts = state.committed_facts

    def item(index: int | None) -> FactOccurrence:
        if index is None or index < 0 or index >= len(facts):
            raise LeanKernelError("certificate occurrence index is outside the committed theory")
        return facts[index]

    kind = certificate.kind
    if kind is StableCertificateKind.ARITY_CONFLICT:
        return f".arityConflict ({_lean_occurrence(item(certificate.left_index))}) ({_lean_occurrence(item(certificate.right_index))})"
    if kind is StableCertificateKind.PERSISTENCE_CONFLICT:
        return f".persistenceConflict ({_lean_occurrence(item(certificate.left_index))}) ({_lean_occurrence(item(certificate.right_index))})"
    occurrence = _lean_occurrence(item(certificate.occurrence_index))
    if kind is StableCertificateKind.ARGUMENT_ARITY_MISMATCH:
        return f".argumentArityMismatch ({occurrence})"
    if kind is StableCertificateKind.ILLEGAL_SPECIAL_POSITION:
        return f".illegalSpecialPosition ({occurrence})"
    if kind is StableCertificateKind.ILLEGAL_ACTION_SHAPE:
        return f".illegalActionShape ({occurrence})"
    if kind is StableCertificateKind.ILLEGAL_SPECIAL_SHAPE:
        return f".illegalSpecialShape ({occurrence})"
    if certificate.binder_id is None:
        raise LeanKernelError("variable certificate requires binder_id")
    if kind is StableCertificateKind.UNBOUND_VARIABLE:
        return f".unboundVariable ({occurrence}) {certificate.binder_id}"
    if kind is StableCertificateKind.MISSING_FRESH_ORIGIN:
        return f".missingFreshOrigin ({occurrence}) {certificate.binder_id}"
    if kind is StableCertificateKind.UNCONSTRUCTIBLE_VARIABLE:
        return f".unconstructibleVariable ({occurrence}) {certificate.binder_id}"
    raise LeanKernelError(f"unsupported certificate projection: {kind}")


@dataclass(frozen=True, slots=True)
class LeanKernelClient:
    formal_root: Path
    lake_path: str
    timeout_seconds: float = 30.0

    @classmethod
    def discover(
        cls,
        *,
        formal_root: str | Path | None = None,
        lake_path: str | None = None,
        timeout_seconds: float = 30.0,
    ) -> "LeanKernelClient":
        root = Path(formal_root) if formal_root is not None else Path(__file__).resolve().parents[3] / "formal"
        candidate = lake_path
        if candidate is None and os.environ.get("ELAN_HOME"):
            elan_lake = Path(os.environ["ELAN_HOME"]) / "bin" / ("lake.exe" if os.name == "nt" else "lake")
            if elan_lake.is_file():
                candidate = str(elan_lake)
        candidate = candidate or shutil.which("lake")
        if candidate is None:
            raise LeanKernelError("lake was not found; provide lake_path or ELAN_HOME")
        if not (root / "lakefile.toml").is_file():
            raise LeanKernelError("formal_root does not contain the Lean project")
        return cls(root.resolve(), str(Path(candidate).resolve()), timeout_seconds)

    def _evaluate_bool(self, declarations: str, expression: str) -> bool:
        source = (
            "import SylphTRFormal\n"
            "open SylphTRFormal\n\n"
            f"{declarations}\n\n"
            f"#eval {expression}\n"
        )
        with tempfile.TemporaryDirectory(prefix="sylph-tr-lean-probe-") as temporary:
            probe = Path(temporary) / "Probe.lean"
            probe.write_text(source, encoding="utf-8", newline="\n")
            child_environment = os.environ.copy()
            lake_path = Path(self.lake_path)
            if lake_path.parent.name.lower() == "bin":
                inferred_elan_home = lake_path.parent.parent
                if (inferred_elan_home / "toolchains").is_dir():
                    child_environment.setdefault("ELAN_HOME", str(inferred_elan_home))
            try:
                completed = subprocess.run(
                    [self.lake_path, "env", "lean", str(probe)],
                    cwd=self.formal_root,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=self.timeout_seconds,
                    check=False,
                    env=child_environment,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                raise LeanKernelError(f"Lean probe execution failed: {exc}") from exc
        if completed.returncode != 0:
            raise LeanKernelError(
                "Lean probe failed:\n" + completed.stdout + "\n" + completed.stderr
            )
        values = [line.strip() for line in completed.stdout.splitlines() if line.strip() in {"true", "false"}]
        if len(values) != 1:
            raise LeanKernelError("Lean probe did not return exactly one Boolean result")
        return values[0] == "true"

    def static_good(self, state: DirectTamarinState) -> bool:
        declarations = f"def probeState : PartialTheory := {_lean_state(state)}"
        return self._evaluate_bool(declarations, "staticGoodB probeState.materialize")

    def commit_allowed(self, state: DirectTamarinState, fragment: RuleFragment) -> bool:
        declarations = (
            f"def probeState : PartialTheory := {_lean_state(state)}\n"
            f"def probeFragment : RuleFragment := {_lean_fragment(fragment)}"
        )
        return self._evaluate_bool(declarations, "commitAllowedB probeState probeFragment")

    def ready_to_finish(self, state: DirectTamarinState) -> bool:
        declarations = f"def probeState : PartialTheory := {_lean_state(state)}"
        return self._evaluate_bool(declarations, "readyToFinishB probeState")

    def contract_covered(self, state: DirectTamarinState) -> bool:
        declarations = (
            f"def probeState : PartialTheory := {_lean_state(state)}\n"
            f"def probeContract : ProtocolContract := {_lean_contract(state)}"
        )
        return self._evaluate_bool(
            declarations,
            "contractCoveredB probeState.materialize probeContract",
        )

    def verify_certificate(
        self, state: DirectTamarinState, certificate: StableCertificate
    ) -> bool:
        declarations = (
            f"def probeState : PartialTheory := {_lean_state(state)}\n"
            f"def probeCertificate : StableErrorCert := {_lean_certificate(state, certificate)}"
        )
        return self._evaluate_bool(
            declarations,
            "verifyStableErrorCert probeState probeCertificate",
        )


__all__ = ["LeanKernelClient", "LeanKernelError"]
