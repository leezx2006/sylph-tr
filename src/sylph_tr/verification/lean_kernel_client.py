"""Runtime bridge to the Lean-proved direct construction boundary.

Only numeric, closed constructors are emitted into a temporary probe. Model
text and Tamarin identifiers never enter Lean source. The bridge is intended
for Seal, stable rejection, and Finish checkpoints rather than token-level use.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from typing import Callable, Iterable

from sylph_tr.domain.msr_state import DirectTamarinState
from sylph_tr.domain.msr_types import App1Term
from sylph_tr.domain.msr_types import App2Term
from sylph_tr.domain.msr_types import FactKind
from sylph_tr.domain.msr_types import FactOccurrence
from sylph_tr.domain.msr_types import PairTerm
from sylph_tr.domain.msr_types import PublicConstantTerm
from sylph_tr.domain.msr_types import RuleFragment
from sylph_tr.domain.msr_types import RulePosition
from sylph_tr.domain.msr_types import TamSort
from sylph_tr.domain.msr_types import TamTerm
from sylph_tr.domain.msr_types import VariableTerm
from sylph_tr.verification.static_certificates import StableCertificate
from sylph_tr.verification.static_certificates import StableCertificateKind


class LeanKernelError(RuntimeError):
    """The proved kernel could not be executed or disagreed with the adapter."""

    def __init__(self, message: str, *, status: str = "tool_error", execution=None):
        super().__init__(message)
        self.status = status
        self.execution = execution


def render_probe_source(declarations: str, expression: str) -> str:
    """Shared trusted transport wrapper; callers own the closed declarations."""
    return ("import Lean\nimport SylphTRFormal\nopen SylphTRFormal\n\n"
            f"{declarations}\n\n"
            '#eval ("SYLPH_TR_LEAN_VERSION:" ++ Lean.versionString)\n'
            f"#eval {expression}\n")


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
        current = os.environ.get("SYLPH_TR_LEAN_LAKE_PATH", "").strip()
        legacy = os.environ.get("SYLPH_TR_LAKE_PATH", "").strip()
        if lake_path is None and current and legacy and Path(current).resolve() != Path(legacy).resolve():
            raise LeanKernelError("conflicting host Lean tool configuration", status="configuration_conflict")
        candidate = lake_path or current or legacy or None
        if candidate is None and os.environ.get("ELAN_HOME"):
            elan_lake = Path(os.environ["ELAN_HOME"]) / "bin" / ("lake.exe" if os.name == "nt" else "lake")
            if elan_lake.is_file():
                candidate = str(elan_lake)
        candidate = candidate or shutil.which("lake")
        if candidate is None:
            configured_wrapper = root.parent / "tools" / "environment" / "lake-wsl.cmd"
            if os.name == "nt" and configured_wrapper.is_file():
                candidate = str(configured_wrapper)
        if candidate is None:
            raise LeanKernelError("lake was not found; provide lake_path or ELAN_HOME")
        if not (root / "lakefile.toml").is_file():
            raise LeanKernelError("formal_root does not contain the Lean project")
        return cls(root.resolve(), str(Path(candidate).resolve()), timeout_seconds)

    def checker_identity(self) -> dict:
        """Current source/compiled artifact identity, never a cached authority flag.

        The configured executable may be a wrapper. Its bytes and sibling script
        are recorded; a version probe below records the actual invoked Lean.
        Remote wrapper targets and the OS remain explicit trusted dependencies.
        """
        from sylph_tr.hashing import canonical_sha256
        paths = [self.formal_root / "lean-toolchain", self.formal_root / "lakefile.toml",
                 Path(__file__), Path(__file__).with_name("lean_transport.py"),
                 Path(__file__).with_name("lean_wsl_transport.py"), Path(self.lake_path)]
        wrapper = Path(self.lake_path).with_suffix(".ps1")
        if wrapper.is_file():
            paths.append(wrapper)
        supervisor = wrapper.with_name("lean_process_supervisor.py")
        if wrapper.name.lower() == "lake-wsl.ps1" and supervisor.is_file():
            paths.append(supervisor)
        paths.extend(self.formal_root.rglob("*.lean"))
        paths.extend((self.formal_root / ".lake" / "build" / "lib" / "lean").rglob("*.olean"))
        records = []
        for path in sorted(set(paths), key=str):
            if not path.is_file():
                raise LeanKernelError(f"Lean checker identity input missing: {path}", status="unavailable")
            records.append({"path": str(path.resolve()), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
        body = {"schema_version": "sylph-tr.lean-checker-identity/1.0", "files": records,
                "toolchain": (self.formal_root / "lean-toolchain").read_text(encoding="utf-8").strip(),
                "lake_path": self.lake_path,
                "boundary": "Source/olean and configured transport bytes; remote tool executable and OS remain in the TCB"}
        return {**body, "identity_sha256": canonical_sha256(body)}

    def evaluate_bool_checked(self, declarations: str, expression: str, *, cancelled: Callable[[], bool] | None = None,
                              timeout_seconds: float | None = None) -> dict:
        """Execute a closed kernel query with deadline, cancellation and identity.

        False is a checked Boolean result. Timeout, missing tools, cancellation
        and malformed output raise distinct failures and never become False.
        """
        from sylph_tr.execution.budget import check_execution_deadline
        from sylph_tr.runtime.providers.cancellable_process import run_cancellable_process
        from sylph_tr.runtime.workflow.task_runtime import TaskCancelledError
        check_execution_deadline()
        if cancelled is not None and cancelled():
            error = TaskCancelledError("Lean kernel check cancelled before dispatch")
            error.execution = {"status": "cancelled", "kernel_process_calls": 0}
            raise error
        for limit in (self.timeout_seconds, timeout_seconds):
            if limit is not None and (type(limit) not in (int, float) or not math.isfinite(limit) or limit <= 0):
                raise LeanKernelError("Lean timeout must be finite and positive", status="invalid_input")
        if not isinstance(declarations, str) or not isinstance(expression, str) or not expression.strip():
            raise LeanKernelError("Lean probe requires declarations and a Boolean expression", status="invalid_input")
        source = render_probe_source(declarations, expression)
        identity = self.checker_identity()
        from sylph_tr.verification.lean_transport import run_lean_command
        with tempfile.TemporaryDirectory(prefix="sylph-tr-lean-probe-") as temporary:
            probe = Path(temporary) / "Probe.lean"
            probe.write_text(source, encoding="utf-8", newline="\n")
            try:
                completed, execution = run_lean_command(self, [str(probe)], cancelled=cancelled,
                                                       timeout_seconds=timeout_seconds)
            except (LeanKernelError, TaskCancelledError) as exc:
                if isinstance(getattr(exc, "execution", None), dict):
                    exc.execution["probe_sha256"] = hashlib.sha256(source.encode("utf-8")).hexdigest()
                raise
        execution["probe_sha256"] = hashlib.sha256(source.encode("utf-8")).hexdigest()
        if self.checker_identity() != identity:
            execution["status"] = "identity_changed"
            raise LeanKernelError("Lean checker identity changed during execution", status="identity_changed", execution=execution)
        if completed.returncode != 0:
            execution["status"] = "abnormal_exit"
            raise LeanKernelError("Lean probe failed:\n" + completed.stdout + "\n" + completed.stderr,
                                  status="abnormal_exit", execution=execution)
        values = [line.strip() for line in completed.stdout.splitlines() if line.strip() in {"true", "false"}]
        versions = [line.strip().strip('"').split(":", 1)[1] for line in completed.stdout.splitlines()
                    if line.strip().strip('"').startswith("SYLPH_TR_LEAN_VERSION:")]
        if len(values) != 1:
            raise LeanKernelError("Lean probe did not return exactly one Boolean result", status="invalid_output", execution=execution)
        if len(versions) != 1 or not versions[0]:
            raise LeanKernelError("Lean probe did not return its actual Lean version", status="invalid_output", execution=execution)
        expected = (self.formal_root / "lean-toolchain").read_text(encoding="utf-8").strip().rsplit(":v", 1)[-1]
        if versions[0] != expected:
            execution.update(status="version_mismatch", lean_version=versions[0], expected_version=expected)
            raise LeanKernelError("actual Lean version differs from pinned toolchain", status="version_mismatch", execution=execution)
        execution["lean_version"] = versions[0]
        execution["status"] = "checked"
        return {"status": "checked", "value": values[0] == "true", "probe_sha256": execution["probe_sha256"],
                "checker_identity": identity, "execution": execution}

    def _evaluate_bool(self, declarations: str, expression: str, *, cancelled=None) -> bool:
        return self.evaluate_bool_checked(declarations, expression, cancelled=cancelled)["value"]

    def static_good(self, state: DirectTamarinState) -> bool:
        declarations = f"def probeState : PartialTheory := {_lean_state(state)}"
        return self._evaluate_bool(declarations, "staticGoodB probeState.materialize")

    def commit_allowed(self, state: DirectTamarinState, fragment: RuleFragment, *, cancelled=None) -> bool:
        declarations = (
            f"def probeState : PartialTheory := {_lean_state(state)}\n"
            f"def probeFragment : RuleFragment := {_lean_fragment(fragment)}"
        )
        return self._evaluate_bool(declarations, "commitAllowedB probeState probeFragment", cancelled=cancelled)

    def ready_to_finish(self, state: DirectTamarinState, *, cancelled=None) -> bool:
        declarations = f"def probeState : PartialTheory := {_lean_state(state)}"
        return self._evaluate_bool(declarations, "readyToFinishB probeState", cancelled=cancelled)

    def contract_covered(self, state: DirectTamarinState, *, cancelled=None) -> bool:
        declarations = (
            f"def probeState : PartialTheory := {_lean_state(state)}\n"
            f"def probeContract : ProtocolContract := {_lean_contract(state)}"
        )
        return self._evaluate_bool(
            declarations,
            "contractCoveredB probeState.materialize probeContract",
            cancelled=cancelled,
        )

    def verify_certificate(
        self, state: DirectTamarinState, certificate: StableCertificate
    ) -> bool:
        return self.verify_certificate_checked(state, certificate)["value"]

    def verify_certificate_checked(self, state: DirectTamarinState, certificate: StableCertificate, *, cancelled=None, timeout_seconds=None) -> dict:
        declarations = (
            f"def probeState : PartialTheory := {_lean_state(state)}\n"
            f"def probeCertificate : StableErrorCert := {_lean_certificate(state, certificate)}"
        )
        return self.evaluate_bool_checked(
            declarations,
            "verifyStableErrorCert probeState probeCertificate",
            cancelled=cancelled,
            timeout_seconds=timeout_seconds,
        )


def verify_checker_identity(snapshot, *, formal_root=None, lake_path=None) -> bool:
    """Recompute host-selected identity; never open paths from untrusted input."""
    try:
        return snapshot == LeanKernelClient.discover(formal_root=formal_root, lake_path=lake_path).checker_identity()
    except (OSError, ValueError, LeanKernelError):
        return False


__all__ = ["LeanKernelClient", "LeanKernelError", "render_probe_source", "verify_checker_identity"]
