"""Hash-bound Tamarin checkpoint for canonical direct theories."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
from pathlib import Path
import tempfile
from typing import Any

from sylph_tr.verification.checker import (
    CheckConfig,
    CheckStatus,
    check_file,
    get_tamarin_version,
    resolve_tamarin_binary,
)

from sylph_tr.compiler.canonical_spthy import RenderedTheory
from sylph_tr.compiler.canonical_spthy import render_canonical_spthy
from sylph_tr.generation.direct_tamarin_state import DirectTamarinState
from sylph_tr.generation.direct_tamarin_types import canonical_sha256


@dataclass(frozen=True, slots=True)
class TamarinCheckpointEvidence:
    mode: str
    state_sha256: str
    contract_sha256: str
    source_sha256: str
    tamarin_version: str
    status: str
    syntax_ok: bool | None
    wellformed_ok: bool | None
    return_code: int | None
    command: tuple[str, ...]
    stdout_sha256: str
    stderr_sha256: str
    accepted: bool

    def to_data(self) -> dict[str, Any]:
        body = asdict(self)
        body["schema_version"] = "sylph-tr.tamarin-checkpoint-evidence/1.0"
        body["command"] = list(self.command)
        return {**body, "evidence_sha256": canonical_sha256(body)}


def checkpoint_evidence_matches(
    state: DirectTamarinState,
    rendered: RenderedTheory,
    evidence: TamarinCheckpointEvidence,
) -> bool:
    return (
        evidence.mode == "syntax_and_wellformedness"
        and evidence.state_sha256 == state.state_sha256
        and evidence.contract_sha256 == rendered.contract_sha256
        and evidence.source_sha256 == rendered.source_sha256
        and evidence.accepted
        and evidence.status == CheckStatus.PASSED.value
        and evidence.syntax_ok is True
        and evidence.wellformed_ok is True
    )


def run_tamarin_checkpoint(
    state: DirectTamarinState,
    *,
    tamarin: str | None = None,
    timeout_seconds: float = 60.0,
    require_completed: bool = True,
) -> tuple[RenderedTheory, TamarinCheckpointEvidence, dict[str, Any]]:
    rendered = render_canonical_spthy(state, require_completed=require_completed)
    binary = resolve_tamarin_binary(tamarin)
    with tempfile.TemporaryDirectory(prefix="sylph-tr-direct-tamarin-") as temporary:
        source_path = Path(temporary) / f"{state.theory_name}.spthy"
        source_path.write_text(rendered.source, encoding="utf-8", newline="\n")
        result = check_file(
            source_path,
            CheckConfig(tamarin=binary, timeout_seconds=timeout_seconds),
        )
    evidence = TamarinCheckpointEvidence(
        mode="syntax_and_wellformedness",
        state_sha256=state.state_sha256,
        contract_sha256=rendered.contract_sha256,
        source_sha256=rendered.source_sha256,
        tamarin_version=get_tamarin_version(binary),
        status=result.status,
        syntax_ok=result.syntax_ok,
        wellformed_ok=result.wellformed_ok,
        return_code=result.return_code,
        command=tuple(result.command),
        stdout_sha256=hashlib.sha256(result.stdout.encode("utf-8")).hexdigest(),
        stderr_sha256=hashlib.sha256(result.stderr.encode("utf-8")).hexdigest(),
        accepted=result.status == CheckStatus.PASSED.value,
    )
    report = asdict(result)
    report["checkpoint_only"] = True
    report["security_goal_proved"] = False
    report["evidence"] = evidence.to_data()
    return rendered, evidence, report


__all__ = [
    "TamarinCheckpointEvidence",
    "checkpoint_evidence_matches",
    "run_tamarin_checkpoint",
]
