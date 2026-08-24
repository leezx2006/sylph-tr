"""End-to-end NativeFragment-v1 observation with explicit trust boundaries."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable

from .binding_graph import build_binding_graph
from .include_resolver import inline_source_closure, resolve_source_closure
from .native_ir import canonical_hash
from .native_syntax import parse_native_theory
from .state_graph import build_state_graph


NATIVE_FRAGMENT_OBSERVATION_VERSION = "sylph-tr.native-fragment-observation/1.0"


def observe_native_fragment(
    source: str | None = None,
    *,
    source_path: str | Path | None = None,
    defines: Iterable[str] = (),
    allowed_root: str | Path | None = None,
) -> dict[str, Any]:
    if source_path is not None:
        closure = resolve_source_closure(source_path, defines=defines, allowed_root=allowed_root)
        parsed_source = str(closure["source"])
        effective_path = str(Path(source_path).resolve())
        if source is not None and source != Path(source_path).read_text(encoding="utf-8"):
            # The path is authoritative because it also determines includes.
            from .native_ir import diagnostic

            closure["diagnostics"].append(
                diagnostic(
                    "native.entry_bytes_mismatch",
                    effective_path,
                    "source argument differs from path bytes",
                    "identical UTF-8 entry bytes",
                    "The candidate and include closure do not name the same artifact.",
                    category="provenance_error",
                )
            )
            closure["status"] = "provenance_error"
    else:
        parsed_source = source or ""
        effective_path = None
        closure = inline_source_closure(parsed_source)
    syntax = parse_native_theory(parsed_source, source_path=effective_path)
    state_graph = build_state_graph(syntax)
    binding_graph = build_binding_graph(syntax)
    diagnostics = [*closure.get("diagnostics", []), *syntax.get("diagnostics", []), *state_graph.get("diagnostics", [])]
    categories = {str(row.get("category")) for row in diagnostics}
    if "provenance_error" in categories:
        status = "provenance_error"
    elif categories & {"unknown", "missing"}:
        status = "unknown"
    elif "fail" in categories:
        status = "fail"
    else:
        status = "supported"
    result = {
        "schema_version": NATIVE_FRAGMENT_OBSERVATION_VERSION,
        "fragment_id": "NativeFragment-v1",
        "status": status,
        "supported": status in {"supported", "fail"},
        "source_closure": closure,
        "syntax": syntax,
        "state_graph": state_graph,
        "binding_graph": binding_graph,
        "diagnostics": diagnostics,
        "component_status": {
            "source_closure": closure.get("status"),
            "syntax": syntax.get("status"),
            "equational_profile": syntax.get("equational_profile", {}).get("status"),
            "state_graph": state_graph.get("status"),
            "binding_graph": binding_graph.get("status"),
        },
        "trusted_computing_base": {
            "semantic": [
                "Tamarin parser and wellformedness checker",
                "Tamarin trace semantics and prover result",
                "registered built-in equational profiles",
            ],
            "artifact": [
                "filesystem and SHA-256 implementation",
                "NativeFragment-v1 observer implementation",
                "human candidate-blind requirement interpretation",
            ],
            "excluded_claims": [
                "complete parsing of unrestricted .spthy",
                "custom-equation normalization",
                "natural-language requirement completeness",
                "reachability without a source-bound Tamarin proof",
            ],
        },
    }
    result["observation_sha256"] = canonical_hash(result)
    return result


__all__ = ["NATIVE_FRAGMENT_OBSERVATION_VERSION", "observe_native_fragment"]
