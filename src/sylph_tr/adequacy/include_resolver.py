"""Hash-bound, fail-closed source-closure resolver for Tamarin includes.

Only the small conditional-preprocessor subset documented by
``native-fragment-v1.json`` is interpreted.  Unsupported directives, include
cycles, missing files and root escapes are evidence failures, never warnings.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
from typing import Any, Iterable

from .native_ir import canonical_hash, diagnostic


SOURCE_CLOSURE_SCHEMA_VERSION = "sylph-tr.tamarin-source-closure/1.0"
_DIRECTIVE = re.compile(r"^\s*#(include|define|ifdef|ifndef|else|endif)\b(.*)$")
_INCLUDE = re.compile(r'^\s*["<]([^">]+)[">]\s*$')
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _inside(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def resolve_source_closure(
    entry_path: str | Path,
    *,
    defines: Iterable[str] = (),
    allowed_root: str | Path | None = None,
) -> dict[str, Any]:
    entry = Path(entry_path).resolve()
    root = Path(allowed_root).resolve() if allowed_root is not None else entry.parent
    active_defines = {str(item) for item in defines}
    diagnostics: list[dict[str, Any]] = []
    files: list[dict[str, Any]] = []
    stack: list[Path] = []
    source_map: list[dict[str, Any]] = []
    combined: list[str] = []

    def reject(code: str, path: Path, actual: Any, expected: Any, impact: str) -> None:
        diagnostics.append(diagnostic(code, str(path), actual, expected, impact))

    def expand(path: Path) -> None:
        resolved = path.resolve()
        if not _inside(resolved, root):
            reject(
                "native.include_root_escape",
                resolved,
                str(resolved),
                f"a path below {root}",
                "The certificate cannot bind an include outside its declared source closure.",
            )
            return
        if resolved in stack:
            reject(
                "native.include_cycle",
                resolved,
                [str(item) for item in [*stack, resolved]],
                "an acyclic include graph",
                "A cyclic or configuration-dependent closure cannot be reconstructed by this profile.",
            )
            return
        if not resolved.is_file():
            reject(
                "native.include_missing",
                resolved,
                str(resolved),
                "an existing regular source file",
                "Missing included bytes make the candidate source binding incomplete.",
            )
            return
        data = resolved.read_bytes()
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            reject(
                "native.include_encoding",
                resolved,
                "non-UTF-8 bytes",
                "UTF-8 source",
                "The source closure cannot be represented reproducibly by the observer.",
            )
            return
        files.append(
            {
                "path": resolved.as_posix(),
                "relative_path": resolved.relative_to(root).as_posix(),
                "sha256": hashlib.sha256(data).hexdigest(),
                "bytes": len(data),
            }
        )
        stack.append(resolved)
        condition_stack: list[dict[str, Any]] = []
        for line_number, line in enumerate(text.splitlines(keepends=True), start=1):
            match = _DIRECTIVE.match(line)
            parent_active = all(bool(frame["active"]) for frame in condition_stack)
            if match:
                directive, argument = match.group(1), match.group(2).strip()
                if directive == "define":
                    if parent_active and _IDENT.fullmatch(argument):
                        active_defines.add(argument)
                    elif parent_active:
                        reject(
                            "native.preprocessor_define",
                            resolved,
                            argument,
                            "#define IDENT",
                            "Parameterized macros are outside the frozen preprocessing subset.",
                        )
                elif directive in {"ifdef", "ifndef"}:
                    if not _IDENT.fullmatch(argument):
                        reject(
                            "native.preprocessor_condition",
                            resolved,
                            argument,
                            "an identifier-only #ifdef/#ifndef",
                            "The selected source variant cannot be determined soundly.",
                        )
                        enabled = False
                    else:
                        enabled = argument in active_defines
                        if directive == "ifndef":
                            enabled = not enabled
                    condition_stack.append({"active": parent_active and enabled, "parent": parent_active, "else": False})
                elif directive == "else":
                    if not condition_stack or condition_stack[-1]["else"]:
                        reject(
                            "native.preprocessor_balance",
                            resolved,
                            f"line {line_number}: #else",
                            "one #else inside an open conditional",
                            "The selected source variant is ambiguous.",
                        )
                    else:
                        frame = condition_stack[-1]
                        frame["active"] = bool(frame["parent"] and not frame["active"])
                        frame["else"] = True
                elif directive == "endif":
                    if not condition_stack:
                        reject(
                            "native.preprocessor_balance",
                            resolved,
                            f"line {line_number}: #endif",
                            "a matching open conditional",
                            "The selected source variant is ambiguous.",
                        )
                    else:
                        condition_stack.pop()
                elif directive == "include" and parent_active:
                    include_match = _INCLUDE.fullmatch(argument)
                    if not include_match:
                        reject(
                            "native.include_syntax",
                            resolved,
                            argument,
                            '#include "relative/path.spthy"',
                            "Dynamic include resolution is outside the certificate profile.",
                        )
                    else:
                        expand(resolved.parent / include_match.group(1))
                continue
            if parent_active:
                start = sum(len(item) for item in combined)
                combined.append(line)
                source_map.append(
                    {
                        "combined_start": start,
                        "combined_end": start + len(line),
                        "source_path": resolved.as_posix(),
                        "source_line": line_number,
                    }
                )
        if condition_stack:
            reject(
                "native.preprocessor_balance",
                resolved,
                len(condition_stack),
                0,
                "Unclosed conditionals make the selected source variant incomplete.",
            )
        stack.pop()

    expand(entry)
    source = "".join(combined)
    closure = {
        "schema_version": SOURCE_CLOSURE_SCHEMA_VERSION,
        "entry_path": entry.as_posix(),
        "allowed_root": root.as_posix(),
        "defines": sorted(active_defines),
        "status": "supported" if not diagnostics else "unknown",
        "files": sorted(files, key=lambda row: row["relative_path"]),
        "source": source,
        "source_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
        "source_map": source_map,
        "diagnostics": diagnostics,
        "tcb": ["filesystem bytes", "declared UTF-8 decoding", "bounded preprocessor semantics"],
    }
    bound = {key: value for key, value in closure.items() if key != "source"}
    closure["closure_sha256"] = canonical_hash(bound)
    return closure


def inline_source_closure(source: str, *, source_path: str | None = None) -> dict[str, Any]:
    """Bind source bytes when no filesystem include context is available."""

    has_directive = bool(re.search(r"(?m)^\s*#(?:include|define|ifdef|ifndef|else|endif)\b", source))
    diagnostics = []
    if has_directive:
        diagnostics.append(
            diagnostic(
                "native.include_context_missing",
                source_path or "<memory>",
                "preprocessor directive present",
                "a source_path and allowed include root",
                "Included bytes and preprocessing choices are not bound by the in-memory candidate.",
            )
        )
    row = {
        "schema_version": SOURCE_CLOSURE_SCHEMA_VERSION,
        "entry_path": source_path,
        "allowed_root": None,
        "defines": [],
        "status": "unknown" if diagnostics else "supported",
        "files": [
            {
                "path": source_path,
                "relative_path": None,
                "sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
                "bytes": len(source.encode("utf-8")),
            }
        ],
        "source": source,
        "source_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
        "source_map": [],
        "diagnostics": diagnostics,
        "tcb": ["caller-supplied source bytes"],
    }
    row["closure_sha256"] = canonical_hash({key: value for key, value in row.items() if key != "source"})
    return row


__all__ = ["SOURCE_CLOSURE_SCHEMA_VERSION", "inline_source_closure", "resolve_source_closure"]
