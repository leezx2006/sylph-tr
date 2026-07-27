"""Versioned on-disk contract for Sylph-TR benchmark cases."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


CASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
LEMMA_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
EXPECTED_EXECUTABILITY = {"verified", "falsified"}
REQUIRED_FILES = (
    "spec.md",
    "reference.spthy",
    "oracle.yaml",
    "semantic_contract.yaml",
    "provenance.yaml",
)


class CaseValidationError(ValueError):
    """Raised when one or more benchmark cases violate the case contract."""

    def __init__(self, errors: list[str]):
        self.errors = errors
        super().__init__("\n".join(errors))


@dataclass(frozen=True)
class BenchmarkCase:
    """A validated benchmark case and its layer-2 oracle."""

    case_id: str
    root: Path
    spec_path: Path
    reference_model: Path
    oracle_path: Path
    semantic_contract_path: Path
    provenance_path: Path
    protocol_plan_path: Path | None
    executability_lemma: str
    expected_executability: str

    def resolve_model(self, candidates_dir: str | Path | None = None) -> Path:
        """Resolve a generated model override or fall back to the reference model."""

        if candidates_dir is None:
            return self.reference_model
        root = Path(candidates_dir).expanduser().resolve()
        flat = root / f"{self.case_id}.spthy"
        nested_main = root / self.case_id / "main.spthy"
        nested_reference = root / self.case_id / "reference.spthy"
        matches = [path for path in (flat, nested_main, nested_reference) if path.is_file()]
        if len(matches) == 1:
            return matches[0].resolve()
        if len(matches) > 1:
            rendered = ", ".join(str(path) for path in matches)
            raise CaseValidationError(
                [f"{self.case_id}: 候选模型不唯一，请只保留一种布局：{rendered}"]
            )
        raise CaseValidationError(
            [
                f"{self.case_id}: 未找到候选模型；期望 "
                f"{flat}、{nested_main} 或 {nested_reference}"
            ]
        )


def _load_mapping(path: Path, errors: list[str]) -> dict[str, Any]:
    try:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        errors.append(f"{path}: YAML 读取失败：{exc}")
        return {}
    if not isinstance(loaded, dict):
        errors.append(f"{path}: 顶层必须是 YAML mapping")
        return {}
    return loaded


def _validate_schema_version(
    document: dict[str, Any],
    path: Path,
    errors: list[str],
) -> None:
    version = document.get("schema_version")
    if version != "1.0":
        errors.append(
            f"{path}: schema_version 必须为字符串 \"1.0\"，实际为 {version!r}"
        )


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _load_case(case_dir: Path) -> BenchmarkCase:
    errors: list[str] = []
    for filename in REQUIRED_FILES:
        if not (case_dir / filename).is_file():
            errors.append(f"{case_dir}: 缺少必需文件 {filename}")

    if errors:
        raise CaseValidationError(errors)

    oracle_path = case_dir / "oracle.yaml"
    oracle = _load_mapping(oracle_path, errors)
    _validate_schema_version(oracle, oracle_path, errors)

    case_id = oracle.get("case_id")
    if not isinstance(case_id, str) or not CASE_ID_RE.fullmatch(case_id):
        errors.append(
            f"{oracle_path}: case_id 必须匹配 {CASE_ID_RE.pattern!r}"
        )
        case_id = case_dir.name
    elif case_id != case_dir.name:
        errors.append(
            f"{oracle_path}: case_id={case_id!r} 必须与目录名 {case_dir.name!r} 一致"
        )

    executability = oracle.get("executability")
    if not isinstance(executability, dict):
        errors.append(f"{oracle_path}: 缺少 executability mapping")
        executability = {}

    lemma = executability.get("lemma")
    if not isinstance(lemma, str) or not LEMMA_NAME_RE.fullmatch(lemma):
        errors.append(
            f"{oracle_path}: executability.lemma 必须是 Tamarin lemma 标识符"
        )
        lemma = "executable"

    expected = executability.get("expected")
    if expected not in EXPECTED_EXECUTABILITY:
        errors.append(
            f"{oracle_path}: executability.expected 必须是 "
            f"{sorted(EXPECTED_EXECUTABILITY)} 之一"
        )
        expected = "verified"

    semantic_path = case_dir / "semantic_contract.yaml"
    provenance_path = case_dir / "provenance.yaml"
    semantic = _load_mapping(semantic_path, errors)
    provenance = _load_mapping(provenance_path, errors)
    _validate_schema_version(semantic, semantic_path, errors)
    _validate_schema_version(provenance, provenance_path, errors)
    for field in ("origin", "author", "license", "version", "source_sha256"):
        if not isinstance(provenance.get(field), str) or not provenance[field].strip():
            errors.append(f"{provenance_path}: {field} 必须是非空字符串")
    declared_hash = provenance.get("source_sha256")
    reference_model = case_dir / "reference.spthy"
    if isinstance(declared_hash, str) and re.fullmatch(r"[0-9a-fA-F]{64}", declared_hash):
        actual_hash = _sha256_file(reference_model)
        if declared_hash.lower() != actual_hash:
            errors.append(
                f"{provenance_path}: source_sha256 与 reference.spthy 不一致；"
                f"实际为 {actual_hash}"
            )
    elif isinstance(declared_hash, str) and declared_hash.strip():
        errors.append(f"{provenance_path}: source_sha256 必须是 64 位十六进制 SHA-256")

    protocol_plan = case_dir / "protocol_plan.yaml"
    if protocol_plan.exists():
        if not protocol_plan.is_file():
            errors.append(f"{protocol_plan}: 必须是文件")
        else:
            plan = _load_mapping(protocol_plan, errors)
            _validate_schema_version(plan, protocol_plan, errors)

    if errors:
        raise CaseValidationError(errors)

    return BenchmarkCase(
        case_id=case_id,
        root=case_dir.resolve(),
        spec_path=(case_dir / "spec.md").resolve(),
        reference_model=reference_model.resolve(),
        oracle_path=oracle_path.resolve(),
        semantic_contract_path=semantic_path.resolve(),
        provenance_path=provenance_path.resolve(),
        protocol_plan_path=protocol_plan.resolve() if protocol_plan.is_file() else None,
        executability_lemma=lemma,
        expected_executability=expected,
    )


def discover_case_directories(inputs: list[str | Path]) -> list[Path]:
    """Find case directories by their oracle file without treating docs as cases."""

    found: set[Path] = set()
    errors: list[str] = []
    for raw in inputs:
        path = Path(raw).expanduser().resolve()
        if not path.exists():
            errors.append(f"案例输入不存在：{path}")
            continue
        if path.is_file():
            if path.name != "oracle.yaml":
                errors.append(f"案例文件输入必须是 oracle.yaml：{path}")
                continue
            found.add(path.parent)
            continue
        if (path / "oracle.yaml").is_file():
            found.add(path)
        found.update(oracle.parent for oracle in path.rglob("oracle.yaml"))
    if errors:
        raise CaseValidationError(errors)
    return sorted(found, key=lambda item: str(item).lower())


def load_cases(inputs: list[str | Path]) -> list[BenchmarkCase]:
    """Discover and validate cases, returning all contract errors together."""

    case_dirs = discover_case_directories(inputs)
    if not case_dirs:
        raise CaseValidationError(["没有发现包含 oracle.yaml 的 benchmark 案例"])

    cases: list[BenchmarkCase] = []
    errors: list[str] = []
    for case_dir in case_dirs:
        try:
            cases.append(_load_case(case_dir))
        except CaseValidationError as exc:
            errors.extend(exc.errors)

    duplicate_ids: dict[str, list[Path]] = {}
    for case in cases:
        duplicate_ids.setdefault(case.case_id, []).append(case.root)
    for case_id, roots in duplicate_ids.items():
        if len(roots) > 1:
            errors.append(
                f"case_id {case_id!r} 重复：{', '.join(str(root) for root in roots)}"
            )

    if errors:
        raise CaseValidationError(errors)
    return cases
