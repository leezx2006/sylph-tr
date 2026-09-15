"""Versioned on-disk contract for Sylph-TR benchmark cases."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import yaml

from sylph_tr.evaluation.preparation import CandidateSource
from sylph_tr.evaluation.preparation import sha256_file


CASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
IDENTIFIER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
EXPECTED_PROPERTY_RESULTS = {"verified", "falsified"}
RESERVED_PREFIX = "SylphTR_"
REQUIRED_FILES = (
    "spec.md",
    "reference.spthy",
    "oracle.yaml",
    "action_interface.yaml",
    "semantic_contract.yaml",
    "provenance.yaml",
)


class CaseValidationError(ValueError):
    """Raised when one or more benchmark cases violate the case contract."""

    def __init__(self, errors: list[str]):
        self.errors = errors
        super().__init__("\n".join(errors))


@dataclass(frozen=True)
class ActionFact:
    name: str
    arity: int
    purpose: str


@dataclass(frozen=True)
class ProofObligation:
    obligation_id: str
    lemma: str
    expected: str
    category: str
    mandatory: bool


@dataclass(frozen=True)
class SemanticConstraint:
    constraint_id: str
    check_type: str
    description: str
    expected: bool
    mandatory: bool
    parameters: dict[str, Any]


@dataclass(frozen=True)
class VariantDefinition:
    variant_id: str
    model_path: Path
    description: str
    source_sha256: str
    property_overrides: dict[str, str]
    semantic_overrides: dict[str, bool]


@dataclass(frozen=True)
class BenchmarkCase:
    case_id: str
    root: Path
    spec_path: Path
    reference_model: Path
    oracle_path: Path
    oracle_sha256: str
    action_interface_path: Path
    semantic_contract_path: Path
    semantic_contract_sha256: str
    semantic_constraints: tuple[SemanticConstraint, ...]
    provenance_path: Path
    protocol_plan_path: Path | None
    reserved_prefix: str
    required_actions: tuple[ActionFact, ...]
    reachability_lemmas_path: Path
    reachability_obligations: tuple[ProofObligation, ...]
    property_lemmas_path: Path
    property_obligations: tuple[ProofObligation, ...]
    variants: tuple[VariantDefinition, ...]
    variant_id: str | None = None

    def resolve_candidate(
        self,
        candidates_dir: str | Path | None = None,
    ) -> CandidateSource:
        if candidates_dir is None:
            return CandidateSource(
                entry_path=self.reference_model,
                project_root=self.root,
            )
        root = Path(candidates_dir).expanduser().resolve()
        flat = root / f"{self.case_id}.spthy"
        nested_main = root / self.case_id / "main.spthy"
        nested_reference = root / self.case_id / "reference.spthy"
        matches = [path for path in (flat, nested_main, nested_reference) if path.is_file()]
        if len(matches) == 1:
            entry = matches[0].resolve()
            project_root = entry.parent if entry != flat.resolve() else root
            return CandidateSource(entry_path=entry, project_root=project_root)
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


def _validate_schema(
    document: dict[str, Any],
    path: Path,
    expected: str,
    errors: list[str],
) -> None:
    version = document.get("schema_version")
    if version != expected:
        errors.append(
            f"{path}: schema_version 必须为字符串 {expected!r}，实际为 {version!r}"
        )


def _case_file(
    case_dir: Path,
    raw_name: Any,
    field: str,
    errors: list[str],
) -> Path:
    if not isinstance(raw_name, str) or not raw_name:
        errors.append(f"{case_dir / 'oracle.yaml'}: {field} 必须是文件名")
        return case_dir / "__invalid__"
    if Path(raw_name).name != raw_name or not raw_name.endswith(".spthy.inc"):
        errors.append(
            f"{case_dir / 'oracle.yaml'}: {field} 必须是案例根目录内的 .spthy.inc 文件名"
        )
        return case_dir / "__invalid__"
    path = case_dir / raw_name
    if not path.is_file():
        errors.append(f"{case_dir / 'oracle.yaml'}: {field} 文件不存在：{path}")
    return path


def _parse_obligations(
    raw: Any,
    *,
    path: Path,
    section: str,
    expected_mode: str,
    errors: list[str],
) -> tuple[ProofObligation, ...]:
    if not isinstance(raw, list) or not raw:
        errors.append(f"{path}: {section}.obligations 必须是非空列表")
        return ()

    parsed: list[ProofObligation] = []
    ids: set[str] = set()
    lemmas: set[str] = set()
    for index, item in enumerate(raw):
        label = f"{path}: {section}.obligations[{index}]"
        if not isinstance(item, dict):
            errors.append(f"{label} 必须是 mapping")
            continue
        obligation_id = item.get("id")
        lemma = item.get("lemma")
        category = item.get("category", "executability" if section == "executability" else "")
        mandatory = item.get("mandatory", True)
        expected = item.get("expected", "verified")
        if not isinstance(obligation_id, str) or not CASE_ID_RE.fullmatch(obligation_id):
            errors.append(f"{label}.id 格式无效")
            continue
        if obligation_id in ids:
            errors.append(f"{label}.id 重复：{obligation_id}")
        ids.add(obligation_id)
        if (
            not isinstance(lemma, str)
            or not IDENTIFIER_RE.fullmatch(lemma)
            or not lemma.startswith(RESERVED_PREFIX)
        ):
            errors.append(
                f"{label}.lemma 必须是以 {RESERVED_PREFIX!r} 开头的 Tamarin 标识符"
            )
            continue
        if lemma in lemmas:
            errors.append(f"{label}.lemma 重复：{lemma}")
        lemmas.add(lemma)
        if expected_mode == "verified_only" and expected != "verified":
            errors.append(f"{label}.expected 必须为 verified；可执行性是硬门禁")
        elif expected not in EXPECTED_PROPERTY_RESULTS:
            errors.append(
                f"{label}.expected 必须是 {sorted(EXPECTED_PROPERTY_RESULTS)} 之一"
            )
        if not isinstance(category, str) or not category:
            errors.append(f"{label}.category 必须是非空字符串")
            category = "unknown"
        if not isinstance(mandatory, bool):
            errors.append(f"{label}.mandatory 必须是布尔值")
            mandatory = True
        parsed.append(
            ProofObligation(
                obligation_id=obligation_id,
                lemma=lemma,
                expected=expected,
                category=category,
                mandatory=mandatory,
            )
        )
    if parsed and not any(obligation.mandatory for obligation in parsed):
        errors.append(f"{path}: {section}.obligations 至少需要一个 mandatory=true")
    return tuple(parsed)


def _validate_fragment(
    path: Path,
    obligations: tuple[ProofObligation, ...],
    trace_quantifier: str,
    errors: list[str],
) -> None:
    if not path.is_file():
        return
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        errors.append(f"{path}: 无法读取隐藏 lemma：{exc}")
        return
    for obligation in obligations:
        declaration = re.search(
            rf"(?im)^[ \t]*lemma[ \t]+{re.escape(obligation.lemma)}\b"
            rf"(?:\s*\[[^\]]*\])?\s*:\s*(?P<kind>exists-trace\b)?",
            text,
        )
        if declaration is None:
            errors.append(f"{path}: 缺少 lemma {obligation.lemma}")
        elif trace_quantifier == "exists-trace" and declaration.group("kind") is None:
            errors.append(f"{path}: {obligation.lemma} 必须声明为 exists-trace")
        elif trace_quantifier == "all-traces" and declaration.group("kind") is not None:
            errors.append(f"{path}: {obligation.lemma} 必须是默认 all-traces lemma")


def _parse_action_interface(
    path: Path,
    errors: list[str],
) -> tuple[str, tuple[ActionFact, ...]]:
    document = _load_mapping(path, errors)
    _validate_schema(document, path, "1.0", errors)
    prefix = document.get("reserved_prefix")
    if prefix != RESERVED_PREFIX:
        errors.append(f"{path}: reserved_prefix 必须为 {RESERVED_PREFIX!r}")
        prefix = RESERVED_PREFIX
    raw_actions = document.get("actions")
    if not isinstance(raw_actions, list) or not raw_actions:
        errors.append(f"{path}: actions 必须是非空列表")
        return prefix, ()
    actions: list[ActionFact] = []
    seen: set[str] = set()
    for index, raw in enumerate(raw_actions):
        label = f"{path}: actions[{index}]"
        if not isinstance(raw, dict):
            errors.append(f"{label} 必须是 mapping")
            continue
        name = raw.get("name")
        arity = raw.get("arity")
        purpose = raw.get("purpose")
        if not isinstance(name, str) or not IDENTIFIER_RE.fullmatch(name):
            errors.append(f"{label}.name 必须是 Tamarin fact 标识符")
            continue
        if name.startswith(prefix):
            errors.append(f"{label}.name 不得使用保留前缀 {prefix!r}")
        if name in seen:
            errors.append(f"{label}.name 重复：{name}")
        seen.add(name)
        if not isinstance(arity, int) or isinstance(arity, bool) or arity < 0:
            errors.append(f"{label}.arity 必须是非负整数")
            arity = 0
        if not isinstance(purpose, str) or not purpose:
            errors.append(f"{label}.purpose 必须是非空字符串")
            purpose = ""
        actions.append(ActionFact(name=name, arity=arity, purpose=purpose))
    return prefix, tuple(actions)


SEMANTIC_CHECK_TYPES = {
    "required_builtin",
    "action_arg_fresh",
    "action_arg_derived_from_fresh",
    "action_arg_directly_output",
    "action_arg_not_directly_output",
    "action_args_in_function",
    "fact_arg_not_directly_output",
    "required_linear_fact",
    "function_payload_min_arity",
}


def _parse_semantic_contract(
    path: Path,
    errors: list[str],
) -> tuple[SemanticConstraint, ...]:
    document = _load_mapping(path, errors)
    _validate_schema(document, path, "2.0", errors)
    raw_constraints = document.get("constraints")
    if not isinstance(raw_constraints, list) or not raw_constraints:
        errors.append(f"{path}: constraints 必须是非空列表")
        return ()

    constraints: list[SemanticConstraint] = []
    seen: set[str] = set()
    for index, raw in enumerate(raw_constraints):
        label = f"{path}: constraints[{index}]"
        if not isinstance(raw, dict):
            errors.append(f"{label} 必须是 mapping")
            continue
        constraint_id = raw.get("id")
        check_type = raw.get("type")
        description = raw.get("description")
        expected = raw.get("expected", True)
        mandatory = raw.get("mandatory", True)
        parameters = raw.get("parameters", {})
        if not isinstance(constraint_id, str) or not CASE_ID_RE.fullmatch(constraint_id):
            errors.append(f"{label}.id 格式无效")
            continue
        if constraint_id in seen:
            errors.append(f"{label}.id 重复：{constraint_id}")
        seen.add(constraint_id)
        if check_type not in SEMANTIC_CHECK_TYPES:
            errors.append(
                f"{label}.type 必须是 {sorted(SEMANTIC_CHECK_TYPES)} 之一"
            )
            continue
        if not isinstance(description, str) or not description.strip():
            errors.append(f"{label}.description 必须是非空字符串")
            description = ""
        if not isinstance(expected, bool):
            errors.append(f"{label}.expected 必须是布尔值")
            expected = True
        if not isinstance(mandatory, bool):
            errors.append(f"{label}.mandatory 必须是布尔值")
            mandatory = True
        if not isinstance(parameters, dict):
            errors.append(f"{label}.parameters 必须是 mapping")
            parameters = {}
        constraints.append(
            SemanticConstraint(
                constraint_id=constraint_id,
                check_type=str(check_type),
                description=description,
                expected=expected,
                mandatory=mandatory,
                parameters=dict(parameters),
            )
        )
    if constraints and not any(item.mandatory for item in constraints):
        errors.append(f"{path}: constraints 至少需要一个 mandatory=true")
    return tuple(constraints)


def _parse_variants(
    case_dir: Path,
    property_obligations: tuple[ProofObligation, ...],
    semantic_constraints: tuple[SemanticConstraint, ...],
    errors: list[str],
) -> tuple[VariantDefinition, ...]:
    path = case_dir / "variants.yaml"
    if not path.exists():
        return ()
    document = _load_mapping(path, errors)
    _validate_schema(document, path, "1.0", errors)
    raw_variants = document.get("variants")
    if not isinstance(raw_variants, list) or not raw_variants:
        errors.append(f"{path}: variants 必须是非空列表")
        return ()
    property_ids = {
        obligation.obligation_id: obligation.expected
        for obligation in property_obligations
    }
    parsed: list[VariantDefinition] = []
    seen_ids: set[str] = set()
    seen_models: set[str] = set()
    for index, raw in enumerate(raw_variants):
        label = f"{path}: variants[{index}]"
        if not isinstance(raw, dict):
            errors.append(f"{label} 必须是 mapping")
            continue
        variant_id = raw.get("id")
        model_name = raw.get("model")
        description = raw.get("description")
        declared_hash = raw.get("source_sha256")
        overrides = raw.get("property_overrides")
        semantic_overrides = raw.get("semantic_overrides", {})
        if not isinstance(variant_id, str) or not CASE_ID_RE.fullmatch(variant_id):
            errors.append(f"{label}.id 格式无效")
            continue
        if variant_id in seen_ids:
            errors.append(f"{label}.id 重复：{variant_id}")
        seen_ids.add(variant_id)
        if (
            not isinstance(model_name, str)
            or Path(model_name).name != model_name
            or not model_name.endswith(".spthy")
        ):
            errors.append(f"{label}.model 必须是案例根目录内的 .spthy 文件名")
            continue
        if model_name in seen_models:
            errors.append(f"{label}.model 重复：{model_name}")
        seen_models.add(model_name)
        model_path = case_dir / model_name
        if not model_path.is_file():
            errors.append(f"{label}.model 文件不存在：{model_path}")
            continue
        if not isinstance(description, str) or not description.strip():
            errors.append(f"{label}.description 必须是非空字符串")
            description = ""
        actual_hash = sha256_file(model_path)
        if (
            not isinstance(declared_hash, str)
            or not re.fullmatch(r"[0-9a-fA-F]{64}", declared_hash)
        ):
            errors.append(f"{label}.source_sha256 必须是 64 位十六进制 SHA-256")
            declared_hash = actual_hash
        elif declared_hash.lower() != actual_hash:
            errors.append(
                f"{label}.source_sha256 与 {model_name} 不一致；实际为 {actual_hash}"
            )
        if not isinstance(overrides, dict) or not overrides:
            errors.append(f"{label}.property_overrides 必须是非空 mapping")
            overrides = {}
        normalized: dict[str, str] = {}
        for obligation_id, expected in overrides.items():
            if obligation_id not in property_ids:
                errors.append(f"{label}: 未知 property obligation：{obligation_id!r}")
                continue
            if expected not in EXPECTED_PROPERTY_RESULTS:
                errors.append(
                    f"{label}.{obligation_id} 必须是 "
                    f"{sorted(EXPECTED_PROPERTY_RESULTS)} 之一"
                )
                continue
            if expected == property_ids[obligation_id]:
                errors.append(
                    f"{label}.{obligation_id} 未改变参考模型的 expected verdict"
                )
            normalized[str(obligation_id)] = str(expected)
        if not isinstance(semantic_overrides, dict):
            errors.append(f"{label}.semantic_overrides 必须是 mapping")
            semantic_overrides = {}
        semantic_ids = {
            constraint.constraint_id: constraint.expected
            for constraint in semantic_constraints
        }
        normalized_semantic: dict[str, bool] = {}
        for constraint_id, expected in semantic_overrides.items():
            if constraint_id not in semantic_ids:
                errors.append(
                    f"{label}: 未知 semantic constraint：{constraint_id!r}"
                )
                continue
            if not isinstance(expected, bool):
                errors.append(
                    f"{label}.{constraint_id} 的语义预期必须是布尔值"
                )
                continue
            if expected == semantic_ids[constraint_id]:
                errors.append(
                    f"{label}.{constraint_id} 未改变参考模型的语义预期"
                )
            normalized_semantic[str(constraint_id)] = expected
        parsed.append(
            VariantDefinition(
                variant_id=variant_id,
                model_path=model_path.resolve(),
                description=description,
                source_sha256=actual_hash,
                property_overrides=normalized,
                semantic_overrides=normalized_semantic,
            )
        )
    return tuple(parsed)


def _load_case(case_dir: Path) -> BenchmarkCase:
    errors: list[str] = []
    for filename in REQUIRED_FILES:
        if not (case_dir / filename).is_file():
            errors.append(f"{case_dir}: 缺少必需文件 {filename}")
    if errors:
        raise CaseValidationError(errors)

    oracle_path = case_dir / "oracle.yaml"
    oracle = _load_mapping(oracle_path, errors)
    _validate_schema(oracle, oracle_path, "2.0", errors)

    case_id = oracle.get("case_id")
    if not isinstance(case_id, str) or not CASE_ID_RE.fullmatch(case_id):
        errors.append(f"{oracle_path}: case_id 必须匹配 {CASE_ID_RE.pattern!r}")
        case_id = case_dir.name
    elif case_id != case_dir.name:
        errors.append(
            f"{oracle_path}: case_id={case_id!r} 必须与目录名 {case_dir.name!r} 一致"
        )

    executability = oracle.get("executability")
    if not isinstance(executability, dict):
        errors.append(f"{oracle_path}: 缺少 executability mapping")
        executability = {}
    reach_path = _case_file(
        case_dir,
        executability.get("hidden_lemmas"),
        "executability.hidden_lemmas",
        errors,
    )
    reachability = _parse_obligations(
        executability.get("obligations"),
        path=oracle_path,
        section="executability",
        expected_mode="verified_only",
        errors=errors,
    )

    properties = oracle.get("properties")
    if not isinstance(properties, dict):
        errors.append(f"{oracle_path}: 缺少 properties mapping")
        properties = {}
    property_path = _case_file(
        case_dir,
        properties.get("hidden_lemmas"),
        "properties.hidden_lemmas",
        errors,
    )
    property_obligations = _parse_obligations(
        properties.get("obligations"),
        path=oracle_path,
        section="properties",
        expected_mode="oracle",
        errors=errors,
    )
    _validate_fragment(reach_path, reachability, "exists-trace", errors)
    _validate_fragment(property_path, property_obligations, "all-traces", errors)

    action_path = case_dir / "action_interface.yaml"
    reserved_prefix, required_actions = _parse_action_interface(action_path, errors)

    semantic_path = case_dir / "semantic_contract.yaml"
    provenance_path = case_dir / "provenance.yaml"
    semantic_constraints = _parse_semantic_contract(semantic_path, errors)
    provenance = _load_mapping(provenance_path, errors)
    _validate_schema(provenance, provenance_path, "1.0", errors)
    for field in ("origin", "author", "license", "version", "source_sha256"):
        if not isinstance(provenance.get(field), str) or not provenance[field].strip():
            errors.append(f"{provenance_path}: {field} 必须是非空字符串")
    reference_model = case_dir / "reference.spthy"
    declared_hash = provenance.get("source_sha256")
    if isinstance(declared_hash, str) and re.fullmatch(r"[0-9a-fA-F]{64}", declared_hash):
        actual_hash = sha256_file(reference_model)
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
            _validate_schema(plan, protocol_plan, "1.0", errors)

    if errors:
        raise CaseValidationError(errors)
    variants = _parse_variants(
        case_dir,
        property_obligations,
        semantic_constraints,
        errors,
    )
    if errors:
        raise CaseValidationError(errors)
    return BenchmarkCase(
        case_id=case_id,
        root=case_dir.resolve(),
        spec_path=(case_dir / "spec.md").resolve(),
        reference_model=reference_model.resolve(),
        oracle_path=oracle_path.resolve(),
        oracle_sha256=sha256_file(oracle_path),
        action_interface_path=action_path.resolve(),
        semantic_contract_path=semantic_path.resolve(),
        semantic_contract_sha256=sha256_file(semantic_path),
        semantic_constraints=semantic_constraints,
        provenance_path=provenance_path.resolve(),
        protocol_plan_path=protocol_plan.resolve() if protocol_plan.is_file() else None,
        reserved_prefix=reserved_prefix,
        required_actions=required_actions,
        reachability_lemmas_path=reach_path.resolve(),
        reachability_obligations=reachability,
        property_lemmas_path=property_path.resolve(),
        property_obligations=property_obligations,
        variants=variants,
    )


def discover_case_directories(inputs: list[str | Path]) -> list[Path]:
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


def expand_case_variants(
    cases: list[BenchmarkCase],
    *,
    include_references: bool = True,
) -> list[BenchmarkCase]:
    expanded: list[BenchmarkCase] = list(cases) if include_references else []
    expanded_ids = {case.case_id for case in expanded}
    for case in cases:
        for variant in case.variants:
            expanded_id = f"{case.case_id}__{variant.variant_id}"
            if expanded_id in expanded_ids:
                raise CaseValidationError(
                    [f"展开后的 case_id 重复：{expanded_id!r}"]
                )
            expanded_ids.add(expanded_id)
            obligations = tuple(
                replace(
                    obligation,
                    expected=variant.property_overrides.get(
                        obligation.obligation_id,
                        obligation.expected,
                    ),
                )
                for obligation in case.property_obligations
            )
            semantic_constraints = tuple(
                replace(
                    constraint,
                    expected=variant.semantic_overrides.get(
                        constraint.constraint_id,
                        constraint.expected,
                    ),
                )
                for constraint in case.semantic_constraints
            )
            digest = hashlib.sha256()
            digest.update(case.oracle_path.read_bytes())
            variants_path = case.root / "variants.yaml"
            digest.update(variants_path.read_bytes())
            digest.update(variant.variant_id.encode("utf-8"))
            expanded.append(
                replace(
                    case,
                    case_id=expanded_id,
                    reference_model=variant.model_path,
                    oracle_sha256=digest.hexdigest(),
                    property_obligations=obligations,
                    semantic_constraints=semantic_constraints,
                    variants=(),
                    variant_id=variant.variant_id,
                )
            )
    return expanded
