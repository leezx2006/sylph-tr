"""A hash-bound RAG release pointer with explicit rollback and bounded caching."""
from collections import OrderedDict
from copy import deepcopy
import json
import os
from pathlib import Path
import threading
import shutil
import tempfile
import inspect

from sylph_tr.hashing import canonical_sha256
from .neural_vector import _sha256_file, _verify_cached_model_file

SCHEMA = "sylph-tr.rag-release/1.0"
COHORT_SCHEMA = "sylph-tr.rag-release/4.0"
COHORT_SCHEMAS = {"sylph-tr.rag-release/3.0", COHORT_SCHEMA}
SOURCE_COMPONENT_PATHS = {"input:" + name: path for name, path in {
    "chunks": "knowledge_base/active/chunks.jsonl", "models": "knowledge_base/active/models.jsonl",
    "templates": "knowledge_base/security_property_templates/templates.jsonl",
    "distribution": "knowledge_base/distribution-manifest.json",
    "reference": "knowledge_base/vector_store/manifest.json"}.items()}
REPORT_COMPONENT_PATHS = {"report:active": "knowledge_base/active/manifest.json",
                          "report:semantic": "knowledge_base/hybrid_retrieval/manifest.json"}
STATIC_COMPONENT_PATHS = {"active_chunks": "knowledge_base/active/tamarin_rag.sqlite3",
    "model_catalog": "knowledge_base/active/model_catalog.sqlite3",
    "templates": "knowledge_base/security_property_templates/property_templates.sqlite3",
    "semantic_vectors": "knowledge_base/hybrid_retrieval/semantic_vectors.sqlite3",
    **{"governance:" + name: "knowledge_base/governance/" + name for name in (
        "manifest.json", "documents.jsonl", "model_level.sqlite3", "model_level_manifest.json",
        "cross_protocol_graph.sqlite3", "cross_protocol_graph_manifest.json")}}
REQUIRED_COMPONENTS = set(STATIC_COMPONENT_PATHS) | {"neural:manifest.json", "neural:metadata.sqlite3",
    "neural:vectors.faiss", "public_catalog", "public_manifest"}
_CACHE, _LOCK = OrderedDict(), threading.RLock()


def validation_identity():
    from . import store_contract, windowed_vector, index_integrity
    return canonical_sha256({"metadata_validator": _sha256_file(Path(store_contract.__file__)),
        "window_validator": inspect.getsource(windowed_vector.validate_windows),
        "index_validator": _sha256_file(Path(index_integrity.__file__))})


def governance_dependencies(repository):
    from .governance import governance_input_paths
    return {"governance-input:" + key: str(path.relative_to(repository)).replace("\\", "/")
            for key, path in governance_input_paths(repository).items()} | {
                "governance:duplicate_clusters.json": "knowledge_base/governance/duplicate_clusters.json"}


def _inside(repository, value):
    path = (repository / value).resolve()
    if not path.is_relative_to(repository.resolve()):
        raise ValueError("RAG release artifact escapes repository")
    if path.name == "blind-oracle.json":
        raise ValueError("hidden oracle cannot be a RAG release component")
    return path


def _stamps(repository, artifacts):
    return tuple((name, (p := _inside(repository, row["path"])).stat().st_size, p.stat().st_mtime_ns)
                 for name, row in sorted(artifacts.items()))


def create_release(repository: Path, *, vector_store: Path, public_snapshot: Path, output: Path,
                   model_cache: Path, recovered_manifest: Path | None = None) -> dict:
    if output.exists():
        raise ValueError("RAG release manifests are immutable")
    repository = repository.resolve()
    paths = {"vector_store": vector_store, "public_catalog": public_snapshot / "catalog.json",
             "public_manifest": public_snapshot / "manifest.json", "model_cache": model_cache}
    # Every runtime static index/input lives under a version-owned root. No
    # hardlinks: rebuilding the working corpus must not mutate an old release.
    output.parent.mkdir(parents=True, exist_ok=True)
    data_root = output.with_name(output.stem + "-data")
    if data_root.exists():
        raise ValueError("choose a new release data directory")
    if data_root.is_relative_to(model_cache.resolve()):
        raise ValueError("release data directory must not be inside its input model cache")
    pinned_model = _verify_cached_model_file(model_cache, required=True)
    from .encoding_windows import TOKENIZER_FILES
    encoder_inputs = [pinned_model, *(pinned_model.parent / name for name in TOKENIZER_FILES)]
    # FastEmbed's Hugging Face backend still resolves cache bookkeeping when a
    # specific model path is supplied. Missing rows are created on first query,
    # which would mutate a frozen release. Bind the exact used snapshot metadata
    # as well as the five encoding inputs; never copy an arbitrary cache tree.
    if pinned_model.parent.parent.name != "snapshots":
        raise ValueError("release requires the pinned model snapshot cache layout")
    model_repo = pinned_model.parent.parent.parent
    bookkeeping = [model_repo / "files_metadata.json", model_repo / "refs/main",
                   model_repo / "trees" / (pinned_model.parent.name + ".json")]
    if any(not path.is_file() for path in bookkeeping):
        raise ValueError("pinned snapshot cache metadata missing; build/prewarm the encoder cache before publishing")
    encoder_inputs.extend(bookkeeping)
    if (model_cache / "CACHEDIR.TAG").is_file():
        encoder_inputs.append(model_cache / "CACHEDIR.TAG")
    component_paths = {**STATIC_COMPONENT_PATHS, **SOURCE_COMPONENT_PATHS, **REPORT_COMPONENT_PATHS,
                       **governance_dependencies(repository)}
    with tempfile.TemporaryDirectory(prefix="cohort-build-", dir=output.parent) as temporary:
        staging = Path(temporary) / "data"
        for relative in component_paths.values():
            target = staging / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(repository / relative, target)
        os.replace(staging, data_root)
    paths["data_root"] = data_root
    sources = {name: data_root / relative for name, relative in component_paths.items()}
    # A rollback must restore tokenizer/weights even if the working cache was
    # replaced. Copy without hardlinks and bind every cache file in the cohort.
    frozen_cache = data_root / "encoder-cache"
    for source in encoder_inputs:
        target = frozen_cache / source.relative_to(model_cache)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
    model_cache = frozen_cache
    paths["model_cache"] = frozen_cache
    sources.update({"encoder:" + str(path.relative_to(frozen_cache)).replace("\\", "/"): path
                    for path in frozen_cache.rglob("*") if path.is_file()})
    for name in ("manifest.json", "metadata.sqlite3", "vectors.faiss"):
        sources["neural:" + name] = vector_store / name
    sources.update(public_catalog=paths["public_catalog"], public_manifest=paths["public_manifest"])
    from .encoding_windows import encoding_contract
    vector_manifest = json.loads((vector_store / "manifest.json").read_text(encoding="utf-8"))
    contract, _ = encoding_contract(model_cache, version=vector_manifest["encoding_contract"]["schema_version"])
    from .public_snapshot import validate_public_snapshot
    validate_public_snapshot(repository, public_snapshot)
    from .hybrid import _validate_local_neural_store, CHANNEL_WEIGHTS, RRF_K
    _validate_local_neural_store(data_root, vector_store, model_cache=model_cache)
    from .index_integrity import validate_index_file
    numerical_validation = validate_index_file(vector_store, vector_manifest)
    from .governance import KnowledgeGovernanceIndex
    from .model_level import ModelLevelIndex
    from .cross_protocol_graph import CrossProtocolGraphRag
    governance = KnowledgeGovernanceIndex(data_root / "knowledge_base/governance")
    ModelLevelIndex(data_root)
    CrossProtocolGraphRag(data_root / "knowledge_base/governance/cross_protocol_graph.sqlite3",
        data_root / "knowledge_base/governance/cross_protocol_graph_manifest.json",
        data_root / "knowledge_base/active/tamarin_rag.sqlite3", governance)
    if recovered_manifest:
        paths["recovered_manifest"] = recovered_manifest
        sources["recovered_manifest"] = recovered_manifest
        recovered = json.loads(recovered_manifest.read_text(encoding="utf-8"))
        if "source_store" in recovered:
            sources["recovered:source_store"] = _inside(repository, recovered["source_store"])
        else:
            for row in recovered["sources"]:
                if row["status"] == "restored":
                    sources["recovered:" + row["content_sha256"]] = _inside(repository, row["path"])
    body = {"schema_version": COHORT_SCHEMA,
            "offline_validation": {"validator_sha256": validation_identity(),
                "vector_manifest_sha256": _sha256_file(vector_store / "manifest.json"),
                "scope": "source metadata, every encoding window, index layout and unit norms; embeddings not re-attested",
                "index_integrity": numerical_validation,
                "passed": True},
            "retrieval_defaults": {"graph_enabled": False,
                "context_selection": "legacy",
                "template_policy": "legacy_guardrail", "channel_weights": dict(CHANNEL_WEIGHTS), "rrf_k": RRF_K,
                "selection_basis": "explicit graph opt-in; development ablation did not establish a relevance gain"},
            "paths": {name: str(path.resolve().relative_to(repository)).replace("\\", "/") for name, path in paths.items()},
            "artifacts": {name: {"path": str(path.resolve().relative_to(repository)).replace("\\", "/"),
                                  "sha256": _sha256_file(path)} for name, path in sources.items()},
            "encoding_contract_sha256": contract["contract_sha256"],
            "authority": "deployment consistency only; no human-review or proof authority"}
    manifest = {**body, "release_sha256": canonical_sha256(body)}
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    load_release(repository, filename=str(output))
    return manifest


def load_release(repository: Path, *, filename: str | None = None):
    if filename is None:
        filename = os.environ.get("SYLPH_TR_RAG_RELEASE")
        if filename is None:
            # CLI tools and the API select the same non-secret pointer. An
            # explicit empty environment value disables it for isolated tests
            # and controlled historical-store comparisons.
            for envfile in (repository / ".env", repository / ".env.local"):
                if not envfile.is_file():
                    continue
                for line in envfile.read_text(encoding="utf-8-sig").splitlines():
                    key, separator, value = line.strip().partition("=")
                    if separator and key.strip() == "SYLPH_TR_RAG_RELEASE":
                        filename = value.strip().strip("\"'")
                        break
                if filename is not None:
                    break
    filename = (filename or "").strip()
    if not filename:
        return None
    repository = repository.resolve()
    path = _inside(repository, filename)
    manifest = json.loads(path.read_text(encoding="utf-8"))
    if manifest.get("schema_version") not in {SCHEMA, *COHORT_SCHEMAS} or manifest.get("release_sha256") != canonical_sha256(
            {key: value for key, value in manifest.items() if key != "release_sha256"}):
        raise ValueError("RAG release manifest identity mismatch")
    required = {"vector_store", "public_catalog", "public_manifest", "model_cache"}
    cohort = manifest["schema_version"] in COHORT_SCHEMAS
    if cohort:
        required.add("data_root")
        if "recovered_manifest" in manifest.get("paths", {}):
            required.add("recovered_manifest")
    if set(manifest.get("paths", {})) != required:
        raise ValueError("RAG release paths are incomplete")
    defaults = manifest.get("retrieval_defaults", {"graph_enabled": True})
    if type(defaults.get("graph_enabled")) is not bool:
        raise ValueError("RAG release graph default must be boolean")
    if defaults.get("template_policy", "legacy_guardrail") not in {"legacy_guardrail", "independent_hypotheses", "raw_only"}:
        raise ValueError("RAG release template policy is unknown")
    from .context_selection import POLICIES
    if defaults.get("context_selection", "legacy") not in POLICIES:
        raise ValueError("RAG release context selection policy is unknown")
    if "rrf_k" in defaults:
        from .hybrid import RRF_K
        if type(defaults["rrf_k"]) is not int or defaults["rrf_k"] != RRF_K:
            raise ValueError("RAG release fusion constant differs from this runtime")
    if "channel_weights" in defaults:
        from .hybrid import CHANNEL_WEIGHTS
        from .ranking import reciprocal_rank_contribution
        weights = defaults["channel_weights"]
        if not isinstance(weights, dict) or set(weights) != set(CHANNEL_WEIGHTS):
            raise ValueError("RAG release weights must bind every existing channel")
        for weight in weights.values():
            reciprocal_rank_contribution(rank=1, weight=weight)
    artifacts = manifest.get("artifacts", {})
    expected_components = REQUIRED_COMPONENTS | (set(SOURCE_COMPONENT_PATHS) if cohort else set())
    dependencies = governance_dependencies(repository) if cohort else {}
    expected_components |= set(dependencies)
    report_components = REPORT_COMPONENT_PATHS if cohort and any(name in artifacts for name in REPORT_COMPONENT_PATHS) else {}
    expected_components |= set(report_components)
    if manifest["schema_version"] == COHORT_SCHEMA:
        cache = _inside(repository, manifest["paths"]["model_cache"])
        if cache != _inside(repository, manifest["paths"]["data_root"]) / "encoder-cache":
            raise ValueError("encoder cache is not owned by this release")
        encoder_files = {"encoder:" + str(p.relative_to(cache)).replace("\\", "/"): p
                         for p in cache.rglob("*") if p.is_file()}
        if not encoder_files:
            raise ValueError("release encoder cache is empty")
        expected_components |= set(encoder_files)
        for name, path in encoder_files.items():
            if _inside(repository, artifacts.get(name, {}).get("path", ".")) != path:
                raise ValueError("encoder file is not bound to the release cache")
    if "recovered_manifest" in required:
        recovered = json.loads(_inside(repository, manifest["paths"]["recovered_manifest"]).read_text(encoding="utf-8"))
        expected_components.add("recovered_manifest")
        if artifacts.get("recovered_manifest", {}).get("path") != manifest["paths"]["recovered_manifest"]:
            raise ValueError("recovered manifest path is not bound")
        if "source_store" in recovered:
            expected_components.add("recovered:source_store")
            bound = artifacts.get("recovered:source_store", {})
            if bound.get("sha256") != recovered["source_store_sha256"] or bound.get("path") != recovered["source_store"]:
                raise ValueError("recovered source store is not bound")
        else:
            expected_components |= {"recovered:" + row["content_sha256"] for row in recovered["sources"] if row["status"] == "restored"}
            for row in recovered["sources"]:
                if row["status"] == "restored":
                    bound = artifacts.get("recovered:" + row["content_sha256"], {})
                    if bound.get("sha256") != row["content_sha256"] or bound.get("path") != row["path"]:
                        raise ValueError("recovered source is not bound")
    if set(artifacts) != expected_components:
        raise ValueError("RAG release artifacts are incomplete")
    data_root = _inside(repository, manifest["paths"]["data_root"]) if cohort else repository
    for name, relative in {**STATIC_COMPONENT_PATHS, **(SOURCE_COMPONENT_PATHS if cohort else {}), **report_components, **dependencies}.items():
        if _inside(repository, artifacts[name]["path"]) != data_root / relative:
            raise ValueError(f"RAG release static component path differs from runtime: {name}")
    stamp = _stamps(repository, artifacts)
    key = (str(repository), str(path), manifest["release_sha256"])
    with _LOCK:
        previous = _CACHE.get(key)
        if previous is None or previous != stamp:
            for name, row in artifacts.items():
                if _sha256_file(_inside(repository, row["path"])) != row["sha256"]:
                    raise ValueError(f"RAG release artifact changed: {name}")
            _CACHE[key] = stamp
            _CACHE.move_to_end(key)
            while len(_CACHE) > 4:
                _CACHE.popitem(last=False)
    paths = {name: _inside(repository, value) for name, value in manifest["paths"].items()}
    vector = json.loads((paths["vector_store"] / "manifest.json").read_text(encoding="utf-8"))
    if vector.get("encoding_contract", {}).get("contract_sha256") != manifest["encoding_contract_sha256"]:
        raise ValueError("RAG release uses a different encoding contract")
    for name in ("manifest.json", "metadata.sqlite3", "vectors.faiss"):
        if _inside(repository, artifacts["neural:" + name]["path"]) != paths["vector_store"] / name:
            raise ValueError("RAG vector path is not the bound release artifact")
    for name in ("public_catalog", "public_manifest"):
        if _inside(repository, artifacts[name]["path"]) != paths[name]:
            raise ValueError("RAG public path is not the bound release artifact")
    return {"release_sha256": manifest["release_sha256"], "paths": paths,
            "encoder_cache_owned": manifest["schema_version"] == COHORT_SCHEMA,
            "retrieval_defaults": deepcopy(defaults),
            "offline_validation": deepcopy(manifest.get("offline_validation", {})),
            "manifest_path": path, "stamps": stamp, "artifacts": artifacts}


def assert_release_unchanged(repository: Path, release):
    if release is not None and _stamps(repository, release["artifacts"]) != release["stamps"]:
        raise ValueError("loaded RAG release artifacts changed; reload and revalidate before retrieval")
    if release is not None and release.get("encoder_cache_owned"):
        cache = release["paths"]["model_cache"]
        actual = {"encoder:" + str(p.relative_to(cache)).replace("\\", "/") for p in cache.rglob("*") if p.is_file()}
        expected = {name for name in release["artifacts"] if name.startswith("encoder:")}
        if actual != expected:
            raise ValueError("loaded RAG encoder cache file set changed; reload and revalidate before retrieval")
