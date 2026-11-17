"""Shared host-pinned hierarchy arguments for existing public-card commands."""
from pathlib import Path

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.knowledge_hierarchy import load_knowledge_hierarchy, read_hierarchy_json
from sylph_tr.rag.knowledge_hierarchy_routing import validate_hierarchy_routing_config


def add_hierarchy_arguments(parser):
    parser.add_argument("--knowledge-hierarchy", type=Path)
    parser.add_argument("--expected-knowledge-hierarchy-sha256")
    parser.add_argument("--hierarchy-routing", type=Path)
    parser.add_argument("--expected-hierarchy-routing-sha256")
    parser.add_argument("--revoked-hierarchy-sha256", action="append", default=[])
    parser.add_argument("--forbidden-source-id", action="append", default=[])


def load_hierarchy_arguments(args, *, snapshot, repository_root):
    fields = ("knowledge_hierarchy", "expected_knowledge_hierarchy_sha256",
              "hierarchy_routing", "expected_hierarchy_routing_sha256")
    values = [getattr(args, name, None) for name in fields]
    revoked = getattr(args, "revoked_hierarchy_sha256", [])
    forbidden = getattr(args, "forbidden_source_id", [])
    if not any(v is not None for v in values):
        if revoked or forbidden:
            raise ValueError("hierarchy.index: revocation and source controls require a classification")
        return None, None
    if not all(v is not None for v in values):
        raise ValueError("hierarchy.index: classification, routing and both independent pins required")
    routing = validate_hierarchy_routing_config(read_hierarchy_json(args.hierarchy_routing))
    if canonical_sha256(routing) != args.expected_hierarchy_routing_sha256:
        raise ValueError("hierarchy.index: routing differs from host pin")
    hierarchy = load_knowledge_hierarchy(args.knowledge_hierarchy, snapshot=snapshot,
        namespace=args.namespace, source_ledger=args.source_ledger, repository_root=repository_root,
        expected_hierarchy_sha256=args.expected_knowledge_hierarchy_sha256,
        forbidden_source_ids=forbidden, revoked_hierarchy_sha256=revoked)
    return hierarchy, routing
