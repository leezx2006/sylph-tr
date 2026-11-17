#!/usr/bin/env python3
"""Assemble externally reviewed classification against an already-reviewed release v2."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from knowledge_hierarchy_review_arguments import (
    add_development_arguments, json_text, load_development, load_formal,
    publish_bundle, read_pinned,
)
from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.knowledge_hierarchy_review import assemble_reviewed_knowledge_hierarchy


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    add_development_arguments(parser)
    parser.add_argument('--release', type=Path, required=True)
    parser.add_argument('--expected-release-sha256', required=True)
    parser.add_argument('--revocations', type=Path, required=True)
    parser.add_argument('--expected-revocations-sha256', required=True)
    parser.add_argument('--packet', type=Path, required=True)
    parser.add_argument('--expected-packet-sha256', required=True)
    parser.add_argument('--decisions', type=Path, required=True)
    parser.add_argument('--expected-decisions-sha256', required=True)
    args = parser.parse_args(argv)
    try:
        if args.output_dir.exists():
            raise ValueError('review output directory already exists')
        inputs = {}
        development, proposal = load_development(args, inputs)
        reviewed = load_formal(args, inputs)
        packet = read_pinned(args.packet, args.expected_packet_sha256, kind='bytes', label='packet', inputs=inputs)
        decisions = read_pinned(args.decisions, args.expected_decisions_sha256,
                                kind='bytes', label='decisions', inputs=inputs)
        def assemble(current, hierarchy, release):
            return assemble_reviewed_knowledge_hierarchy(packet=packet, decisions=decisions,
                development_snapshot=current, development_hierarchy=hierarchy, reviewed_snapshot=release,
                source_ledger=args.source_ledger, repository_root=args.repository_root,
                expected_hierarchy_sha256=args.expected_hierarchy_sha256,
                expected_packet_sha256=canonical_sha256(packet), expected_decisions_sha256=canonical_sha256(decisions),
                forbidden_source_ids=args.forbidden_source_id, revoked_hierarchy_sha256=args.revoked_hierarchy_sha256)
        result = assemble(development, proposal, reviewed)
        report = {'schema_version': 'sylph-tr.knowledge-hierarchy-review-assembly-report/1.0',
            'status': 'classification_contract_validated_pending_external_host_acceptance',
            'hierarchy_sha256': canonical_sha256(result), 'release_sha256': reviewed.release.release_sha256,
            'packet_file_sha256': args.expected_packet_sha256, 'decisions_file_sha256': args.expected_decisions_sha256,
            'reviewed_entry_count': len(result['entries']),
            'human_identity_authenticated': False, 'runtime_activated': False,
            'scope': 'Classification structure only. Human identity, actual content/claim/source review, independent gold, provider/proof evidence, index and host activation still require their existing acceptance processes.'}
        def revalidate():
            current, hierarchy = load_development(args, {})
            release = load_formal(args, {})
            if assemble(current, hierarchy, release) != result:
                raise ValueError('classification assembly changed before publication')
        digest = publish_bundle(args.output_dir,
            {'reviewed-hierarchy.json': json_text(result), 'assembly-report.json': json_text(report)}, inputs, revalidate)
        print(json.dumps({**report, 'output_dir': str(args.output_dir), 'manifest_sha256': digest}, ensure_ascii=False))
        return 0
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, UnicodeError) as exc:
        print(f'hierarchy review assembly rejected: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
