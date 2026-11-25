"""Freeze, dry-run, execute, resume and inspect current public experiments.

No model inference is implemented here. Real Tamarin requires both a qualified
runtime and a separately approved plan/tool-bound authorization file.
"""
from pathlib import Path
import argparse
import json
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/'src'))
from sylph_tr.evaluation.experiment_contract import build_plan, read_json
from sylph_tr.evaluation.experiment_store import write_json
from sylph_tr.evaluation.experiment_runner import dry_run, run, verify_run, request_cancel, preflight, reconcile
from sylph_tr.evaluation.experiment_catalog import inventory


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    freeze = commands.add_parser('freeze')
    freeze.add_argument('--output', type=Path, required=True)
    catalog = commands.add_parser('inventory')
    catalog.add_argument('--output', type=Path, required=True)
    dry = commands.add_parser('dry-run')
    dry.add_argument('--plan', type=Path, required=True)
    dry.add_argument('--profiles', nargs='+', default=['offline', 'lean', 'tamarin'])
    for name in ('run', 'resume'):
        sub = commands.add_parser(name)
        sub.add_argument('--plan', type=Path, required=True)
        sub.add_argument('--output', type=Path, required=True)
        sub.add_argument('--profiles', nargs='+', default=['offline'])
        sub.add_argument('--tamarin')
        sub.add_argument('--authorization', type=Path)
        sub.add_argument('--max-trials', type=int)
    for name in ('verify', 'cancel', 'reconcile'):
        sub = commands.add_parser(name)
        sub.add_argument('--output', type=Path, required=True)
    probe = commands.add_parser('preflight')
    probe.add_argument('--tamarin', required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'freeze':
            args.output.mkdir(parents=True, exist_ok=False)
            plan = build_plan(ROOT)
            write_json(args.output/'plan.json', plan)
            result = {'status': 'frozen_unconfirmed', 'plan_sha256': plan['plan_sha256'],
                      'trial_count': len(plan['trials']), 'accepted': False}
        elif args.command == 'inventory':
            if args.output.exists():
                raise FileExistsError('Choose a new inventory output')
            result = inventory(ROOT)
            write_json(args.output, result)
        elif args.command == 'dry-run':
            result = dry_run(read_json(args.plan), ROOT, args.profiles)
        elif args.command in {'run', 'resume'}:
            result = run(read_json(args.plan), ROOT, args.output, profiles=args.profiles,
                resume=args.command == 'resume', tamarin=args.tamarin, max_trials=args.max_trials,
                authorization=read_json(args.authorization) if args.authorization else None)
        elif args.command == 'verify':
            result = verify_run(ROOT, args.output)
        elif args.command == 'reconcile':
            result = reconcile(ROOT, args.output)
        elif args.command == 'cancel':
            request_cancel(ROOT, args.output)
            result = {'status': 'cancellation_requested', 'accepted': False}
        else:
            result = preflight(args.tamarin)
        print(json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False))
        return 2 if result.get('ready') is False else 1 if result.get('status') in {
            'failed', 'tool_error', 'cancelled', 'timeout', 'identity_mismatch', 'budget_exhausted', 'completed_with_failures'} else 0
    except (ValueError, OSError) as error:
        print(json.dumps({'status': 'blocked', 'error': str(error), 'accepted': False}, ensure_ascii=False))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
