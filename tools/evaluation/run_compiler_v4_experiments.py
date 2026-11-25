"""Run a new, frozen compiler V4 experiment; never overwrite an earlier run."""
import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))

from sylph_tr.evaluation.compiler_v4_experiment import freeze, Experiment


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--no-model-calls', action='store_true')
    args = parser.parse_args()
    manifest, cases = freeze(ROOT, args.output, model_calls=not args.no_model_calls)
    result = Experiment(ROOT, args.output.resolve(), manifest, cases).run()
    print('RESULT=' + ('RECORDED' if result.get('source_snapshot_unchanged') else 'SOURCE_CHANGED'), flush=True)
    return 0 if result.get('source_snapshot_unchanged') else 2


if __name__ == '__main__':
    raise SystemExit(main())
