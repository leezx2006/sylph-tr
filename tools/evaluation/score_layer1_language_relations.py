"""Score one case against separately submitted source annotations.

The report never certifies annotator identity or candidate semantic fidelity.
"""

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'src'))

from sylph_tr.requirements.layer1_language_evaluation import score_language_case


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('packet', 'gold', 'record', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--alignment', type=Path)
    parser.add_argument('--candidate', type=Path)
    args = parser.parse_args(argv)
    try:
        if args.output.exists():
            raise ValueError('language_score.output: refusing to overwrite a report')
        if (args.alignment is None) != (args.candidate is None):
            raise ValueError('language_score.input: alignment and candidate are a pair')
        def read(path):
            return json.loads(path.read_text(encoding='utf-8'))
        score = score_language_case(read(args.packet), read(args.gold), read(args.record),
            alignment=read(args.alignment) if args.alignment else None,
            candidate=read(args.candidate) if args.candidate else None)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(score, ensure_ascii=False, indent=2) + '\n',
                               encoding='utf-8')
        print(json.dumps({'status': score['status'], 'output': str(args.output),
            'semantic_fidelity_passed': False}, ensure_ascii=False))
        return 0
    except (ValueError, KeyError, TypeError, OSError, json.JSONDecodeError) as exc:
        print(json.dumps({'status': 'input_error', 'message': str(exc)}, ensure_ascii=False),
              file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
