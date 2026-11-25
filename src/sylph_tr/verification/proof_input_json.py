"""Lossless JSON boundary for proof inputs, without conferring proof authority.

The decoder rejects ambiguous objects before they can become Python mappings.
The receipt identifies bytes and decoded values; Python parsing, normalization,
and named declaration translation remain trusted, unproved implementation.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path
from typing import Any

from sylph_tr.hashing import canonical_sha256


MAX_BYTES = 4_000_000
VERSION = 'sylph-tr.proof-input-json/1.0'
FIELDS = frozenset({'environment', 'plan', 'projection'})
ARTIFACT_NAMES = ('proof-input-original.json', 'proof-input-read-receipt.json')


class ProofInputError(ValueError):
    def __init__(self, code: str, detail: str, *, path: str = '$'):
        self.code, self.detail, self.path = code, detail, path
        super().__init__(f'{code} at {path}: {detail}')


def strict_json_loads(raw: bytes | str, *, max_bytes: int = MAX_BYTES,
                      max_depth: int = 48, max_nodes: int = 100_000) -> Any:
    """Decode bounded UTF-8 JSON, retaining order, strings, and scalar types.

    One initial UTF-8 BOM is accepted for existing Windows artifact inputs.
    Duplicate decoded member names are rejected even when values are equal.
    No schema is inferred, and no whitespace or Unicode value is normalized.
    """
    if any(type(limit) is not int or limit < 1 for limit in (max_bytes, max_depth, max_nodes)):
        raise ValueError('JSON resource limits must be positive integers')
    if not isinstance(raw, (bytes, str)):
        raise ProofInputError('proof_input.json_type', 'expected UTF-8 bytes or text')
    try:
        encoded = raw if isinstance(raw, bytes) else raw.encode('utf-8')
        if len(encoded) > max_bytes:
            raise ProofInputError('proof_input.json_size', 'JSON byte limit exceeded')
        text = encoded.decode('utf-8-sig')
    except UnicodeError as error:
        raise ProofInputError('proof_input.json_unicode', 'valid UTF-8 scalar values required') from error

    # Bound nesting before Python's recursive decoder is entered. Braces and
    # brackets inside quoted strings do not contribute to the nesting count.
    depth = 0
    quoted = escaped = False
    for character in text:
        if quoted:
            if escaped:
                escaped = False
            elif character == '\\':
                escaped = True
            elif character == '"':
                quoted = False
        elif character == '"':
            quoted = True
        elif character in '[{':
            depth += 1
            if depth > max_depth:
                raise ProofInputError('proof_input.json_depth', 'JSON nesting limit exceeded')
        elif character in ']}':
            depth -= 1

    def object_pairs(pairs):
        value = {}
        for key, child in pairs:
            if key in value:
                # A bottom-up decoder cannot reliably recover this object's
                # source path. Do not invent a more specific path or echo input.
                raise ProofInputError('proof_input.json_duplicate_key', 'duplicate object member')
            value[key] = child
        return value

    invalid_number = object()

    def invalid_constant(_):
        # Defer rejection only until the bounded walk can name the field. The
        # sentinel never escapes this decoder or reaches any domain validator.
        return invalid_number

    try:
        value = json.loads(text, object_pairs_hook=object_pairs, parse_constant=invalid_constant)
    except json.JSONDecodeError as error:
        raise ProofInputError('proof_input.json_syntax',
                              f'invalid JSON at line {error.lineno}, column {error.colno}') from error
    except RecursionError as error:
        raise ProofInputError('proof_input.json_depth', 'JSON nesting limit exceeded') from error
    except ValueError as error:
        if isinstance(error, ProofInputError):
            raise
        raise ProofInputError('proof_input.json_number', 'unsupported JSON numeric literal') from error

    pending = [(value, '$')]
    count = 0
    while pending:
        node, path = pending.pop()
        count += 1
        if count > max_nodes:
            raise ProofInputError('proof_input.json_nodes', 'JSON node limit exceeded')
        if node is invalid_number:
            raise ProofInputError('proof_input.json_number', 'non-finite JSON numbers are forbidden', path=path)
        if isinstance(node, dict):
            # Count member names as well as values, and validate escaped keys.
            pending.extend((key, path) for key in node)
            pending.extend((child, path + '.' + key[:64]) for key, child in node.items())
        elif isinstance(node, list):
            pending.extend((child, f'{path}[{index}]') for index, child in enumerate(node))
        elif isinstance(node, str):
            try:
                node.encode('utf-8')
            except UnicodeError as error:
                raise ProofInputError('proof_input.json_unicode', 'unpaired Unicode surrogate', path=path) from error
        elif isinstance(node, float) and not math.isfinite(node):
            # Valid exponent syntax such as 1e999 also overflows Python float.
            raise ProofInputError('proof_input.json_number', 'non-finite numeric value', path=path)
    return value


@dataclass(frozen=True)
class ProofInputDocument:
    value: dict[str, Any]
    raw_bytes: bytes
    receipt: dict[str, Any]


def load_proof_inputs(path: str | Path) -> ProofInputDocument:
    """Read one bounded byte snapshot and check the closed export envelope.

    Nested protocol schema and source/target obligations are checked by the
    existing exporter. This boundary does not strip unknown nested fields.
    """
    with Path(path).open('rb') as stream:
        raw = stream.read(MAX_BYTES + 1)
    value = strict_json_loads(raw)
    if not isinstance(value, dict):
        raise ProofInputError('proof_input.envelope_type', 'proof inputs must be an object')
    missing, unknown = FIELDS - value.keys(), value.keys() - FIELDS
    if missing:
        raise ProofInputError('proof_input.missing_field', 'missing envelope fields: ' + ', '.join(sorted(missing)))
    if unknown:
        raise ProofInputError('proof_input.unknown_field', 'unknown envelope fields are not interpreted')
    for name in sorted(FIELDS):
        if not isinstance(value[name], dict):
            raise ProofInputError('proof_input.field_type', 'expected object', path='$.' + name)
    receipt = {
        'schema_version': VERSION,
        'input_file': ARTIFACT_NAMES[0],
        'raw_input_sha256': hashlib.sha256(raw).hexdigest(),
        'raw_input_bytes': len(raw),
        'decoded_input_sha256': canonical_sha256(value),
        'decoded_fields_sha256': {name: canonical_sha256(value[name]) for name in sorted(FIELDS)},
        'decoder_file_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'encoding': 'utf-8-with-optional-initial-bom',
        'proof_authority': 'none',
        'json_translation_soundness_proved': False,
    }
    return ProofInputDocument(value, raw, receipt)


def require_new_input_artifacts(directory: str | Path) -> None:
    if any((Path(directory) / name).exists() for name in ARTIFACT_NAMES):
        raise ProofInputError('proof_input.output_exists', 'preserve existing input artifacts')


def write_input_artifacts(directory: str | Path, document: ProofInputDocument) -> str:
    """Save the already-read bytes; never reopen a potentially changed input."""
    require_new_input_artifacts(directory)
    if canonical_sha256(document.value) != document.receipt['decoded_input_sha256']:
        raise ProofInputError('proof_input.changed', 'decoded inputs changed after reading')
    if hashlib.sha256(document.raw_bytes).hexdigest() != document.receipt['raw_input_sha256']:
        raise ProofInputError('proof_input.changed', 'input bytes changed after reading')
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / ARTIFACT_NAMES[0]).open('xb') as stream:
        stream.write(document.raw_bytes)
    receipt_path = directory / ARTIFACT_NAMES[1]
    with receipt_path.open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(document.receipt, stream, ensure_ascii=False, indent=2, allow_nan=False)
    return str(receipt_path)
