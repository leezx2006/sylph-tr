"""Fail-closed diagnostics for a durable but unusable Layer 1 repair response."""

from sylph_tr.hashing import canonical_sha256


CONTENT_RESPONSE_DIAGNOSTIC_VERSION = \
    'sylph-tr.layer1-content-repair-response-diagnostic/1.0'


class Layer1RepairResponseError(ValueError):
    """Preserve the raw provider result and expose a bounded failure reason."""

    def __init__(self, code, message, output, *, diagnostic_version,
                 actual=None, path='/choices/0/message/content',
                 expected_type='complete JSON patch object'):
        super().__init__(f'{code}: {message}')
        self.diagnostic = {'schema_version': diagnostic_version,
            'code': code, 'stage': 'provider_response',
            'edit_index': None, 'path': path,
            'current_value': None, 'attempted_value': None,
            'expected_type': expected_type,
            'valid_object_choices': [],
            'constraints': [{'code': code, 'message': message, 'actual': actual}],
            'raw_response_sha256': canonical_sha256(output)}


def parse_durable_repair_response(runtime, output, *, code_prefix,
                                  diagnostic_version, mode_reader, reject_mode,
                                  expected_type='complete JSON patch object'):
    """Read a saved response; never classify an unsaved call as a failed result."""
    try:
        reject_mode(mode_reader(output))
    except (ValueError, TypeError, AttributeError) as exc:
        raise Layer1RepairResponseError(code_prefix + '.response_mode',
            'structured output mode was rejected or malformed', output,
            diagnostic_version=diagnostic_version, actual=str(exc),
            expected_type=expected_type,
            path='/structured_output_mode') from exc
    choices = output.get('choices') if isinstance(output, dict) else None
    if (not isinstance(choices, list) or len(choices) != 1
            or not isinstance(choices[0], dict)
            or choices[0].get('finish_reason') != 'stop'):
        raise Layer1RepairResponseError(code_prefix + '.response_incomplete',
            'model response did not finish normally', output,
            diagnostic_version=diagnostic_version,
            expected_type=expected_type,
            actual=(choices[0].get('finish_reason') if
                    isinstance(choices, list) and len(choices) == 1
                    and isinstance(choices[0], dict) else None))
    try:
        return runtime._extract_deepseek_result(output)
    except (RuntimeError, ValueError, KeyError, TypeError) as exc:
        message = ('model response is not a usable JSON patch object'
                   if expected_type == 'complete JSON patch object' else
                   'model response is not a usable ' + expected_type)
        raise Layer1RepairResponseError(code_prefix + '.response_json',
            message, output,
            diagnostic_version=diagnostic_version,
            expected_type=expected_type,
            actual=type(exc).__name__) from exc
