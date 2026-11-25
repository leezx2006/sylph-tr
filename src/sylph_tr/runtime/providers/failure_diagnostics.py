"""Safe provider failure codes; compatibility exceptions remain unchanged."""
from concurrent.futures import CancelledError
from urllib.error import URLError
import re
from copy import deepcopy
from sylph_tr.hashing import canonical_sha256


def public_review_ledger(snapshot):
    """Separate display projection, never rewrite raw call records/receipts."""
    allowed = {'call_id','workflow_id','round_index','node','purpose','provider','provider_called',
        'model','reasoning_effort','requested_model','requested_reasoning_effort','execution_model',
        'execution_model_identity_status','observed_sampling_retries','sampling_attempts_lower_bound',
        'sampling_accounting_complete','started_at','duration_seconds','return_code','timed_out','cancelled',
        'tool_call_count','prompt_sha256','retrieval_sha256','host_schema_sha256','transport_schema_sha256',
        'schema_transport_version','schema_transport_encoding','artifact_dir','usage_missing','format_retry_of',
        'prompt_tokens','completion_tokens','total_tokens','cached_tokens'}
    records=[]
    for raw in snapshot.get('model_call_records', []):
        row={k:deepcopy(v) for k,v in raw.items() if k in allowed and (v is None or isinstance(v,(str,int,float,bool)))}
        row['private_record_sha256']=canonical_sha256(raw)
        row['transport_error_count']=len(raw.get('transport_errors', []))
        row['record_sha256']=canonical_sha256(row)
        records.append(row)
    return dict(model_call_records=records,model_calls=len(records),
        model_call_evidence_schema_version='sylph-tr.review-model-ledger-projection/1.0',
        model_call_evidence_root_sha256=canonical_sha256(records),
        private_ledger_sha256=canonical_sha256(snapshot.get('model_call_records', [])),
        model_usage=[{k:r.get(k) for k in ('call_id','prompt_tokens','completion_tokens','total_tokens','cached_tokens')}
                     for r in records if r.get('usage_missing') is False],
        model_usage_summary=deepcopy(snapshot.get('model_usage_summary', {})),
        authority='redacted_display_projection_not_original_call_evidence')


def provider_failure(exc):
    chain, seen = [], set()
    current = exc
    while current is not None and id(current) not in seen and len(chain) < 8:
        seen.add(id(current)); chain.append(current)
        current = current.__cause__ or current.__context__
    text = ' '.join(str(e) for e in chain).casefold()
    names = {type(e).__name__ for e in chain}
    code = ('cancelled' if any(isinstance(e, CancelledError) for e in chain) or 'TaskCancelledError' in names else
        'insufficient_balance' if any(getattr(e, 'code', None) == 402 for e in chain) or re.search(r'\b402\b|insufficient.*balance|balance.*insufficient', text) else
        'timeout' if any(isinstance(e, TimeoutError) for e in chain) or re.search(r'timed? ?out|deadline', text) else
        'capacity_exhausted' if re.search(r'capacity|overloaded|too many requests|rate.limit|\b429\b', text) else
        'route_failed' if re.search(r'route|routing|model.*not found|\b404\b', text) else
        'connection_failed' if any(isinstance(e, (ConnectionError, URLError)) for e in chain) or re.search(r'connection|stream.*(?:error|fail)', text) else
        'output_format_error' if 'StructuredPlanResponseError' in names or re.search(r'json|schema|response format|final.*output', text) else
        'provider_failure')
    return dict(reason_code='provider.'+code, failure_category='execution_failure',
        message={'cancelled': 'Model request was cancelled.', 'timeout': 'Model request timed out.',
            'insufficient_balance': 'Provider balance is insufficient; no automatic retry. The parent draft and spent budget are retained.',
            'capacity_exhausted': 'Model provider capacity is unavailable.', 'route_failed': 'Model route is unavailable.',
            'connection_failed': 'Model connection failed.', 'output_format_error': 'Model output format is invalid.',
            'provider_failure': 'Model request did not complete.'}[code],
        recovery='explicit_retry_after_checking_provider', automatic_retry=False)
