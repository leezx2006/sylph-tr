"""Append-only transport evidence and a persistent, absolute 28-attempt cap."""
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import hashlib
import time
from urllib.error import HTTPError

from sylph_tr.hashing import canonical_sha256, text_sha256


def _save_new(path, body):
    sealed = {**body, 'record_sha256': canonical_sha256(body)}
    with path.open('x', encoding='utf-8') as stream:
        json.dump(sealed, stream, ensure_ascii=False, indent=2)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())
    return sealed


def _load(path):
    try:
        value = json.loads(path.read_text(encoding='utf-8'))
        if value['record_sha256'] != canonical_sha256({k: v for k, v in value.items() if k != 'record_sha256'}):
            raise ValueError('changed record')
        return value
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise RuntimeError('pilot HTTP budget record is incomplete or changed; no call made') from exc


class _Response(io.BytesIO):
    def __init__(self, data, status):
        super().__init__(data)
        self.status = status

    def getcode(self):
        return self.status


def _prior_budgets(roots):
    records = []
    resolved = [Path(root).resolve() for root in roots]
    if len(set(resolved)) != len(resolved):
        raise ValueError('duplicate prior HTTP budget root')
    for root in resolved:
        policy_path = root / 'policy.json'
        _load(policy_path)
        requests = []
        for index, path in enumerate(sorted(root.glob('http-*-request.json')), 1):
            value = _load(path)
            if path.name != f'http-{index:03d}-request.json' or value.get('attempt') != index:
                raise RuntimeError('prior HTTP import must contain contiguous durable request records')
            requests.append({'file': path.name, 'file_sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
                             'record_sha256': value['record_sha256']})
        records.append({'root': str(root), 'policy_file_sha256': hashlib.sha256(policy_path.read_bytes()).hexdigest(),
                        'requests': requests})
    return records


class _SharedBudget:
    """Import old reservations once, then arbitrate all new experiment roots."""
    def __init__(self, root, limit, prior_roots):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.prior = _prior_budgets(prior_roots)
        self.imported = sum(len(row['requests']) for row in self.prior)
        if self.imported > limit:
            raise ValueError('prior HTTP requests already exceed the shared limit')
        body = {'schema_version': 'sylph-tr.layer1-language-shared-budget/1.0',
                'limit': limit, 'absolute_maximum': 28, 'prior_ledgers': self.prior,
                'imported_http_requests': self.imported}
        path = self.root / 'policy.json'
        try:
            self.policy = _save_new(path, body)
        except FileExistsError:
            self.policy = _load(path)
            if self.policy != {**body, 'record_sha256': canonical_sha256(body)}:
                raise RuntimeError('shared budget policy or prior import changed; no call permitted')
        self.limit = limit

    def snapshot(self):
        if _load(self.root / 'policy.json') != self.policy:
            raise RuntimeError('shared HTTP budget policy changed; no call permitted')
        if _prior_budgets([r['root'] for r in self.prior]) != self.prior:
            raise RuntimeError('prior HTTP import changed; no call permitted')
        reservations = []
        for index, path in enumerate(sorted(self.root.glob('reservation-*.json')), self.imported + 1):
            value = _load(path)
            if (value.get('schema_version') != 'sylph-tr.layer1-language-shared-reservation/1.0'
                    or path.name != f'reservation-{index:03d}.json'
                    or type(value.get('attempt')) is not int or value['attempt'] != index
                    or value.get('budget_policy_sha256') != self.policy['record_sha256']):
                raise RuntimeError('shared HTTP reservation index or policy binding changed; no call permitted')
            reservations.append({'file': path.name, 'record_sha256': value['record_sha256']})
        total = self.imported + len(reservations)
        if total > self.limit:
            raise RuntimeError('shared HTTP budget evidence exceeds its limit')
        return {'budget_root': str(self.root), 'policy_sha256': self.policy['record_sha256'],
                'imported_http_requests': self.imported, 'reservations': reservations,
                'cumulative_http_requests': total, 'limit': self.limit}

    def validate_snapshot(self, snapshot):
        current = self.snapshot()
        if (not isinstance(snapshot, dict)
                or any(snapshot.get(k) != current[k] for k in
                       ('budget_root', 'policy_sha256', 'imported_http_requests', 'limit'))
                or snapshot.get('cumulative_http_requests') != self.imported + len(snapshot.get('reservations', []))
                or any(row not in current['reservations'] for row in snapshot.get('reservations', []))):
            raise RuntimeError('saved shared budget observation changed')

    def reserve(self, experiment_root, trial_id):
        self.snapshot()
        for index in range(self.imported + 1, self.limit + 1):
            path = self.root / f'reservation-{index:03d}.json'
            if path.exists():
                _load(path)
                continue
            try:
                _save_new(path, {'schema_version': 'sylph-tr.layer1-language-shared-reservation/1.0',
                    'attempt': index, 'trial_id': trial_id,
                    'experiment_http_root': str(Path(experiment_root).resolve()),
                    'budget_policy_sha256': self.policy['record_sha256'],
                    'reserved_at': datetime.now(timezone.utc).isoformat()})
                return index
            except FileExistsError:
                _load(path)
        raise RuntimeError('shared pilot HTTP request limit exhausted; no transport invocation')


class RecordedPilotTransport:
    """Reserve an on-disk attempt before every transport invocation.

    Exclusive creation arbitrates concurrent instances. An incomplete request
    file is uncertain execution evidence and fails closed on subsequent reads.
    """
    def __init__(self, transport, *, root, limit=28, budget_root=None, prior_roots=None):
        if type(limit) is not int or not 1 <= limit <= 28:
            raise ValueError('pilot HTTP limit must be between 1 and 28')
        self.transport = transport
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.limit = limit
        self.shared = (_SharedBudget(budget_root, limit, prior_roots or [])
                       if budget_root is not None else None)
        policy = {'schema_version': 'sylph-tr.layer1-language-http-budget/1.0', 'limit': limit, 'absolute_maximum': 28}
        if self.shared is not None:
            policy.update(schema_version='sylph-tr.layer1-language-http-budget/1.1',
                shared_budget_root=str(self.shared.root),
                shared_budget_policy_sha256=self.shared.policy['record_sha256'])
        path = self.root / 'policy.json'
        try:
            _save_new(path, policy)
        except FileExistsError:
            if _load(path) != {**policy, 'record_sha256': canonical_sha256(policy)}:
                raise ValueError('pilot HTTP budget policy changed on resume')
        self.trial_id = None

    def used_http_requests(self):
        if self.shared is not None:
            return self.shared.snapshot()['cumulative_http_requests']
        return len([_load(p) for p in self.root.glob('http-*-request.json')])

    def __call__(self, request, *, timeout):
        payload = request.data.decode('utf-8') if request.data is not None else ''
        try:
            body = json.loads(payload)
        except ValueError:
            body = {}
        format_mode = body.get('response_format', {}).get('type') if isinstance(body, dict) else None
        reservation = None
        indexes = ([self.shared.reserve(self.root, self.trial_id)] if self.shared is not None
                   else range(1, self.limit + 1))
        for index in indexes:
            path = self.root / f'http-{index:03d}-request.json'
            if path.exists():
                _load(path)
                if self.shared is not None:
                    raise RuntimeError('shared reservation has conflicting local request; no call permitted')
                continue
            candidate = {'schema_version': 'sylph-tr.layer1-language-http-request/1.0',
                'attempt': index, 'trial_id': self.trial_id, 'started_at': datetime.now(timezone.utc).isoformat(),
                'url': request.full_url, 'method': request.get_method(), 'timeout_seconds': timeout,
                'request_body': payload, 'request_body_sha256': text_sha256(payload),
                'requested_model': body.get('model') if isinstance(body, dict) else None,
                'actual_format_mode': format_mode,
                'headers': {k: v for k, v in request.header_items() if k.lower() == 'content-type'}}
            try:
                reservation = _save_new(path, candidate)
                break
            except FileExistsError:
                _load(path)
        if reservation is None:
            raise RuntimeError('pilot HTTP request limit exhausted; no transport invocation')
        started = time.perf_counter()
        result = {'schema_version': 'sylph-tr.layer1-language-http-result/1.0',
            'attempt': index, 'trial_id': self.trial_id, 'request_record_sha256': reservation['record_sha256']}
        try:
            response = self.transport(request, timeout=timeout)
            try:
                raw = response.read()
                status = getattr(response, 'status', 200)
            finally:
                response.close()
            decoded = raw.decode('utf-8', 'replace')
            try:
                parsed = json.loads(decoded)
                parsed = parsed if isinstance(parsed, dict) else {}
            except ValueError as exc:
                parsed = {}
                result['response_json_parse_error'] = str(exc)
            result.update(success=True, http_status=status, raw_response=decoded,
                raw_response_sha256=text_sha256(decoded), actual_model=parsed.get('model'), usage=parsed.get('usage'))
            result['elapsed_seconds'] = time.perf_counter() - started
            _save_new(self.root / f'http-{index:03d}-result.json', result)
            return _Response(raw, status)
        except Exception as exc:
            error_body = None
            if isinstance(exc, HTTPError):
                error_raw = exc.read()
                error_body = error_raw.decode('utf-8', 'replace')
                exc.fp = io.BytesIO(error_raw)
            result.update(success=False, http_status=getattr(exc, 'code', None),
                error_type=type(exc).__name__, error=str(exc), raw_response=error_body,
                elapsed_seconds=time.perf_counter() - started)
            _save_new(self.root / f'http-{index:03d}-result.json', result)
            raise
