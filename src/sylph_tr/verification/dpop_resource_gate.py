"""Development-only DPoP resource-server acceptance gate.

The caller supplies parsed request/JWT fields, a trusted signature-verifier
result, and a separately validated token. This is an executable acceptance
contract, not an HTTP/JWT parser or an RFC 9449 conformance certificate.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import json
from threading import RLock
from urllib.parse import urlsplit, urlunsplit


SUPPORTED_ASYMMETRIC_ALGORITHMS = frozenset({
    'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512',
    'ES256', 'ES384', 'ES512', 'EdDSA',
})


@dataclass(frozen=True)
class ResourceRequest:
    request_id: str
    method: str
    target_uri: str
    dpop_header_count: int
    authorization_scheme: str
    token_value: str


@dataclass(frozen=True)
class ProofClaims:
    request_id: str
    proof_id: str
    jwt_well_formed: bool
    typ: str | None
    alg: str | None
    jwk_key: str | None
    jwk_contains_private: bool
    htm: str | None
    htu: str | None
    iat: int | None
    jti: str | None
    ath: str | None
    nonce: str | None


@dataclass(frozen=True)
class SignatureEvidence:
    request_id: str
    proof_id: str
    key: str
    verified: bool
    signed_claims_sha256: str


@dataclass(frozen=True)
class TrustedToken:
    request_id: str
    token_value: str
    bound_key: str
    active: bool
    audience_ok: bool
    scope_ok: bool
    expires_at: int
    binding_format: str = 'symbolic_key_id'


@dataclass(frozen=True)
class GrantDecision:
    accepted: bool
    reason: str
    request_id: str
    proof_id: str | None = None


def _target_without_query_or_fragment(uri: str) -> str | None:
    if not isinstance(uri, str):
        return None
    try:
        parsed = urlsplit(uri)
    except ValueError:
        return None
    if parsed.scheme not in ('https', 'http') or not parsed.netloc:
        return None
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, '', ''))


def _ath(token_value: str) -> str | None:
    try:
        encoded = token_value.encode('ascii')
    except (AttributeError, UnicodeEncodeError):
        return None
    return base64.urlsafe_b64encode(hashlib.sha256(encoded).digest()).rstrip(b'=').decode('ascii')


_JWK_THUMBPRINT_MEMBERS = {
    'EC': ('crv', 'kty', 'x', 'y'),
    'RSA': ('e', 'kty', 'n'),
    'OKP': ('crv', 'kty', 'x'),
}
_JWK_PRIVATE_MEMBERS = frozenset({'d', 'p', 'q', 'dp', 'dq', 'qi', 'oth'})


def jwk_thumbprint_sha256(jwk_text: str) -> str:
    """Compute an RFC 7638 SHA-256 thumbprint from a public asymmetric JWK.

    Signature verification and token validation remain independent trusted
    adapter results. This function only compares their key identity.
    """
    if not isinstance(jwk_text, str) or not jwk_text or len(jwk_text) > 16384:
        raise ValueError('expected a bounded public JWK JSON object')

    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('duplicate JWK member')
            result[key] = value
        return result

    try:
        jwk = json.loads(jwk_text, object_pairs_hook=unique_object)
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise ValueError('invalid JWK JSON') from exc
    if not isinstance(jwk, dict) or _JWK_PRIVATE_MEMBERS & jwk.keys():
        raise ValueError('expected a public JWK object')
    if not isinstance(jwk.get('kty'), str):
        raise ValueError('expected an asymmetric JWK key type')
    members = _JWK_THUMBPRINT_MEMBERS.get(jwk['kty'])
    if members is None or any(not isinstance(jwk.get(name), str) or not jwk[name]
                              for name in members):
        raise ValueError('unsupported or incomplete asymmetric JWK')
    selected = {name: jwk[name] for name in members}
    canonical = json.dumps(selected, sort_keys=True, separators=(',', ':'),
                           ensure_ascii=False).encode('utf8')
    return base64.urlsafe_b64encode(hashlib.sha256(canonical).digest()).rstrip(b'=').decode('ascii')


def claims_fingerprint(proof: ProofClaims) -> str:
    """Bind the fields extracted from the signed JWT to trusted verification evidence."""
    signed_fields = {
        'typ': proof.typ, 'alg': proof.alg, 'jwk_key': proof.jwk_key,
        'jwk_contains_private': proof.jwk_contains_private,
        'htm': proof.htm, 'htu': proof.htu, 'iat': proof.iat,
        'jti': proof.jti, 'ath': proof.ath, 'nonce': proof.nonce,
    }
    serialized = json.dumps(signed_fields, sort_keys=True, separators=(',', ':'),
                            ensure_ascii=False).encode('utf8')
    return hashlib.sha256(serialized).hexdigest()


class DpopResourceGate:
    """One resource node with an atomic local replay ledger for D1/D2/D4."""

    def __init__(self, profile: str, *, allowed_algorithms=frozenset({'ES256'}),
                 max_age_seconds: int = 60, future_skew_seconds: int = 5,
                 freshness_mode: str | None = None) -> None:
        if profile not in {'D0', 'D1', 'D2', 'D3', 'D4'}:
            raise ValueError('unknown DPoP development profile')
        selected_freshness = freshness_mode or ('nonce' if profile in {'D2', 'D3'} else 'iat')
        if (not allowed_algorithms or type(max_age_seconds) is not int
                or type(future_skew_seconds) is not int or max_age_seconds <= 0
                or future_skew_seconds < 0 or selected_freshness not in {'iat', 'nonce'}):
            raise ValueError('invalid DPoP development policy')
        self.profile = profile
        self.freshness_mode = selected_freshness
        self.allowed_algorithms = frozenset(allowed_algorithms)
        self.max_age_seconds = max_age_seconds
        self.future_skew_seconds = future_skew_seconds
        self._issued_nonce: dict[str, tuple[str, int, int]] = {}
        self._seen: dict[tuple[str, str, str], int] = {}
        self._lock = RLock()

    def issue_nonce(self, server_context: str, value: str, *,
                    issued_at: int, expires_at: int) -> None:
        if (not server_context or not value or type(issued_at) is not int
                or type(expires_at) is not int or issued_at < 0
                or expires_at <= issued_at):
            raise ValueError('invalid server-issued nonce')
        with self._lock:
            self._issued_nonce[server_context] = (value, issued_at, expires_at)

    def verify(self, request: ResourceRequest, proof: ProofClaims,
               signature: SignatureEvidence, token: TrustedToken, *, now: int,
               server_context: str = 'default') -> GrantDecision:
        if type(now) is not int or now < 0 or not server_context:
            raise ValueError('invalid verifier clock or context')

        def reject(reason: str) -> GrantDecision:
            return GrantDecision(False, reason, request.request_id, proof.proof_id)

        with self._lock:
            if (not request.request_id or proof.request_id != request.request_id
                    or signature.request_id != request.request_id
                    or token.request_id != request.request_id
                    or not proof.proof_id or signature.proof_id != proof.proof_id):
                return reject('evidence_request_mismatch')
            target = _target_without_query_or_fragment(request.target_uri)
            if target is None or not target.startswith('https://'):
                return reject('transport_not_https')
            if request.dpop_header_count != 1:
                return reject('source_check_1')
            if proof.jwt_well_formed is not True:
                return reject('source_check_2')
            issued = self._issued_nonce.get(server_context)
            required = (proof.typ, proof.alg, proof.jwk_key, proof.htm,
                        proof.htu, proof.iat, proof.jti, proof.ath)
            if (any(value is None or value == '' for value in required)
                    or ((issued is not None or self.profile in {'D2', 'D3'})
                        and not proof.nonce)):
                return reject('source_check_3')
            if proof.typ != 'dpop+jwt':
                return reject('source_check_4')
            if (proof.alg not in SUPPORTED_ASYMMETRIC_ALGORITHMS
                    or proof.alg not in self.allowed_algorithms):
                return reject('source_check_5')
            if (signature.verified is not True or signature.key != proof.jwk_key
                    or signature.signed_claims_sha256 != claims_fingerprint(proof)):
                return reject('jwt_signature_key')
            if proof.jwk_contains_private is not False:
                return reject('source_check_7')
            if proof.htm != request.method:
                return reject('source_check_8')
            if _target_without_query_or_fragment(proof.htu) != target:
                return reject('source_check_9')
            if (issued is not None and (proof.nonce != issued[0] or now >= issued[2])) or (
                    issued is None and (self.profile in {'D2', 'D3'}
                                        or self.freshness_mode == 'nonce')):
                return reject('source_check_10')
            if type(proof.iat) is not int or proof.iat < 0:
                return reject('source_check_11')
            if self.freshness_mode == 'nonce':
                valid_until = min(issued[2], issued[1] + self.max_age_seconds)
                fresh = issued[1] <= now < valid_until
            else:
                valid_until = proof.iat + self.max_age_seconds
                fresh = proof.iat - self.future_skew_seconds <= now <= valid_until
            if not fresh:
                return reject('source_check_11')
            if proof.ath != _ath(request.token_value):
                return reject('source_check_12a')
            if token.binding_format == 'jwk_thumbprint_sha256':
                try:
                    proof_binding = jwk_thumbprint_sha256(proof.jwk_key)
                except ValueError:
                    return reject('source_check_12b')
            elif token.binding_format == 'symbolic_key_id':
                proof_binding = proof.jwk_key
            else:
                return reject('source_check_12b')
            if (not isinstance(token.bound_key, str) or not isinstance(proof_binding, str)
                    or proof_binding != token.bound_key):
                return reject('source_check_12b')
            if (request.authorization_scheme != 'DPoP' or not request.token_value
                    or token.token_value != request.token_value):
                return reject('resource_dpop_authorization_scheme')
            if (token.active is not True or token.audience_ok is not True
                    or token.scope_ok is not True or type(token.expires_at) is not int
                    or now >= token.expires_at):
                return reject('resource_all_checks_required')
            if self.profile in {'D1', 'D2', 'D4'}:
                key = (server_context, target, proof.jti)
                if now <= self._seen.get(key, -1):
                    return reject('jti_reused')
                self._seen[key] = valid_until
            return GrantDecision(True, 'granted', request.request_id, proof.proof_id)
