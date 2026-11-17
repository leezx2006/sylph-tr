"""Bounded DPoP resource gate: source checks and replay profiles stay separate."""

from dataclasses import replace
import hashlib
import base64
import importlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / 'src/sylph_tr/verification/dpop_resource_gate.py'


def _api():
    assert MODULE.exists(), 'the DPoP resource gate implementation is missing'
    return importlib.import_module('sylph_tr.verification.dpop_resource_gate')


def _ath(token):
    return base64.urlsafe_b64encode(hashlib.sha256(token.encode('ascii')).digest()).rstrip(b'=').decode()


def _case(api, request_id='r1', *, jti='j1', proof_id='p1', nonce=None,
          token_value='token-A', now=100):
    request = api.ResourceRequest(request_id, 'GET', 'https://api.example.test/records?view=1',
                                  1, 'DPoP', token_value)
    proof = api.ProofClaims(request_id, proof_id, True, 'dpop+jwt', 'ES256', 'key-A', False,
                            'GET', 'https://api.example.test/records?ignored=2',
                            now, jti, _ath(token_value), nonce)
    signature = api.SignatureEvidence(request_id, proof_id, 'key-A', True,
                                      api.claims_fingerprint(proof))
    token = api.TrustedToken(request_id, token_value, 'key-A', True, True, True, 200)
    return request, proof, signature, token


def test_d0_checks_every_applicable_rfc_gate_before_grant():
    api = _api()
    baseline = _case(api)
    assert api.DpopResourceGate('D0').verify(*baseline, now=100).accepted
    request, proof, signature, token = baseline
    failures = [
        (replace(request, dpop_header_count=2), proof, signature, token, 'source_check_1'),
        (request, replace(proof, jwt_well_formed=False), signature, token, 'source_check_2'),
        (request, replace(proof, jti=None), signature, token, 'source_check_3'),
        (request, replace(proof, typ='JWT'), signature, token, 'source_check_4'),
        (request, replace(proof, alg='HS256'), signature, token, 'source_check_5'),
        (request, proof, replace(signature, verified=False), token, 'jwt_signature_key'),
        (request, replace(proof, jwk_contains_private=True), signature, token, 'source_check_7'),
        (request, replace(proof, htm='POST'), signature, token, 'source_check_8'),
        (request, replace(proof, htu='https://api.example.test/other'), signature,
         token, 'source_check_9'),
        (request, replace(proof, iat=1), signature, token, 'source_check_11'),
        (request, replace(proof, ath='wrong'), signature, token, 'source_check_12a'),
        (request, replace(proof, jwk_key='key-B'), replace(signature, key='key-B'),
         token, 'source_check_12b'),
        (replace(request, authorization_scheme='Bearer'), proof, signature,
         token, 'resource_dpop_authorization_scheme'),
        (request, proof, signature, replace(token, active=False),
         'resource_all_checks_required'),
    ]
    for req, claims, sig, trusted, expected in failures:
        if expected != 'jwt_signature_key':
            sig = replace(sig, signed_claims_sha256=api.claims_fingerprint(claims))
        decision = api.DpopResourceGate('D0').verify(req, claims, sig, trusted, now=100)
        assert not decision.accepted and decision.reason == expected


def test_d0_refuses_evidence_spliced_from_other_requests_or_tokens():
    api = _api()
    request, proof, signature, token = _case(api)
    for changed in (
        (request, replace(proof, request_id='r2'), signature, token),
        (request, proof, replace(signature, request_id='r2'), token),
        (request, proof, signature, replace(token, request_id='r2')),
        (replace(request, token_value='token-B'), proof, signature,
         replace(token, token_value='token-B')),
    ):
        assert not api.DpopResourceGate('D0').verify(*changed, now=100).accepted


def test_d0_binds_validated_token_jkt_to_canonical_received_proof_jwk():
    api = _api()
    request, proof, signature, token = _case(api)
    jwk = json.dumps({
        'y': '9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA',
        'kid': 'ignored-by-thumbprint', 'kty': 'EC',
        'x': 'l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs', 'crv': 'P-256',
    })
    proof = replace(proof, jwk_key=jwk)
    signature = replace(signature, key=jwk,
                        signed_claims_sha256=api.claims_fingerprint(proof))
    token = replace(token, bound_key='0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I',
                    binding_format='jwk_thumbprint_sha256')
    gate = api.DpopResourceGate('D0')
    assert gate.verify(request, proof, signature, token, now=100).accepted

    wrong_key = replace(proof, jwk_key=jwk.replace('l8tFrhx', 'M8tFrhx'))
    wrong_signature = replace(signature, key=wrong_key.jwk_key,
                              signed_claims_sha256=api.claims_fingerprint(wrong_key))
    assert gate.verify(request, wrong_key, wrong_signature, token, now=100).reason == 'source_check_12b'

    duplicate_member = replace(proof, jwk_key=jwk[:-1] + ',"x":"other"}')
    duplicate_signature = replace(signature, key=duplicate_member.jwk_key,
                                  signed_claims_sha256=api.claims_fingerprint(duplicate_member))
    assert gate.verify(request, duplicate_member, duplicate_signature, token,
                       now=100).reason == 'source_check_12b'

    private_jwk = replace(proof, jwk_key=jwk[:-1] + ',"d":"private"}')
    private_signature = replace(signature, key=private_jwk.jwk_key,
                                signed_claims_sha256=api.claims_fingerprint(private_jwk))
    assert gate.verify(request, private_jwk, private_signature, token, now=100).reason == 'source_check_12b'

    malformed_type = replace(proof, jwk_key='{"kty":[],"crv":"P-256","x":"x","y":"y"}')
    malformed_signature = replace(signature, key=malformed_type.jwk_key,
                                  signed_claims_sha256=api.claims_fingerprint(malformed_type))
    assert gate.verify(request, malformed_type, malformed_signature, token,
                       now=100).reason == 'source_check_12b'


def test_signature_evidence_cannot_be_reused_for_changed_signed_claims():
    api = _api()
    request, proof, signature, token = _case(api)
    altered = replace(proof, jti='forged-jti')
    decision = api.DpopResourceGate('D0').verify(request, altered, signature, token, now=100)
    assert not decision.accepted and decision.reason == 'jwt_signature_key'


def test_http_resource_transport_and_unknown_algorithm_cannot_be_allowed():
    api = _api()
    request, proof, signature, token = _case(api)
    http_request = replace(request, target_uri='http://api.example.test/records')
    http_proof = replace(proof, htu='http://api.example.test/records')
    http_signature = replace(signature, signed_claims_sha256=api.claims_fingerprint(http_proof))
    assert api.DpopResourceGate('D0').verify(
        http_request, http_proof, http_signature, token, now=100).reason == 'transport_not_https'

    unknown_proof = replace(proof, alg='XALG')
    unknown_signature = replace(signature, signed_claims_sha256=api.claims_fingerprint(unknown_proof))
    assert api.DpopResourceGate('D0', allowed_algorithms={'XALG'}).verify(
        request, unknown_proof, unknown_signature, token, now=100).reason == 'source_check_5'


def test_malformed_target_or_proof_uri_is_a_rejection_not_a_gate_exception():
    api = _api()
    request, proof, signature, token = _case(api)
    malformed_target = replace(request, target_uri='https://[broken')
    decision = api.DpopResourceGate('D0').verify(malformed_target, proof, signature, token, now=100)
    assert not decision.accepted and decision.reason == 'transport_not_https'

    malformed_proof = replace(proof, htu='https://[broken')
    signed = replace(signature, signed_claims_sha256=api.claims_fingerprint(malformed_proof))
    decision = api.DpopResourceGate('D0').verify(request, malformed_proof, signed, token, now=100)
    assert not decision.accepted and decision.reason == 'source_check_9'


def test_server_nonce_is_conditional_and_reusable_but_iat_remains_required():
    api = _api()
    gate = api.DpopResourceGate('D0')
    assert gate.verify(*_case(api, nonce=None), now=100).accepted
    gate.issue_nonce('default', 'server-nonce', issued_at=100, expires_at=150)
    assert gate.verify(*_case(api, 'r2', nonce=None), now=100).reason == 'source_check_3'
    assert gate.verify(*_case(api, 'r3', nonce='wrong'), now=100).reason == 'source_check_10'
    assert gate.verify(*_case(api, 'r4', nonce='server-nonce'), now=100).accepted
    assert gate.verify(*_case(api, 'r5', nonce='server-nonce'), now=100).accepted
    request, proof, sig, token = _case(api, 'r6', nonce='server-nonce')
    assert gate.verify(request, replace(proof, iat=None), sig, token, now=100).reason == 'source_check_3'


def test_nonce_timestamp_can_establish_freshness_without_client_clock_alignment():
    api = _api()
    gate = api.DpopResourceGate('D2')
    gate.issue_nonce('default', 'server-nonce', issued_at=100, expires_at=150)
    request, proof, _, token = _case(api, 'r-old-clock', nonce='server-nonce', now=1)
    signature = api.SignatureEvidence(request.request_id, proof.proof_id, 'key-A', True,
                                      api.claims_fingerprint(proof))
    decision = gate.verify(request, proof, signature, token, now=120)
    assert decision.accepted
    assert gate.verify(*_case(api, 'r-replay', nonce='server-nonce', now=1), now=121).reason == 'jti_reused'
    assert gate.verify(request, proof, signature, token, now=150).reason == 'source_check_10'

    no_nonce_policy = api.DpopResourceGate('D0', freshness_mode='nonce')
    no_nonce_policy.issue_nonce('default', 'server-nonce', issued_at=100, expires_at=150)
    assert no_nonce_policy.verify(request, proof, signature, token, now=120).accepted


def test_d0_d1_d2_d3_and_d4_have_distinct_replay_outcomes():
    api = _api()
    first, replay = _case(api, 'r1', nonce='n'), _case(api, 'r2', nonce='n')
    d0 = api.DpopResourceGate('D0')
    assert d0.verify(*first, now=100).accepted and d0.verify(*replay, now=100).accepted

    d1 = api.DpopResourceGate('D1')
    assert d1.verify(*first, now=100).accepted
    assert d1.verify(*replay, now=100).reason == 'jti_reused'

    d2 = api.DpopResourceGate('D2')
    d2.issue_nonce('default', 'n', issued_at=100, expires_at=150)
    assert d2.verify(*first, now=100).accepted
    assert d2.verify(*_case(api, 'r3', jti='j2', proof_id='p2', nonce='n'), now=100).accepted
    assert d2.verify(*replay, now=100).reason == 'jti_reused'

    d3 = api.DpopResourceGate('D3')
    d3.issue_nonce('default', 'n', issued_at=100, expires_at=150)
    assert d3.verify(*first, now=100).accepted and d3.verify(*replay, now=100).accepted

    node_a, node_b = api.DpopResourceGate('D4'), api.DpopResourceGate('D4')
    assert node_a.verify(*first, now=100).accepted
    assert node_a.verify(*replay, now=100).reason == 'jti_reused'
    assert node_b.verify(*replay, now=100).accepted
