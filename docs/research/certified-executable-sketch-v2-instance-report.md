# Certified executable sketch v2 instance report

This report records fresh instance-level Tamarin evidence. Signed template certificates are not counted as instance proofs.

| Instance | Families | Accepted | Rule Seal | Wellformed | Executability | Security goals | Sealed rules |
|---|---:|---:|---:|---:|---:|---:|---:|
| A | 15 | 15 | 15 | 15 | 15 | 15 | 121 |
| B | 15 | 15 | 15 | 15 | 15 | 15 | 121 |

## Per-family endpoint

| Instance | Sketch | Seal | Wellformed | Exec | Security | Accepted |
|---|---|---:|---:|---:|---:|---:|
| A | `5g_aka/v2` | yes | yes | yes | yes | yes |
| A | `bluetooth_secure_connections_passkey/v2` | yes | yes | yes | yes | yes |
| A | `ikev2/v2` | yes | yes | yes | yes | yes |
| A | `iso9798_2_4_aead_challenge/v2` | yes | yes | yes | yes | yes |
| A | `iso9798_3_4_signature_challenge/v2` | yes | yes | yes | yes | yes |
| A | `iso9798_4_4_mac_challenge/v2` | yes | yes | yes | yes | yes |
| A | `mls_group_rekey/v2` | yes | yes | yes | yes | yes |
| A | `needham_schroeder_lowe/v2` | yes | yes | yes | yes | yes |
| A | `oauth_dpop_resource_access/v2` | yes | yes | yes | yes | yes |
| A | `openid4vci_holder_binding/v2` | yes | yes | yes | yes | yes |
| A | `signed_one_pass_authentication/v2` | yes | yes | yes | yes | yes |
| A | `tls13_certificate_handshake/v2` | yes | yes | yes | yes | yes |
| A | `wireguard_noise_ik/v2` | yes | yes | yes | yes | yes |
| A | `wpa2_four_way_handshake/v2` | yes | yes | yes | yes | yes |
| A | `wpa3_sae/v2` | yes | yes | yes | yes | yes |
| B | `5g_aka/v2` | yes | yes | yes | yes | yes |
| B | `bluetooth_secure_connections_passkey/v2` | yes | yes | yes | yes | yes |
| B | `ikev2/v2` | yes | yes | yes | yes | yes |
| B | `iso9798_2_4_aead_challenge/v2` | yes | yes | yes | yes | yes |
| B | `iso9798_3_4_signature_challenge/v2` | yes | yes | yes | yes | yes |
| B | `iso9798_4_4_mac_challenge/v2` | yes | yes | yes | yes | yes |
| B | `mls_group_rekey/v2` | yes | yes | yes | yes | yes |
| B | `needham_schroeder_lowe/v2` | yes | yes | yes | yes | yes |
| B | `oauth_dpop_resource_access/v2` | yes | yes | yes | yes | yes |
| B | `openid4vci_holder_binding/v2` | yes | yes | yes | yes | yes |
| B | `signed_one_pass_authentication/v2` | yes | yes | yes | yes | yes |
| B | `tls13_certificate_handshake/v2` | yes | yes | yes | yes | yes |
| B | `wireguard_noise_ik/v2` | yes | yes | yes | yes | yes |
| B | `wpa2_four_way_handshake/v2` | yes | yes | yes | yes | yes |
| B | `wpa3_sae/v2` | yes | yes | yes | yes | yes |

## Claim boundary

These results establish syntax/wellformedness and the declared symbolic trace properties for the exact generated models under their fixed Dolev-Yao threat models. They do not establish full-standard conformance, computational security, implementation security, or natural-language semantic fidelity.
