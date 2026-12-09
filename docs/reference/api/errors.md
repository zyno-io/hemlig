---
title: Errors
description: Every Hemlig API error code with its HTTP status, meaning and what to do about it.
pageType: reference
---

# Errors

Every failure from a Hemlig handler uses one envelope with a stable `code`. Match on `code`, not on `message`.

```json
{
  "error": {
    "code": "precondition_failed",
    "message": "If-Match does not name the current control revision.",
    "correlationId": "01J..."
  }
}
```

An error may also carry an optional `error.details` object of safe, non-secret string, number or boolean fields (for example a stable `reason`). Treat unknown fields as additive; match on `code` first.

Quote the `correlationId` when you report a problem. It finds the request's [audit events](audit.md) and Lambda logs. For `500` responses the message is deliberately generic.

## Error codes

| Code | Status | Meaning | Action |
| --- | --- | --- | --- |
| `bad_request` | 400 | Invalid JSON, path, query, header, ID, ACL, payload, or a missing required header. On a CA create, `details.reason` is `invalid_path_len` (outside the kind's range) or `path_len_exceeds_parent` (the parent's path length leaves no room, with `details.parentPathLen`) | Fix the request. Do not retry unchanged. For `path_len_exceeds_parent`, create a parent with a longer path length. |
| `invalid_csr` | 400 | A self-rotation or PKI issuance CSR is malformed, too weak, too large or reuses the caller's key | Generate a new key (RSA of at least 2048 bits for rotation) and a new CSR |
| `forbidden` | 403 | The token or certificate is accepted but not permitted: no grant or ACL, wrong environment, or an invalid bootstrap token | Check the grant or ACL, or request a new bootstrap token |
| `identity_not_active` | 403 | The client certificate is unknown, revoked or outside its validity. On PKI issuance, `details.reason: agent_grant_inactive` means the agent's AgentGrant is not active | Re-enroll, or use a certificate that is `ACTIVE` |
| `consumer_retired` | 403 | The consumer was retired, so its certificate no longer authenticates, even if not yet revoked | Retiring is permanent. Enroll a new consumer with a new ID |
| `source_ip_not_allowed` | 403 | The request's source IP is outside the consumer's configured allowlist | Use an allowed egress address or update the consumer's allowlist |
| `not_found` | 404 | The secret, consumer, grant, issuing root or active payload does not exist | Check the ID and `environment`. A secret with no payload also returns this on payload reads. |
| `conflict` | 409 | A used idempotency key, an unavailable revision lease, a duplicate or full registry, an agent ACL change, or a retired consumer (`details.reason: consumer_retired`) | Read the current state before acting. Do not mint a new key just to bypass it. A retired consumer cannot be changed or re-enrolled. |
| `enrollment_failed` | 409 | Terminal truststore publication failure for this enrollment | Do not retry. Repair the issuer or truststore, then enroll with a new key. |
| `identity_limit_reached` | 409 | Self-rotation would exceed 3 active certificates | Revoke an unused certificate, then rotate |
| `identity_already_rotated` | 409 | The calling certificate already has an active successor | Use the successor |
| `identity_rotation_conflict` | 409 | A concurrent rotation for the consumer committed first | Retry with the same CSR and `Idempotency-Key` |
| `rotation_replay_inactive` | 409 | A replay names a certificate that is no longer active | Submit a new rotation request |
| `chain_invalid` | 400 | A CA activation chain failed verification. `error.details.reason` names the check | Read the reason in [Admin: PKI](admin-pki.md#errors) and fix the certificate or chain |
| `crl_invalid` | 400 | An uploaded or supplied root CRL failed verification. `error.details.reason` names the check | Read the reason in [Admin: PKI](admin-pki.md#errors) |
| `crl_not_newer` | 409 | The uploaded root CRL is not newer than the stored one | Issue a newer CRL from the root |
| `ca_not_active` | 409 | The CA is not in a state the operation needs, or its parent or an ancestor revoked it (`revoked_by_parent`, `ancestor_revoked`). On an intermediate create it describes the parent root (`subordinates_not_permitted`, `retired`, `revoked`, `expired`, `not_yet_valid`). `details.reason` says which | Read the CA's `status` first |
| `ca_subject_in_use` | 409 | The CA subject DN is already claimed | Choose a new DN |
| `ca_key_unavailable` | 409 | The CA key cannot be used to sign. For a KMS CA, `details.reason` says why: `kms_key_not_configured` (the key left `pkiKmsCaKeys`), `kms_key_disabled`, `kms_key_invalid_state`, `kms_key_not_found`, `kms_key_usage` or `kms_public_key_mismatch` | Check the CA's `key.state` and KMS access. For a KMS CA, check the key in AWS KMS and in `pkiKmsCaKeys` |
| `ca_issuance_budget_exceeded` | 409 | `capacity + 2 x issuancePerHour` is over 12,000 | Lower the capacity or the rate |
| `issuance_denied` | 403 | The grant or the CA refuses the request. `details.reason` names the rule, with `deniedNameType` and `deniedName` when a name caused it | Fix the CSR or the grant. Retrying the same request fails the same way |
| `issuance_grant_not_found` | 404 | The grant does not exist, is deleted or is in another environment | Check the name with `GET /v1/pki/issuance-grants` |
| `issuance_grant_inactive` | 403 | The grant is disabled or expired (`grant_disabled`, `grant_expired`) | Ask an administrator to enable or renew it |
| `ca_capacity_exceeded` | 409 | The CA already holds its configured number of certificates | Wait for expiry, or ask an administrator to raise `capacity` or use another CA |
| `issuance_revoked` | 409 | A replayed issuance was revoked, or its CA or its root was (`certificate_revoked`, `ca_revoked`, `ancestor_revoked`). Terminal | Issue a new certificate with a new key |
| `issuance_expired` | 409 | A replayed result expires within 60 seconds, or its record is over 90 days past expiry. Terminal | Issue a new certificate with a new key |
| `issuance_rate_limited` | 429 | A grant, administrator or CA quota is used up (`grant_hour`, `grant_day`, `admin_hour`, `ca_hour`). Has `Retry-After` | Wait `Retry-After` seconds, then retry with the same key |
| `precondition_failed` | 412 | `If-Match` is not the current control revision | Read the current revision, reconcile, then retry with its ETag. Never retry blindly. |
| `sync_reset_required` | 410 | The sync token is no longer valid | Discard it and start a new snapshot |
| `internal_error` | 500 | Unexpected failure; details withheld | Retry later; report the `correlationId` if it persists |
| `service_unavailable` | 503 | Storage or KMS availability or consistency failure | Retry with backoff |
| `sync_index_not_ready` | 503 | The agent sync index has not finished its backfill | Wait for the operator backfill; see [Upgrades](../../operations/upgrades.md) |
| `sync_backfill_incomplete` | 503 | A secret's current control revision was unavailable while the sync index was being backfilled | Re-run the backfill; see [Upgrades](../../operations/upgrades.md) |

`internal_error` is the fallback for any error that is not one of the typed codes. The sync codes are raised by the sync service and backfill rather than the shared error helpers.

On PKI issuance, a retired consumer is denied with `409 conflict` and reason `consumer_not_active`, the same reason as for a consumer that is not yet active. See [PKI consumer routes](pki.md#errors).

PKI administration also uses `bad_request`, `forbidden` (reason `pki_role_required`, with `details.role` `ca-admin`, `operator` or `root-admin`), `not_found`, `conflict` and `service_unavailable` with a `details.reason`.

Creating a CA with KMS custody adds the `bad_request` reasons `invalid_custody`, `kms_key_name_required`, `kms_key_name_not_allowed`, `kms_key_algorithm_unsupported`, `kms_key_not_configured`, `kms_key_algorithm_mismatch`, `kms_key_use_mismatch` and `kms_key_unsuitable`, and the `conflict` reasons `kms_key_in_use` and `kms_key_not_enabled`. A KMS that cannot sign answers `service_unavailable` with reason `kms_throttled`, `kms_unavailable`, `kms_access_denied` or `kms_signature_invalid`.

Creating a Hemlig root or intermediate adds the reasons `parent_required`, `parent_not_allowed`, `validity_not_allowed`, `invalid_validity`, `parent_not_found`, `parent_environment_mismatch` and `parent_validity_insufficient`, and the CA revoke route adds `revoke_at_root`. The full list of reasons is in [Admin: PKI](admin-pki.md#errors), and the consumer issuance errors are in [PKI consumer routes](pki.md#errors).

A `429` from Hemlig always has this envelope, a `Retry-After` header and `error.details.retryAfterSeconds`. A throttled request from API Gateway has no envelope.

## Errors outside the envelope

API Gateway can reject a request before Hemlig runs, so the body is not this envelope.

| Status | Cause |
| --- | --- |
| 401 | Administrator API: the JWT is missing, invalid, expired, or has the wrong issuer or audience. Get a fresh token. |
| 403 | Administrator API: the token is valid but lacks a required scope (API Gateway). The Lambda also returns `403` for a failed role or configuration check |

An untrusted or expired client certificate fails the TLS handshake at API Gateway, so no HTTP response arrives. A revoked or unknown fingerprint gets `403 identity_not_active` with a Hemlig error body from the Lambda.

A `403` that uses the envelope means Hemlig itself rejected an already-accepted request. See [Identity provider](../../guide/identity-provider.md) for token requirements.

Behind the consumer edge there is no handshake failure and, except during an edge certificate rotation, no bare API Gateway `403`: a missing certificate, one that does not chain to the identity root and one outside its validity all get `403 identity_not_active` with a Hemlig body, and a malformed or unexpected edge request gets `403 forbidden`.

During a rotation, API Gateway refuses every certificate at the origin domain for 60 to 90 seconds and CloudFront relays its bare `{"message":"Forbidden"}` `403`. The Lambda log has the fixed reason, see [Troubleshooting](../../operations/troubleshooting.md#consumer-edge).

For CLI exit codes see [CLI](../../guide/cli.md#exit-codes).
