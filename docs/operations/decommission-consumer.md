---
title: Decommission a consumer
description: Retire a consumer that is no longer needed, revoking its API client certificates for good, and decide when to revoke a single certificate instead.
pageType: how-to
---

# Decommission a consumer

Retiring ends a consumer for good: Hemlig revokes all of its API client certificates (its mTLS identities) and refuses every later request from it. Certificates issued to it through PKI are not revoked by default; see [Issued PKI certificates](#issued-pki-certificates). Use it when a workload is gone and its identity must never work again.

**Role:** Hemlig administrator.

## Retire or revoke one certificate

| Situation | Do this |
| --- | --- |
| One certificate leaked or was superseded, the workload continues | [Revoke that certificate](identity-rotation.md#revoke-the-old-certificate) |
| The workload is gone, or its identity is compromised as a whole | Retire the consumer |

Retiring cannot be undone. The consumer ID stays reserved forever. To bring the workload back, enroll a new consumer with a new ID and grant it access again.

## Steps

1. **Confirm nothing live uses it.** Check that no running workload still reads secrets with this consumer's certificate. Retiring stops it at once.
2. **Retire it.** Run the command with a reason, and type the consumer ID when asked:

   ```sh
   hemlig consumer retire --consumer-id payments-prod \
     --reason "Payments service decommissioned"
   ```

   The console has the same action under "Retire consumer". The route is [`POST /v1/admin/consumers/{consumerId}/retire`](../reference/api/admin-consumers.md#post-v1-admin-consumers-consumerid-retire).
3. **Verify.** The receipt shows status `RETIRED`, `activeApiIdentityCount` (always 0) and `revokedApiIdentityCount`, the total revoked across every attempt. Check that no active certificate remains:

   ```sh
   hemlig consumer get --consumer-id payments-prod
   hemlig consumer identities --consumer-id payments-prod
   ```

4. **Check the audit trail.** There is one event per revoked certificate, and one for the retirement with the reason and the cumulative count. See [Audit](../guide/audit-evidence.md).

## Issued PKI certificates

Retiring revokes only the consumer's API client certificates. It does **not** revoke leaf certificates issued to the consumer through PKI issuance grants. They stay valid until they expire or you revoke them, which needs the PKI operator role.

To revoke them in the same step, add `--revoke-issued-certificates`. The CLI retires the consumer, then runs the PKI bulk revoke with reason `cessationOfOperation`:

```sh
hemlig consumer retire --consumer-id payments-prod \
  --reason "Payments service decommissioned" \
  --revoke-issued-certificates
```

If the consumer is compromised, also pass `--compromised`. The reason becomes `keyCompromise`, and the flag needs `--revoke-issued-certificates`. **Always use the option for a compromised consumer.**

The console retire dialog has the same option as a checkbox, off by default. It shows the count of issued, unrevoked certificates. Tick it if the consumer is compromised.

If the PKI step fails, the consumer is still retired. The CLI says how to finish and exits non-zero. To revoke later, or without the option, run the bulk revoke yourself. It is route [`POST /v1/admin/pki/consumers/{consumerId}/certificates/revoke`](../reference/api/admin-pki.md):

```sh
hemlig pki consumer revoke-certificates payments-prod
```

The server's retire route takes only `{reason}`. The PKI routes are a separate Lambda and role.

## What stays behind

Secret grants and an attached AgentGrant are kept for audit. They are inert, because the consumer can no longer authenticate. The console shows them read-only, and they cannot be edited while the consumer is retired.

A retired consumer is hidden from the console list until you choose the Retired tab. The CLI lists it unless you filter with `--status`.

To tidy the ACLs, remove the consumer from each secret in the console or the API. The console marks a retired consumer in an ACL with a RETIRED badge and offers remove only; it cannot be added again. Secret ACL edits that do not touch the retired consumer work as usual.

## A Kubernetes controller's consumer

Retire the consumer after you uninstall the controller. A controller that is still running gets `403 consumer_retired` on its requests. It stops its live-update connection, reports the reason `ConsumerRetired` on the affected resource and does not retry in a tight loop, but it only re-checks on its periodic sweep, so it still adds noise until you remove it.

1. Delete the `HemligConsumer` resources and uninstall the controller.
2. Retire the consumer, as above.

Older released controllers (up to v0.4.0) do not know the `consumer_retired` code. They reconnect their live-update (MQTT) connection every second on the 403. Uninstall the controller first (recommended), or upgrade it to a version with the fix before you retire its consumer. Newer controllers also recognize the `409 consumer_retired` on bootstrap, report the reason `ConsumerRetired` and stop retrying.

## If it fails part way

Retiring revokes certificates one at a time. If the request fails after some of them, the consumer may already show `RETIRED` while a certificate is still active. Run the same retire command again. The CLI mints a new idempotency key each run, and whichever key is used, the rerun finishes the remaining identity revocations, the AWS IoT certificate revocation and the audit records. It also re-applies the IoT revocation for identities that were revoked earlier by other means.

`revokedApiIdentityCount` is cumulative across attempts.

The console shows a "Finish retirement" action on a `RETIRED` consumer that still has active identities. Per-identity Revoke stays available on a retired consumer.

**Known limit.** While a retirement runs, a concurrent rotation can create an identity that the run misses. Run retire again to find and revoke it. The system also refuses to register an IoT certificate for a retired consumer, so such a straggler cannot reach MQTT. Certificate issuance checks at commit that the consumer is not retired, so a request in flight at the status flip cannot add a certificate after the bulk revoke scans.

## What a retired consumer sees

| Caller | Result |
| --- | --- |
| The retired workload on the consumer API | `403 consumer_retired` |
| An administrator changing the consumer, its grants, certificates or source IPs, or enrolling its ID | `409 conflict`, reason `consumer_retired` |
| PKI issuance for the consumer | `409`, reason `consumer_not_active` |

All codes are in [Errors](../reference/api/errors.md).

## Next steps

- [Rotate identities](identity-rotation.md)
- [Revocation and deletion safety](safety.md)
