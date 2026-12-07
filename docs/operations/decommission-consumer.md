---
title: Decommission a consumer
description: Retire a consumer that is no longer needed, revoking all of its certificates for good, and decide when to revoke a single certificate instead.
pageType: how-to
---

# Decommission a consumer

Retiring ends a consumer for good: Hemlig revokes all of its client certificates and refuses every later request from it. Use it when a workload is gone and its identity must never work again.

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
3. **Verify.** The receipt shows status `RETIRED` and `revokedApiIdentityCount`. Check that no active certificate remains:

   ```sh
   hemlig consumer get --consumer-id payments-prod
   hemlig consumer identities --consumer-id payments-prod
   ```

4. **Check the audit trail.** There is one event per revoked certificate, and one for the retirement with the reason and the count. See [Audit](../guide/audit-evidence.md).

## What stays behind

Secret grants and an attached AgentGrant are kept for audit. They are inert, because the consumer can no longer authenticate. The console shows them read-only, and they cannot be edited while the consumer is retired.

A retired consumer is hidden from the console list until you choose the Retired tab. The CLI lists it unless you filter with `--status`.

To tidy the ACLs, remove the consumer from each secret by editing the secret's ACL. Secret ACL edits that do not touch the retired consumer work as usual.

## A Kubernetes controller's consumer

Retire the consumer after you uninstall the controller. A controller that is still running gets `403 consumer_retired` on its requests. It stops its live-update connection, reports the reason `ConsumerRetired` on the affected resource and does not retry in a tight loop, but it only re-checks on its periodic sweep, so it still adds noise until you remove it.

1. Delete the `HemligConsumer` resources and uninstall the controller.
2. Retire the consumer, as above.

## If it fails part way

Retiring revokes certificates one at a time. If the request fails after some of them, the consumer may already show `RETIRED` while a certificate is still active. Run the same retire command again. It is idempotent and finishes the remaining revocations.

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
