---
title: "Troubleshooting"
description: "Symptom, cause and fix tables for the administrator API, enrollment, the controller and sync."
pageType: reference
---

# Troubleshooting

Find your symptom in the table for the part of Hemlig that is failing, then follow the fix.

For a Kubernetes status `reason`, go straight to [Status reasons](../reference/crds.md#status-reasons). For error codes see the [API reference](../reference/api/errors.md).

## Administrator API

| Symptom | Cause | Fix |
| --- | --- | --- |
| `401` before any Hemlig error body | API Gateway rejected the token: missing, wrong audience, bad signature or expired | Get a fresh token and check it with [Verify your token](../guide/identity-provider.md#verify-your-token). Causes in [401 from the gateway](../guide/identity-provider.md#_401-from-the-gateway) |
| `403` | Insufficient scope (API Gateway, no Hemlig body), or the handler refused an accepted token (Hemlig error body: the gateway and the Lambda disagree about issuer, audience, scope or role) | Request the required scope, or fix the deployment configuration. A new token without the scope will not help. The log `reason` decides: see [403 from the Lambda](../guide/identity-provider.md#_403-from-the-lambda) |
| `404` listing or writing in an environment | The environment does not exist. A new deployment has none | Create it with `POST /v1/admin/environments` |
| `409` creating an AgentGrant | The consumer ID is already enrolled | Use a new consumer ID |
| Creating an AgentGrant fails for a secret ID | Each secret in the grant must already exist | Create the secrets first, or add `dependsOn` in Pulumi |
| `409` issuing a bootstrap token | The grant is no longer `PENDING`. An `ACTIVE` grant cannot be re-bootstrapped | See [Give a cluster access](../guide/agent-grants.md#re-bootstrap-an-active-grant) |
| `409 conflict` on a secret write with a repeated `Idempotency-Key` | A key was reused with a different request | Use a fresh key. The rules per route are in [Idempotency](../reference/api/index.md#idempotency) |

## Admin edge

Applies only with [`adminEdge`](../guide/deploying.md#optional-put-the-admin-api-behind-cloudfront).

| Symptom | Cause | Fix |
| --- | --- | --- |
| `403` with `{"message":"Forbidden"}` from the origin name | The caller presented a certificate API Gateway does not trust: the origin domain trusts only the edge CA | Expected. Use the canary or `adminFqdn`; never the origin name |
| Handshake failure on the origin name | No client certificate | Expected, for the same reason |
| `403 forbidden` with a Hemlig error body through the edge | The front door refused the request: the edge certificate fingerprint is not in `EDGE_CLIENT_CERT_SHA256`, the viewer address was missing or malformed, or the domain was unknown. The Lambda log has the reason code (`edge_certificate_mismatch`, `viewer_address_invalid`, `unknown_domain`) | After a rotation, check the Lambda environment lists the new fingerprint and redeploy. Otherwise compare `adminOriginFqdn` with the Lambda's `ADMIN_ORIGIN_FQDN` |
| An unused edge certificate is left in ACM after a rotation, rollback or stack deletion | ACM kept refusing to delete it (still attached to the distribution) for the whole retry window of about 90 seconds. The Lambda log says `could not delete an edge certificate` with its ARN. The deploy still succeeded | Delete it by hand with the commands below |
| Deployment or rollback fails in the edge certificate resource with "truststore object ... is missing or could not be read" | The bundle object `edge/<certificate id>.pem` was deleted or cannot be read. Without `s3:ListBucket` a missing object answers `403`, so the two look alike, and the resource refuses to guess a rotation | Restore the object: the bucket is versioned, so remove the delete marker or restore the previous version. If the stack is in `UPDATE_ROLLBACK_FAILED`, run `aws cloudformation continue-update-rollback --stack-name STACK`. Last resort: set `adminEdge` to `off`, deploy, then turn it back on. Never delete `edge/` objects by hand |
| Stack is `UPDATE_ROLLBACK_FAILED`, failed on `OriginIdle` or `OriginReady` with "was not AVAILABLE within 480 seconds" or "could not be read within 480 seconds" | A truststore change leaves the origin domain `UPDATING` for about a minute while CloudFormation already reports it done. The waiters hold the revert until it ends; this one gave up after 8 minutes, or the Lambda failed | Wait until `aws apigatewayv2 get-domain-name --domain-name <originFqdn>` shows `AVAILABLE`, then `aws cloudformation continue-update-rollback --stack-name STACK` with no resources skipped |
| Stack is `UPDATE_ROLLBACK_FAILED` with "There is already an update in progress for the domain" on the origin domain | The domain was still `UPDATING` from a truststore change when the rollback reverted it. With the waiters in place this happens only in the deploy that first creates them while also rotating | Wait until `aws apigatewayv2 get-domain-name --domain-name <originFqdn>` shows `AVAILABLE`, then `aws cloudformation continue-update-rollback --stack-name STACK` with no resources skipped |
| Deployment fails in the edge certificate resource with "no longer exists" or "not this environment's" | The rotation needs the current certificate's CA in ACM to keep it trusted, and that certificate was deleted or retagged outside the stack | Restore or re-tag the certificate (`hemlig:purpose=edge-client`, `hemlig:environment`). If it is gone for good, remove `adminEdge` (or set `off`), deploy, then enable it again |
| `502` or `504` from CloudFront | CloudFront could not complete the origin handshake. Check in order: `adminOriginFqdn` resolves (`dig adminOriginFqdn`; the stack owns an alias record for it); the truststore holds the CA that signed the certificate CloudFront presents (compare the origin domain's truststore version with the custom resource's `TruststoreVersion`); the origin domain exists and is mapped. A rotation deploys in an order that avoids this, so a `502` right after one means the deployment failed part way | Fix the first failing check. A failed rotation rolls back to the previous certificate by itself. The legacy name still works until `primary`, and rolling back to `parallel` restores it |
| `x-cache: Error from cloudfront` and `403` before any Hemlig response | The distribution has no alias for the name you used, or the viewer certificate does not cover it | Check `adminCanaryFqdn`, `adminFqdn` and the SANs of `edgeCertificateArn` |
| Audit events show an address that is not the caller's | The request reached the legacy domain, so `sourceIp` is API Gateway's own view | Use the edge name. See [the admin edge](../guide/deploying.md#optional-put-the-admin-api-behind-cloudfront) |
| CORS preflight fails through the edge | The `Origin` or `Access-Control-Request-*` header was not forwarded, or the console origin is not allowed | The origin request policy forwards both. Compare the preflight against [Gate 1](acceptance.md#gate-1-cors-preflight) |

To clean up leaked edge certificates, first list the candidates. `STACK` is the stack name and `ENV` the environment name. The commands stop if the stack's current certificate cannot be read, so they never list or delete the live one:

```sh
CURRENT=$(aws cloudformation describe-stacks --stack-name STACK \
  --query "Stacks[0].Outputs[?OutputKey=='EdgeClientCertificateArn'].OutputValue" --output text)
case "$CURRENT" in arn:aws*:acm:us-east-1:*:certificate/*) ;; *) echo "no current ARN: stop"; false ;; esac &&
aws resourcegroupstaggingapi get-resources --region us-east-1 \
  --resource-type-filters acm:certificate \
  --tag-filters Key=hemlig:purpose,Values=edge-client Key=hemlig:environment,Values=ENV \
  --query 'ResourceTagMappingList[].ResourceARN' --output text | tr '\t' '\n' \
  | grep -vxF "$CURRENT" | tee leaked.txt
```

Review `leaked.txt`. Then delete in a separate step, one ARN at a time:

```sh
xargs -r -n1 aws acm delete-certificate --region us-east-1 --certificate-arn < leaked.txt
```

## Enrollment

Enrollment is how a client gets its first [client certificate](../reference/glossary.md#client-certificate). Concepts are in [Identity and trust](../guide/identity-and-trust.md).

| Symptom | Cause | Fix |
| --- | --- | --- |
| `403` "bootstrap capability is invalid, expired, or already consumed" | The token is older than 30 minutes, was already used, or was mistyped | While the grant is `PENDING`, [issue a new token](../guide/agent-grants.md#replace-an-expired-token) |
| `400` on the CSR | The CSR is not a valid signed RSA request with a key of 2048 bits or more | Generate a new key and CSR. Limits are in [Limits and timings](../reference/limits.md#identity) |
| `409` "pending consumer enrollment does not match this certificate request" | A retry used a different CSR than the first attempt | Retry with the original CSR, or wait for the operation lease to end ([Limits and timings](../reference/limits.md#identity)) |
| `409` "issuing root is not available in the truststore" | An enrollment operation is stuck before the truststore update | Retry. The recovery worker may resume it after the operation lease ends ([Limits and timings](../reference/limits.md#identity)) |
| First enrollment takes longer than later ones | The issuing root is created on first use | Create it ahead of time with `POST /v1/admin/issuer` |
| `409 identity_limit_reached` | Self-rotation refused: 3 or more certificates are active | [Revoke old certificates](identity-rotation.md#revoke-the-old-certificate) |
| TLS handshake failure, no HTTP response | The client certificate is expired or not trusted by the gateway | [Identity rotation](identity-rotation.md#if-the-certificate-already-expired) |

## Controller

Start with the logs and the resource status:

```sh
kubectl -n hemlig-system logs -l app.kubernetes.io/name=hemlig-controller --tail=100
kubectl -n payments describe hmlconsumer payments
```

| Symptom | Cause | Fix |
| --- | --- | --- |
| Consumer stuck on `BootstrapTokenUnavailable` | The token Secret is missing, or the token expired | Create the Secret, or [issue a new token](../guide/agent-grants.md#replace-an-expired-token) while the grant is `PENDING` |
| Consumer `ProviderNotPermitted` | The namespace lacks the provider's labels | Label the namespace as in [Bootstrap a namespace](../guide/kubernetes.md#bootstrap-a-namespace) |
| Consumer `AuthenticationFailed` | The client certificate expired or was revoked | [Recover the identity](identity-rotation.md#if-the-certificate-already-expired) |
| `ReconcileFailed` with HTTP `503` | The server's sync index is not ready | See [Sync](#sync) |
| Imported Secrets disappear | The grant no longer includes the secret | Confirm with an administrator. See [Safety](safety.md) |
| Imported Secrets stay but are stale, with `AuthenticationFailed` or `RevocationUnconfirmed` | The controller cannot confirm access, so it keeps the data | Fix the identity or the network. See [Safety](safety.md#when-it-never-deletes) |
| Nothing happens after changing a Secret | The namespace no longer matches the provider selector, or the consumer is not ready | Check the consumer reason first |
| `IdentityRotation` is `False` | A rotation attempt failed | See [Failure modes](identity-rotation.md#failure-modes). The old certificate keeps working |
| Pod restarts cause a gap in syncing | One replica with a zero-surge rollout | Expected. Imported Secrets stay in place |

## Sync

The controller keeps up with changes through a sync index. It is described in [Sync and notifications](../guide/sync-and-notifications.md).

| Symptom | Cause | Fix |
| --- | --- | --- |
| `503 sync_index_not_ready` | The environment's sync index was never backfilled | Run the [`backfill:agent-sync`](upgrades.md#backfill-agent-sync) script, dry run first |
| `503 sync_backfill_incomplete` | The backfill could not read a secret's current control revision | Re-run the backfill. If it keeps failing, report it |
| `410 sync_reset_required` | The sync checkpoint expired, or the grant's scope changed | The controller starts a fresh snapshot by itself. Other clients must drop the cursor and start over |
| Changes arrive only every ten minutes | MQTT hints are not reaching the controller, so only the periodic resync runs | Check that the client certificate is registered and not revoked in AWS IoT. See [Identity rotation](identity-rotation.md#certificates-revoked-before-the-upgrade) |

## Next steps

- [Status reasons](../reference/crds.md#status-reasons)
- [Upgrades](upgrades.md)
- [Reporting a problem](../security/reporting.md)
