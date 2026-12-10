---
title: "Troubleshooting"
description: "Symptom, cause and fix tables for the administrator API, enrollment, the controller, sync and PKI KMS custody."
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

Applies to the admin edge. Setup is in [the CloudFront edges](../guide/deploying.md#the-cloudfront-edges).

| Symptom | Cause | Fix |
| --- | --- | --- |
| `403` with `{"message":"Forbidden"}` from the origin name | The caller presented a certificate API Gateway does not trust: the origin domain trusts only the edge CA | Expected. Use `adminFqdn`; never the origin name |
| Handshake failure on the origin name | No client certificate | Expected, for the same reason |
| `403 forbidden` with a Hemlig error body through the edge | The front door refused the request: the edge certificate fingerprint is not in `EDGE_CLIENT_CERT_SHA256`, the viewer address was missing or malformed, or the domain was unknown. The Lambda log has the reason code (`edge_certificate_mismatch`, `viewer_address_invalid`, `unknown_domain`) | After a rotation, check the Lambda environment lists the new fingerprint and redeploy. Otherwise compare `adminOriginFqdn` with the Lambda's `ADMIN_ORIGIN_FQDN` |
| An unused edge certificate is left in ACM after a rotation, rollback or stack deletion | ACM kept refusing to delete it (still attached to the distribution) for the whole retry window of about 90 seconds. The Lambda log says `could not delete an edge certificate` with its ARN. The deploy still succeeded | Delete it by hand with the commands below |
| Deployment or rollback fails in the edge certificate resource with "truststore object ... is missing or could not be read" | The bundle object `edge/<certificate id>.pem` was deleted or cannot be read. Without `s3:ListBucket` a missing object answers `403`, so the two look alike, and the resource refuses to guess a rotation | Restore the object: the bucket is versioned, so remove the delete marker or restore the previous version. If the stack is in `UPDATE_ROLLBACK_FAILED`, run `aws cloudformation continue-update-rollback --stack-name STACK`. Never delete `edge/` objects by hand |
| Stack is `UPDATE_ROLLBACK_FAILED`, failed on `OriginIdle` or `OriginReady` with "was not AVAILABLE within 480 seconds" or "could not be read within 480 seconds" | A truststore change leaves the origin domain `UPDATING` for about a minute while CloudFormation already reports it done. The waiters hold the revert until it ends; this one gave up after 8 minutes, or the Lambda failed | Wait until `aws apigatewayv2 get-domain-name --domain-name <originFqdn>` shows `AVAILABLE`, then `aws cloudformation continue-update-rollback --stack-name STACK` with no resources skipped |
| Stack is `UPDATE_ROLLBACK_FAILED` with "There is already an update in progress for the domain" on the origin domain | The domain was still `UPDATING` from a truststore change when the rollback reverted it. With the waiters in place this happens only in the deploy that first creates them while also rotating | Wait until `aws apigatewayv2 get-domain-name --domain-name <originFqdn>` shows `AVAILABLE`, then `aws cloudformation continue-update-rollback --stack-name STACK` with no resources skipped |
| Deployment fails in the edge certificate resource with "no longer exists" or "not this environment's" | The rotation needs the current certificate's CA in ACM to keep it trusted, and that certificate was deleted or retagged outside the stack | Restore or re-tag the certificate (`hemlig:purpose=edge-client`, `hemlig:environment`). If it is gone for good, [report a problem](../security/reporting.md): there is no in-stack way to switch the edge off |
| `502` or `504` from CloudFront | CloudFront could not complete the origin handshake. Check in order: `adminOriginFqdn` resolves (`dig adminOriginFqdn`; the stack owns an alias record for it); the truststore holds the CA that signed the certificate CloudFront presents (compare the origin domain's truststore version with the custom resource's `TruststoreVersion`); the origin domain exists and is mapped. A rotation deploys in an order that avoids this, so a `502` right after one means the deployment failed part way | Fix the first failing check. A failed rotation rolls back to the previous certificate by itself. If CloudFront itself is unusable, see [CloudFront is unusable](#cloudfront-is-unusable) |
| `x-cache: Error from cloudfront` and `403` before any Hemlig response | The distribution has no alias for the name you used, or the viewer certificate does not cover it | Check `adminFqdn` and the SANs of `edgeCertificateArn` |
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

## Consumer edge

Applies to the consumer edge, set up in [the CloudFront edges](../guide/deploying.md#the-cloudfront-edges). The front door logs one warning for each refusal, with a fixed `reason` and the request's correlation ID (printed as text, so the query parses `reason` out of the message), and never a header, certificate or address value. Find them in `/aws/lambda/hml-NAME-consumer`, `hml-NAME-identity-rotation` and `hml-NAME-pki-issuer`:

```text
fields @timestamp, @message
| filter @message like /Hemlig front door refused/
| parse @message /reason: '(?<reason>[a-z_]+)'/
| stats count() by reason
```

An edge-trust refusal answers `403 forbidden` ("The request is not permitted."). A viewer-certificate refusal answers `403 identity_not_active` ("The client certificate is not accepted."). Neither writes an audit event.

| Reason (log) | Response | Meaning | Fix |
| --- | --- | --- | --- |
| `unknown_domain` | `403 forbidden` | A request arrived on a name that is not `apiOriginFqdn` | Use `apiFqdn`. After changing `apiOriginFqdn`, compare it with the Lambda's `API_ORIGIN_FQDN` |
| `edge_certificate_missing` | `403 forbidden` | A request on the origin domain carried no verified client certificate, so it did not come through the edge | Expected for a direct caller. Otherwise the origin domain has no mutual TLS truststore |
| `edge_certificate_mismatch` | `403 forbidden` | API Gateway accepted the certificate, but its SHA-256 is not in `EDGE_CLIENT_CERT_SHA256` | After a rotation, check the Lambda environment lists the new fingerprint. Another distribution presenting its own certificate to the origin is not expected: investigate |
| `viewer_address_invalid` | `403 forbidden` | `CloudFront-Viewer-Address` was missing, duplicated, comma-joined or not one `ip:port` | CloudFront sets it. Check the origin request policy forwards it, and that nothing between CloudFront and API Gateway rewrote headers |
| `viewer_certificate_header_invalid` | `403 forbidden` | `Client-Cert` was present but not exactly one canonical base64 DER certificate of at most 8,192 bytes | A forged or mangled header, or an oversized certificate. A legitimate leaf never does this |
| `viewer_certificate_malformed` | `403 identity_not_active` | The certificate is not strict DER (trailing bytes, an unsupported version) | The client is not using a Hemlig-issued certificate |
| `viewer_certificate_untrusted` | `403 identity_not_active` | The certificate does not chain to the identity root: another CA, a self-signed certificate, a PKI-issued certificate or a forged issuer name. Also when no issuer root exists yet | Use the consumer's Hemlig identity certificate. If the identity is correct, compare the root in `SYSTEM#ISSUER` with the one that issued it |
| `viewer_certificate_not_valid` | `403 identity_not_active` | The leaf or the root is outside its validity period | Rotate the identity: leaves last 365 days and the root 3,650. Both are checked with no clock skew allowance |
| `viewer_certificate_unsupported` | `403 identity_not_active` | An unsupported key or signature algorithm, a missing client-authentication usage, or an unrecognized critical extension | Re-enroll with an RSA key of 2048 to 8192 bits |

A missing certificate answers `403 identity_not_active` ("A client certificate is required.") without a front-door reason, because it passes the front door and the identity lookup refuses it.

| Symptom | Cause | Fix |
| --- | --- | --- |
| `503 service_unavailable`, "The identity root is temporarily unavailable." | The first load of `SYSTEM#ISSUER` in a cold container failed. A failure is not cached, and a later refresh serves the cached root | Retry. If it persists, check the DynamoDB table and that the `pki-issuer` role has the `SYSTEM#ISSUER` read |
| `403` with `{"message":"Forbidden"}` for 60 to 90 seconds | A truststore change at the origin domain: an edge certificate rotation | Expected during `apiEdgeCertificateGeneration` changes. Rotate in a maintenance window |
| The controller reports `AuthenticationFailed` after a rotation, then recovers | CloudFront relayed API Gateway's code-less `403`, which the controller does not retry. It also drops the MQTT client | Wait one resync interval (10 minutes by default). It heals by itself |
| `429` or `Too Many Requests` from API Gateway | The stage throttle (`apiRateLimit` and `apiBurstLimit`) is exhausted, possibly by anonymous traffic | Raise the limits if the traffic is legitimate. |

## Enrollment

Enrollment is how a client gets its first [client certificate](../reference/glossary.md#client-certificate). Concepts are in [Identity and trust](../guide/identity-and-trust.md).

| Symptom | Cause | Fix |
| --- | --- | --- |
| `403` "bootstrap capability is invalid, expired, or already consumed" | The token is older than 30 minutes, was already used, or was mistyped | While the grant is `PENDING`, [issue a new token](../guide/agent-grants.md#replace-an-expired-token) |
| `400` on the CSR | The CSR is not a valid signed RSA request with a key of 2048 bits or more | Generate a new key and CSR. Limits are in [Limits and timings](../reference/limits.md#identity) |
| `409` "pending consumer enrollment does not match this certificate request" | A retry used a different CSR than the first attempt | Retry with the original CSR, or wait for the operation lease to end ([Limits and timings](../reference/limits.md#identity)) |
| First enrollment takes longer than later ones | The issuing root is created on first use | Create it ahead of time with `POST /v1/admin/issuer` |
| `409 identity_limit_reached` | Self-rotation refused: 3 or more certificates are active | [Revoke old certificates](identity-rotation.md#revoke-the-old-certificate) |
| `403 identity_not_active` on every request | The client certificate is expired, revoked or not issued by this deployment's root | [Identity rotation](identity-rotation.md#if-the-certificate-already-expired) |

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

## PKI KMS custody

Applies only to CAs whose key is held in AWS KMS. See [Key custody](../guide/pki.md#key-custody). `details.reason` carries the reason on the response, and the Lambda log has it as the failure reason.

| Symptom | Cause | Fix |
| --- | --- | --- |
| `409 ca_key_unavailable`, reason `kms_key_not_configured` | The key is no longer in `pkiKmsCaKeys`: its entry was removed or renamed (a renamed entry is a different key, and the old one is retained). The old key still exists | Re-declare the old key with `keyArn` under any name and deploy. Binding is by ARN, so the name doesn't matter. It works only while the same PKI roles exist, because the key policy's deny pins their ARNs. The `pki-ca-key-unavailable` alarm clears after the next successful signature |
| `409 ca_key_unavailable`, reason `kms_key_disabled` or `kms_key_invalid_state` | The key was disabled, or is pending deletion or import, outside Hemlig | Enable it, or cancel the deletion, in AWS KMS. If it must stay off, revoke the CA and roll over: see [Roll over a KMS CA](pki-ca-rollover.md#roll-over-a-kms-ca) |
| `409 ca_key_unavailable`, reason `kms_key_not_found` | The key was deleted, or the ARN is wrong | A deleted key is gone. Revoke the CA and roll over with a new key entry |
| `409 ca_key_unavailable`, reason `kms_key_usage` or `kms_public_key_mismatch` | The key is not a `SIGN_VERIFY` key of the declared spec, or its public key no longer matches the one recorded at bind time | Never point an entry at a different key. Re-declare the original key by `keyArn`, or revoke the CA and roll over |
| `503 service_unavailable`, reason `kms_throttled` (with `Retry-After: 1`) | The KMS signing quota for the key family is exhausted. It is shared by the account and Region | Retry. Keep `pkiIssuanceRateLimit` below the quota, or raise the Service Quota and set `pkiKmsSignRateQuota` |
| `503 service_unavailable`, reason `kms_unavailable` (with `Retry-After: 1`) | KMS returned a 5xx or timed out. Nothing was committed | Retry |
| `503 service_unavailable`, reason `kms_access_denied` | A PKI role lost `kms:Sign` on the key, or the key policy no longer allows it. The `pki-kms-access-denied` alarm fires | Restore the key policy and the role's grant by redeploying. A key adopted with `keyArn` carries your own policy |
| `503 service_unavailable`, reason `kms_signature_invalid` | KMS returned a signature that fails the local check. Nothing was committed. The `pki-ca-key-unavailable` alarm fires | Treat it as an incident: check the key, its recent policy changes and CloudTrail `Sign` events before retrying |
| `409 conflict`, reason `kms_key_in_use`, creating a CA | The key already has a CA. A key binds to one CA forever, per deployment, even after an abandon | Declare a new key and bind to it |
| `409 conflict`, reason `kms_key_not_enabled`, creating a CA | The key is not Enabled in AWS KMS | Enable it and retry |
| `400 bad_request`, reason `kms_key_unsuitable`, creating a CA | The key is multi-Region, has imported key material, is not customer-managed, is not `SIGN_VERIFY`, or lacks the signing algorithm | Declare a single-Region key that AWS KMS created, with the declared spec |
| `400 bad_request`, reason `kms_key_not_configured`, `kms_key_use_mismatch` or `kms_key_algorithm_mismatch`, creating a CA | The name is not declared, its `use` doesn't fit the CA, or `keyAlgorithm` differs from the key's | Run `hemlig pki kms-key list` and pick an unbound key of the right use and algorithm |

## Upgrade and rollback

Applies to deployments moving to v0.6.0 or rolling back from it. The steps are in [Retire the legacy API Gateway domains](upgrades.md#retire-the-legacy-api-gateway-domains).

| Symptom | Cause | Fix |
| --- | --- | --- |
| Synth fails with `adminEdge "parallel" is no longer supported` (or `"off"`, or the same for `apiEdge`) | Since v0.6.0 the admin and consumer APIs are served only through CloudFront, and the CDK refuses the retired modes | Deploy v0.5.0, move the edge to `parallel` and then `primary` there, then upgrade. See [the bridge path](upgrades.md#the-bridge-path) |
| Synth fails asking for `edgeCertificateArn`, `adminOriginFqdn` or `apiOriginFqdn` | These are required on every deployment from v0.6.0 | If you are upgrading from a release before v0.6.0, take [the bridge path](upgrades.md#the-bridge-path) first (v0.5.0: `parallel`, then `primary`, then v0.6.0): setting these directly flips DNS to CloudFront and deletes the legacy domains in one deploy. Otherwise set them. See [the new required inputs](upgrades.md#new-required-inputs) |
| `ApiCertificate` is `DELETE_FAILED` in the cleanup phase, but the stack is `UPDATE_COMPLETE` | ACM refused to delete the legacy certificate while API Gateway was still removing the legacy domains | Delete it by hand once `InUseBy` is empty. See [the orphaned certificate](#orphaned-legacy-certificate). It does not touch DNS |

### CloudFront is unusable

There is no in-stack fallback: the legacy domains are gone. Break-glass is to redeploy the release before v0.6.0 with `adminEdge` and `apiEdge` set to `parallel`. CloudFormation recreates the legacy certificate and domains, the alias records with the same IDs move back to API Gateway, and the truststore reattaches.

It needs the retained legacy data (`SYSTEM#TRUSTSTORE`, `TRUSTSTORE#ROOTS` and the `truststores/` object versions), so do not delete them within 30 days of reaching v0.6.0. Expect 30 to 40 minutes. Controllers set to `tlsPostQuantum=require` cannot connect to the legacy name, so set them to `prefer` first.

### Orphaned legacy certificate

After the v0.6.0 deploy, an ACM certificate for `adminFqdn` and `apiFqdn` can be left behind when its delete failed in cleanup. Take the ARN from the stack events for `ApiCertificate`, then check that nothing uses it and delete it:

```sh
aws acm describe-certificate --region REGION --certificate-arn ARN --query 'Certificate.InUseBy'
aws acm delete-certificate --region REGION --certificate-arn ARN
```

Delete only when `InUseBy` is an empty list. Never delete the CloudFront viewer certificate. Deleting the legacy certificate does not touch DNS.

## Next steps

- [Status reasons](../reference/crds.md#status-reasons)
- [Upgrades](upgrades.md)
- [Reporting a problem](../security/reporting.md)
