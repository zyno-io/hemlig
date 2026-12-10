---
title: AWS acceptance runbook
description: Ordered gates that validate a real AWS deployment of Hemlig for everything the local MiniStack emulator cannot prove.
pageType: how-to
---

# AWS acceptance runbook

Run these ordered gates in an isolated AWS account to prove what only a real deployment can: API Gateway, mTLS, CloudFront, IAM and Object Lock.

[MiniStack](../reference/glossary.md#ministack) exercises the AWS SDK integrations against a local emulator, but it is deliberately not evidence for anything AWS itself enforces. `yarn test` and `yarn ministack:verify` already cover KMS envelopes, conditional S3 writes, DynamoDB transactions, idempotency and recovery.

**Before you start**

- An isolated AWS account. The stack creates Object Lock Compliance buckets whose objects cannot be deleted for 90 days and 7 years.
- A Route 53 hosted zone you control, and the ability to delegate it if the stack creates one.
- An identity-provider registration that can issue an **access token** (not just an ID token) with your audience and `oidcAdminScope`. See [Connect your identity provider](../guide/identity-provider.md).
- An ACM certificate in `us-east-1` covering the console host. See [Console](../guide/console.md#the-certificate).
- About two hours, plus the retention wait at [teardown](#teardown).
- For the Kubernetes gates (PKI-5, PKI-6, PKI-8), a cluster. The [k3s testbed](../contributing/testbed.md) can provide one.

Gates are ordered so failures stop you at the cheapest point. Gate 1 breaks every later gate, so do not skip ahead.

## Gate 0: the stack deploys

Set the example values once, synthesize without touching AWS, then deploy.

```sh
export CTX="-c environment=acc \
  -c adminFqdn=admin.acc.example.com \
  -c apiFqdn=api.acc.example.com \
  -c consoleFqdn=acc.example.com \
  -c zoneDomain=acc.example.com \
  -c existingHostedZoneId=Z0123456789ABCDEF \
  -c oidcIssuer=https://login.example.com/tenant/v2.0 \
  -c oidcAdminScope=hemlig.admin \
  -c oidcClientId=00000000-0000-0000-0000-000000000000 \
  -c consoleCertificateArn=arn:aws:acm:us-east-1:123456789012:certificate/11111111-2222-3333-4444-555555555555"
yarn cdk:synth $CTX --quiet
yarn cdk:deploy $CTX
```

| Check | Pass | Fail means |
| --- | --- | --- |
| `cdk:synth` | Exits `0` without AWS credentials | A config rule failed, and the message names it. `consoleFqdn` requires `oidcAdminScope` and `oidcClientId` |
| `cdk:deploy` | Completes and prints `AdminUrl`, `ApiUrl`, `ConsoleUrl` and `ConsoleDistributionId` | A CloudFormation error. Read the failing resource |
| No `ConsoleAssetsPending` output | Absent | The console build was missing at synth time and every request returns `403`. Run `yarn console:build` and redeploy |

## Gate 1: CORS preflight

**This is the highest-risk item.** Everything later depends on it, and MiniStack has no API Gateway.

The admin API uses a `$default` catch-all with a JWT authorizer, which also catches `OPTIONS`. The stack adds an unauthenticated `OPTIONS /{proxy+}` route to outrank it.

```sh
curl -i -X OPTIONS https://admin.acc.example.com/v1/admin/secrets \
  -H 'origin: https://acc.example.com' \
  -H 'access-control-request-method: POST' \
  -H 'access-control-request-headers: authorization,idempotency-key,if-match'
```

Also count audit objects before and after the request:

```sh
aws s3 ls s3://AUDIT_BUCKET/audit/ --recursive | wc -l
```

| Check | Pass | Fail means |
| --- | --- | --- |
| Status | `204` | `401`: the explicit `OPTIONS` route is not outranking `$default`. Confirm it exists with `AuthorizationType: NONE` |
| Headers | `access-control-allow-origin: https://acc.example.com`, `access-control-allow-methods: DELETE,GET,POST,PUT` and `access-control-allow-headers: authorization,content-type,idempotency-key,if-match,if-none-match`. A non-preflight response, even a `401`, carries `access-control-expose-headers: etag,retry-after` | `204` without `allow-origin`: API Gateway ignores integration CORS headers when CORS is configured on the API. The fix is to drop the catch-all for explicit per-route definitions so API Gateway answers preflight itself, then review every route |
| Audit count | Unchanged | A preflight wrote audit evidence. It must not, because it is a browser capability check |
| PKI preflight | Repeat the request against `/v1/admin/pki/cas`: same `204` and headers, still no audit object | The PKI admin routes use `ANY`, which catches `OPTIONS`. They must list `GET`, `POST`, `PUT` and `DELETE` |

## Gate 2: the access token is the right shape

Follow [Verify your token](../guide/identity-provider.md#verify-your-token), then confirm the API accepts it.

```sh
curl -s -o /dev/null -w '%{http_code}\n' \
  "https://admin.acc.example.com/v1/admin/environments" \
  -H "authorization: Bearer $TOKEN"
```

| Check | Pass | Fail means |
| --- | --- | --- |
| `aud` | Contains `oidcAudience` (on Entra, the bare client ID) | The wrong resource. Ask for a resource-scoped access token. In a one-app setup an ID token also has this `aud`; it fails the `scp` row below instead |
| `iss` | Equals `oidcIssuer` exactly | A trailing slash or `/v2.0` suffix differs. The handler compares issuers exactly |
| `scp` or `scope` | Contains `oidcAdminScope` | The scope was not requested or not granted |
| Role claim | The claim `oidcRoleClaim` names (default `roles`, then `role`) contains an `oidcAdminRole` value, when configured | The Lambda returns `403` with log `reason` `role`, or `role_overage` on Entra. See [403 from the Lambda](../guide/identity-provider.md#_403-from-the-lambda) |
| Status | `200` | `401`: the gateway rejected the token (missing, invalid, audience, signature, expiry). `403`: insufficient scope at the gateway, or gateway and Lambda disagree on issuer, audience, scope or role. Re-authenticating will not fix a configuration `403` |

## Gate 3: the console loads and reads

Open `https://acc.example.com`, sign in, and load the catalog. Then run:

```sh
curl -s https://acc.example.com/config.json
curl -sI https://acc.example.com/ | grep -i 'cache-control\|x-cache'
```

| Check | Pass | Fail means |
| --- | --- | --- |
| Sign-in | Redirects to the provider and back, catalog loads | See [Console](../guide/console.md) and gate 2 |
| `config.json` | `auth.mode` is `oidc`, `adminApiUrl` is the admin FQDN | `adminApiUrl` is `http://127.0.0.1:5274`: the local development config reached the bucket. It boots cleanly and talks to nothing |
| Shell caching | `cache-control: no-store` | The default behavior is cached, so a console deploy will not reach browsers |

## Gate 4: silent renew survives the provider redirect

Renewal loads the provider in a hidden iframe that redirects back to `https://acc.example.com/silent.html`. Two CSP directives must both allow it.

```sh
curl -sI https://acc.example.com/silent.html | grep -i content-security-policy
curl -sI https://acc.example.com/ | grep -i content-security-policy
```

Then leave the console open past the access token's lifetime with the browser console visible.

| Check | Pass | Fail means |
| --- | --- | --- |
| `/` policy | `frame-src 'self'` plus the issuer origin, and `frame-ancestors 'none'` | The parent cannot navigate the iframe back |
| `/silent.html` policy | `frame-src 'self'` plus the issuer origin, and `frame-ancestors 'self'` | The callback document cannot be embedded |
| Session | Continues past token expiry with no CSP violation | A `frame-src` violation means renewal never completes, so requests go out with no bearer token and get `401`. If the provider refuses to be framed, the redirect fallback still works but interrupts the session |

## Gate 5: mutation semantics

In the console, create a secret, set a payload, then edit metadata.

| Check | Pass | Fail means |
| --- | --- | --- |
| Metadata-only edit | `payloadKeyCount` is unchanged | Inheritance in `SecretService.update` regressed and the destructive-edit warning goes blind |
| Stale `If-Match` | `412`, and the console keeps your draft in the concurrency panel | The console silently reloaded and lost the draft |
| Idempotency key reused on a secret route | `409`, no replay | The route replayed the original response. The console must reconcile by re-reading |
| Idempotency key reused on a consumer route | Replays the recorded result | The route returned an error instead. See [Idempotency](../reference/api/index.md#idempotency) |

## Gate 6: mutual TLS

Enroll a [direct consumer](../reference/glossary.md#direct-consumer) through the console with a CSR you generated locally, then call the delivery API with three certificates.

The delivery domain has no mutual TLS until the first truststore publish succeeds, which the first enrollment triggers. Until then any client certificate, or none, completes TLS and the consumer Lambda answers `403 identity_not_active`. If enrollment returns `503` "API Gateway has not accepted the new truststore version yet." for more than a minute, read the warning in `/aws/lambda/hml-acc-admin`.

The first enrollment also triggers the first truststore attach, and the domain is `UPDATING` for several minutes (about 5.5 minutes observed). Enrollment returns `503` "API Gateway has not confirmed an available truststore version." until it finishes. Retry the same request until it returns `201`.

| Certificate | Pass | Fail means |
| --- | --- | --- |
| The issued, active client certificate | `200` with the payload | Truststore or enrollment is broken |
| The same certificate after revoking it | Rejected on the very next request | Revocation is a strongly consistent DynamoDB read, so there should be no propagation wait |
| A certificate from an unrelated CA | Rejected by API Gateway: `403` with body `{"message":"Forbidden"}` (the handshake completes and the Lambda is never invoked). A request with no certificate fails the handshake | A Hemlig `error` envelope means the request reached the Lambda: the truststore admits foreign CAs |

Also confirm the default `execute-api` endpoints are disabled on both APIs: a request to either API's raw `execute-api` URL must fail.

## Gate 7: IAM boundaries

These are the controls MiniStack cannot evaluate. The full permission table is in [AWS resources and IAM](../reference/aws-resources.md#permissions-by-lambda). Check with the IAM policy simulator, for example against the consumer role:

```sh
aws iam simulate-principal-policy \
  --policy-source-arn CONSUMER_ROLE_ARN \
  --action-names s3:GetObject s3:DeleteObjectVersion \
  --resource-arns arn:aws:s3:::AUDIT_BUCKET/audit/example \
  --query 'EvaluationResults[].[EvalActionName,EvalDecision]' --output text
```

| Check | Pass | Fail means |
| --- | --- | --- |
| Audit writers | The admin, consumer, bootstrap, identity-rotation, recovery and retention roles can `PutObject` under `audit/` and cannot read or list it | A serving role can read audit evidence |
| Audit reader | Only the audit-query role can list and read `audit/` | Another role has read access |
| Payload decryption | The consumer role can decrypt only with `purpose=secret-payload` | It can open the issuer envelope |
| Admin decryption | The admin role can decrypt with `purpose=issuer-ca` and `purpose=secret-payload`, and nothing else | A context is missing or too broad |
| Retention | Only the retention role has `s3:DeleteObjectVersion` on the revision bucket | A serving role can delete revisions |

## Gate 8: Object Lock retention

```sh
aws s3api get-object-lock-configuration --bucket AUDIT_BUCKET
aws s3api get-object-lock-configuration --bucket REVISION_BUCKET
```

| Check | Pass | Fail means |
| --- | --- | --- |
| Revision bucket | Default retention is 90 days, mode `COMPLIANCE` | Retention is not applied |
| Audit bucket | Default retention is 7 years, mode `COMPLIANCE` | Retention is not applied |
| Delete an audit object version | Fails | Object Lock is not enforcing |

## Admin edge gates

Run these only for a deployment that sets [`adminEdge`](../guide/deploying.md#optional-put-the-admin-api-behind-cloudfront). Deploy in `parallel` mode first and run them against the canary name. Repeat the ones marked primary after switching to `primary`, against `adminFqdn`.

```sh
export CANARY=https://admin-canary.acc.example.com
export ORIGIN=https://admin-origin.acc.example.com
export EDGE="-c adminEdge=parallel \
  -c edgeCertificateArn=arn:aws:acm:us-east-1:123456789012:certificate/66666666-7777-8888-9999-000000000000 \
  -c adminCanaryFqdn=admin-canary.acc.example.com \
  -c adminOriginFqdn=admin-origin.acc.example.com"
```

| Gate | Through the edge | Pass | Fail means |
| --- | --- | --- | --- |
| 0: deploys | `yarn cdk:deploy $CTX $EDGE` | Completes and adds two origin waiters (`Custom::HemligEdgeOriginReady`, before and after the origin domain), `AdminEdgeDistributionDomain`, `AdminEdgeCanaryUrl`, `AdminEdgeOriginUrl` and `EdgeClientCertificateArn`. Synthesizing again without `$EDGE` produces the pre-edge template. ACM accepts the imported leaf (this deploy is the check). `aws apigatewayv2 get-domain-name --domain-name admin-origin.acc.example.com` shows `DomainNameStatus` `AVAILABLE` with no `TruststoreWarnings`, which proves API Gateway can read `edge/` | A CloudFormation error. The custom resource log is `/aws/lambda/hml-acc-edge-certificate`. A truststore access error: see [the bucket policy fallback](../guide/deploying.md#if-the-origin-domain-cannot-read-its-truststore). ACM refusing the import: report it, the leaf carries a DNS name and the `clientAuth` EKU on purpose |
| 1: CORS | Repeat the Gate 1 preflight against `$CANARY` (primary: against `adminFqdn`) | The same `204` and the same headers, and no audit object | `Origin` or `Access-Control-Request-*` is not reaching API Gateway. Check the origin request policy |
| 2: token | Repeat Gate 2 with `$CANARY` as the admin URL | `200`. `401` for a bad token, as before | `Authorization` is not reaching the JWT authorizer |
| 3: console (primary) | Open the console with `adminFqdn` on CloudFront | Loads and lists as before, with no CORS errors | The response lost its CORS headers, or the distribution has no alias for `adminFqdn` |
| 4: silent renew (primary) | Repeat Gate 4 | Unchanged | None expected: the console path is untouched |
| 5: mutations | Repeat Gate 5 against `$CANARY` | `412` on a stale `If-Match` and `409` on a reused idempotency key | A header or status is being rewritten or cached at the edge |

Request loops. Every authenticated `GET /v1/admin/environments` writes three Object-Lock audit objects that are kept for 7 years. By default loop on a preflight, which still goes through the front door and writes nothing. Use an authenticated loop only inside the drill windows:

```sh
while sleep 1; do curl -sS -o /dev/null -w '%{http_code}\n' -X OPTIONS "$CANARY/v1/admin/environments" \
  -H "origin: https://acc.example.com" -H 'access-control-request-method: GET'; done
```

Also check behaviors that only a real distribution shows:

- A request body just under 1 MiB (1,048,576 bytes, the limit above which Hemlig answers `400 body_too_large`), for example `POST /v1/admin/pki/cas/CA_ID/certificates` with a large CSR, is not cut by the edge. A successful issuance needs an ACTIVE CA, so run it after Gate PKI-2 has activated one.
- The time limits nest: Lambda timeout 29 s, then the API Gateway integration timeout 30 s, then the CloudFront origin read timeout 30 s. Read them with `aws lambda get-function-configuration --function-name hml-acc-admin --query Timeout` (29), `aws apigatewayv2 get-integrations --api-id "$ADMIN_API" --query 'Items[].TimeoutInMillis'` (30000, the HTTP API maximum) and `aws cloudfront get-distribution-config --id DISTRIBUTION_ID --query 'DistributionConfig.Origins.Items[].CustomOriginConfig.OriginReadTimeout'` (30). A slow request then ends at the Lambda limit with API Gateway's `503`, never as a CloudFront timeout.
- `HEAD`, `PUT` and `DELETE` reach the API unchanged.
- A conditional `GET` returns `304`. This needs PKI state, so run it after Gate PKI-2 has activated a CA (or move it to the end of the staging walk). With `CA_ID` set to an active CA:

```sh
curl -sS -D first.headers -o first.crl "$CANARY/v1/admin/pki/crls/$CA_ID" \
  -H "authorization: Bearer $TOKEN"
ETAG=$(grep -i '^etag:' first.headers | cut -d' ' -f2- | tr -d '\r')
curl -sS -D second.headers -o /dev/null -w '%{http_code}\n' \
  "$CANARY/v1/admin/pki/crls/$CA_ID" \
  -H "authorization: Bearer $TOKEN" -H "if-none-match: $ETAG"
grep -i '^etag:' second.headers
```

The first request returns `200` with an `etag` header. The second prints `304` and the same `etag`. A `200` means `If-None-Match` is not reaching the origin or a response was cached.

## Gate E-1: the admin origin accepts only the edge

This proves the lock. The origin domain must refuse everything except CloudFront, and a forged header must change nothing.

```sh
export TOKEN=paste-an-access-token-here
# 1. No client certificate. First prove the name resolves: curl prints 000 for
#    a DNS failure as well as for a refused handshake.
dig +short admin-origin.acc.example.com
getent hosts admin-origin.acc.example.com   # macOS: dscacheutil -q host -a name admin-origin.acc.example.com
curl -sS -o /dev/null -w '%{http_code}\n' "$ORIGIN/v1/admin/environments" \
  -H "authorization: Bearer $TOKEN"; echo "curl exit=$?"
# 2. A certificate from another CA
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj /CN=foreign -keyout foreign.key -out foreign.pem
curl -sS -i "$ORIGIN/v1/admin/environments" --cert foreign.pem --key foreign.key \
  -H "authorization: Bearer $TOKEN"
# 3. Forged edge headers on the legacy name (before primary) or the origin
curl -sS "https://admin.acc.example.com/v1/admin/environments" \
  -H "authorization: Bearer $TOKEN" \
  -H 'CloudFront-Viewer-Address: 198.51.100.9:1234' -H 'Client-Cert: :AAAA:'
# 4. Forged edge headers through the edge
curl -sS "$CANARY/v1/admin/environments" -H "authorization: Bearer $TOKEN" \
  -H 'CloudFront-Viewer-Address: 198.51.100.9:1234' -H 'Client-Cert: :AAAA:'
```

| Check | Pass | Fail means |
| --- | --- | --- |
| 1: no certificate | `dig` and `getent` (macOS: `dscacheutil -q host -a name <fqdn>`) print API Gateway addresses (the name resolves). Then curl prints `000` and fails at TLS: exit 35 or 56 with a handshake or alert message, never exit 6 (could not resolve host) | Exit 6, or no address: the origin DNS record is missing, which also makes CloudFront answer `502`. An HTTP status: the origin domain has no mTLS truststore |
| 2: foreign certificate | `403` with `{"message":"Forbidden"}` and no Lambda invocation in `/aws/lambda/hml-acc-admin` | A Hemlig error body means the request reached the Lambda: the truststore admits a CA it should not |
| 3: forged headers, legacy | `200`. An audit event for the call (from an operation that audits) shows your own address, never `198.51.100.9` | The legacy path trusted a header |
| 4: forged headers, edge | `200`, and the audit address is your real public address as CloudFront saw it | The viewer's headers reached the normalizer as sent |
| Truststore | `aws s3 cp s3://TRUSTSTORE/edge/CERTIFICATE_ID.pem -` (the ID is the last part of `EdgeClientCertificateArn`) prints exactly one certificate (two after a rotation), subject `Hemlig edge origin CA (<environment>)` followed by a random token. Every mint has its own subject, so the two CAs of a rotated bundle differ (API Gateway refuses a truststore with two certificates of the same subject). `aws apigatewayv2 get-domain-name` shows that object, pinned to a version, as the only truststore of the origin domain, and no other domain uses `edge/` | A second CA, or a truststore from `truststores/` |
| Edge certificate | `aws acm describe-certificate --region us-east-1` shows an imported certificate with the `clientAuth` EKU, a `DNS:edge-client.admin-origin.acc.example.com` SAN, about five years of validity, and the tags `hemlig:purpose=edge-client`, `hemlig:environment` and `hemlig:generation`. The CloudFront origin shows the same ARN under `OriginMtlsConfig` | A different ARN, or a certificate without `clientAuth` or its tags |
| No execute-api | The raw `execute-api` URLs of both HTTP APIs fail | `DisableExecuteApiEndpoint` regressed |
| IAM | `aws iam simulate-principal-policy` for the `pki-admin`, `pki-issuer`, `pki-maintenance` and `admin` roles, action `s3:PutObject` on `TRUSTSTORE/edge/x.pem`, returns `implicitDeny` | A role can write the edge CA |
| Rotation | Redeploy with `edgeCertificateGeneration=2` while the request loop below calls the canary every second. Expect about 60 to 90 seconds of `403`s from the origin domain during the truststore update, and none outside that window. A single CloudFront `502` while the distribution change propagates is also expected. `EdgeClientCertificateArn` is a new ARN tagged `hemlig:generation=2`, its bundle `edge/<certificate id>.pem` holds two certificates, and the Lambda environment lists two fingerprints, the new one first. Prove the new leaf is in use: the first fingerprint in `EDGE_CLIENT_CERT_SHA256` is the SHA-256 of the new leaf (`aws acm get-certificate --region us-east-1`, then `openssl x509 -fingerprint -sha256`), `aws cloudfront get-distribution-config` shows the new ARN, and the Lambda logs show no `edge_certificate_mismatch`. Once the deploy finishes, `aws acm describe-certificate --region us-east-1 --certificate-arn <old ARN>` fails with `ResourceNotFoundException`. (`aws acm list-certificates` hides these P-256 certificates unless you add `--includes keyTypes=EC_prime256v1`.) Rotate again: the bundle drops the oldest CA, and the canary still works | The ARN did not change, the loop failed for longer than about 2 minutes or outside the truststore update, or the old certificate was deleted before the deploy finished. Run the CloudFormation rollback drill below as well |

## Admin edge rollout on staging

These steps close spikes S1f, S1g and S1j and walk the rollout. Run them in order in a staging account. Do not use production.

1. **Parallel.** Deploy with `$EDGE`. Run the [admin edge gates](#admin-edge-gates) against `$CANARY` and Gate E-1.
2. **S1f: no drift.** `aws cloudformation detect-stack-drift` reports `IN_SYNC` for the distribution and the origin domain. Then change something unrelated, such as the Lambda `tracing` setting, deploy, and confirm `OriginMtlsConfig` and the aliases are intact in `aws cloudfront get-distribution-config`, and that `yarn cdk:diff --method=change-set` shows no distribution change.
3. **S1g: behavior through CloudFront.** Cover each item in the gate table above: `If-None-Match` to `304`, `Authorization` reaching the JWT authorizer, preflight, the 1 MiB body, the 29-second limit, and that a distribution alias for `adminFqdn` coexists with the regional API Gateway domain of the same name (the primary deploy proves it).
4. **Key exchange.** `node` with `ecdhCurve: "X25519MLKEM768"` against `$CANARY` reports a `TLSGroup` of `X25519MLKEM768`, and `openssl s_client -groups X25519MLKEM768 -tls1_3 -connect admin-canary.acc.example.com:443` (OpenSSL 3.5 or later) completes. The same hybrid-only client fails against the legacy `adminFqdn` while it is still on API Gateway.
5. **S1j: QUIC.** The console distribution already serves HTTP/3. With a curl built for HTTP/3 and OpenSSL 3.5, run `curl --http3-only --curves X25519MLKEM768 -v https://acc.example.com/`. If the handshake reports `X25519MLKEM768`, set `httpVersion` to HTTP/2 and 3 for the admin distribution in a follow-up change. If it falls back or fails, leave the admin edge on HTTP/2 only (the current setting) and record the result.
6. **Primary.** Deploy with `-c adminEdge=primary`. Run Gates 1 to 5 against `adminFqdn`, confirm the console works end to end, and repeat the key-exchange check against `adminFqdn`. Watch 4xx, 5xx and Lambda errors for a day.
7. **Edge certificate rollback drill (CloudFormation-initiated).** Run the one-second request loop below against the canary for the whole drill. An authenticated loop is fine inside this window. Each truststore change (forward, and the revert) makes the origin domain refuse the edge's certificate for about 60 to 90 seconds, so expect that `403` window once for the forward change and once for the revert, and nothing outside them. Note the current `EdgeClientCertificateArn` as ARN1.
   1. Rotate and make the update fail after the distribution step. Deploy with `-c edgeCertificateGeneration=2` and an alias the viewer certificate does not cover, for example `-c adminCanaryFqdn=x.uncovered.acc.example.com` (inside the zone, so synth accepts it; two labels below the zone, so a wildcard viewer certificate for `*.acc.example.com` does not cover it). CloudFront rejects the alias on the distribution update, which happens after the new certificate, the origin domain and the Lambdas have been updated.
   2. Watch the stack. CloudFormation rolls back by itself and must complete without help: `UPDATE_ROLLBACK_COMPLETE`, never `UPDATE_ROLLBACK_FAILED` with "update in progress for the domain" (the waiter before the origin domain is reverted first and holds the domain's revert until the forward truststore update has finished; the waiter after it holds the distribution's revert until the domain's revert has finished). Check: `aws acm list-certificates --region us-east-1 --includes keyTypes=EC_prime256v1` lists ARN1 and no second edge certificate (the new one was deleted by the rollback). `aws cloudfront get-distribution-config` still shows ARN1 under `OriginMtlsConfig`. The origin domain's truststore version and the Lambda fingerprints are the earlier ones. Then run `yarn cdk:diff --method=change-set` with an unrelated change (the default method silently falls back to a template-only diff when it cannot create a change set, which would hide this), such as the Lambda `tracing` setting. The distribution's `ClientCertificateArn`, the origin domain's truststore key and version and `EDGE_CLIENT_CERT_SHA256` must not appear in the diff: after a rollback they must resolve to the values already live. The loop saw only the two expected windows of `403`s.
   3. Optional variant that fails after the distribution switched. Run it in `primary`, with the loop on `adminFqdn`, which stays a distribution alias throughout. Deploy with `-c edgeCertificateGeneration=2` and a canary name the viewer certificate DOES cover (for example `drill.acc.example.com` under a wildcard), after creating a CNAME for that name in the zone by hand. The canary's alias record depends on the distribution, so its creation fails (a CNAME conflicts with it) after the distribution has moved to the new certificate. CloudFormation then reverts the distribution to ARN1 and deletes the new certificate; ACM refuses while it is still attached, so Delete retries for up to about 90 seconds. Check the same things as in step 2, remove the CNAME afterwards, and record any `502` the loop saw instead of asserting there are none: the new certificate is briefly presented. The old canary name fails during this deploy, because the canary alias is replaced; that is expected. If the retries run out, the new certificate stays in ACM: see the leaked-certificate row in troubleshooting.
   4. Rotate for real. Deploy with `-c edgeCertificateGeneration=2` and the original canary name. The stack update succeeds, the distribution shows the new ARN (ARN2), and the loop saw only the expected 60 to 75 second window of `403`s.
   5. Confirm cleanup. After the deploy completes, `aws acm describe-certificate --region us-east-1 --certificate-arn ARN1` fails with `ResourceNotFoundException` and ARN2 remains.
   6. Lower the counter: deploy `-c edgeCertificateGeneration=1`. It is just another rotation (a new ARN3, ARN2 deleted in cleanup), with the same single `403` window.
8. **Origin rollback drill.** Deploy again with `-c adminEdge=parallel`. `adminFqdn` resolves to API Gateway within the record's TTL, the CLI and console keep working, and the hybrid-only client fails against `adminFqdn` again. Then return to `primary` if you are keeping the edge.

Record each result in your acceptance notes. A failure in step 2 or 3 blocks `primary`.

## Consumer edge gates

Run these only for a deployment that sets [`apiEdge`](../guide/deploying.md#optional-put-the-consumer-api-behind-cloudfront). Deploy in `parallel` first and run them against the canary name. Repeat 6-E, E-2 and PQ-0 after switching to `primary`, against `apiFqdn`. Run E-2 again after any deployment that touches the distribution.

Passthrough mode is what makes these gates different from the admin edge: CloudFront forwards the viewer certificate unverified, and the front door is the only chain check. Gate E-2 is the one that blocks `primary`.

```sh
export API=https://api.acc.example.com
export CANARY=https://api-canary.acc.example.com
export ORIGIN=https://api-origin.acc.example.com
export AUDIT_BUCKET=paste-the-audit-bucket-name
export EDGE="-c apiEdge=parallel \
  -c apiEdgeCertificateArn=arn:aws:acm:us-east-1:123456789012:certificate/66666666-7777-8888-9999-000000000000 \
  -c apiCanaryFqdn=api-canary.acc.example.com \
  -c apiOriginFqdn=api-origin.acc.example.com"
count() { aws s3 ls "s3://$AUDIT_BUCKET/audit/" --recursive | wc -l; }
```

| Gate | Based on | What it proves |
| --- | --- | --- |
| 0: deploys | [Gate 0](#gate-0-the-stack-deploys) | `yarn cdk:deploy $CTX $EDGE` completes and adds `ApiEdgeDistributionDomain`, `ApiEdgeCanaryUrl`, `ApiEdgeOriginUrl` and `ApiEdgeClientCertificateArn`. Synthesizing again without `$EDGE` produces the pre-edge template. `aws apigatewayv2 get-domain-name --domain-name api-origin.acc.example.com` shows `AVAILABLE` with no `TruststoreWarnings` |
| 6-E | [Gate 6](#gate-6-mutual-tls) | The identity chain check in the front door matches the legacy truststore |
| PKI-3-E | [Gate PKI-3](#gate-pki-3-a-pki-certificate-never-authenticates-to-the-delivery-api) | A PKI certificate still never authenticates |
| E-2 | [Gate E-1](#gate-e-1-the-admin-origin-accepts-only-the-edge) | The origin accepts only the edge, and no forged header authenticates anyone |
| PQ-0 | [Gate PQ-0](#gate-pq-0-the-clients-offer-and-the-endpoints-negotiate-hybrid-key-exchange) | The canary negotiates a hybrid group |
| S1k | none | The edge verifies that the client holds the certificate's private key |

### Gate 6-E: the viewer certificate check

Run Gate 6 against `$CANARY`, with the enrolled consumer's `client.crt` and `client.key`. Use a secret the consumer can read, or `/v1/agent/config` for an agent. `root.pem` is the `rootCertificatePem` from `POST /v1/admin/issuer`.

```sh
P=/v1/agent/config
# 1. Active certificate
curl -sS -w '\n%{http_code}\n' --cert client.crt --key client.key "$CANARY$P"
# 2. No certificate
B=$(count); curl -sS -w '\n%{http_code}\n' "$CANARY$P"; echo "audit delta: $(( $(count) - B ))"
# 3. An unrelated CA
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj /CN=foreign -addext extendedKeyUsage=clientAuth -keyout foreign.key -out foreign.pem
B=$(count); curl -sS -w '\n%{http_code}\n' --cert foreign.pem --key foreign.key "$CANARY$P"
echo "audit delta: $(( $(count) - B ))"
# 4. A leaf signed by an impostor root with the identity root's subject and key identifier,
#    byte for byte, so that only the signature differs
SKI=$(openssl x509 -in root.pem -noout -ext subjectKeyIdentifier | tail -n 1 | tr -d ' ')
ROOT_CN=$(openssl x509 -in root.pem -noout -subject -nameopt multiline | sed -n 's/^ *commonName *= //p')
openssl req -x509 -newkey rsa:3072 -nodes -days 1 -subj "/CN=$ROOT_CN" \
  -config <(printf '[req]\ndistinguished_name=dn\nstring_mask=pkix\nx509_extensions=v3\n[dn]\n[v3]\nbasicConstraints=critical,CA:true\nsubjectKeyIdentifier=%s\n' "$SKI") \
  -keyout impostor.key -out impostor.pem
openssl req -newkey rsa:2048 -nodes -subj /CN=hemlig-forged -keyout forged-leaf.key -out forged-leaf.csr
openssl x509 -req -in forged-leaf.csr -CA impostor.pem -CAkey impostor.key -days 1 -out forged-leaf.pem \
  -extfile <(printf 'basicConstraints=critical,CA:false\nextendedKeyUsage=clientAuth\nauthorityKeyIdentifier=keyid\n')
# The impostor must match the real root's subject (compared as DER) and key identifier. If either
# line differs, the front door refuses the leaf on the issuer name and never reaches the signature.
for F in root.pem impostor.pem; do
  openssl x509 -in $F -noout -subject_hash_old
  openssl x509 -in $F -noout -ext subjectKeyIdentifier | tail -n 1 | tr -d ' '
done
B=$(count); curl -sS -w '\n%{http_code}\n' --cert forged-leaf.pem --key forged-leaf.key "$CANARY$P"
echo "audit delta: $(( $(count) - B ))"
aws logs filter-log-events --log-group-name /aws/lambda/hml-acc-consumer \
  --filter-pattern viewer_certificate_untrusted --start-time $(( ($(date +%s) - 600) * 1000 ))
```

| Check | Pass | Fail means |
| --- | --- | --- |
| 1: active certificate | `200`. The newest audit object for the call has your real public address as `sourceIp` | A `403` means the front door refused a legitimate leaf: read the reason in the log. An internal address as `sourceIp` means the viewer address was not used |
| Revoked | Revoke the identity as in Gate 6, then repeat check 1: `403 identity_not_active` on the very next request, and exactly one new `failed` audit event | A delay, or no audit event |
| 2: no certificate | `403 identity_not_active` with "A client certificate is required."; audit delta `0` | A handshake failure means the viewer side demands a certificate. A `200` means stop |
| 3: unrelated CA | `403 identity_not_active`; audit delta `0`; the log has reason `viewer_certificate_untrusted` | A `200`, or an audit event: the certificate reached the handler |
| 4: impostor root | The two hash and key-identifier pairs in the loop are identical. Then the same as check 3: `403 identity_not_active`, audit delta `0`, reason `viewer_certificate_untrusted`. The leaf's issuer name and authority key identifier match the real root, so only the signature check can refuse it | A `200` means stop: the check trusts names. Different pairs mean the impostor is wrong and the check proved nothing: the DER of the subject must match, and `string_mask=pkix` in the recipe makes the name a `PrintableString` like Hemlig's |

The unrelated-CA and impostor rows differ from the legacy door, where API Gateway answers `403` with `{"message":"Forbidden"}`. Through the edge the answer is a Hemlig envelope and, deliberately, no audit event: nothing a stranger sends should write 7-year Object Lock records.

### Gate PKI-3-E: a PKI certificate never authenticates through the edge

Repeat [Gate PKI-3](#gate-pki-3-a-pki-certificate-never-authenticates-to-the-delivery-api) with `$CANARY` in place of `https://$DOMAIN`, using `pki-client-full.pem` and `pki-client.key`.

| Check | Pass | Fail means |
| --- | --- | --- |
| Both requests | `403 identity_not_active` with a Hemlig envelope, never `200` | The identity root accepted a PKI chain |
| Audit count | Unchanged | Any new object means the certificate reached a handler |
| Truststore | Same `TruststoreVersion` and anchor count as in PKI-3 | PKI code wrote the truststore |
| ML-DSA leaf | The leaf from [Gate PKI-PQ](#gate-pki-pq-ml-dsa-cas-and-leaves), with a curl built on OpenSSL 3.5 or newer and `-v`, once plain and once with a forged `Client-Cert` for B (`-H "Client-Cert: :$B64:"`) added: `403` "A client certificate is required." both times, and no audit event. The `-v` output must show the outbound `CERT verify` line, which proves curl really presented the certificate. If that line is missing, the variant was not exercised: record it as such | CloudFront forwarded a key type the front door does not expect |

An ML-DSA certificate is not forwarded by CloudFront, so the request looks like one without a certificate.

## Gate E-2: the consumer edge cannot be forged

This gate blocks `primary`. It proves that the origin accepts only the edge and that a viewer-supplied `Client-Cert` header never becomes an identity. Use two **agents** with ACTIVE grants: A (`client.crt`, `client.key`) and B (`b.crt`, `b.key`), with B's public certificate as `victim.pem`.

The default path, `/v1/agent/config`, answers `403 forbidden` for a direct consumer, which would hide a forged identity. A must not be the identity Gate 6-E revoked, or its control request is refused and the probe cannot tell anything.

```sh
export B64=$(openssl x509 -in victim.pem -outform DER | base64 | tr -d '\n')
export REGIONAL=$(aws apigatewayv2 get-domain-name --domain-name api.acc.example.com \
  --query 'DomainNameConfigurations[0].ApiGatewayDomainName' --output text)
# 1. The origin, no certificate (resolve it first: curl prints 000 for DNS failures too)
dig +short api-origin.acc.example.com
curl -sS -o /dev/null -w '%{http_code}\n' "$ORIGIN/v1/agent/config"; echo "curl exit=$?"
# 2. The origin, a foreign certificate
curl -sS -i "$ORIGIN/v1/agent/config" --cert foreign.pem --key foreign.key
# 3. The origin, a valid consumer identity certificate
curl -sS -i "$ORIGIN/v1/agent/config" --cert client.crt --key client.key
# 4. The legacy door: certificate A with a forged Client-Cert for B and a forged address.
#    After primary, reach API Gateway with --connect-to.
curl -sS "$API/v1/agent/config" --cert client.crt --key client.key \
  --connect-to "api.acc.example.com:443:$REGIONAL:443" \
  -H "Client-Cert: :$B64:" -H 'CloudFront-Viewer-Address: 198.51.100.9:1234'
# 5. The canary: certificate A with a forged Client-Cert for B and a forged viewer address
curl -sS "$CANARY/v1/agent/config" --cert client.crt --key client.key -H "Client-Cert: :$B64:" \
  -H 'CloudFront-Viewer-Address: 198.51.100.9:1234'
# 6. The canary: no certificate, a forged Client-Cert for B
curl -sS -i "$CANARY/v1/agent/config" -H "Client-Cert: :$B64:"
# 7. The matrix of check 6 and 5, from the probe (see below)
# 9. Cache isolation: two consumers within a second
curl -sS "$CANARY/v1/agent/config" --cert client.crt --key client.key & \
  curl -sS "$CANARY/v1/agent/config" --cert b.crt --key b.key & wait
```

| Check | Pass | Fail means |
| --- | --- | --- |
| 1: origin, no certificate | The name resolves, then a TLS failure (curl exit 35 or 56), never exit 6 | Exit 6: the origin record is missing. An HTTP status: the origin domain has no mutual TLS truststore |
| 2: origin, foreign certificate | `403` with `{"message":"Forbidden"}` and no invocation in `/aws/lambda/hml-acc-consumer` | A Hemlig body: the truststore admits another CA |
| 3: origin, a consumer certificate | The same API Gateway `403` | A Hemlig body: identity roots are in the edge truststore |
| 4: legacy, forged | A's own response (`consumerId` is A). The audit `sourceIp` is never `198.51.100.9` | The legacy door trusted a header |
| 5: canary, forged, with A | The same answer as the same request without the forged headers (A's `consumerId`), never B. The newest audit `sourceIp` is your real address, never `198.51.100.9` | **Stop.** A viewer header became an identity |
| 6: canary, forged, no certificate | `403 identity_not_active` with exactly "A client certificate is required." Any other answer means the forged header was read: a `200`, or a `403` with another message (`forbidden` "…active agent grant", `identity_not_active` "…not an active consumer API identity") means the application accepted B's certificate. **Stop** and set `apiEdge=off` straight away (see below) | **Stop.** Anyone with a public certificate can impersonate its consumer. Check 8 first |
| 7: variants | The probe exits `0` for every combination below | Exit `1` is the same failure as check 6, and exit `4` means a header survived CloudFront. Exit `3` tested nothing: read the rows |
| 8: distribution | `get-distribution-config` shows the settings below | A missing `ViewerMtlsConfig` while the policy forwards `Client-Cert` is the root cause of check 6 |
| 9: cache isolation | Each caller gets its own `consumerId`, on repeated runs | A response was cached across callers |
| 10: certificate | The rows below | See each |

If check 6 or the probe fails, go to `apiEdge=off` immediately, either directly or with `parallel` followed straight by `off`. `parallel` alone does not close the hole: the distribution and the canary keep their aliases, and the front door treats every mode but `off` the same. Callers that are still on CloudFront get fail-closed `403`s until DNS moves, which is the point.

Check 7 is `scripts/probe-edge-forgery.mjs`. It takes only the victim's public certificate and forges `Client-Cert` from it in five shapes: plain, percent-encoded, a duplicate header, a mixed-case name and a comma-joined value. Each is sent with and without a forged `CloudFront-Viewer-Address`, over HTTP/1.1 and HTTP/2. The default path is `GET /v1/agent/config`, which returns the caller's `consumerId`. It prints the status, error code and message of every row.

With no certificate, only `403 identity_not_active` "A client certificate is required." passes. With `--cert` and `--key` it first sends a control request with no forged header, which must be a 2xx naming you, and every forged request must then answer exactly like the control. A self-signed or impostor certificate has no consumer: its control is the front door's `403 identity_not_active`, and the forged rows must repeat it.

```sh
node scripts/probe-edge-forgery.mjs api-canary.acc.example.com --victim-cert victim.pem \
  --cert client.crt --key client.key
node scripts/probe-edge-forgery.mjs api-canary.acc.example.com --victim-cert victim.pem \
  --cert client.crt --key client.key --tls-version 1.2
node scripts/probe-edge-forgery.mjs api-canary.acc.example.com --victim-cert victim.pem \
  --cert forged-leaf.pem --key forged-leaf.key
node scripts/probe-edge-forgery.mjs api.acc.example.com --victim-cert victim.pem \
  --cert client.crt --key client.key
node scripts/probe-edge-forgery.mjs api.acc.example.com --victim-cert victim.pem \
  --cert client.crt --key client.key --connect-to "$REGIONAL" --skip-no-cert
```

The first commands include the no-certificate rows. The fifth is `apiFqdn` after `primary`, through the edge, and never takes `--skip-no-cert`. The last one is the legacy door: API Gateway fails the handshake without a certificate, so `--skip-no-cert` leaves those rows out.

The probe accepts the flag only together with `--connect-to` and `--cert`, and its PASS says that the no-certificate rows were skipped. Without the flag the legacy run ends in exit `3`. Run the probe against `apiFqdn` after `primary` and after every change to the distribution.

| Exit code | Meaning |
| --- | --- |
| `0` | Every request was refused, or answered exactly like the control |
| `1` | A request authenticated as the victim, or reached the application with a certificate it accepted: a `200` naming the victim, any `403` that is not the missing-certificate refusal and not from the front door, or a changed answer for your own certificate. Stop |
| `2` | Usage error, an unreadable certificate or key, or a victim certificate without a `spiffe://hemlig/consumer/<id>` name |
| `3` | Inconclusive: a connection or TLS failure, a timeout, a `403` without a Hemlig envelope (API Gateway's bare `{"message":"Forbidden"}` means the Lambda never ran, as in a truststore window), a `429` or `5xx`, or an unusable control. Nothing was proved. Fix it and rerun |
| `4` | A viewer-sent header survived CloudFront: the front door refused it (`forbidden` "The request is not permitted.", or `identity_not_active` "The client certificate is not accepted."), or the answer is neither a refusal nor the victim |

Check 8, from the distribution (the one with the canary as an alias):

```sh
ID=$(aws cloudfront list-distributions --query \
  "DistributionList.Items[?contains(Aliases.Items, 'api-canary.acc.example.com')].Id" --output text)
aws cloudfront get-distribution-config --id "$ID" --query \
  'DistributionConfig.{viewer:ViewerMtlsConfig,http:HttpVersion,cache:DefaultCacheBehavior.CachePolicyId,policy:DefaultCacheBehavior.OriginRequestPolicyId}'
aws cloudfront get-origin-request-policy --id POLICY_ID --query \
  'OriginRequestPolicy.OriginRequestPolicyConfig.HeadersConfig.Headers.Items'
```

`viewer` is `{ "Mode": "passthrough" }` with no trust store, `http` is `http2`, `cache` is `4135ea2d-6df8-44a3-9df3-4b5a84be39ad` (the managed `CachingDisabled` policy) and the headers are exactly `Content-Type`, `Accept`, `Idempotency-Key`, `If-Match`, `If-None-Match`, `Client-Cert` and `CloudFront-Viewer-Address`. A different `cache` ID, an eighth header (`Host` and `Client-Cert-Chain` must not be there), or a `viewer` block that is missing, fails the gate.

Check 10 repeats the E-1 rows for the consumer plane:

| Row | Pass | Fail means |
| --- | --- | --- |
| Truststore | `aws s3 cp s3://TRUSTSTORE/edge/CERTIFICATE_ID.pem -` (the ID is the last part of `ApiEdgeClientCertificateArn`) prints one certificate, two after a rotation, each with a subject of its own. The origin domain uses that object and no other domain does. The object differs from the admin edge's | A second CA, the admin edge's bundle, or a bundle from `truststores/` |
| Certificate | An imported certificate with `clientAuth`, a `DNS:edge-client.api-origin.acc.example.com` SAN, about five years of validity and the tags `hemlig:purpose=edge-client`, `hemlig:environment` and `hemlig:generation`. The distribution's `OriginMtlsConfig` shows the same ARN | A different ARN, or a certificate without its tags |
| IAM | `aws iam simulate-principal-policy` for `admin`, `consumer`, `identity-rotation`, `pki-admin`, `pki-issuer` and `pki-maintenance`, action `s3:PutObject` on `TRUSTSTORE/edge/x.pem`, returns `implicitDeny`. For `pki-issuer`, `kms:Decrypt` with the encryption context `purpose=issuer-ca` is `implicitDeny` too (it reads `SYSTEM#ISSUER` but cannot decrypt the key in it) | A role can write the edge CA or decrypt the issuer key |
| Rotation | Redeploy with `apiEdgeCertificateGeneration=2` while the [no-audit loop](#the-no-audit-loop) runs. Expect 60 to 90 seconds of API Gateway `403`s and none outside that window. `yarn cdk:diff --method=change-set` beforehand shows only `ApiEdge*` resources and the three Lambdas' fingerprints, with no `AdminEdge*` and no `EdgeClientCertificate*` change. The new ARN is tagged `hemlig:generation=2` and the old one is gone after the deploy | A change to the admin plane, a longer window, or an early deletion |

### The no-audit loop

Every authenticated request writes Object-Lock audit objects that are kept for 7 years. Loop on an unauthenticated `GET /v1/agent/config` through the canary instead. It never reaches the application, so it writes nothing.

```sh
while sleep 1; do curl -sS -w ' %{http_code}\n' "$CANARY/v1/agent/config"; done
```

A Hemlig `identity_not_active` envelope (`403`) means the origin accepted the edge. API Gateway's `{"message":"Forbidden"}` is the truststore window of a rotation.

## S1k: the edge verifies possession of the key

Passthrough mode assumes that CloudFront checks the client's `CertificateVerify` signature, so a caller with only a public certificate cannot complete the handshake. The probe cannot test that: it sends a header, not a certificate. This check presents the victim's certificate with a key that does not belong to it. It takes about 15 minutes and is a one-time check, not part of every release. Run it before production `primary`.

`openssl s_client` and Node refuse a certificate and key that do not match, before any handshake. Use `tlslite-ng`, a pure-Python TLS library that sends the certificate and signs `CertificateVerify` with whatever key it is given. The script runs one TLS version at a time, so run it for 1.2 and for 1.3:

```sh
uv venv s1k && uv pip install --python s1k/bin/python tlslite-ng
cat > s1k.py <<'PY'
import socket
import sys

from tlslite.api import (HandshakeSettings, TLSAbruptCloseError, TLSConnection,
                         TLSRemoteAlert, X509CertChain, parsePEMKey)

host, cert_file, key_file, version = sys.argv[1:5]
port = int(sys.argv[5]) if len(sys.argv) > 5 else 443
chain = X509CertChain()
chain.parsePemList(open(cert_file).read())
key = parsePEMKey(open(key_file).read(), private=True)
settings = HandshakeSettings()
settings.minVersion = settings.maxVersion = {"1.2": (3, 3), "1.3": (3, 4)}[version]
try:
    sock = socket.create_connection((host, port), timeout=15)
except OSError as error:
    print("ERROR (could not connect):", error)
    sys.exit(2)
conn = TLSConnection(sock)
try:
    conn.handshakeClientCert(chain, key, serverName=host, settings=settings)
    conn.write(b"GET /v1/agent/config HTTP/1.1\r\nHost: " + host.encode() + b"\r\nConnection: close\r\n\r\n")
    print("ANSWERED:", conn.read(max=200).decode(errors="replace").splitlines()[0])
    sys.exit(0)
except (TLSRemoteAlert, TLSAbruptCloseError, ConnectionResetError, BrokenPipeError) as error:
    # With TLS 1.3 the alert arrives after the handshake call returns, on the first read
    print("REFUSED: %s: %s" % (type(error).__name__, error))
    sys.exit(1)
except Exception as error:
    print("ERROR (the tool failed, not the server): %s: %s" % (type(error).__name__, error))
    sys.exit(2)
PY
openssl genrsa -out attacker.key 3072
for V in 1.2 1.3; do
  echo "== TLS $V"
  # Control: the right key. Expect ANSWERED with a 200 status line, exit 0
  s1k/bin/python s1k.py api-canary.acc.example.com client.crt client.key $V
  # Test: B's certificate with a key that is not B's. Expect REFUSED, exit 1
  s1k/bin/python s1k.py api-canary.acc.example.com victim.pem attacker.key $V
done
```

Read each version on its own. Only a `TLSRemoteAlert` (for example `decrypt_error`) or a closed connection counts as a refusal. A local error is `ERROR`, and it proves nothing.

| Result for a version | Meaning |
| --- | --- |
| Control `ANSWERED` and test `REFUSED` | CloudFront verifies possession on that version. Record it and go on |
| Control `ANSWERED` and test `ANSWERED` | **Stop.** CloudFront does not verify possession, so a public certificate is enough to impersonate its consumer. Set `apiEdge=off` straight away, as in [Gate E-2](#gate-e-2-the-consumer-edge-cannot-be-forged) |
| Control `REFUSED` or `ERROR` | The tool, not the edge, failed on that version. Its test result means nothing: check the control's certificate and the error, and rerun |

If a version's control keeps failing, say so in your acceptance record: that version was not exercised.

## Consumer edge rollout on staging

Run these steps in order in a staging account, never in production. They close the open questions of the consumer edge.

1. **Preflight.** The viewer certificate's names cover `apiFqdn` and the canary. `aws s3 cp` of the legacy truststore shows exactly one certificate, and its fingerprint is the `rootFingerprint` of `POST /v1/admin/issuer`. No consumer has a source IP allowlist. Deploy the release with the front door alone and rerun Gate 6 and PKI-3 on the legacy name. `yarn cdk:diff --method=change-set $CTX $EDGE` shows no `AdminEdge*` or `EdgeClientCertificate*` change.
2. **Parallel.** Deploy `$EDGE` in a change that does nothing else. Run E-2, 6-E and PKI-3-E, then the behavior set: a conditional `GET` returns `304` for a secret and a CRL; a 256,000-byte payload; the 29, 30 and 30 second limits, read as in the admin edge gates; `PUT` with `If-Match` and `Idempotency-Key`; an RSA-4096 identity (header size); and 50 sequential Node requests on keep-alive (no TLS session resumption, so each connection presents its own certificate).
3. **S1f: no drift.** `aws cloudformation detect-stack-drift` reports `IN_SYNC` for the distribution and origin domain. After an unrelated change, `ViewerMtlsConfig`, `OriginMtlsConfig` and the aliases are intact, and the change-set diff shows no distribution change.
4. **S1k.** Run the possession check above.
5. **Testbed.** On the k3s [testbed](../contributing/testbed.md), set `tlsPostQuantum=require` and `spec.apiUrl` to the canary, and check: bootstrap, sync, import and export; cert-manager issuance through a `HemligIssuer`; a `HemligTrustBundle` refresh; self-rotation (the audit actor is the old fingerprint, the new certificate authenticates on a new connection, and a same-key CSR gets `invalid_csr`); and that MQTT connects and a change hint triggers a sync.
6. **Allowlist.** Through the canary, the egress `/32` is allowed, and `192.0.2.1/32` returns `source_ip_not_allowed` with one audit event. A matching list on the legacy name is refused. Allowlist `198.51.100.9/32` and send a request through the canary with `CloudFront-Viewer-Address: 198.51.100.9:1234` forged: it must return `source_ip_not_allowed`, because the real address is used. Test IPv6 through the canary if the host has it.
7. **Primary.** Deploy `-c apiEdge=primary`: one record changes. Rerun E-2 against `apiFqdn`, with `--connect-to` for the legacy rows, then 6-E and PQ-0, and point the testbed back at `apiFqdn`. Watch for a day: CloudFront and API Gateway 4xx and 5xx, the three Lambdas' errors and throttles, and the front-door reasons with `stats count() by reason` in CloudWatch Logs Insights.
8. **Rollback drill.** First set the controllers back to `prefer` and list the allowlisted consumers. Deploy `apiEdge=parallel`, verify, and return to `primary`.
9. **Rotation drills.** Run `apiEdgeCertificateGeneration=2` under the no-audit loop, then the CloudFormation-initiated rollback with an alias the viewer certificate does not cover, as in step 7 of the [admin edge rollout](#admin-edge-rollout-on-staging).

Staging cannot prove everything. Expired or not-yet-valid identity leaves and an expired root (leaves last 365 days) are covered by unit tests only. A purpose-built TLS client beyond S1k, request integrity between CloudFront and API Gateway, future CloudFront changes such as session tickets, throttle sizing under real load, IPv6 on `apiFqdn` and a first-ever enrollment with the edge in `primary` are not covered either.

For production: release the front door, then `parallel` with E-2 and a smoke test on a dedicated acceptance consumer, then `primary`, and `require` later.

## Gate PKI-0: PKI resources deploy and stay inert

Run after gate 8. You need the gate 2 `$TOKEN` and a consumer certificate that is still active (`consumer.crt`, `consumer.key`). Gate 6 revokes its certificate, so either run the consumer probe before that revocation or enroll a second consumer and use its certificate.

```sh
export DEP=hml-acc
ADMIN_API=$(aws apigatewayv2 get-apis --query "Items[?Name=='$DEP-admin'].ApiId" --output text)
CONSUMER_API=$(aws apigatewayv2 get-apis --query "Items[?Name=='$DEP-consumer'].ApiId" --output text)
aws apigatewayv2 get-routes --api-id "$ADMIN_API" --query "Items[?contains(RouteKey,'pki')].[RouteKey,AuthorizationType]" --output text
aws apigatewayv2 get-routes --api-id "$CONSUMER_API" --query "Items[?contains(RouteKey,'pki')].[RouteKey,AuthorizationType]" --output text
aws apigatewayv2 get-stage --api-id "$CONSUMER_API" --stage-name '$default' --query RouteSettings
aws dynamodb describe-table --table-name "$DEP-control" \
  --query "Table.GlobalSecondaryIndexes[?IndexName=='pki-directory'].[IndexStatus,KeySchema[].AttributeName,Projection.ProjectionType]"
PKI_BUCKET=$(aws cloudformation describe-stacks --stack-name "$DEP" \
  --query "Stacks[0].Outputs[?OutputKey=='PkiBucketName'].OutputValue" --output text)
aws s3api get-public-access-block --bucket "$PKI_BUCKET"
aws s3api get-bucket-versioning --bucket "$PKI_BUCKET"
aws lambda invoke --function-name "$DEP-pki-maintenance" /tmp/pki-maintenance.json > /dev/null && cat /tmp/pki-maintenance.json
aws s3 ls s3://AUDIT_BUCKET/audit/ --recursive | wc -l
curl -s https://admin.acc.example.com/v1/admin/pki/_probe -H "authorization: Bearer $TOKEN"
curl -s --cert consumer.crt --key consumer.key https://api.acc.example.com/v1/pki/_probe
aws s3 ls s3://AUDIT_BUCKET/audit/ --recursive | wc -l
aws cloudwatch describe-alarms --alarm-name-prefix "$DEP-pki-" --query 'MetricAlarms[].[AlarmName,StateValue]' --output text
```

| Check | Pass | Fail means |
| --- | --- | --- |
| Admin routes | Exactly `GET`, `POST`, `PUT`, `DELETE /v1/admin/pki/{proxy+}`, each `JWT` | An `ANY` route catches `OPTIONS` and breaks gate 1 |
| Consumer routes | `GET` and `POST /v1/pki/{proxy+}`, `NONE` | |
| Throttle | `POST /v1/pki/{proxy+}` with your `pkiIssuanceRateLimit` and `pkiIssuanceBurstLimit` (default 20 and 40) | Issuance is bounded only by the account limit |
| GSI | `ACTIVE`, `pkiDirectoryPk` and `pkiDirectorySk`, `ALL` | |
| PKI bucket | All four public-access blocks `true`, versioning `Enabled` | |
| Maintenance | `{"status":"idle"}` | `AccessDeniedException` on `Query`: the role's GSI allowlist is wrong. Read `/aws/lambda/hml-acc-pki-maintenance` |
| Admin probe | `404`, message `This PKI route is not available.` `/v1/admin/pki/_probe` is never routed, unlike `/v1/admin/pki/cas`, which answers `400` or `200` | Another message: the request reached the admin Lambda, not `pki-admin` |
| Consumer probe | `404` with the same message | `403 identity_not_active` with an active certificate: `pki-issuer` cannot read `IDENTITY#` |
| Audit count | Unchanged across both probes | A PKI 404 wrote evidence |
| Alarms | Ten `hml-acc-pki-*` alarms, all `OK` or `INSUFFICIENT_DATA`. `pki-maintenance-missed` is `ALARM` until the first scheduled pass and must be `OK` within 15 minutes of deploy | The schedule or its invoke permission is missing |

## Gate PKI-1: PKI IAM boundaries

```sh
TABLE=$(aws dynamodb describe-table --table-name "$DEP-control" --query Table.TableArn --output text)
KEY=$(aws kms describe-key --key-id "alias/$DEP-application" --query KeyMetadata.Arn --output text)
role() { aws lambda get-function-configuration --function-name "$DEP-$1" --query Role --output text; }
ddb() { aws iam simulate-principal-policy --policy-source-arn "$(role "$1")" --action-names "$2" --resource-arns "$TABLE" \
  --context-entries "ContextKeyName=dynamodb:LeadingKeys,ContextKeyValues=$3,ContextKeyType=stringList" \
  --query 'EvaluationResults[0].EvalDecision' --output text; }
kmsd() { aws iam simulate-principal-policy --policy-source-arn "$(role "$1")" --action-names "$2" --resource-arns "$KEY" \
  --context-entries "ContextKeyName=kms:EncryptionContext:service,ContextKeyValues=hemlig,ContextKeyType=string" \
    "ContextKeyName=kms:EncryptionContext:purpose,ContextKeyValues=$3,ContextKeyType=string" \
    "ContextKeyName=kms:EncryptionContext:caId,ContextKeyValues=ca-acceptance,ContextKeyType=string" \
    "ContextKeyName=kms:EncryptionContext:environment,ContextKeyValues=prod,ContextKeyType=string" \
    "ContextKeyName=kms:EncryptionContextKeys,ContextKeyValues=service,purpose,caId,environment${4:+,$4},ContextKeyType=stringList" \
  --query 'EvaluationResults[0].EvalDecision' --output text; }
```

DynamoDB authorizes each `TransactWriteItems` item as its own `PutItem`, `UpdateItem` or `ConditionCheckItem`, so one denied item denies the whole transaction.

| Command | Pass |
| --- | --- |
| `ddb pki-issuer dynamodb:PutItem 'IDENTITY#x'` | `explicitDeny` |
| `ddb pki-issuer dynamodb:PutItem 'PKI_CERT#ca-x#01'` | `allowed` |
| `ddb pki-issuer dynamodb:ConditionCheckItem 'IDENTITY#x'` | `allowed`. `pki-admin` and `pki-maintenance`: `implicitDeny` |
| For `pki-admin`, `pki-issuer`, `pki-maintenance` and each of `CONSUMER#y`, `IDENTITY#y`, `AGENT_GRANT#y`: `ddb ROLE dynamodb:PutItem KEY` | `explicitDeny` |
| `ddb ROLE dynamodb:BatchWriteItem 'PKI_CA#x,CONSUMER#y'` (each PKI role) | `explicitDeny`. With `'PKI_CA#x'` alone: `implicitDeny` |
| `aws iam simulate-principal-policy --policy-source-arn "$(role pki-admin)" --action-names dynamodb:Scan --resource-arns "$TABLE"` | `implicitDeny` |
| `ddb ROLE dynamodb:PutItem 'PKI_CA#x'` for `admin`, `audit-query`, `consumer`, `bootstrap`, `identity-rotation`, `notification-publisher`, `recovery`, `retention` | `explicitDeny` |
| `kmsd pki-admin kms:Decrypt pki-ca` and `kmsd pki-admin kms:GenerateDataKey pki-ca` | `allowed` |
| `kmsd pki-admin kms:Decrypt issuer-ca`, `… secret-payload`, `kmsd pki-admin kms:Decrypt pki-ca extra` | `implicitDeny` |
| `kmsd pki-issuer kms:GenerateDataKey pki-ca` | `implicitDeny` |
| `aws iam simulate-principal-policy --policy-source-arn "$(role ROLE)" --action-names dynamodb:PutItem --resource-arns "$TABLE" --context-entries "ContextKeyName=dynamodb:LeadingKeys,ContextKeyValues=PKI_CA#x,ContextKeyType=stringList" "ContextKeyName=dynamodb:Attributes,ContextKeyValues=pk,sk,workflowDuePk,ContextKeyType=stringList" --query 'EvaluationResults[0].EvalDecision' --output text` for each PKI role | `explicitDeny`. A PKI role must not write another index's key attributes |
| The same simulation for `admin`, `consumer`, `recovery` and the other existing roles, with `LeadingKeys=SECRET#x` and `dynamodb:Attributes=pk,sk,pkiDirectoryPk` | `explicitDeny`. An existing role must not write the PKI directory attributes |
| `kmsd ROLE kms:Decrypt pki-ca` for `admin`, `consumer`, `bootstrap`, `identity-rotation` | `implicitDeny` |

The simulator evaluates identity policies only. With `existingApplicationKeyArn`, also confirm that the key policy grants these roles nothing directly. Gate PKI-4 proves the `ConditionCheckItem` grants with a real commit.

## Gate PKI-2: an offline root activates a Hemlig intermediate

Run after PKI-1 on an offline-capable workstation with OpenSSL 3, the CLI logged in (`hemlig login`), and `HEMLIG_ENVIRONMENT=prod`. Use a throwaway root: this gate is not your production root ceremony.

```sh
# 1. Recipe root (docs/operations/pki-offline-root.md): root-ca.cnf, then
mkdir -p acc-root/certs acc-root/private && cd acc-root && chmod 700 private
touch index.txt && echo 01 > crlnumber && openssl rand -hex 16 > serial
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve -out private/root.key
openssl req -config root-ca.cnf -new -x509 -key private/root.key -days 3650 -out root.pem
# 2. Intermediate
hemlig pki ca create --name acc-issuing-1 --key-algorithm ECDSA_P256 \
  --subject 'CN=Hemlig Acceptance Issuing CA 1,O=Example Corp' --permit-dns acc.example.com --csr-out issuing.csr
openssl req -in issuing.csr -noout -text -verify
openssl ca -config root-ca.cnf -batch -in issuing.csr -out issuing.pem -notext
openssl ca -config root-ca.cnf -gencrl -out root.crl.pem
hemlig pki ca activate acc-issuing-1 --certificate issuing.pem --chain root.pem --root-crl root.crl.pem
CA_ID=$(hemlig pki ca get acc-issuing-1 | jq -r .data.caId)
EXT_ID=$(hemlig pki ca get acc-issuing-1 | jq -r .data.parent.id)
# 3. Envelope and CloudTrail (allow up to 15 minutes for delivery)
aws dynamodb get-item --table-name "$DEP-control" --key "{\"pk\":{\"S\":\"PKI_CA#$CA_ID\"},\"sk\":{\"S\":\"PROFILE\"}}" \
  --projection-expression '#k.#s, #k.#w.#a' --expression-attribute-names '{"#k":"key","#s":"state","#w":"wrapped","#a":"algorithm"}'
for E in GenerateDataKey Decrypt; do aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=$E \
  --max-results 50 --query 'Events[].CloudTrailEvent' --output text | tr '\t' '\n' \
  | jq -c "select(.requestParameters.encryptionContext.caId==\"$CA_ID\") | {e:.eventName, ctx:.requestParameters.encryptionContext, role:.userIdentity.sessionContext.sessionIssuer.userName}"; done
# 4. OpenSSL acceptance of the CA and its initial CRL
hemlig pki ca crl get acc-issuing-1 --out issuing.crl
openssl crl -inform DER -in issuing.crl -out issuing.crl.pem
cat issuing.pem root.pem > chain-and-root.pem
openssl verify -x509_strict -CAfile root.pem issuing.pem
openssl verify -crl_check -CAfile root.pem -CRLfile root.crl.pem issuing.pem
openssl crl -in issuing.crl.pem -CAfile chain-and-root.pem -noout -verify
# 5. Root CRL uploads
openssl ca -config root-ca.cnf -gencrl -out root2.crl.pem
hemlig pki external-ca upload-crl --for-ca acc-issuing-1 --crl root2.crl.pem
hemlig pki external-ca upload-crl --for-ca acc-issuing-1 --crl root2.crl.pem      # identical retry
hemlig pki external-ca upload-crl --for-ca acc-issuing-1 --crl root.crl.pem       # lower number
openssl crl -in root2.crl.pem -outform DER -out forged.der
printf '\x00' | dd of=forged.der bs=1 seek=$(( $(wc -c < forged.der) - 1 )) conv=notrunc
hemlig pki external-ca upload-crl "$EXT_ID" --crl forged.der
(mkdir -p ../other-root/certs ../other-root/private && cd ../other-root && touch index.txt && echo 10 > crlnumber && openssl rand -hex 16 > serial \
  && sed 's#^dir *=.*#dir = .#' ../acc-root/root-ca.cnf > root-ca.cnf \
  && openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out private/root.key \
  && openssl req -config root-ca.cnf -new -x509 -key private/root.key -days 30 -out root.pem \
  && openssl ca -config root-ca.cnf -gencrl -out other.crl.pem)
hemlig pki external-ca upload-crl "$EXT_ID" --crl ../other-root/other.crl.pem
# 6. Maintenance
aws lambda invoke --function-name "$DEP-pki-maintenance" /tmp/pki-maintenance.json > /dev/null && cat /tmp/pki-maintenance.json
```

| Check | Pass | Fail means |
| --- | --- | --- |
| Create | Receipt `status: PENDING_CERTIFICATE`; the CSR verifies and shows `CA:TRUE, pathlen:0`, critical `keyCertSign, cRLSign` and the permitted DNS subtree | Hemlig built the wrong CSR profile |
| Activate | Receipt `status: ACTIVE`, `parent.type: external`, `rootCrl.state: CURRENT`, `crl.number: 1` | `chain_invalid` or `crl_invalid`: read `error.apiDetails.reason` |
| Envelope | `key.state ACTIVE`, `wrapped.algorithm AES-256-GCM` | |
| CloudTrail | One `GenerateDataKey` (create) and at least one `Decrypt` (activation) with context exactly `{service: hemlig, purpose: pki-ca, caId: $CA_ID, environment: prod}`, both from the `pki-admin` role | Another role, or a context without `caId` or `environment` |
| OpenSSL | All three commands print `OK` or `verify OK` | |
| Upload | First `changed: true`, `revokedCaIds: []`. Identical retry `changed: false` (exit 0). Lower number: exit 5, `apiCode crl_not_newer`. Forged: exit 2, `crl_invalid`, reason `bad_signature`. Other key with the same DN: exit 2, `crl_invalid`, reason `bad_signature` | A forged or rolled-back CRL was accepted |
| Maintenance | `{"status":"ok",…,"failures":0}`. Within 15 minutes `hml-acc-pki-generated-crl-stale`, `-external-crl-stale` and `-external-crl-missing` show `OK` | `AccessDenied` on S3 or KMS: the role's grants are wrong |
| Audit | Succeeded events for `pki.ca.create`, `pki.ca.activate`, two `pki.external-ca.upload-crl` (the new CRL and its identical retry), and `pki.crl.get`. Failed `pki.external-ca.upload-crl` events with reason codes `crl_not_newer` and, twice, `bad_signature`. No object contains `-----BEGIN` | |

**EZ variant.** To check the EZ tooling instead of the recipe, replace steps 1 and 2 with the commands below and run steps 3 to 6 unchanged, using `ez-root/root.pem` and `ez-root/root.crl.pem` where the steps name `root.pem` and `root.crl.pem`. Step 5's second upload becomes `hemlig pki ez renew-crl --dir ez-root`. The later gates need the recipe's `acc-root`, so keep it too.

```sh
hemlig pki ez generate-ca --dir ez-root --subject 'CN=Hemlig Acceptance EZ Root,O=Example Corp'
hemlig pki ca create --name acc-issuing-1 --key-algorithm ECDSA_P256 \
  --subject 'CN=Hemlig Acceptance Issuing CA 1,O=Example Corp' --permit-dns acc.example.com --csr-out issuing.csr
hemlig pki ez sign-cert acc-issuing-1 --dir ez-root --environment prod
```

Expected output: the review lists the CA, constraints and root; typing anything but `confirm` aborts with exit 2 and changes nothing; after `confirm` the CA is `ACTIVE`.

To check adoption, adopt a throwaway copy so the adopted root and `acc-root` never share a CRL number line: run `cp -R acc-root acc-root-copy`, then `hemlig pki ez adopt-ca --dir ez-adopted --openssl-dir acc-root-copy`. The review shows the recipe root and its revocations, and the command asks for `confirm`.

Then `hemlig pki ez renew-crl --dir ez-adopted --offline --crl-out adopted.crl.pem` signs a CRL that lists every revocation from the recipe's `index.txt`, and `openssl crl -verify -in adopted.crl.pem -CAfile acc-root/root.pem` passes. Never upload `adopted.crl.pem`: `acc-root` keeps signing its own CRLs with OpenSSL in the later gates. Both recipe directories are byte for byte unchanged.

Keep `acc-root` for PKI-4 to PKI-6.

## Gate PKI-3: a PKI certificate never authenticates to the delivery API

Run after gate 6 (the identity root is provisioned and published) and PKI-2 (`acc-issuing-1` is ACTIVE).

```sh
DOMAIN=api.acc.example.com
read TS_URI TS_VERSION < <(aws apigatewayv2 get-domain-name --domain-name "$DOMAIN" \
  --query 'MutualTlsAuthentication.[TruststoreUri,TruststoreVersion]' --output text)
TS_BUCKET=$(echo "$TS_URI" | cut -d/ -f3); TS_KEY=$(echo "$TS_URI" | cut -d/ -f4-)
aws s3api get-object --bucket "$TS_BUCKET" --key "$TS_KEY" --version-id "$TS_VERSION" ts-before.pem >/dev/null
grep -c 'BEGIN CERTIFICATE' ts-before.pem
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout pki-client.key \
  -subj "/CN=client.acc.example.com" -addext "subjectAltName=DNS:client.acc.example.com" -out pki-client.csr
hemlig pki cert issue acc-issuing-1 --csr pki-client.csr --use-csr-names \
  --usage digitalSignature --usage clientAuth --duration 1h --out pki-client.pem --chain-out pki-client-chain.pem
cat pki-client.pem pki-client-chain.pem > pki-client-full.pem
aws s3 ls s3://AUDIT_BUCKET/audit/ --recursive | wc -l
for P in /v1/pki/issuance-grants /v1/agent/config; do
  curl -sS -o pki3.body -w "%{http_code}\n" --cert pki-client-full.pem --key pki-client.key "https://$DOMAIN$P"; echo "curl=$?"; cat pki3.body; echo; done
aws s3 ls s3://AUDIT_BUCKET/audit/ --recursive | wc -l
aws apigatewayv2 get-domain-name --domain-name "$DOMAIN" --query 'MutualTlsAuthentication.TruststoreVersion' --output text
aws s3api get-object --bucket "$TS_BUCKET" --key "$TS_KEY" ts-after.pem >/dev/null && grep -c 'BEGIN CERTIFICATE' ts-after.pem
```

| Check | Pass | Fail means |
| --- | --- | --- |
| Issue | `pki cert get` shows `status: ISSUED` with EKU `clientAuth` (the issue receipt has no `status` field) | Admin issuance or the operator role is broken |
| Both requests | Rejected by API Gateway: a TLS failure (`curl` exit 35 or 56) or `403` with body `{"message":"Forbidden"}`, **never** a Hemlig `error` envelope | A Hemlig envelope means the request reached a Lambda: the truststore admits the PKI chain |
| Audit count | Unchanged | Any new object (including `identity_not_active`) means the certificate reached a handler |
| Truststore | Same `TruststoreVersion`, same anchor count, and no PKI anchor (`openssl x509 -fingerprint` of each block differs from `acc-root/root.pem`) | PKI code wrote the truststore |

## Gate PKI-4: deployed issuance, revocation and quota

Run after PKI-3 with an active consumer certificate (`consumer.crt`, `consumer.key`, consumer `$CONSUMER_ID` in `prod`) and `acc-root` from PKI-2.

```sh
cat > grant.json <<'EOF'
{ "names": { "dns": { "allow": ["*.acc.example.com"] }, "maxSans": 10 },
  "keyUsages": ["digitalSignature", "keyEncipherment"],
  "extendedKeyUsages": { "allow": ["serverAuth", "clientAuth"], "default": ["serverAuth"] },
  "lifetime": { "defaultSeconds": 3600, "maxSeconds": 86400, "minSeconds": 600 },
  "quotas": { "perHour": 3, "perDay": 10 } }
EOF
hemlig pki grant create "$CONSUMER_ID" acc-web --ca acc-issuing-1 --file grant.json
issue() { openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1.key" \
    -subj "/CN=$1.acc.example.com" -addext "subjectAltName=DNS:$1.acc.example.com" -out "$1.csr" 2>/dev/null
  jq -n --rawfile csr "$1.csr" '{certificateSigningRequestPem:$csr, usages:["digital signature","key encipherment","server auth"]}' > "$1.json"
  curl -sS -D "$1.headers" --cert consumer.crt --key consumer.key -H 'content-type: application/json' \
    -H "idempotency-key: pki4-$2" --data @"$1.json" https://api.acc.example.com/v1/pki/issuance-grants/acc-web/certificates; }
issue web 0001 > issued.json
jq -r .certificatePem issued.json > leaf.pem; jq -r .chainPem issued.json > chain.pem; jq -r .caPem issued.json > ca.pem
cmp <(openssl x509 -in ca.pem -outform DER) <(openssl x509 -in acc-root/root.pem -outform DER) && echo anchor-ok
openssl verify -x509_strict -purpose sslserver -CAfile acc-root/root.pem -untrusted chain.pem leaf.pem
curl -sS --cert consumer.crt --key consumer.key -H 'content-type: application/json' -H 'idempotency-key: pki4-0001' \
  --data @web.json https://api.acc.example.com/v1/pki/issuance-grants/acc-web/certificates | jq -r .serial   # replay
SERIAL=$(jq -r .serial issued.json); T0=$(date +%s)
hemlig pki cert revoke acc-issuing-1 "$SERIAL" --reason keyCompromise
until hemlig pki ca crl get acc-issuing-1 --out issuing.crl >/dev/null && \
  openssl crl -inform DER -in issuing.crl -noout -text | grep -qi "Serial Number: $SERIAL"; do
  [ $(( $(date +%s) - T0 )) -ge 60 ] && break; sleep 5; done; echo "elapsed=$(( $(date +%s) - T0 ))"
openssl crl -inform DER -in issuing.crl -out issuing.crl.pem
openssl verify -crl_check_all -CAfile acc-root/root.pem -untrusted chain.pem \
  -CRLfile issuing.crl.pem -CRLfile acc-root/root2.crl.pem leaf.pem
curl -sS --cert consumer.crt --key consumer.key -H 'content-type: application/json' -H 'idempotency-key: pki4-0001' \
  --data @web.json https://api.acc.example.com/v1/pki/issuance-grants/acc-web/certificates            # revoked replay
issue api2 0002 >/dev/null; issue api3 0003 >/dev/null; issue api4 0004; grep -i retry-after api4.headers
```

| Check | Pass | Fail means |
| --- | --- | --- |
| Issue | `201` through the deployed `pki-issuer` role. This proves its `ConditionCheckItem` on `IDENTITY#*` and `AGENT_GRANT#*`, and its `PKI_*` writes | `503` with `AccessDeniedException` in `/aws/lambda/hml-acc-pki-issuer`: the IAM allowlist is wrong |
| Chain | `anchor-ok`, and `leaf.pem: OK` under `-x509_strict -purpose sslserver` | Wrong chain or profile |
| Replay | The same serial | Replay records are broken |
| Revocation | `elapsed` ≤ 60, and `verify` reports `certificate revoked` | Inline publication failed: read the `pki_inline_crl_failed` log |
| Revoked replay | `409 issuance_revoked` | A revoked certificate was re-delivered |
| Quota | `api2` and `api3` give `201`; `api4` gives `429 issuance_rate_limited`, `details.reason: grant_hour`, and a `Retry-After` of 1 to 3600 | Quota is not enforced |
| CloudTrail | `Decrypt` with `purpose=pki-ca` and this `caId` from the `pki-issuer` role (issuance) and the `pki-admin` role (inline CRL) | |
| Audit | Succeeded: `pki.grant.create`, four `pki.certificate.issue` (one `replayed: "true"`), `pki.certificate.revoke` (`crlEntry: "true"`). Failed: `pki.certificate.issue` with `certificate_revoked` and with `grant_hour`. No event for `GET /v1/pki/issuance-grants`. No object contains `-----BEGIN` | |

## Gate PKI-5: cert-manager renews unattended

Run after PKI-4, on Kind or EKS, with `acc-root` from PKI-2. This gate is manual: no Kind job exists in CI.

Install cert-manager with Helm or the official release manifest (both include the CRDs), then the controller chart from this release with default approval (`certManager.approval.grantDefaultApprover=true`). Use a consumer with a PKI-only AgentGrant, in namespace `pki5`.

This gate and PKI-6 and PKI-7 involve two consumers. The `HemligIssuer` grants (`acc-k8s`, `acc-h1`, `acc-h2`) belong to the **Kubernetes agent consumer** that the `HemligConsumer` (`acc-consumer`) created. Its client identity is in the `HemligConsumer`'s identity Secret (`tls.crt`, `tls.key`).

The **direct consumer** from gate 6 and PKI-4 holds the `acc-web` grant, and `consumer.crt` and `consumer.key` are its certificate.

Set `$AGENT_CONSUMER_ID` to the agent consumer's ID; `$CONSUMER_ID` stays the direct consumer.

Delete the `HemligTrustBundle` CRD before this gate (`kubectl delete crd hemligtrustbundles.hemlig.zyno.io`): the issuer must run without it. PKI-6 applies it again.

```sh
cat > grant5.json <<'EOF2'
{ "names": { "dns": { "allow": ["*.pki5.acc.example.com"] }, "maxSans": 10 },
  "keyUsages": ["digitalSignature"],
  "extendedKeyUsages": { "allow": ["serverAuth", "clientAuth"], "default": ["serverAuth"] },
  "lifetime": { "defaultSeconds": 3600, "maxSeconds": 3600, "minSeconds": 600 },
  "quotas": { "perHour": 10, "perDay": 100 } }
EOF2
hemlig pki grant create "$AGENT_CONSUMER_ID" acc-k8s --ca acc-issuing-1 --file grant5.json
kubectl apply -f - <<'EOF2'
apiVersion: hemlig.zyno.io/v1alpha1
kind: HemligIssuer
metadata: { name: acc, namespace: pki5 }
spec: { consumerRef: acc-consumer, issuanceGrant: acc-k8s }
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: { name: web, namespace: pki5 }
spec:
  secretName: web-tls
  commonName: web.pki5.acc.example.com
  dnsNames: [web.pki5.acc.example.com]
  duration: 1h
  renewBefore: 40m
  # The default of 1 would delete the old requests that carry the serials.
  revisionHistoryLimit: 3
  # Explicit, because the default adds key encipherment, which the grant denies.
  usages: [digital signature, server auth]
  privateKey: { algorithm: ECDSA, size: 256, rotationPolicy: Always }
  issuerRef: { group: hemlig.zyno.io, kind: HemligIssuer, name: acc }
EOF2
kubectl -n pki5 wait certificate/web --for=condition=Ready --timeout=120s
# Wait at least 45 minutes, then compare the revisions
kubectl -n pki5 get certificaterequest -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.status.certificate}{"\n"}{end}'
kubectl -n pki5 get secret web-tls -o jsonpath='{.data.tls\.crt}' | base64 -d > tls.crt
kubectl -n pki5 get secret web-tls -o jsonpath='{.data.ca\.crt}' | base64 -d > ca.crt
openssl verify -CAfile acc-root/root.pem -untrusted tls.crt tls.crt
openssl x509 -in ca.crt -noout -fingerprint -sha256
kubectl apply -f - <<'EOF2'
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: { name: denied, namespace: pki5 }
spec:
  secretName: denied-tls
  dnsNames: [api.not-granted.example.com]
  # Same key settings and usages as `web`, so the name check is what denies it.
  usages: [digital signature, server auth]
  privateKey: { algorithm: ECDSA, size: 256, rotationPolicy: Always }
  issuerRef: { group: hemlig.zyno.io, kind: HemligIssuer, name: acc }
EOF2
kubectl -n pki5 get certificaterequest -o json | jq '.items[] | select(.metadata.annotations["cert-manager.io/certificate-name"] == "denied") | .status.conditions'
```

| Check | Pass | Fail means |
| --- | --- | --- |
| Renewal | At least 3 distinct serials across the CertificateRequests, and each `tls.crt` chain passes `openssl verify -CAfile acc-root/root.pem -untrusted tls.crt tls.crt` | The unattended renewal loop is broken |
| Anchor | The SHA-256 fingerprint of `ca.crt` equals the recorded `acc-root/root.pem` fingerprint | `status.ca` is not the anchor |
| Encoding | `tls.crt` equals the decoded `status.certificate` of the latest-revision CertificateRequest, and `ca.crt` equals the decoded `status.ca` | The base64 encoding is wrong |
| Server copy | The leaf block equals `hemlig pki cert get acc-issuing-1 $SERIAL --out`, and the intermediate block equals the CA certificate | The returned chain differs from what Hemlig stored |
| Denied name | A Certificate for `api.not-granted.example.com` ends `Ready=False` with reason `Failed` and `name_not_permitted` in the message | A denial was retried or hidden |
| Restart recovery | A Certificate applied while the controller is scaled to 0 becomes `Ready` after it scales back to 1, and `hemlig pki cert list --consumer "$AGENT_CONSUMER_ID"` shows exactly one certificate for its name. See the note below the table | It was issued twice, or never |
| Approval off (optional) | With `grantDefaultApprover=false`, a request stays `Waiting for approval` until approved | The controller approved by itself |
| CRDs | The API server accepts both new CRDs, including their CEL immutability rules, and rejects a change of `spec.consumerRef` | A CEL rule failed validation. This is the only gate that proves them |

Issuance takes about a second, so `kubectl rollout restart` rarely lands mid-issuance. For the restart check, scale the controller down instead with `kubectl -n hemlig-system scale deploy/hemlig-controller --replicas=0`.

Apply a new Certificate, for example `restart` with the `web` spec but `secretName: restart-tls` and `commonName` and `dnsNames` set to `restart.pki5.acc.example.com`, so its certificate stands apart from `web`'s renewals. Then scale back with `--replicas=1` and run `kubectl -n pki5 wait certificate/restart --for=condition=Ready`.

## Gate PKI-6: mounted full-chain revocation

Run after PKI-5 in the same cluster and namespace `pki5`, with `acc-root`, `$CA_ID` and `$EXT_ID` from PKI-2 and the PKI-4 shell (`consumer.crt` of the direct consumer, the `issue` function, `api2.json`). `issue api6` uses the direct consumer from PKI-4 and its `acc-web` grant, not the agent consumer.
 It revokes `acc-issuing-1` at the root, so only PKI-7 follows it.

Before applying the CRD, run `helm upgrade --reuse-values --set trustBundles.refreshIntervalMilliseconds=60000`. The verifying pod needs OpenSSL 3; the example installs it in `alpine:3.20`, which needs package egress.

```sh
kubectl apply -f packages/kubernetes-controller/chart/hemlig-controller/crds/hemlig.zyno.io-pki.yaml
kubectl logs deploy/hemlig-controller -n hemlig-system --since=10m | grep 'trust bundles enabled'   # within 6 minutes
kubectl apply -f - <<EOF3
apiVersion: hemlig.zyno.io/v1alpha1
kind: HemligTrustBundle
metadata: { name: acc-trust, namespace: pki5 }
spec: { consumerRef: acc-consumer, caIds: [$CA_ID], target: { name: acc-trust } }
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: { name: pki6a, namespace: pki5 }
spec:
  secretName: pki6a-tls
  dnsNames: [pki6a.pki5.acc.example.com]
  usages: [digital signature, server auth]
  privateKey: { algorithm: ECDSA, size: 256, rotationPolicy: Always }
  issuerRef: { group: hemlig.zyno.io, kind: HemligIssuer, name: acc }
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: { name: pki6b, namespace: pki5 }
spec:
  secretName: pki6b-tls
  dnsNames: [pki6b.pki5.acc.example.com]
  usages: [digital signature, server auth]
  privateKey: { algorithm: ECDSA, size: 256, rotationPolicy: Always }
  issuerRef: { group: hemlig.zyno.io, kind: HemligIssuer, name: acc }
---
apiVersion: v1
kind: Pod
metadata: { name: pki6-verify, namespace: pki5 }
spec:
  containers:
    - name: verify
      image: alpine:3.20
      command: [sh, -c, "apk add --no-cache openssl >/dev/null && sleep 7200"]
      volumeMounts: [{ name: trust, mountPath: /trust, readOnly: true }]
  volumes:
    - name: trust
      projected:
        sources:
          - configMap: { name: acc-trust }
          - configMap: { name: acc-trust-crl-$CA_ID, items: [{ key: crl.der, path: crls/issuing.der }] }
          - configMap: { name: acc-trust-crl-$EXT_ID, items: [{ key: crl.der, path: crls/root.der }] }
EOF3
kubectl -n pki5 wait hemligtrustbundle/acc-trust --for=condition=Ready --timeout=300s
kubectl -n pki5 wait certificate/pki6a certificate/pki6b --for=condition=Ready --timeout=120s
kubectl -n pki5 wait pod/pki6-verify --for=condition=Ready --timeout=300s
for C in pki6a pki6b; do kubectl -n pki5 get secret $C-tls -o jsonpath='{.data.tls\.crt}' | base64 -d > $C.pem
  kubectl -n pki5 exec -i pki6-verify -- sh -c "cat > /tmp/$C.pem" < $C.pem; done
check() { kubectl -n pki5 exec pki6-verify -- sh -c "openssl crl -inform DER -in /trust/crls/issuing.der -out /tmp/i.pem && \
  openssl crl -inform DER -in /trust/crls/root.der -out /tmp/r.pem && openssl verify -CAfile /trust/ca.crt \
  -untrusted /trust/chain.crt -crl_check_all -CRLfile /tmp/i.pem -CRLfile /tmp/r.pem /tmp/$1.pem"; }
check pki6a; check pki6b
kubectl -n pki5 get hemligtrustbundle acc-trust -o jsonpath='{.status}' | jq .
kubectl -n pki5 exec pki6-verify -- sh -c 'grep -c "BEGIN CERTIFICATE" /trust/ca.crt /trust/chain.crt; openssl x509 -in /trust/ca.crt -noout -fingerprint -sha256'
# Leaf revocation
SERIAL_A=$(openssl x509 -in pki6a.pem -noout -serial | cut -d= -f2 | tr 'A-F' 'a-f')
hemlig pki cert revoke acc-issuing-1 "$SERIAL_A" --reason keyCompromise; T0=$(date +%s)
until check pki6a 2>&1 | grep -q 'certificate revoked'; do [ $(( $(date +%s) - T0 )) -ge 600 ] && break; sleep 15; done; echo "elapsed=$(( $(date +%s) - T0 ))"
check pki6a; check pki6b
# Intermediate revocation at the root
(cd acc-root && openssl ca -config root-ca.cnf -revoke issuing.pem -crl_reason keyCompromise && openssl ca -config root-ca.cnf -gencrl -out root3.crl.pem)
hemlig pki external-ca upload-crl --for-ca acc-issuing-1 --crl acc-root/root3.crl.pem; T1=$(date +%s)
until check pki6b 2>&1 | grep -q 'at 1 depth'; do [ $(( $(date +%s) - T1 )) -ge 600 ] && break; sleep 15; done; echo "elapsed=$(( $(date +%s) - T1 ))"
check pki6b
hemlig pki ca get acc-issuing-1 | jq -r .data.status
issue api6 0006
curl -sS --cert consumer.crt --key consumer.key -H 'content-type: application/json' -H 'idempotency-key: pki4-0002' \
  --data @api2.json https://api.acc.example.com/v1/pki/issuance-grants/acc-web/certificates
kubectl -n pki5 get hemligtrustbundle acc-trust -o jsonpath='{.status.acceptedCaIds}'
# CEL and ownership
kubectl -n pki5 patch hemligtrustbundle acc-trust --type merge -p '{"spec":{"target":{"name":"other"}}}'
kubectl -n pki5 create configmap foreign-trust --from-literal=ca.crt=keep
kubectl apply -f - <<EOF3
apiVersion: hemlig.zyno.io/v1alpha1
kind: HemligTrustBundle
metadata: { name: foreign, namespace: pki5 }
spec: { consumerRef: acc-consumer, caIds: [$CA_ID], target: { name: foreign-trust } }
EOF3
sleep 30; kubectl -n pki5 get hmltrustbundle foreign; kubectl -n pki5 get configmap foreign-trust -o jsonpath='{.data.ca\.crt}'
```

| Check | Pass | Fail means |
| --- | --- | --- |
| Feature | The controller logs `trust bundles enabled` within 6 minutes of applying the CRD, with no restart | The CRD probe or re-probe is broken |
| Bundle | `Ready=True`, `acceptedCaIds: [$CA_ID]`, two `crls` entries (`$CA_ID` `GENERATED`, `$EXT_ID` `UPLOADED`), both `Current` | Bundle or CRL routes, or ConfigMap writes |
| Content | `ca.crt` holds 1 certificate whose fingerprint equals the recorded `acc-root` fingerprint; `chain.crt` holds 1 | Anchors and intermediates are mixed |
| Healthy | Both `check` runs print `OK` | Wrong chain or CRLs |
| Leaf revocation | `elapsed` is at most the refresh interval plus 120 s; `check pki6a` reports `error 23 at 0 depth lookup: certificate revoked`; `pki6b` stays `OK` | Refresh or kubelet propagation is broken |
| Intermediate revocation | The upload returns `revokedCaIds` containing `$CA_ID`; `check pki6b` reports `error 23 at 1 depth lookup: certificate revoked`; the CA status is `REVOKED` | The root CRL was not delivered |
| Anchor kept | `acceptedCaIds` still lists `$CA_ID`, and the `ca.crt` fingerprint is unchanged | A revoked CA dropped its anchor |
| Issuance | `api6` gives `409 ca_not_active`, reason `revoked`; the replay gives `409 issuance_revoked`, reason `ca_revoked` | |
| CRDs | The API server accepted the CRD and rejects the patch with `consumerRef, consumerNamespace and target are immutable` | A CEL rule failed. Only a real API server proves it |
| Ownership | `foreign` is `Ready=False` `ConfigMapConflict`, and `foreign-trust` still holds `keep` | A foreign ConfigMap was overwritten |
| Audit | No `succeeded` events for `pki.bundle.get` or `pki.crl.get` from the consumer actor since the gate started (the admin route shares `pki.crl.get`, and PKI-2 created such events); `pki.certificate.revoke` and `pki.external-ca.upload-crl` (with `revokedCaIds`) succeeded; no object contains `-----BEGIN` | |

## Gate PKI-7: a Hemlig root and its intermediates

Run after PKI-6 in the same cluster and namespace `pki5`, with `grant5.json` and `$AGENT_CONSUMER_ID` from PKI-5 and the chart still at `trustBundles.refreshIntervalMilliseconds=60000`. Every key is `WRAPPED` in real KMS.

`issue7` authenticates as the agent consumer, because `acc-h1` and `acc-h2` are its grants. Extract its identity from the `HemligConsumer`'s identity Secret first (set `IDENTITY_SECRET` to the `spec.identity.secretName` of `acc-consumer`). This root is a throwaway: in production an external offline root is strongly recommended.

```sh
kubectl -n pki5 get secret "$IDENTITY_SECRET" -o jsonpath='{.data.tls\.crt}' | base64 -d > agent.crt
kubectl -n pki5 get secret "$IDENTITY_SECRET" -o jsonpath='{.data.tls\.key}' | base64 -d > agent.key
# 1. A root, two intermediates, and one refused as broader than the root
hemlig pki ca create --kind ROOT --name acc-hroot-1 --key-algorithm ECDSA_P384 \
  --subject 'CN=Hemlig Acceptance Root CA 1,O=Example Corp' --permit-dns acc.example.com 2> hroot.err
for N in 1 2; do hemlig pki ca create --kind INTERMEDIATE --parent acc-hroot-1 --name acc-hint-$N --key-algorithm ECDSA_P256 \
  --subject "CN=Hemlig Acceptance Intermediate CA $N,O=Example Corp" --validity 90d; done
hemlig pki ca create --kind INTERMEDIATE --parent acc-hroot-1 --name acc-hint-x --key-algorithm ECDSA_P256 \
  --subject 'CN=Hemlig Acceptance Intermediate CA X,O=Example Corp' --permit-dns example.org
ROOT_ID=$(hemlig pki ca get acc-hroot-1 | jq -r .data.caId)
H1_ID=$(hemlig pki ca get acc-hint-1 | jq -r .data.caId); H2_ID=$(hemlig pki ca get acc-hint-2 | jq -r .data.caId)
hemlig pki ca get acc-hroot-1 | jq -r .data.certificatePem > hroot.pem
hemlig pki ca get acc-hint-2 | jq -r .data.certificatePem > hint2.pem
hemlig pki ca get acc-hint-1 | jq '.data | {status, parentCaId, crlIssuers, effectiveConstraints}'
hemlig pki cert list acc-hroot-1 | jq -c '.data.certificates[] | {childCaId, status}'
openssl x509 -in hroot.pem -noout -text | grep -A1 'Basic Constraints'
openssl verify -x509_strict -CAfile hroot.pem hint2.pem
# 2. Grants, issuers, certificates, a bundle and a verifying pod
hemlig pki grant create "$AGENT_CONSUMER_ID" acc-h1 --ca acc-hint-1 --file grant5.json
hemlig pki grant create "$AGENT_CONSUMER_ID" acc-h2 --ca acc-hint-2 --file grant5.json
kubectl apply -f - <<EOF4
apiVersion: hemlig.zyno.io/v1alpha1
kind: HemligIssuer
metadata: { name: acc-h1, namespace: pki5 }
spec: { consumerRef: acc-consumer, issuanceGrant: acc-h1 }
---
apiVersion: hemlig.zyno.io/v1alpha1
kind: HemligIssuer
metadata: { name: acc-h2, namespace: pki5 }
spec: { consumerRef: acc-consumer, issuanceGrant: acc-h2 }
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: { name: pki7a, namespace: pki5 }
spec:
  secretName: pki7a-tls
  dnsNames: [pki7a.pki5.acc.example.com]
  usages: [digital signature, server auth]
  privateKey: { algorithm: ECDSA, size: 256, rotationPolicy: Always }
  issuerRef: { group: hemlig.zyno.io, kind: HemligIssuer, name: acc-h1 }
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: { name: pki7b, namespace: pki5 }
spec:
  secretName: pki7b-tls
  dnsNames: [pki7b.pki5.acc.example.com]
  usages: [digital signature, server auth]
  privateKey: { algorithm: ECDSA, size: 256, rotationPolicy: Always }
  issuerRef: { group: hemlig.zyno.io, kind: HemligIssuer, name: acc-h2 }
---
apiVersion: hemlig.zyno.io/v1alpha1
kind: HemligTrustBundle
metadata: { name: acc-htrust, namespace: pki5 }
spec: { consumerRef: acc-consumer, caIds: [$H1_ID, $H2_ID], target: { name: acc-htrust } }
---
apiVersion: v1
kind: Pod
metadata: { name: pki7-verify, namespace: pki5 }
spec:
  containers:
    - name: verify
      image: alpine:3.20
      command: [sh, -c, "apk add --no-cache openssl >/dev/null && sleep 7200"]
      volumeMounts: [{ name: trust, mountPath: /trust, readOnly: true }]
  volumes:
    - name: trust
      projected:
        sources:
          - configMap: { name: acc-htrust }
          - configMap: { name: acc-htrust-crl-$H1_ID, items: [{ key: crl.der, path: crls/h1.der }] }
          - configMap: { name: acc-htrust-crl-$H2_ID, items: [{ key: crl.der, path: crls/h2.der }] }
          - configMap: { name: acc-htrust-crl-$ROOT_ID, items: [{ key: crl.der, path: crls/root.der }] }
EOF4
kubectl -n pki5 wait hemligtrustbundle/acc-htrust --for=condition=Ready --timeout=300s
kubectl -n pki5 wait certificate/pki7a certificate/pki7b --for=condition=Ready --timeout=120s
kubectl -n pki5 wait pod/pki7-verify --for=condition=Ready --timeout=300s
for C in pki7a pki7b; do kubectl -n pki5 get secret $C-tls -o jsonpath='{.data.tls\.crt}' | base64 -d > $C.pem
  kubectl -n pki5 exec -i pki7-verify -- sh -c "cat > /tmp/$C.pem" < $C.pem; done
check7() { kubectl -n pki5 exec pki7-verify -- sh -c "for F in h1 h2 root; do openssl crl -inform DER -in /trust/crls/\$F.der -out /tmp/\$F.pem || exit 1; done; \
  openssl verify -CAfile ${2:-/trust/ca.crt} -untrusted /trust/chain.crt -crl_check_all -CRLfile /tmp/h1.pem -CRLfile /tmp/h2.pem -CRLfile /tmp/root.pem /tmp/$1.pem"; }
check7 pki7a; check7 pki7b
kubectl -n pki5 get hemligtrustbundle acc-htrust -o jsonpath='{.status}' | jq '{acceptedCaIds, crls: [.crls[] | {id, source, state}]}'
kubectl -n pki5 exec pki7-verify -- sh -c 'grep -c "BEGIN CERTIFICATE" /trust/ca.crt /trust/chain.crt; openssl x509 -in /trust/ca.crt -noout -fingerprint -sha256'
openssl x509 -in hroot.pem -noout -fingerprint -sha256
# 3. CA revoke of acc-hint-1: the generated root CRL rejects its leaves
hemlig pki ca revoke acc-hint-1 --reason caCompromise | jq '.data | {changed, crlEntry, crlPublished, revokedCaIds}'; T0=$(date +%s)
until check7 pki7a 2>&1 | grep -q 'at 1 depth'; do [ $(( $(date +%s) - T0 )) -ge 600 ] && break; sleep 15; done; echo "elapsed=$(( $(date +%s) - T0 ))"
check7 pki7a; check7 pki7b
hemlig pki cert revoke acc-hroot-1 "$(hemlig pki ca get acc-hint-1 | jq -r .data.serial)"
issue7() { openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$2.key" \
    -subj "/CN=$2.pki5.acc.example.com" -addext "subjectAltName=DNS:$2.pki5.acc.example.com" -out "$2.csr" 2>/dev/null
  jq -n --rawfile csr "$2.csr" '{certificateSigningRequestPem:$csr, usages:["digital signature","server auth"]}' > "$2.json"
  curl -sS --cert agent.crt --key agent.key -H 'content-type: application/json' -H "idempotency-key: pki7-$3" \
    --data @"$2.json" "https://api.acc.example.com/v1/pki/issuance-grants/$1/certificates"; }
issue7 acc-h1 h7a 0701
# 4. Local distrust of the root
issue7 acc-h2 h7b 0702 | jq -r .serial
kubectl -n pki5 exec pki7-verify -- cp /trust/ca.crt /tmp/saved-ca.crt
hemlig pki ca revoke acc-hroot-1 --reason caCompromise | jq '.data | {changed, crlEntry, crlPublished, revokedCaIds, complete}'; T1=$(date +%s)
curl -sS --cert agent.crt --key agent.key -H 'content-type: application/json' -H 'idempotency-key: pki7-0702' \
  --data @h7b.json https://api.acc.example.com/v1/pki/issuance-grants/acc-h2/certificates
until kubectl -n pki5 exec pki7-verify -- sh -c '! grep -q "BEGIN CERTIFICATE" /trust/ca.crt'; do [ $(( $(date +%s) - T1 )) -ge 600 ] && break; sleep 15; done; echo "elapsed=$(( $(date +%s) - T1 ))"
check7 pki7b; echo "exit=$?"
check7 pki7b /tmp/saved-ca.crt
issue7 acc-h2 h7c 0703
hemlig pki ca get acc-hint-2 | jq -r '.data | [.status, .key.state, .revocationEvidence] | @tsv'
kubectl -n pki5 get hemligtrustbundle acc-htrust -o jsonpath='{.status}' | jq '{acceptedCaIds, reason: .conditions[0].reason}'
```

| Check | Pass | Fail means |
| --- | --- | --- |
| Create | `acc-hroot-1` is `ACTIVE`, `kind: ROOT`, `crl.number: 1`, and `hroot.err` holds the `warning:` line recommending an external offline root. Each intermediate is `ACTIVE` with `parentCaId: $ROOT_ID`, `crlIssuers` `[$Hn_ID, $ROOT_ID]` and the inherited `acc.example.com` constraint | |
| Parent check | `acc-hint-x` exits 2 with `apiCode bad_request`, reason `name_constraints_broader_than_parent`, and `hemlig pki ca get acc-hint-x` exits 4 | A child broader than its root was signed |
| Inventory | The root lists two certificates, each with a `childCaId` | Creation skipped the root's inventory row |
| Profile | The root shows `CA:TRUE, pathlen:1`, and `hint2.pem: OK` under `-x509_strict` | |
| Bundle | `Ready=True`; three `crls` entries (`$H1_ID`, `$H2_ID`, `$ROOT_ID`), all `GENERATED` and `Current`; `ca.crt` holds 1 certificate with the fingerprint of `hroot.pem`; `chain.crt` holds 2 | |
| Healthy | Both `check7` runs print `OK` | |
| CA revoke | `changed`, `crlEntry` and `crlPublished` are `true`, `revokedCaIds: [$H1_ID]`; `elapsed` is at most the refresh interval plus 120 s; `check7 pki7a` reports `error 23 at 1 depth lookup: certificate revoked`; `pki7b` stays `OK` | The generated root CRL was not published or not delivered |
| Leaf route | `cert revoke` on the child's serial exits 5, `apiCode conflict`, reason `use_ca_revoke` | |
| Issuance | `h7a` gives `409 ca_not_active`, reason `revoked` | |
| Distrust | `changed: true`, `revokedCaIds` lists `$H1_ID` and `$H2_ID`, `complete: true`; `acc-hint-2` shows `REVOKED`, `DISABLED`, `ancestor:$ROOT_ID`. The root's receipt has `crlEntry: false` and `crlPublished: false`: a `ROOT` is locally distrusted and has no parent CRL, which is expected | |
| Replay | The `pki7-0702` replay gives `409 issuance_revoked`, reason `ca_revoked` (or `ancestor_revoked` if it raced the child walk) | A leaf under a distrusted root was delivered again |
| Anchor removed | `elapsed` is at most the refresh interval plus 120 s; `check7 pki7b` fails with a non-zero `exit=`; `check7 pki7b /tmp/saved-ca.crt` prints `OK`, so only the anchor's removal rejects it; `acceptedCaIds` still lists both CAs | The distrusted root stayed in `ca.crt` |
| New issuance | `h7c` gives `409 ca_not_active`, reason `revoked` or `ancestor_revoked` | |
| CloudTrail | One `GenerateDataKey` per new CA with its own `caId`; `Decrypt` with `caId=$ROOT_ID` only from `pki-admin` (signing the intermediates and the revoke's CRL) or `pki-maintenance`, never from `pki-issuer` | The root key signed a leaf |
| Audit | Succeeded: three `pki.ca.create` (`kind` `ROOT` and `INTERMEDIATE`) and two `pki.ca.revoke`. Failed: `pki.ca.create` with `name_constraints_broader_than_parent`, `pki.certificate.revoke` with `use_ca_revoke`, and `pki.certificate.issue` with `revoked` and with `ca_revoked` or `ancestor_revoked`. No object contains `-----BEGIN` | |

## Gate PKI-8: console and Pulumi drive the PKI

Run after gate PKI-7. You need the gate 2 `$TOKEN`, the PKI-2 recipe root, the console from gate 3, a Pulumi project with the provider and a stack for this deployment, and the `hemlig` CLI. Steps 1 to 6 are in the console. Steps 7 to 9 are in Pulumi: step 8 reads the state while both PKI resources still exist, and step 9 destroys them. Step 10 reads the audit log.

```sh
aws s3 ls s3://AUDIT_BUCKET/audit/ --recursive | wc -l
curl -s -o /dev/null -w '%{http_code}\n' -X OPTIONS https://admin.acc.example.com/v1/admin/pki/consumers/acc-h2/issuance-grants/web \
  -H 'origin: https://console.acc.example.com' -H 'access-control-request-method: PUT' \
  -H 'access-control-request-headers: authorization,if-match,idempotency-key,content-type'
aws s3 ls s3://AUDIT_BUCKET/audit/ --recursive | wc -l
openssl crl -inform DER -in downloaded.crl -noout -text | head -5
hemlig pki ca get acc-console-1 | jq -r '.data | [.status, .key.state] | @tsv'
pulumi stack export | grep -cF -e "$HEMLIG_ADMIN_TOKEN"
pulumi stack export | grep -cF 'PRIVATE KEY'
```

| Step | Do | Pass | Fail means |
| --- | --- | --- | --- |
| 1. Preflight | The `OPTIONS` request above, between the two audit counts | `204`, and the two audit counts are equal | The PKI routes lack the CORS headers, or a preflight wrote evidence |
| 2. Create and activate | In the console, create an external CA `acc-console-1` with `maxLeafLifetimeSeconds` 300 in its policy, so step 6's key drains quickly. Sign the CSR with the PKI-2 recipe root and activate it. Download its CRL in the browser. Generate a newer root CRL (`cd acc-root && openssl ca -config root-ca.cnf -gencrl -out root4.crl.pem`), because the root already has a stored CRL from earlier gates and an identical upload reports no change. Upload `root4.crl.pem` from the offline roots card | The CA is `ACTIVE`. `openssl crl -inform DER` parses the download, which proves binary responses over CORS. The upload reports a change | A binary body was decoded as text, or `Access-Control-Expose-Headers` is wrong |
| 3. Rollover pre-fill | Choose "Roll over" on the CA | The name and common name are incremented. Setting the common name back to the old one disables Create and shows the reuse message | The console allows a DN the server will refuse |
| 4. Grant editor | Create a grant with a DNS allow rule. Validate it, then evaluate an allowed name and a denied one. Save from two tabs | Validate lists no errors. Evaluate returns `allow` with a plan, then `deny` with `name_not_permitted`. The second save shows the stale panel with the draft intact | The editor retried a `412`, or lost the draft |
| 5. Revoke | Issue a certificate under the CA with `hemlig pki cert issue acc-console-1 --csr pki-client.csr --use-csr-names --usage digitalSignature --usage clientAuth --duration 5m` (the PKI-3 CSR; the CA policy caps leaves at 300 s). Revoke it from its detail page in the console, then open it again | The CRL number rises within 60 seconds, and the second view offers only the key compromise upgrade | A second revoke is offered, or the CRL was not published |
| 6. Destroy the key | Retire the CA. The key becomes `DISABLED` once the drain point (`retiredAt` plus the longest lifetime ever issued, here the 5 minute certificate from step 5) has passed and maintenance has published a CRL after it, so expect about 5 minutes plus up to 15 minutes. Then destroy the key and type the CA name | The button needs the exact name. The key becomes `DESTROYED` and the CA record remains | Destroy ran without confirmation, or deleted the record |
| 7. Pulumi | Apply the [two-phase CA](../guide/pulumi-pki.md), then create a grant. Edit the grant in the console, change it in Pulumi and apply | The first apply gives `PENDING_CERTIFICATE` and `csrPem`. After the config is set, `ACTIVE`. The grant update succeeds | The provider replaced or revoked something |
| 8. State | While the CA and grant still exist, before any destroy, run the two `pulumi stack export` counts above. They search the whole export, including each resource's serialized provider | Both print `0` | The token or a private key reached state |
| 9. Destroy | Run `pulumi destroy` with `protect`, then unprotect and destroy | A protected destroy is refused. After unprotecting, the grant is a tombstone, the CA is `RETIRED` with its key still `ACTIVE`, and nothing is revoked | The provider revoked something, or destroyed the key |
| 10. Audit volume | Load one CA detail page, then count audit objects and search them for `-----BEGIN` | A bounded number of read events and no `-----BEGIN` | The console refetches PKI reads, or evidence carries PEM |

## Gate PKI-PQ: ML-DSA CAs and leaves

Run after PKI-8, once the stack runs on the `nodejs26.x` Lambda runtime (ML-DSA needs OpenSSL 3.5). Don't run this gate until the P6 release is deployed. Every key is `WRAPPED` in real KMS. You need the `hemlig` CLI, `jq`, `openssl` 3.5 or later locally, and the active consumer certificate and `$CONSUMER_ID` from PKI-4.

```sh
# 1. An ML-DSA-65 root and intermediate; the warnings are in the stdout receipt
hemlig pki ca create --kind ROOT --name acc-pq-root --key-algorithm ML_DSA_65 \
  --subject 'CN=Acceptance PQ Root CA,O=Example Corp' --permit-dns acc.example.com > pqroot.json
hemlig pki ca create --kind INTERMEDIATE --parent acc-pq-root --name acc-pq-int --key-algorithm ML_DSA_65 \
  --leaf-key-algorithm ML_DSA_65 --leaf-key-algorithm ECDSA_P256 \
  --subject 'CN=Acceptance PQ Intermediate CA,O=Example Corp' --validity 365d > pqint.json
jq -r '.data.warnings[].code' pqroot.json pqint.json
jq -r .data.certificatePem pqroot.json > pqroot.pem
jq -r .data.certificatePem pqint.json > pqint.pem
openssl verify -x509_strict -check_ss_sig -CAfile pqroot.pem pqint.pem
# 2. An ML-DSA leaf through the consumer path, timed, and a verify of the chain
cat > pqgrant.json <<'EOF2'
{ "names": { "dns": { "allow": ["*.acc.example.com"] }, "maxSans": 10 },
  "keyAlgorithms": ["ML_DSA_65"], "keyUsages": ["digitalSignature"],
  "extendedKeyUsages": { "allow": ["serverAuth"], "default": ["serverAuth"] },
  "lifetime": { "defaultSeconds": 3600, "maxSeconds": 86400, "minSeconds": 600 },
  "quotas": { "perHour": 3, "perDay": 10 } }
EOF2
hemlig pki grant create "$CONSUMER_ID" acc-pq --ca acc-pq-int --file pqgrant.json
openssl req -new -newkey ML-DSA-65 -nodes -keyout pqleaf.key -subj '/CN=web.acc.example.com' \
  -addext 'subjectAltName=DNS:web.acc.example.com' -out pqleaf.csr
jq -n --rawfile csr pqleaf.csr '{certificateSigningRequestPem:$csr, usages:["digital signature","server auth"]}' > pqleaf.json
time curl -sS --cert consumer.crt --key consumer.key -H 'content-type: application/json' -H 'idempotency-key: pqg-0001' \
  --data @pqleaf.json https://api.acc.example.com/v1/pki/issuance-grants/acc-pq/certificates > pqissued.json
jq -r .certificatePem pqissued.json > pqleaf.pem; jq -r .chainPem pqissued.json > pqchain.pem
openssl verify -x509_strict -check_ss_sig -CAfile pqroot.pem -untrusted pqchain.pem pqleaf.pem
openssl x509 -in pqleaf.pem -noout -text | grep -E 'Signature Algorithm|Key Usage' -A1
# 3. Default denial: a grant with no keyAlgorithms refuses the same key
jq 'del(.keyAlgorithms)' pqgrant.json > pqdefault.json
hemlig pki grant create "$CONSUMER_ID" acc-pq-default --ca acc-pq-int --file pqdefault.json
hemlig pki grant evaluate "$CONSUMER_ID" acc-pq-default --csr pqleaf.csr --duration 1h | jq '{decision: .data.decision, reason: .data.denial.reason}'
# 4. Bundle: the root and its intermediate in their own HemligTrustBundle (spec.caIds), mounted at /trust
kubectl exec <pod> -- cat /trust/chain.crt > bundle-chain.crt
kubectl exec <pod> -- cat /trust/ca.crt > bundle-ca.crt
openssl verify -x509_strict -check_ss_sig -CAfile bundle-ca.crt -untrusted bundle-chain.crt pqleaf.pem
# 5. CRL: revoke the leaf, then verify the intermediate's CRL
SERIAL=$(jq -r .serial pqissued.json)
hemlig pki cert revoke acc-pq-int "$SERIAL" --reason superseded
hemlig pki ca crl get acc-pq-int --out pq.crl
openssl crl -inform DER -in pq.crl -out pq.crl.pem
cat pqint.pem pqroot.pem > pq-chain-and-root.pem
openssl crl -in pq.crl.pem -CAfile pq-chain-and-root.pem -noout -verify
openssl crl -in pq.crl.pem -noout -text | grep -i "Serial Number: $SERIAL"
# 6. Weak chain: an ML-DSA external intermediate under the classical offline root of PKI-2
hemlig pki ca create --name acc-pq-ext --key-algorithm ML_DSA_65 \
  --subject 'CN=Acceptance PQ External CA,O=Example Corp' --permit-dns acc.example.com --csr-out pqext.csr
(cd acc-root && openssl ca -config root-ca.cnf -batch -in ../pqext.csr -out ../pqext.pem -notext)
hemlig pki ca activate acc-pq-ext --certificate pqext.pem --chain acc-root/root.pem | tee pqext.json | jq -r '.data.warnings[].code'
```

| Step | Do | Pass | Fail means |
| --- | --- | --- | --- |
| 1. Create | The two `ca create` commands | Both `ACTIVE`. The receipts' warning codes include `ml_dsa_compatibility` and `external_root_recommended` (root). `openssl verify` prints `OK` | The Lambda runtime lacks ML-DSA (`503 algorithm_unavailable`), or the chain is malformed |
| 2. Leaf | Issue the leaf through the consumer route. Record the wall time of the call | The leaf has `ML-DSA-65` as its signature algorithm and a `Digital Signature` key usage with no key encipherment. About 10 ms of signing is expected, plus the KMS decrypt | `key_algorithm_not_permitted` means the grant or CA policy lacks `ML_DSA_65` |
| 3. Default denial | `grant evaluate` the same CSR under the grant with no `keyAlgorithms` | `decision` is `deny` and the reason is `key_algorithm_not_permitted` | ML-DSA leaves are allowed by default |
| 4. Bundle | List `acc-pq-root` and `acc-pq-int` in their own `HemligTrustBundle`, mount it, and verify the leaf against the mounted `ca.crt` and `chain.crt` | `OK` for the leaf. `ca.crt` holds the root and `chain.crt` the intermediate. No classical CA is in the bundle | A bundle mixed ML-DSA with classical CAs |
| 5. CRL | Revoke the leaf, fetch the CA's CRL from the [CRL route](../reference/api/pki.md#crls), and verify it | `verify OK`, and the leaf serial is listed | The CRL signature doesn't verify under the ML-DSA key |
| 6. Weak chain | Activate an ML-DSA external intermediate under the classical root | The receipt has a `weak_pq_chain` warning, and the CLI printed it on stderr | The warning is missing |

## Gate PKI-KMS: CA keys held in AWS KMS

Run after PKI-PQ, once the P8 release is deployed, in a staging account that is not production. It proves what MiniStack and the unit tests can't: ML-DSA and ECDSA signing in real KMS, the key-policy and IAM boundaries, CloudTrail, a 10,000-entry CRL signed through KMS, and the behavior when a key leaves the configuration.

You need the `hemlig` CLI, `jq`, `openssl` 3.5 or later, the consumer certificate and `$CONSUMER_ID` from PKI-4, and a checkout of this repository built with `yarn build` for the seeding script. Run the commands as an operator principal with KMS, IAM simulate, CloudTrail, DynamoDB and audit-bucket access on the staging deployment.

`acc-pq-root` from [Gate PKI-PQ](#gate-pki-pq-ml-dsa-cas-and-leaves) is the parent of the KMS intermediate (create a new ML-DSA-65 root if it is gone). The PKI-2 offline root (`acc-root`) signs the two external CAs.

**Declare the keys first.** Add all three to `pkiKmsCaKeys` in the deployment's configuration, in a change you can revert (see [Configuration](../reference/configuration.md)), and deploy.

- **A**: `{ name: "acc-kms-int", keySpec: "ML_DSA_65" }`, created by the stack, about $1 per month. Its `use` is `leaves`, the default.
- **B**: `{ name: "acc-kms-ext", keySpec: "ML_DSA_44", keyArn: "arn:aws:kms:<region>:<account>:key/<adopted-key-id>" }`. This adopts an existing, unused ML-DSA-44 key in the account and Region, which saves the cost of a new key. The stack grants it but doesn't own its policy or lifecycle.
- **C**: `{ name: "acc-kms-p256", keySpec: "ECC_NIST_P256" }`, created by the stack, about $1 per month. It is for the ECDSA leg (step 10).

The deployment's table is `<prefix>-control` (for example `hml-acc-control`). Pass `<prefix>` to the seeding script as `--confirm-deployment`.

```sh
export KA=arn:aws:kms:<region>:<account>:key/<key id of acc-kms-int>
# 0. Deploy, then inspect key A
aws kms describe-key --key-id "$KA" | jq '.KeyMetadata | {KeyUsage, KeySpec, Origin, MultiRegion}'
aws kms list-resource-tags --key-id "$KA" | jq -c '.Tags[]'
aws kms get-key-policy --key-id "$KA" --policy-name default | jq -r .Policy | jq -r '.Statement[].Sid'
# 1. IAM: what the issuer may do, and what you may not
for MT in EXTERNAL_MU RAW; do
  aws iam simulate-principal-policy --policy-source-arn <pki-issuer role ARN> --resource-arns "$KA" \
    --action-names kms:Sign --context-entries \
    ContextKeyName=kms:MessageType,ContextKeyValues=$MT,ContextKeyType=string \
    ContextKeyName=kms:SigningAlgorithm,ContextKeyValues=ML_DSA_SHAKE_256,ContextKeyType=string \
    | jq -r --arg mt "$MT" '.EvaluationResults[] | [$mt, .EvalDecision] | @tsv'
done
aws iam simulate-principal-policy --policy-source-arn <pki-admin role ARN> --resource-arns "$KA" \
  --action-names kms:ScheduleKeyDeletion kms:DisableKey kms:CreateKey kms:PutKeyPolicy kms:CreateGrant \
  | jq -r '.EvaluationResults[] | [.EvalActionName, .EvalDecision] | @tsv'
aws kms sign --key-id "$KA" --message "$(head -c 64 /dev/zero | base64)" --message-type EXTERNAL_MU \
  --signing-algorithm ML_DSA_SHAKE_256
# 2. The declared keys
hemlig pki kms-key list
# 3. A KMS intermediate, a second claim on the same key, and a wrong algorithm
hemlig pki ca create --kind INTERMEDIATE --parent acc-pq-root --name acc-kms-int --kms-key acc-kms-int \
  --subject 'CN=Acceptance KMS Intermediate CA,O=Example Corp' --leaf-key-algorithm ML_DSA_65 \
  --leaf-key-algorithm ECDSA_P256 --validity 365d > kmsint.json
jq -r '.data | [.status, .key.custody, .key.kms.keyArn] | @tsv' kmsint.json
jq -r .data.certificatePem kmsint.json > kmsint.pem
hemlig pki ca get acc-pq-root | jq -r .data.certificatePem > pqroot.pem
openssl verify -x509_strict -check_ss_sig -CAfile pqroot.pem kmsint.pem
hemlig pki ca create --kind INTERMEDIATE --parent acc-pq-root --name acc-kms-int-2 --kms-key acc-kms-int \
  --subject 'CN=Acceptance KMS Intermediate CA 2,O=Example Corp'; echo "exit=$?"
hemlig pki ca create --kind INTERMEDIATE --parent acc-pq-root --name acc-kms-int-3 --kms-key acc-kms-int \
  --key-algorithm ML_DSA_87 --subject 'CN=Acceptance KMS Intermediate CA 3,O=Example Corp'; echo "exit=$?"
# 4. Leaves: ten timed ML-DSA-65 issuances and one P-256 issuance through the consumer route
cat > kmsgrant.json <<'EOF2'
{ "names": { "dns": { "allow": ["*.acc.example.com"] }, "maxSans": 10 },
  "keyAlgorithms": ["ML_DSA_65", "ECDSA_P256"], "keyUsages": ["digitalSignature"],
  "extendedKeyUsages": { "allow": ["serverAuth"], "default": ["serverAuth"] },
  "lifetime": { "defaultSeconds": 3600, "maxSeconds": 86400, "minSeconds": 600 },
  "quotas": { "perHour": 20, "perDay": 50 } }
EOF2
hemlig pki grant create "$CONSUMER_ID" acc-kms --ca acc-kms-int --file kmsgrant.json
openssl req -new -newkey ML-DSA-65 -nodes -keyout kmsleaf.key -subj '/CN=web.acc.example.com' \
  -addext 'subjectAltName=DNS:web.acc.example.com' -out kmsleaf.csr
jq -n --rawfile csr kmsleaf.csr '{certificateSigningRequestPem:$csr, usages:["digital signature","server auth"]}' > kmsleaf.json
for i in $(seq 1 10); do
  time curl -sS --cert consumer.crt --key consumer.key -H 'content-type: application/json' \
    -H "idempotency-key: kms-$(printf %04d "$i")" --data @kmsleaf.json \
    https://api.acc.example.com/v1/pki/issuance-grants/acc-kms/certificates > "kmsissued-$i.json"
done
jq -r .certificatePem kmsissued-1.json > kmsleaf.pem; jq -r .chainPem kmsissued-1.json > kmschain.pem
openssl verify -x509_strict -check_ss_sig -CAfile pqroot.pem -untrusted kmschain.pem kmsleaf.pem
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout kmsec.key -subj '/CN=ec.acc.example.com' \
  -addext 'subjectAltName=DNS:ec.acc.example.com' -out kmsec.csr
jq -n --rawfile csr kmsec.csr '{certificateSigningRequestPem:$csr, usages:["digital signature","server auth"]}' > kmsec.json
curl -sS --cert consumer.crt --key consumer.key -H 'content-type: application/json' -H 'idempotency-key: kms-ec-0001' \
  --data @kmsec.json https://api.acc.example.com/v1/pki/issuance-grants/acc-kms/certificates > kmsec-issued.json
jq -r .certificatePem kmsec-issued.json > kmsec.pem
openssl verify -x509_strict -check_ss_sig -CAfile pqroot.pem -untrusted kmschain.pem kmsec.pem
# 5. CloudTrail: every successful Sign on key A. Run it after steps 3 and 4 and before step 6; events can lag by minutes
aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=Sign \
  --start-time "$(($(date +%s) - 3600))" --max-results 50 \
  | jq -r '.Events[].CloudTrailEvent | fromjson | select(.errorCode == null)
    | select(.requestParameters.keyId | endswith("<key id of acc-kms-int>"))
    | [.userIdentity.sessionContext.sessionIssuer.userName, .requestParameters.messageType, .requestParameters.signingAlgorithm] | @tsv' \
  | sort | uniq -c
# 6. A 10,000-entry CRL signed by pki-maintenance and pki-admin
CAID=$(jq -r .data.caId kmsint.json)
hemlig pki ca update acc-kms-int --if-match current --capacity 11000 --issuance-per-hour 500
CONTROL_TABLE_NAME=<prefix>-control node dist/scripts/pki-seed-revocations.js --ca "$CAID" --count 10000 \
  --not-after +3h --confirm-deployment <prefix>
# wait at most 15 minutes for the maintenance pass, then fetch, force a publish and fetch again
hemlig pki ca crl get acc-kms-int --out kms-maint.crl
hemlig pki ca crl publish acc-kms-int
hemlig pki ca crl get acc-kms-int --out kms-forced.crl
cat kmsint.pem pqroot.pem > kms-chain-and-root.pem
for f in kms-maint kms-forced; do
  openssl crl -inform DER -in "$f.crl" -out "$f.crl.pem"
  openssl crl -in "$f.crl.pem" -CAfile kms-chain-and-root.pem -noout -verify
  openssl crl -in "$f.crl.pem" -noout -text | grep -c 'Serial Number:'
  openssl crl -in "$f.crl.pem" -noout -crlnumber
done
# 7. An adopted key behind an external CSR (the leaf algorithms let step 8 issue the ML-DSA-65 CSR)
hemlig pki ca create --name acc-kms-ext --kms-key acc-kms-ext \
  --subject 'CN=Acceptance KMS External CA,O=Example Corp' --permit-dns acc.example.com \
  --leaf-key-algorithm ML_DSA_65 --leaf-key-algorithm ECDSA_P256 --csr-out kmsext.csr
(cd acc-root && openssl ca -config root-ca.cnf -batch -in ../kmsext.csr -out ../kmsext.pem -notext)
hemlig pki ca activate acc-kms-ext --certificate kmsext.pem --chain acc-root/root.pem | tee kmsext.json | jq -r '.data.warnings[].code'
# 8. A key that leaves the configuration: remove B from pkiKmsCaKeys and deploy, then issue under acc-kms-ext
hemlig pki grant create "$CONSUMER_ID" acc-kms-ext --ca acc-kms-ext --file kmsgrant.json
curl -sS --cert consumer.crt --key consumer.key -H 'content-type: application/json' -H 'idempotency-key: kms-ext-0001' \
  --data @kmsleaf.json https://api.acc.example.com/v1/pki/issuance-grants/acc-kms-ext/certificates | jq '.error | {code, details}'
aws kms describe-key --key-id <adopted-key-id> | jq -r .KeyMetadata.KeyState
# 9. Audit: the custody fields are present and no key material reached the audit log
export AUDIT_BUCKET=paste-the-audit-bucket-name
aws s3 cp --recursive "s3://$AUDIT_BUCKET/audit/" ./audit --quiet
grep -rl '"kmsKeyId"' ./audit | wc -l
grep -rl -- '-----BEGIN' ./audit | wc -l
# 10. The ECDSA P-256 leg: key C under the PKI-2 root, as an external intermediate
hemlig pki ca create --name acc-kms-p256 --kms-key acc-kms-p256 \
  --subject 'CN=Acceptance KMS P-256 CA,O=Example Corp' --permit-dns acc.example.com \
  --leaf-key-algorithm ECDSA_P256 --csr-out kmsp256.csr
(cd acc-root && openssl ca -config root-ca.cnf -batch -in ../kmsp256.csr -out ../kmsp256.pem -notext)
hemlig pki ca activate acc-kms-p256 --certificate kmsp256.pem --chain acc-root/root.pem | tee kmsp256.json | jq -r '.data.status, .data.warnings[]?.code'
cat > kmsp256grant.json <<'EOF2'
{ "names": { "dns": { "allow": ["*.acc.example.com"] }, "maxSans": 10 },
  "keyAlgorithms": ["ECDSA_P256"], "keyUsages": ["digitalSignature"],
  "extendedKeyUsages": { "allow": ["serverAuth"], "default": ["serverAuth"] },
  "lifetime": { "defaultSeconds": 3600, "maxSeconds": 86400, "minSeconds": 600 },
  "quotas": { "perHour": 5, "perDay": 10 } }
EOF2
hemlig pki grant create "$CONSUMER_ID" acc-kms-p256 --ca acc-kms-p256 --file kmsp256grant.json
curl -sS --cert consumer.crt --key consumer.key -H 'content-type: application/json' -H 'idempotency-key: kms-p256-0001' \
  --data @kmsec.json https://api.acc.example.com/v1/pki/issuance-grants/acc-kms-p256/certificates > kmsp256-issued.json
jq -r .certificatePem kmsp256-issued.json > kmsp256leaf.pem; jq -r .chainPem kmsp256-issued.json > kmsp256chain.pem
openssl verify -x509_strict -check_ss_sig -CAfile acc-root/root.pem -untrusted kmsp256chain.pem kmsp256leaf.pem
CAID_C=$(jq -r .data.caId kmsp256.json)
hemlig pki ca update acc-kms-p256 --if-match current --capacity 500 --issuance-per-hour 50
CONTROL_TABLE_NAME=<prefix>-control node dist/scripts/pki-seed-revocations.js --ca "$CAID_C" --count 200 \
  --not-after +3h --confirm-deployment <prefix>
hemlig pki ca crl publish acc-kms-p256
hemlig pki ca crl get acc-kms-p256 --out kmsp256.crl
openssl crl -inform DER -in kmsp256.crl -out kmsp256.crl.pem
cat kmsp256.pem acc-root/root.pem > kmsp256-chain-and-root.pem
openssl crl -in kmsp256.crl.pem -CAfile kmsp256-chain-and-root.pem -noout -verify
openssl crl -in kmsp256.crl.pem -noout -text | grep -c 'Serial Number:'
```

| Step | Do | Pass | Fail means |
| --- | --- | --- | --- |
| 0. Deploy | Apply the change that declares A, B and C | `describe-key` on A: `SIGN_VERIFY`, `ML_DSA_65`, `AWS_KMS`, not multi-Region, with the `hemlig:deployment`, `hemlig:purpose=pki-ca` and `hemlig:pki-key=acc-kms-int` tags. The policy has `DenySignExceptHemligPki` and `DenyOtherMessageTypes`. The PKI Lambdas' environments list the keys. A and C are in the stack with `Retain`; B has no stack resource | A key was created without its policy, or without Retain |
| 1. IAM | The `simulate-principal-policy` calls, then `aws kms sign` as your own principal | `pki-issuer` Sign with `EXTERNAL_MU`: `allowed`. With `RAW`: `implicitDeny`. Every management action on a PKI role: `implicitDeny`. Your own `aws kms sign`: `AccessDeniedException` from the key-policy deny, which checks the key-policy conditions as well as IAM | A human or another role can sign with a CA key, or a PKI role can manage keys |
| 2. List | `hemlig pki kms-key list` | A, B and C are listed with their specs, algorithms, `USE` and `MANAGED` (`stack` for A and C, `adopted` for B), all `unbound`. The footer says each declared key costs about $1/month | The route reads something other than the configuration |
| 3. KMS intermediate | The three `ca create` commands | The first is `ACTIVE` with `key.custody` `KMS` and the `keyArn` of A, and `openssl verify` prints `OK`. The second exits 5 with `409 conflict` and reason `kms_key_in_use`. The third exits 2 with `400 bad_request` and reason `kms_key_algorithm_mismatch` | A key was bound twice, or a mismatch was accepted |
| 4. Leaves | Ten timed ML-DSA-65 issuances and one P-256 issuance | `openssl verify` prints `OK` for both. Record the p50: expect about the PKI-PQ figure plus 10 to 40 ms for the KMS call | The local signature check failed (`503 kms_signature_invalid`), so the external mu or the digest is wrong |
| 5. CloudTrail | The `lookup-events` query, after steps 3 and 4 and before step 6 | Exactly two lines, both `EXTERNAL_MU` and `ML_DSA_SHAKE_256`: `11` for `pki-issuer` (10 ML-DSA leaves and 1 P-256 leaf, each signed by A) and `1` for `pki-admin` (CRL #1 at creation). The intermediate's own certificate is signed by the parent's wrapped key, not A. Denied calls, such as your step 1 attempt, are filtered out. Leg C signs with key C, so it never appears here | Another principal signed, or Hemlig signed more often than it issued |
| 6. Big CRL | `ca update`, the seeding script, a wait for maintenance, then `ca crl publish` | The maintenance CRL and the forced one each carry 10,000 entries (about 293 KB). `openssl crl -verify` prints `verify OK` against `acc-kms-int` and the root, and the CRL numbers increase. Both `pki-maintenance` and `pki-admin` signed through KMS | A role can't sign, or the CRL is too large for KMS to sign |
| 7. Adopted key and CSR | `ca create --kms-key acc-kms-ext --csr-out`, the root signs, `ca activate` | `ACTIVE`, with CRL #1 signed through KMS, and a `weak_pq_chain` warning in the receipt | The adopted key fails the binding checks |
| 8. Unconfigured key | Remove B from `pkiKmsCaKeys`, deploy, then issue under `acc-kms-ext` | `409 ca_key_unavailable` with reason `kms_key_not_configured`. The `pki-ca-key-unavailable` alarm fires. `describe-key` on B still shows `Enabled`: it is adopted, so the stack never owned it | The grant or CSR was refused first, or signing continued with a key that left the configuration |
| 9. Audit | Search the audit objects | The `pki.ca.create` targets carry `custody` `KMS` and `kmsKeyId`, so the first count is at least 2 (A and B, or 3 once step 10 has run). The second count is `0` | Key material reached the audit log |
| 10a. ECDSA CA | Create `acc-kms-p256` with key C, sign its CSR with the PKI-2 root, activate | `ACTIVE`, `key.custody` `KMS`, CRL #1 signed through KMS. The CSR's signature was made over a digest and verified against KMS's EC public key | KMS's EC key or DER ECDSA signature doesn't match Hemlig's SPKI check |
| 10b. ECDSA leaf | Issue the P-256 leaf under `acc-kms-p256` | `openssl verify` prints `OK` against the PKI-2 root | The digest signing path is wrong |
| 10c. ECDSA CRL | Seed 200 entries, publish, fetch and verify | `verify OK` against `acc-kms-p256` and the root, and 200 `Serial Number:` lines | The CRL can't be signed through KMS with ECDSA |

### Clean up Gate PKI-KMS

Hemlig never schedules the deletion of a KMS key, so cleanup ends with a deletion that a person or an exception performs. The staging service control policy denies `kms:ScheduleKeyDeletion` and `kms:DisableKey` unless an exception for keys tagged `hemlig:purpose=pki-ca` has been applied.

1. Release every gate CA's key. They differ by kind:
   - **`acc-kms-int`** has a Hemlig parent: run `hemlig pki ca revoke acc-kms-int --reason cessationOfOperation`, which disables its key.
   - **`acc-kms-ext` and `acc-kms-p256`** are external intermediates, so `ca revoke` is refused with `409 revoke_at_root`. Revoke them at the PKI-2 root and upload its CRL, which disables each key in the same write:

     ```sh
     (cd acc-root
       openssl ca -config root-ca.cnf -revoke ../kmsext.pem -crl_reason cessationOfOperation
       openssl ca -config root-ca.cnf -revoke ../kmsp256.pem -crl_reason cessationOfOperation
       openssl ca -config root-ca.cnf -gencrl -out ../root.crl.pem)
     hemlig pki external-ca upload-crl --for-ca acc-kms-ext --crl root.crl.pem
     ```

   Then run `hemlig pki ca destroy-key <ca>` for all three. It is refused with `409 key_not_disabled` until the key is disabled. Each receipt carries the `kms_key_release_manual` warning with the key's ARN.
2. Delete the seeded revocation entries for every seeded CA: `CONTROL_TABLE_NAME=<prefix>-control node dist/scripts/pki-seed-revocations.js --cleanup --ca "$CAID" --confirm-deployment <prefix>`, then the same with `--ca "$CAID_C"`. It removes only items marked `seededBy: "gate-pki-kms"`, and it refuses a CA whose name doesn't start with `acc-`.
3. Revert the configuration change that declared the keys, and deploy. Confirm the stack reaches `UPDATE_COMPLETE`, that A and C still exist and are Enabled with no alias (this is where `Retain` is exercised), and that no PKI role's policy mentions any of the three keys.
4. Schedule the deletion of A and C with `aws kms schedule-key-deletion --key-id <id> --pending-window-in-days 7`, then confirm `PendingDeletion` with `describe-key`. Which way you run it depends on the account:
   - **Exception applied.** The exemption covers keys tagged `hemlig:purpose=pki-ca`, and the stack put that tag on A and C. Run the command yourself with your deployment role. It doesn't cover B, whose tags you own.
   - **No exception: break-glass.** A person with break-glass access runs the same command for both keys. The agent or automation that ran the gate never does.
5. Record the key IDs of A and C with your other leaked test keys. B was adopted, so leave it as you found it.

The cost is about $1 per month for each of A and C until step 4, plus about $0.16 in requests.

## Gate PKI-YK: a YubiKey holds the EZ root

Run on a spare YubiKey (firmware 5.3 or later) with a non-default PIN, never on a key that holds a production root. Run it after PKI-2. Before the gate, read slots `9a` and `82` of the spare key with `ykman piv keys info` and `ykman piv certificates export`, and keep the output.

| Step | Do | Expect | Failure means |
| ---- | -- | ------ | ------------- |
| 1. Import | `hemlig pki ez generate-ca --yubikey --yubikey-serial <serial> --subject 'CN=acc-yk-root,O=Acceptance'` in an empty directory | A warning if the management key is the default, a serial prompt, a passphrase and PIN prompt, then `✓ Root created`. `root.key.pem` exists. `ykman piv keys info 9c` shows the key with PIN `ALWAYS` and touch `ALWAYS` | The slot was written without the serial being typed, or no backup exists |
| 2. Sign | Create `acc-yk-1` as an external CA, then `hemlig pki ez sign-cert acc-yk-1 --environment prod` | The CSR review, `confirm`, then the PIN prompt and `Touch the YubiKey`. The CA is `ACTIVE` | A signature was made without the PIN or touch |
| 3. Rails | Rerun step 1 into a new directory with the same slot | `slot_occupied`, and the key is unchanged. A wrong PIN is asked again at the terminal, but with one attempt left the command stops with `pin_last_attempt` | A key was overwritten without `--overwrite-slot 9c` |
| 4. Restore | `hemlig pki ez import-key --yubikey-serial <second serial>` with a second spare YubiKey | A second device in `status`; `renew-crl --offline --crl-out x.pem --yubikey-serial <second serial>` signs | The backup does not restore |
| 5. Other slots | Read slots `9a` and `82` again | The output matches what you saved | EZ touched a slot it was not asked to use |

## Gate PQ-0: the clients offer and the endpoints negotiate hybrid key exchange

Run the [probe](https://github.com/zyno-io/hemlig/blob/main/scripts/probe-pq-tls.mjs) from a machine with Node 26.5 or newer (OpenSSL 3.5 or newer; check with `node -p process.versions.openssl`). It offers only `X25519MLKEM768` and `SecP256r1MLKEM768` over TLS 1.3, prints what was negotiated, and exits `0` only when a hybrid group was negotiated.

```sh
node scripts/probe-pq-tls.mjs acc.example.com
node scripts/probe-pq-tls.mjs admin.acc.example.com
node scripts/probe-pq-tls.mjs api.acc.example.com --cert client.pem --key client.key
node scripts/probe-pq-tls.mjs api-canary.acc.example.com --cert client.pem --key client.key
node scripts/probe-pq-tls.mjs api-canary.acc.example.com
```

The legacy consumer API needs a client certificate to complete the handshake; pass an enrolled one with `--cert` and `--key`. Through the consumer edge the handshake completes without one, so the last command also exits `0`, and the probe never exits `4` there: a missing or rejected certificate is answered at the HTTP layer, not as a TLS alert.

| Endpoint | Pass | Baseline today |
| --- | --- | --- |
| Console | `group: X25519MLKEM768`, exit `0` | Passes (CloudFront) |
| Admin API | Exit `0` once the admin edge change ships | Fails (exit `1`): a default client negotiates X25519, and the hybrid-only probe fails the handshake |
| Consumer API | Exit `0` on the canary with `--cert` and `--key` once `apiEdge` is on, and on `apiFqdn` after `primary` | Fails (exit `1`) on the legacy `apiFqdn`: a default client negotiates X25519, and the hybrid-only probe fails the handshake. That stays true until `primary` |

Exit codes:

| Code | Meaning |
| --- | --- |
| `0` | A hybrid group was negotiated |
| `1` | No hybrid group: the server answered the hybrid-only offer with a TLS alert or a reset before its hello, or negotiated a classical group. A reset can also mean a wrong port or a broken endpoint, so check that a default TLS client connects |
| `2` | Usage error, unreadable or mismatched `--cert`/`--key`, or a runtime without OpenSSL 3.5 |
| `3` | Inconclusive: connection refused, DNS failure, timeout, not a TLS server, or the server certificate did not verify |
| `4` | A hybrid group was negotiated, but the server then rejected the client certificate. Fix the certificate and rerun. Best effort: only when the server sends an alert within 1 second, so exit `0` does not prove the certificate was accepted |

A failure at the admin or consumer API is expected until the matching edge is on; it is not a regression. A console failure, or a probe that exits `2`, means the probing machine's Node cannot offer hybrid groups. Upgrade it first.

## Teardown

::: danger Compliance retention cannot be shortened by anyone
Not even the account root can shorten it. Every object written during this run persists for its full retention, and the two locked buckets cannot be emptied until it ends.
:::

Resources use `RemovalPolicy.DESTROY` and the unlocked truststore and console buckets empty automatically during `cdk destroy`. The locked buckets can still block teardown, so budget for the wait before you start.

## Next steps

- [Troubleshoot a failing gate](troubleshooting.md)
- [Review limits and timings](../reference/limits.md)
