---
title: Threat model
description: The threats Hemlig defends against, the control for each, where the code enforces it and what risk remains.
pageType: reference
---

# Threat model

Each row names a threat, the control that stops it, the file that enforces the control and the risk that remains. Paths are relative to the [repository root](https://github.com/zyno-io/hemlig).

For the components and boundaries, see [Architecture](../guide/architecture.md). For per-role IAM, see [AWS resources](../reference/aws-resources.md).

## Access and identity

| Threat | Control | Where enforced (file) | Residual risk |
| --- | --- | --- | --- |
| Stolen or forged administrator token | API Gateway checks the issuer and audience. The handler re-checks audience and, when `oidcAdminScope` or `oidcAdminRole` is set, the scope and role. | `cdk/stack.ts`, `src/auth/admin-token.ts` | An administrator whose token is valid and in scope has full administrator rights. Protect the identity provider. |
| `hemlig login` hand-off intercepted or redirected | The console posts the token only to `http://127.0.0.1:<port>` (CSP `form-action http://127.0.0.1:*`), never in a URL. The CLI requires a 256-bit `state`, accepts the first valid POST only, and reads the admin API from the console's HTTPS `/config.json`, not the POST. The page shows a code to match against the terminal and arms Authorize only after 1.5 s of focus. | `packages/cli/src/login.ts`, `packages/console/src/views/CliLogin.vue`, `cdk/stack.ts` | A local user who learns the port and `state` can submit their own token, but cannot redirect later commands. The cached token is full admin until it expires; it is a `0600` file. |
| `hemlig login --no-localhost` (copy-the-code) code leaked | The code `hemlig1.<state>.<jwt>` is a bearer credential, shown only after Authorize and never in a URL, form or request. It is bound to the CLI's 256-bit `state`: the CLI refuses a code from another attempt and saves nothing. The page shows the confirmation code to detect crafted links, arms Authorize only after 1.5 s of focus, warns to paste only into the matching terminal, and clears the code after 5 minutes or on Hide. The CLI reads it without echo and takes the admin API from `/config.json`. | `packages/cli/src/login.ts`, `packages/console/src/views/CliLogin.vue` | The code sits on screen and in the clipboard until it expires or is cleared. A clipboard manager, shoulder surfing, or pasting it into the wrong place exposes full admin access until the token expires. |
| Token for another application accepted as an administrator token | Exact audience match, with the `client_id` fallback only when `aud` is absent. With one app registration the required scope also rejects an ID token that has the same `aud`. | `src/auth/admin-token.ts`, `cdk/oidc.ts` | Depends on a correct audience in the deployment config. |
| Lambda reads claims from a token other than the one the gateway validated, or from a forged token | API Gateway validates the signature, issuer, audience, expiry and scope on the `Authorization` header, which is the authorizer's pinned identity source. The Lambda decodes the same header and binds it to the gateway's claims: `iss`, `exp`, the subject claim and `aud` must be equal, and every flat claim (scalars and arrays) must exist on both sides and agree, in both directions, so a bearer cannot add a role the validated token lacked. Nested object claims (Keycloak `realm_access`, Zitadel role objects) are bound by key presence only. A mismatch or unreadable bearer is a `403` with reason `binding` or `bearer_unreadable`. A duplicate `Authorization` header is rejected by API Gateway with `400`, as verified on staging, so the Lambda never sees two. | `src/auth/admin-token.ts`, `cdk/stack.ts` | The Lambda does not re-verify the signature. A caller that can invoke the Lambda directly can already forge the authorizer claims. Binding cannot see a difference inside a nested object claim; it relies on the pinned identity source meaning the Lambda reads the header the gateway validated. Full protection needs signature verification in the Lambda, which is not implemented. Array claims are compared as whitespace-split token sets, so a role value containing spaces is not bound exactly; exploiting that still needs the Lambda to see a different bearer, which the pinned identity source prevents. |
| Consumer impersonates another consumer or environment | The consumer ID and environment come from the stored identity record. The caller supplies neither. | `src/auth/actors.ts`, `src/handlers/consumer.ts` | None known. |
| Stolen client certificate and key | Revocation is a strongly consistent DynamoDB status change, effective on the next request. The IoT certificate is revoked too. | `src/repositories/dynamo.ts`, `src/handlers/admin.ts`, `src/services/agent-notifications.ts` | The thief can read until an administrator revokes. Certificates last 365 days. |
| Compromised agent reads secrets outside its grant | Agents are forced through exact-UID AgentGrant checks, even on generic routes. | `src/handlers/consumer.ts`, `src/services/agent-grants.ts` | The agent can read everything in its own grant. |
| Replay of a bootstrap token | Stored only as a hash, valid 30 minutes, one use. The same CSR may retry. | `src/services/agent-grants.ts`, `src/handlers/bootstrap.ts` | A leaked token can be used within its window. |
| Rogue certificate issuance | Only a signed CSR is accepted, never a CA certificate. The root key is encrypted and decryptable only by the administrator, bootstrap and identity-rotation roles. | `src/services/issuer.ts`, `cdk/stack.ts` | A compromise of the administrator, bootstrap or identity-rotation Lambda role could mint certificates. The bootstrap route is unauthenticated except for a one-use token. Rotation is reachable by any active mTLS client. The root is online. |
| Truststore change locks out or admits wrong certificates | A leaf is activated only after API Gateway confirms the pinned bundle. A rejected bundle is rolled back. | `src/services/consumers.ts` | Issuing-root rotation is not supported. |

## Secrets and keys

| Threat | Control | Where enforced (file) | Residual risk |
| --- | --- | --- | --- |
| Plaintext in storage or logs | Payloads are AES-256-GCM encrypted before S3. Access logs exclude headers, queries and bodies. | `src/crypto/envelope.ts`, `cdk/stack.ts` | Plaintext exists in Lambda memory during a read. |
| Ciphertext copied to another secret or version | KMS context and GCM data bind the environment, secret UID and version. The handler also checks the loaded documents against the head. | `src/crypto/envelope.ts`, `src/services/secrets.ts` | None known. |
| Consumer Lambda decrypts the issuing root | Separate KMS context for the root, conditioned in IAM. | `src/services/issuer.ts`, `cdk/stack.ts` | One CMK serves both uses. Separation relies on context conditions. |
| Overwritten or half-applied revision | Immutable objects written once, with an optimistic head lease and recovery. | `src/services/secrets.ts`, `src/handlers/recovery.ts` | None known. |
| Deleting revision history | Object Lock Compliance on revisions. Serving roles cannot delete versions. | `cdk/stack.ts`, `src/handlers/retention.ts` | Compliance locks also prevent intentional early deletion. |

## Audit and operations

| Threat | Control | Where enforced (file) | Residual risk |
| --- | --- | --- | --- |
| Tampering with audit history | Write-once keys in a seven-year Object Lock Compliance bucket. Application roles are write-only. | `src/services/audit.ts`, `cdk/stack.ts` | A compromised writer can add misleading new events. Events are not hash-chained. |
| Secret read with no record | The `succeeded` event is stored before plaintext is returned. | `src/handlers/consumer.ts`, `src/handlers/admin.ts` | Conditional `304` reads and reads of the audit archive are not audited. See [Audit evidence](../guide/audit-evidence.md). |
| Requests rejected before an actor exists | Not recorded as application events, except a rejected Hemlig-issued client certificate, which is recorded as `failed` with `identity_not_active`. A missing or unparseable certificate is not recorded. Rejected-certificate events are limited to one per fingerprint per 10 minutes (a conditional write on the control table, failing open), so a revoked certificate cannot flood the permanent archive. | `src/handlers/shared.ts` | Use API Gateway access logs to investigate. |
| Forged or replayed change hint | Hints carry no payload and grant nothing. Controllers re-sync over mutual TLS. The IoT policy is receive-only and per-topic. | `src/handlers/notifications.ts`, `cdk/stack.ts` | A dropped hint delays updates until the next resync. |
| Browser console reaches the API | Preflight `OPTIONS` is answered without a token and is never audited. The default route needs the token and scope. | `src/handlers/admin.ts`, `cdk/stack.ts` | None known. |

## Admin edge

With [`adminEdge`](../guide/deploying.md#optional-put-the-admin-api-behind-cloudfront) set, the Administrator API is reachable through CloudFront. The goal is post-quantum key exchange on the public leg. The CloudFront to API Gateway leg stays classical, on the AWS backbone, and so do every signature and every server and client certificate.

| Threat | Control | Where enforced (file) | Residual risk |
| --- | --- | --- | --- |
| Someone reaches the origin domain without CloudFront | The origin domain's API Gateway truststore holds only a one-shot CA generated at deploy time. A caller with no certificate fails the handshake, and a certificate from any other CA gets `403` from API Gateway. The Lambda then checks the SHA-256 of the presented certificate against the edge leaf fingerprints | `cdk/edge.ts`, `src/handlers/edge-certificate.ts`, `src/http/front-door.ts` | An attacker's own CloudFront distribution cannot present the certificate: its private key lives only in ACM and cannot be exported |
| A secret header is read from the distribution config | No secret header is used. `GetDistributionConfig` exposes only the ARN of the certificate, not its key | `cdk/edge.ts` | None known |
| The edge CA key is stolen | It is generated in memory, used to sign one leaf and zeroed. It is never stored, logged or returned. It cannot sign anything later | `src/handlers/edge-certificate.ts` | The leaf key is in ACM. A principal that can use the certificate in a distribution it controls can present it, so limit who may edit CloudFront and ACM |
| A viewer forges `CloudFront-Viewer-Address` or `Client-Cert` to spoof its IP in audit evidence | CloudFront overwrites those headers. The normalizer also reads them only on the origin domain and only after the edge certificate checked out, accepts exactly one well-formed address, and strips every edge header before any handler runs | `src/http/front-door.ts` | None known |
| A forged header on the legacy domain | The legacy domain ignores and strips edge headers. `sourceIp` stays API Gateway's own value | `src/http/front-door.ts` | None known |
| A request arrives on an unexpected domain name | With the edge on, any domain other than the legacy and origin names gets `403` before any application work and no audit event | `src/http/front-door.ts` | None known |
| A shared error response is cached for another caller | The cache policy has a zero default TTL and a one-second ceiling, keys on the `Authorization` header so a response is never shared between tokens, and 4xx and 5xx responses get a zero error-caching TTL | `cdk/edge.ts` | None known |
| Edge certificate expires | Alarm on `DaysToExpiry` when the stack is in `us-east-1` (a CloudFormation condition). Rotate by changing `edgeCertificateGeneration`: the new certificate is trusted by the origin and the Lambdas before CloudFront switches to it, and a failed update rolls back by itself. The legacy domain keeps working | `cdk/edge.ts` | In another region the alarm is not created |

The administrator's bearer token still authenticates every request. Through the edge it crosses CloudFront in plaintext inside TLS, so CloudFront can read it. That is the same trust in AWS as for API Gateway.

## PKI

These rows cover the CA, grants, issuance and revocation. The PKI invariant is that a PKI-issued certificate never authenticates to the delivery API, AWS IoT or any Hemlig route. For the IAM boundaries see [AWS resources](../reference/aws-resources.md#pki-lambdas).

| Threat | Control | Where enforced (file) | Residual risk |
| --- | --- | --- | --- |
| A PKI certificate authenticates to Hemlig | Seven layers: the truststore holds only enrollment roots, the identity lookup needs an `IDENTITY#` item, PKI decrypts only `purpose=pki-ca`, PKI roles have a write allowlist and no truststore or IoT access, PKI code cannot import the identity services, reserved identities are refused | `cdk/stack.ts`, `src/auth/actors.ts`, `src/pki/chain.ts`, `src/pki/import-boundary.test.ts` | None known. The acceptance gate PKI-3 checks it on a deployment |
| A compromised cluster mints names outside its grant | Deny by default. The CSR is never a template: names come from it and are checked against the grant, and the final name check runs after forced attributes | `src/pki/policy.ts`, `src/pki/issuance-model.ts` | Anything inside its own grant |
| A compromised cluster mints a CA | `isCA` is denied on every v1 path, and Hemlig builds `CA:FALSE` | `src/pki/policy.ts`, `src/pki/issuance-model.ts` | None |
| Issuance flood or cost exhaustion | Grant hour and day quotas and the per-CA hourly counter, all in the commit. The route throttle. The CA capacity cap | `src/repositories/pki.ts`, `src/pki/issuance-service.ts`, `src/pki/capacity-service.ts`, `cdk/stack.ts` | Up to the quota until the grant is disabled |
| Grant narrowed, CA retired or revoked, or identity revoked during issuance | Commit-time conditions on grant `uid`, version, status and expiry, the CA's version, status and key, and the identity and AgentGrant. A conflict reruns the pipeline once | `src/repositories/pki.ts`, `src/pki/issuance-service.ts` | A certificate committed before the change stands until revoked |
| Two certificates for one request, or one serial for two | The serial and the replay record are written with `attribute_not_exists`. The loser of a race returns the winner | `src/repositories/pki.ts`, `src/pki/issuance-service.ts` | One extra certificate per distinct consumer after an issuer repoint (accepted) |
| A revoked or expired certificate delivered by replay | Replay re-reads the certificate and the CA, and refuses a revoked one or one with `notAfter` within 60 seconds | `src/pki/issuance-service.ts` | None known |
| A malformed or substituted certificate is returned | Hemlig re-parses the signed leaf and checks the signature, serial, names, keys, usages, extensions and size against the plan before it commits | `src/pki/issuance-model.ts` | None known |
| Unrecorded issuance or key copy by a compromised PKI role | Nothing is released before the commit. The success audit event is written before the response. The key is decrypted only with `purpose=pki-ca`, and CloudTrail records each `Decrypt` | `src/handlers/pki-issuer-routes.ts`, `cdk/stack.ts` | A wrapped key can be copied and used offline until the root revokes the intermediate or it expires. Relying parties outside the cluster need the root CRL from the operator |
| Forged, stale or regressed Hemlig CRL | CA-signed. Numbers strictly increase. A lease and a monotone pointer commit. A staleness alarm. Revocation publishes inline, or within 15 minutes by maintenance | `src/pki/crl-service.ts`, `src/repositories/pki.ts` | Relying parties that ignore CRLs |
| Forged or rolled-back root CRL | Verified against the stored root key and exact issuer. Numbers must increase. Only an identical retry is accepted | `src/pki/crl-verify.ts`, `src/pki/external-ca-service.ts` | A compromised CA administrator can withhold uploads (alarmed) but cannot forge them |
| Compromised offline root | Outside Hemlig. The recipe keeps the key offline and encrypted | [Offline root](../operations/pki-offline-root.md) | Rotate the root. Hemlig cannot detect it |
| Root key file at rest (`hemlig pki ez`) | The key is a PBES2 file (PBKDF2-HMAC-SHA256, 1,000,000 iterations, AES-256-CBC) with mode 0600 and a passphrase of at least 12 bytes read from the terminal, never from an argument or the environment | `packages/cli/src/ez-keyfile.ts`, `packages/cli/src/ez-prompt.ts` | A weak passphrase, or malware on the root machine while the key is unlocked |
| Online signing on the root machine | The CSR is bound to the CA record by its signature, the SPKI, the subject and the requested constraints, and is checked before any prompt. `sign-cert` and `revoke-cert` (and any CRL that newly lists a revocation) need the operator to type `confirm` after reading the CA, constraints, key and root, keystrokes typed ahead are discarded, and `--yes` never skips it. `renew-crl` refuses while a revocation is unlisted. Offline signing pins the CSR's key with `--expect-spki-sha256` | `packages/cli/src/ez.ts`, `packages/cli/src/ez-x509.ts` | A compromised admin API or token can present a CSR that matches its own CA record, and an operator who types `confirm` without reading the review signs it |
| YubiKey root key (`hemlig pki ez --yubikey`) | The key is in one PIV slot with PIN policy `always` and touch policy `always` by default. The PIN is read from the terminal, asked again after a wrong one only before anything is signed and never into the last attempt (a piped PIN is tried once), a default PIN and a last attempt are refused, and every signature is verified against the root key. A key is only written to a slot you name, after you type the device's serial; an occupied slot needs `--overwrite-slot`. EZ never deletes, moves or resets, and only one slot is ever addressed. Importing keeps a passphrase-encrypted backup; `--on-device` needs a typed `no backup` | `packages/cli/src/ez-yubikey.ts`, `packages/cli/src/ez-yubikey-script.ts`, `packages/cli/src/ez-yubikey-flow.ts` | Imported: the backup file and its passphrase are as strong as the file at rest. On device: loss or lockout of the YubiKey loses the root, with no recovery. A factory management key lets whoever holds the device replace its keys; `--protect-management-key` fixes it for the whole device. Malware on the root machine can use the key while it is plugged in, the PIN is entered and a touch is given |
| Adopting an existing root loses CRL history (`hemlig pki ez adopt-ca`) | The CRL number and the prior revocations must come from a known source (a CRL, an `index.txt`, the server's stored CRL, or an explicit `--crl-number` and `--no-prior-revocations`), and every CRL must verify under the root. The key is checked against the certificate, one test challenge is signed before anything is written, and nothing is overwritten or changed at the source | `packages/cli/src/ez-adopt.ts`, `packages/cli/src/ez.ts` | A CRL the root issued that the operator does not know about: its revocations are not carried over. A re-issued root certificate changes the fingerprint |
| A root state that is rolled back or forked (`hemlig pki ez`) | A lock, a write-ahead journal, strictly increasing CRL numbers, and a comparison with the server's stored CRL before signing | `packages/cli/src/ez-state.ts` | Two active copies of the directory while the server is unreachable |
| A CRL too large to deliver | The capacity count and cap, and the per-CA hourly issuance counter. Revocation is never refused | `src/pki/capacity-service.ts`, `src/pki/ca-model.ts` | The count's age and index lag, absorbed by the `2 x rate` spare |
| Two issuers publish CRLs under one name | A deployment-wide subject registry, external names included | `src/pki/subject.ts` | Across separate Hemlig deployments |
| Name confusion (IDN, case, trailing dot, wildcard reach) | A-label round trip, canonicalization and wildcard coverage rules | `src/pki/names.ts` | Clients that compare U-labels |
| Spoofed requester metadata | Recorded as caller-asserted, charset-checked, never used for authorization and not part of the replay digest | `src/pki/issuance-model.ts` | Misleading inventory annotations |
| Private key or CSR in logs or audit | Field allowlists. Tests scan logs and audit targets for `-----BEGIN` | `src/pki/issuance-service.ts`, `src/handlers/pki-issuer-routes.ts` | None known |
| Failure events flood the permanent audit archive | One failure event per identity, grant and reason every 10 minutes, claimed with a conditional write that fails open | `src/handlers/pki-issuer-routes.ts`, `src/repositories/dynamo.ts` | A compromised `pki-issuer` can claim other fingerprints' suppression slots and hide their rejection events |
| A Hemlig ROOT key is copied | The key is `WRAPPED`, decrypted only with `purpose=pki-ca`, and CloudTrail records each `Decrypt`. Local distrust revokes the root, its children and its anchor | `src/pki/hierarchy-model.ts`, `src/pki/ca-service.ts`, `cdk/stack.ts` | Nothing above a root can revoke it, and relying parties outside Hemlig trust bundles keep trusting it. Prefer an external offline root |
| A Hemlig intermediate is compromised | CA revoke: the intermediate goes on its root's generated CRL, its key is disabled, and the CRL is published inline | `src/pki/ca-service.ts`, `src/pki/crl-service.ts` | Relying parties that ignore CRLs |
| Issuance while a root is being distrusted | Every issuance, pre-check and replay carries a commit-time check that no ancestor is `REVOKED`, so issuance stops before the child walk finishes | `src/repositories/pki.ts`, `src/pki/issuance-service.ts` | None |
| A compromised administrator | Optional PKI roles. Every mutation is audited with the grant's policy digest | `src/handlers/pki-admin.ts`, `src/pki/grant-service.ts` | A CA administrator can create CAs and grants, and an operator can issue anything within the CA's constraints |

### Accepted limitations

- **Shared idempotency records.** `pki-admin` writes `IDEMPOTENCY#human#*` items, which IAM cannot scope by sort key, so a compromised `pki-admin` can overwrite other administrators' replay records. The effect is confused replays only.
- **Audit suppression.** `pki-issuer` writes `AUDIT_SUPPRESS#*` items for the failure throttle, so a compromised `pki-issuer` can suppress the rejection events of other fingerprints.
- **No AgentGrant kill switch.** An AgentGrant has no revoked state. Revoking the agent's client certificate is how you stop its PKI access, and it takes effect on the next request and at the commit of any in-flight issuance.
- **Bulk revoke is not atomic.** A consumer-wide revoke commits in batches. A partial run leaves some certificates revoked. Repeat it with the same key until `complete` is `true`.
- **Per-CA serialization.** Issuance under one CA serializes on its hourly counter, and a request that keeps conflicting returns `503`. Retry with the same key.

## Quantum readiness

Two separate exposures: key exchange (recorded traffic that a future quantum computer could decrypt, "harvest now, decrypt later") and signatures (forgeable only once a quantum computer exists, so there is no recording risk). Key exchange is the urgent one, because Hemlig traffic carries secret values.

Status of each path, as measured from Node 26 (OpenSSL 3.5). A default client negotiates X25519 at the admin and consumer APIs; a hybrid-only client offer (the probe) fails their handshake:

| Path | Key exchange today | Carries | Status |
| --- | --- | --- | --- |
| Browser to console (CloudFront) | X25519MLKEM768 | Static SPA only | Already post-quantum over TCP (HTTP/2). HTTP/3 (QUIC) is not yet verified |
| Browser, CLI, Pulumi, controller bootstrap to the admin API | X25519 (classical) | Secret values both ways, bearer JWTs, bootstrap capabilities | Classical until the planned admin edge change |
| Controller and direct consumers to the consumer API (mTLS) | X25519 (classical) | Secret values to workloads, PKI issuance | Classical until the planned consumer edge change |
| Controller to IoT MQTT | Classical (IoT has no post-quantum policy) | Reconcile hints only, with consumer IDs in topic names | Accepted and documented |
| CloudFront to the API Gateway origin | Classical, inside AWS | Everything above, once the edge change lands | Revisit when AWS offers it |
| Every signature (ACM server certificates, client certificates, CA chains) | RSA or ECDSA | Not applicable | Classical. AWS does not offer post-quantum signatures for TLS |

The clients are ready now. On OpenSSL 3.5 or newer, `@zyno-io/hemlig-client`, the controller and the Pulumi provider offer X25519MLKEM768 by default and use it as soon as a server accepts it. Distro builds of Node link the system OpenSSL (often 3.0) and never offer it; the official Node 26 binaries and the controller image bundle OpenSSL 3.5 or newer. `require` mode and the probe also need Node 26.5 or newer, the first release that reports the negotiated group.

- **Controller.** `HEMLIG_TLS_POST_QUANTUM=prefer` (default) offers hybrid groups and falls back. `require` offers only hybrid groups with TLS 1.3, so the handshake fails against a server that cannot negotiate one, and the controller refuses to start on a runtime older than Node 26.5 with OpenSSL 3.5. Do not set `require` while the admin and consumer APIs are classical. See [Kubernetes](../guide/kubernetes.md#post-quantum-key-exchange).
- **Pulumi provider and library.** The same variable applies to the provider. `NodeHttpsTransport` takes a `postQuantum` option.
- **CLI.** It uses the runtime's `fetch` and takes no option. It negotiates whatever its Node offers by default.
- **Probe.** `node scripts/probe-pq-tls.mjs <host>` offers only hybrid groups and exits `0` only if one is negotiated. See [Gate PQ-0](../operations/acceptance.md#gate-pq-0-the-clients-offer-and-the-endpoints-negotiate-hybrid-key-exchange).

## Not covered

- Compromise of the AWS account or of an IAM principal with broad access.
- A malicious or compromised identity provider.
- Local emulation (MiniStack) is not evidence that IAM, mTLS or Object Lock behave correctly in AWS. Use the [acceptance runbook](../operations/acceptance.md).

Found a gap? See [Reporting vulnerabilities](reporting.md).
