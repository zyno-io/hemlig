---
title: Deploy Hemlig to AWS
description: Deploy the Hemlig CDK stack into an AWS account, connect DNS and your identity provider, and create your first environment.
pageType: how-to
---

# Deploy Hemlig to AWS

Deploy the Hemlig CDK stack into an AWS account, connect DNS and your identity provider, and create your first environment.

Hemlig is pre-1.0. Run the [acceptance gates](../operations/acceptance.md) in an isolated account before any production use.

**Before you start**

| You need | Why |
| --- | --- |
| An AWS account, with CDK bootstrapped in the target region | The stack deploys through CloudFormation |
| A Route 53 zone, or the ability to delegate one | Three DNS names are created in it |
| An OIDC app registration | See [Connect your identity provider](identity-provider.md) |
| Node.js 26 and Corepack (`npm install --global corepack`; Node.js 25+ no longer bundles it) | Build and CDK tooling |
| About 30 minutes | Most of it is CloudFormation waiting |

## What gets deployed

```mermaid
flowchart LR
  dns["Route 53 records + ACM certificate"] --> adminapi["Administrator API (OIDC)"]
  dns --> deliveryapi["Delivery API (mTLS)"]
  adminapi --> lambdas["8 Lambdas"]
  deliveryapi --> lambdas
  lambdas --> table[("DynamoDB control table + stream")]
  lambdas --> buckets[("Revision, audit and truststore buckets")]
  lambdas --> kms["Application CMK"]
  lambdas --> iot["AWS IoT policy"]
  schedules["Recovery and retention schedules"] --> lambdas
  table -- "stream" --> lambdas
  lambdas -- "failed change hints" --> dlq["Notification DLQ + alarm"]
  console["Optional console bucket + CloudFront"] -. "browser calls" .-> adminapi
```

The eight Lambdas are admin, audit-query, consumer, bootstrap, identity-rotation, notification publisher, recovery and retention. Every resource, its permissions and the stack outputs are listed in [AWS resources and IAM](../reference/aws-resources.md).

## 1. Choose names

| Setting | Rule | Example |
| --- | --- | --- |
| `environmentName` | The [deployment name](../reference/glossary.md#deployment-name). Lowercase, `^[a-z][a-z0-9-]{1,31}$`. Prefixes every resource as `hml-prod-...` | `prod` |
| `adminFqdn` | Administrator API host | `admin.example.com` |
| `apiFqdn` | Public mTLS delivery API host | `api.example.com` |
| `zoneDomain` | Route 53 zone name | `example.com` |
| `consoleFqdn` | Optional. Enables the [console](console.md) | `console.example.com` |

All hosts must be lowercase FQDNs, distinct from each other, and inside `zoneDomain`. The deployment name is **not** an [environment](../reference/glossary.md#environment): environments are created at runtime in step 7.

::: warning Changing `apiFqdn` later replaces the delivery domain
mTLS clients fail until the 5-minute recovery schedule reattaches the truststore, then each client must move to the new host. Existing client certificates stay valid.
:::

## 2. Create the CDK app

The root `hemlig` package is not published to npm. Build it from a release tag, pack it, and depend on the archive. Run this once per release.

```sh
git clone --branch v0.3.2 --depth 1 https://github.com/zyno-io/hemlig.git
cd hemlig
npm install --global corepack && corepack enable
yarn install
yarn build:cdk
yarn pack --out ../hemlig-v0.3.2.tgz
cd ..
```

Then choose how to deploy it:

::: code-group

```sh [Your CDK app]
# In your own CDK project. The path is relative to your package.json.
npm install ./hemlig-v0.3.2.tgz
```

```sh [Reference app]
# Skip the install: the reference app is in the checkout you just built.
cd hemlig
```

:::

For your own app, create `bin/hemlig.ts`:

```ts
import { App } from "aws-cdk-lib";
import { HemligStack, type DeploymentConfig } from "hemlig/cdk";

const app = new App();
const config: DeploymentConfig = {
  environmentName: "prod",
  adminFqdn: "admin.example.com",
  apiFqdn: "api.example.com",
  zoneDomain: "example.com",
  oidcIssuer: "https://login.example.com/tenant/v2.0",
  oidcClientId: "00000000-0000-0000-0000-000000000000", // one app registration; also the default audience
  oidcAdminScope: "hemlig.admin",
  oidcSubjectClaim: "sub",
  existingHostedZoneId: "Z0123456789ABCDEF", // omit to create a new zone
};
new HemligStack(app, "hml-prod", config);
```

Your app owns the account, region and pipeline. TypeScript needs `moduleResolution` set to `node16`, `nodenext` or `bundler` to resolve `hemlig/cdk`. The archive depends on `aws-cdk-lib` and `esbuild`, so Lambda bundling needs no Docker. Every field is in [Configuration](../reference/configuration.md#cdk-deploymentconfig).

## 3. Fill in the OIDC values

Four values connect the administrator API to your identity provider. One app registration can serve as both the API and the console client, so you set the client ID once and leave `oidcAudience` and `oidcConsoleAccessScope` out. This holds both for CDK context and for `HemligStack` props in your own CDK app.



| Field | Value |
| --- | --- |
| `oidcIssuer` | HTTPS issuer URL, exactly as it appears in the token's `iss` claim |
| `oidcAudience` | Exact access-token `aud`. For Microsoft Entra v2 this is the API's bare client ID, never the `api://` URI. Defaults to `oidcClientId`, which requires `oidcAdminScope`; set it explicitly for a split API and console app, or an API-only deployment with no client ID |
| `oidcClientId` | The one app registration's client ID, used by the console and as the default audience |
| `oidcSubjectClaim` | Immutable actor claim. The reference app defaults it to `sub` |

Optional fields for other providers are specified in the [configuration reference](../reference/configuration.md):

- `oidcAudience`, `oidcAdminRole` and the three PKI roles (`oidcPkiCaAdminRole`, `oidcPkiOperatorRole`, `oidcPkiRootAdminRole`), as lists;
- `oidcRoleClaim`, a claim name or JSON Pointer;
- `oidcAuthorizeParams` and `oidcProviderOrigins`, for the console.

In CDK context, lists are comma-separated strings and `oidcAuthorizeParams` is a JSON object string. As `HemligStack` props, lists are `string[]` and a single string still works.

An API-only deployment that sets `oidcAudience` equal to `oidcClientId` must also set `oidcAdminScope`; synthesis refuses it otherwise.

Omitting `oidcAdminRole`, with or without the console, makes synthesis warn that anyone the issuer will mint a token for, with the right audience, becomes an administrator.

[Connect your identity provider](identity-provider.md) shows where to find each one per provider. Console fields are covered in [Console](console.md).

## 4. Deploy

::: warning Object Lock Compliance data cannot be deleted
The revision bucket keeps objects for 90 days and the audit bucket for 7 years. Nobody can delete them earlier, and they block stack teardown. Deploy into an account you intend to keep.
:::

In your own CDK app, use `aws-cdk-lib` 2.278.0 or later and CDK CLI 2.1149.0 or later. Older CLIs refuse the cloud assembly (schema 55), and an older `aws-cdk-lib` pin installs a second copy.

::: code-group

```sh [Your CDK app]
npx cdk deploy hml-prod
```

```sh [Reference app]
yarn cdk:deploy \
  -c environment=prod \
  -c adminFqdn=admin.example.com \
  -c apiFqdn=api.example.com \
  -c zoneDomain=example.com \
  -c existingHostedZoneId=Z0123456789ABCDEF \
  -c oidcIssuer=https://login.example.com/tenant/v2.0 \
  -c oidcClientId=00000000-0000-0000-0000-000000000000 \
  -c oidcAdminScope=hemlig.admin
```

:::

Run `yarn cdk:synth` with the same `-c` flags first if you want to check the configuration without touching AWS. Expected stack outputs:

| Output | Meaning |
| --- | --- |
| `AdminUrl`, `ApiUrl` | The two API origins |
| `IotEndpoint` | AWS IoT data endpoint used for change hints |
| `AdminOidcIssuer`, `AdminOidcAudience` | Echo of your config (lists are joined with `, `) |
| `AdminOidcClientId` | Only when `oidcClientId` is set. The console's client ID |
| `AdminOidcScope`, `AdminOidcRole` | Only when configured |
| `RevisionBucketName`, `AuditBucketName` | The two Object Lock buckets |
| `CreatedHostedZoneNameServers` | Only when the stack created the zone |
| `ConsoleUrl`, `ConsoleBucketName`, `ConsoleDistributionId` | Only with `consoleFqdn` |
| `ConsoleAssetsPending` | Only when the console build output was missing at synth time |

## 5. Delegate DNS

Skip this step unless `CreatedHostedZoneNameServers` was printed. Add its comma-separated values as `NS` records for `zoneDomain` at the parent zone's registrar. The certificate validates once delegation resolves.

## 6. Verify the admin API

Get an administrator access token from your provider ([how](identity-provider.md#verify-your-token)), then list environments.

```sh
export HEMLIG_ADMIN_URL=https://admin.example.com
export TOKEN=paste-an-access-token-here
curl -sS "$HEMLIG_ADMIN_URL/v1/admin/environments" \
  -H "authorization: Bearer $TOKEN"
```

Expected output on a fresh deployment:

```json
{"environments":[],"generatedAt":"2030-01-01T00:00:00.000Z"}
```

| Status | Meaning |
| --- | --- |
| `401` | API Gateway rejected the token: missing, invalid, expired, or wrong audience or issuer |
| `403` | A required scope is missing (API Gateway), or the Lambda refused the token: configuration drift |

See [Troubleshooting](../operations/troubleshooting.md#administrator-api).

## 7. Create your first environment

A fresh deployment has no [environments](../reference/glossary.md#environment). Create one; names are 1 to 64 lowercase characters.

```sh
curl -sS -X POST "$HEMLIG_ADMIN_URL/v1/admin/environments" \
  -H "authorization: Bearer $TOKEN" \
  -H "content-type: application/json" \
  -d '{"name":"prod"}'
```

Expected output, with `201`:

```json
{"name":"prod","createdAt":"2030-01-01T00:00:00.000Z","createdBy":{"type":"human","id":"user-subject"}}
```

## 8. Create the issuing root now (optional)

The [issuing root](../reference/glossary.md#issuing-root) is otherwise created lazily by the first enrollment. Pre-creating it avoids a first-enrollment delay, which matters because a [bootstrap token](../reference/glossary.md#bootstrap-token) is valid for only 30 minutes.

```sh
curl -sS -X POST "$HEMLIG_ADMIN_URL/v1/admin/issuer" \
  -H "authorization: Bearer $TOKEN" \
  -H "idempotency-key: create-issuer-0001"
```

It returns `201` with `rootFingerprint` and `rootCertificatePem`, or `200` if the root already exists.

## 9. Run the acceptance gates

Before production use, work through the [acceptance runbook](../operations/acceptance.md).

## Optional: put the admin API behind CloudFront

API Gateway HTTP APIs negotiate classical X25519 key exchange only. Traffic recorded today can be decrypted later by a quantum computer, and the admin API carries plaintext secret values and bearer tokens. Fronting it with CloudFront gives administrator clients hybrid post-quantum key exchange (X25519MLKEM768). The origin leg stays classical on the AWS backbone.

This costs nothing when idle: CloudFront bills pay-as-you-go (about $0.010 to $0.012 per 10,000 HTTPS requests in the US and EU, on top of API Gateway), with no monthly charge. Imported ACM certificates are free. Leave `adminEdge` unset and the stack is exactly what it was.

You need three more names and one certificate:

| Setting | Rule |
| --- | --- |
| `edgeCertificateArn` | ACM certificate in `us-east-1` that covers `adminFqdn` and `adminCanaryFqdn`, from `parallel` onward. `adminFqdn` is a distribution alias in every mode, so CloudFront rejects the deployment when the certificate lacks it. It may be your console certificate when its names cover them. CDK cannot read the names at synth time, so check them first: `aws acm describe-certificate --region us-east-1 --certificate-arn ARN --query Certificate.SubjectAlternativeNames` |
| `adminCanaryFqdn` | A hostname for trying the edge while `adminFqdn` stays untouched. Required for `parallel`, optional for `primary` |
| `adminOriginFqdn` | The edge-only API Gateway domain, in the zone and distinct from every other name. Clients never use it |
| `adminEdge` | `off` (default), `parallel` or `primary` |
| `edgeCertificateGeneration` | Default `1`. A counter: any change rotates the edge client certificate |

The three layers per plane: Route 53 sends the public name to a CloudFront distribution; the distribution authenticates to the origin domain with an origin mTLS client certificate; the origin domain maps to the existing HTTP API. The origin domain trusts one CA, generated at deploy time, whose key is discarded. Nobody else can reach the origin, and no shared secret is stored anywhere.

### Roll out

1. **Parallel.** Set `adminEdge=parallel` with the three names and certificate, and deploy. `adminFqdn` is now also an alias of the distribution, but its DNS record still points at API Gateway, so nothing changes for anyone.
2. **Canary.** Point the CLI at `https://<adminCanaryFqdn>` and run a few commands. The CLI refuses a cached login for a different origin (`login_mismatch`), so pass `--admin-url https://<adminCanaryFqdn>` together with `--token-file` (or `HEMLIG_ADMIN_TOKEN`). Check the key exchange, below, and the [acceptance gates](../operations/acceptance.md#admin-edge-gates).
3. **Primary.** Set `adminEdge=primary` and deploy. The existing `adminFqdn` `A` record is updated in place to point at CloudFront. Clients need no change. No `AAAA` record is created for `adminFqdn` in any mode, so IPv6-only clients behave as they do today.
4. **Rollback.** Set `adminEdge=parallel` and deploy. The same `A` record points back at API Gateway, which was never removed. No record or alias is created or deleted, so the change is only a DNS retarget.

```sh
yarn cdk:deploy $CTX \
  -c adminEdge=parallel \
  -c edgeCertificateArn=arn:aws:acm:us-east-1:123456789012:certificate/11111111-2222-3333-4444-555555555555 \
  -c adminCanaryFqdn=admin-canary.example.com \
  -c adminOriginFqdn=admin-origin.example.com
```

Check which group a client negotiates with Node 26 (OpenSSL 3.5):

```sh
node -e 'require("tls").connect({host:process.argv[1],port:443,servername:process.argv[1],ecdhCurve:"X25519MLKEM768",minVersion:"TLSv1.3"},function(){console.log(this.getEphemeralKeyInfo());this.end()}).on("error",e=>{console.error(e.message);process.exit(1)})' admin-canary.example.com
```

Expected output: `{ type: 'TLSGroup', name: 'X25519MLKEM768', size: undefined }`. Against the legacy API Gateway name the same command fails, because it offers only the hybrid group and API Gateway does not support it.

### Rotate the edge client certificate

The leaf is valid for five years. To rotate, change `edgeCertificateGeneration` (any other value) and redeploy. The setting is only a counter: raising it and lowering it both rotate, and no history is kept.

A rotation is a CloudFormation replacement. The custom resource mints a new CA and leaf, imports them as a new ACM certificate (tagged `hemlig:purpose=edge-client`, `hemlig:environment` and `hemlig:generation`), and writes a truststore bundle `edge/<certificate id>.pem` with the new CA and the previous CA. The previous CA is read back from the old certificate's chain in ACM.

Every mint gets a CA subject of its own (`Hemlig edge origin CA (<environment>)` plus a random token), because API Gateway refuses a truststore with two certificates of the same subject. A bundle from before the token holds one CA with the bare name, and rotates cleanly.

A truststore change makes API Gateway refuse every client certificate at the origin domain for about a minute (60 to 90 seconds), even one that is in both the old and the new bundle. A rotation therefore costs about one minute of admin-API `403`s through the edge. In `primary` mode that is an `adminFqdn` outage: rotate in a maintenance window. The legacy domain (`parallel`, or the rollback) is unaffected.

The deployment order: an origin-idle waiter (a custom resource on the same Lambda) runs first and finds the domain idle. The origin domain then moves to the new bundle, and the four admin Lambdas accept both fingerprints. An origin-ready waiter then polls the domain until it is `AVAILABLE` again, and only then does CloudFront switch to the new certificate. The old certificate is deleted by CloudFormation's cleanup phase after the whole stack update succeeded.

A CloudFormation rollback walks the same dependency order as the forward update. The origin-idle waiter is therefore reverted before the domain: it waits out the in-flight forward truststore update, so the domain's revert never fails with "There is already an update in progress for the domain". The origin-ready waiter is reverted after the domain and waits out the revert before the distribution reverts.

A rollback completes by itself. Only if a waiter times out (after 8 minutes) does the stack end in `UPDATE_ROLLBACK_FAILED`, failed on the waiter with "was not `AVAILABLE` within 480 seconds" or "could not be read within 480 seconds". Then wait until `aws apigatewayv2 get-domain-name --domain-name <originFqdn>` shows `DomainNameStatus` `AVAILABLE`, and run `aws cloudformation continue-update-rollback --stack-name <stack>` with no resources skipped.

Upgrade to a release with the waiters in a deploy that does not rotate, and rotate in a later deploy: the deploy that creates the waiters cannot protect a truststore change it makes itself.

If anything fails, CloudFormation rolls back by itself. It deletes the new certificate and reverts the origin domain, the Lambdas and the distribution to their previous values, which still exist: the old certificate and the old truststore object version.

A replaced custom resource is rolled back without calling it: its physical ID, the certificate ARN, reverts, but its other attributes keep the failed mint's response.

So nothing consumes those. The distribution and the expiry alarm take the ARN from the resource's physical ID, and a second custom resource, the truststore reader, supplies the bundle key, S3 version and fingerprints. The reader is updated in place under a constant ID, so CloudFormation does roll it back with its old properties, and a later deploy of an unrelated change finds nothing to change.

Until the distribution switches, the old certificate is the one in use and trusted. If a later resource fails, the new certificate is briefly presented while the stack reverts, and ACM refuses to delete it until the distribution has moved back (the delete is retried for about 90 seconds). Rotate in a deploy that changes nothing else, so a failure can only come from the rotation itself.

If the old certificate is gone or is not this environment's, the rotation fails with a clear error instead of dropping the overlap. Stack deletion deletes the certificate the custom resource holds, after checking its tags. Old bundle objects stay in the truststore bucket, which is emptied on teardown. A failed rotation leaves its own bundle object in `edge/` too. That is harmless and must not be deleted.

Never delete `edge/` objects by hand, not even old ones: the stack needs the bundle of the certificate it holds, and a rollback needs it too. If the object is missing or unreadable, the update fails closed instead of guessing. The bucket and the `edge/` prefix cannot be changed in place. To move them, set `adminEdge` to `off`, deploy, change the location, and turn it back on.

When the stack deploys in `us-east-1` it also creates an alarm on the certificate's `DaysToExpiry` (a CloudFormation condition on the region, so it works with the reference app's environment-agnostic synth). In another region the alarm is not created: enable ACM expiry notifications in `us-east-1` yourself.

### If the origin domain cannot read its truststore

The truststore bucket policy lets API Gateway read `truststores/*` only. The origin domain's truststore lives under `edge/`, so confirm at the first deploy that API Gateway can read it (acceptance Gate 0). If creating the origin domain fails with a truststore access error, add `edge/*` to the API Gateway statement of the bucket policy (`truststoreBucket.arnForObjects("edge/*")` next to the `truststores/*` resource in `cdk/stack.ts`) and redeploy.

## Next steps

- [Host the console](console.md)
- [Install the Kubernetes controller](kubernetes.md)
- [Tutorial: your first secret in Kubernetes](first-secret.md)
