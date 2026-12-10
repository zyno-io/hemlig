---
title: Console
description: Host the static Vue management console, sign in, and see what it can and cannot do.
pageType: how-to
---

# Console

The console is a static browser app for the administrator API. Enable it with one CDK field, sign in with your identity provider, and manage secrets and consumers without curl.

It is an ordinary HTTP client of the [administrator API](../reference/glossary.md#administrator-api): no server, no AWS credentials, and no access to DynamoDB, S3 or KMS. The package is `@zyno-io/hemlig-console` (`packages/console`), licensed AGPL-3.0-only with the server.

**Before you start:** a [deployed stack](deploying.md), an [identity provider](identity-provider.md) with a single-page-app registration, and an ACM certificate in `us-east-1` covering the console host.

## Enable hosting

Setting `consoleFqdn` makes the stack host the console on a private S3 bucket behind CloudFront. It also allows that one origin through the admin API's CORS configuration.

### 1. Add the console fields

They must be set together.

| Field | Required | Description |
| --- | --- | --- |
| `consoleFqdn` | yes | Console host, for example `console.example.com`. May be the zone apex |
| `oidcAdminScope` | yes | Short scope carried in the access token, for example `hemlig.admin` |
| `oidcClientId` | yes | The single-page app's OAuth client ID. With one app registration it is also the audience |
| `oidcConsoleAccessScope` | no | Resource-qualified scope the browser requests. Derived from `oidcAdminScope`: `api://<audience>/<scope>` on Microsoft Entra issuers (the audience defaults to the client ID), the bare scope elsewhere. Set it to override |
| `consoleCertificateArn` | no | ACM certificate in `us-east-1`. The simplest path |
| `oidcAdminRole` | no | Role the Lambda requires after the gateway validates the token |

The full field list is in [Configuration](../reference/configuration.md#cdk-deploymentconfig).

### 2. Deploy the stack again

```sh
yarn cdk:deploy \
  -c environment=prod \
  -c adminFqdn=admin.example.com \
  -c apiFqdn=api.example.com \
  -c consoleFqdn=console.example.com \
  -c zoneDomain=example.com \
  -c existingHostedZoneId=Z0123456789ABCDEF \
  -c oidcIssuer=https://login.microsoftonline.com/TENANT_ID/v2.0 \
  -c oidcAdminScope=hemlig.admin \
  -c oidcClientId=00000000-0000-0000-0000-000000000000 \
  -c consoleCertificateArn=arn:aws:acm:us-east-1:123456789012:certificate/11111111-2222-3333-4444-555555555555 \
  -c edgeCertificateArn=arn:aws:acm:us-east-1:123456789012:certificate/11111111-2222-3333-4444-555555555555 \
  -c adminOriginFqdn=admin-origin.example.com \
  -c apiOriginFqdn=api-origin.example.com
```

### 3. Check the outputs

Expected outputs: `ConsoleUrl`, `ConsoleBucketName` and `ConsoleDistributionId`.

If `ConsoleAssetsPending` appears instead, the build output was missing at synth time. Run `yarn console:build` and deploy again, or publish `packages/console/dist` to `ConsoleBucketName` in your own pipeline.

### The certificate

CloudFront accepts certificates from `us-east-1` only, and the stack's own API certificate is regional, so it cannot be reused. Supplying `consoleCertificateArn` is the simple path.

Without it the stack creates a sibling `us-east-1` certificate stack. That needs a concrete `env` on your stack **and** `existingHostedZoneId`; synthesis fails with a clear error otherwise.

If you use a non-default CDK bootstrap qualifier, also set `bootstrapQualifier` and a matching synthesizer.

### What CloudFront serves

| Path | Caching | `frame-ancestors` |
| --- | --- | --- |
| `index.html`, `config.json` | none | `'none'` |
| `silent.html` | none | `'self'` |
| `assets/*` (content-hashed) | long-lived, immutable | `'none'` |

Every response carries a strict Content-Security-Policy. `silent.html` is the only framable document, because OIDC silent renewal loads your provider in a hidden iframe that redirects back to it. Without that exception every token renewal fails and each session falls back to a full redirect.

`connect-src` names the admin API origin and the issuer origin, and `frame-src` the issuer origin. A provider that serves tokens or keys from a different origin than its issuer (Cognito's hosted-UI domain, for example) needs that origin added with `oidcProviderOrigins`, which extends both directives.

The generated `config.json` carries the deployment name, the admin API URL and the OIDC client settings. The console is deliberately cross-origin to the admin API; the [console plan](../design/console-plan.md) explains why CloudFront stays out of the credential path.

## Sign in

Open the console URL. It redirects to your provider and returns with an access token (not an ID token) that it sends to the admin API. The API then applies the same checks as for curl, described in [Connect your identity provider](identity-provider.md#what-hemlig-needs-from-any-provider).

The session belongs to the tab. A reload reuses it while the access token has more than a minute left, with no trip to the provider. It is kept in that tab's `sessionStorage`, never with a refresh token, and is cleared when you sign out. A new tab signs in again, silently if your provider session is still open. A duplicated tab, or one the browser restores, gets a copy of the session.

After a reload, renewal relies on the silent iframe; if your browser blocks it, the console redirects to your provider when the access token expires and returns you to the same page.

A `401` comes from API Gateway: sign in again. A `403` means the Lambda refused a token the gateway accepted, which is a deployment configuration mismatch. See [Troubleshooting](../operations/troubleshooting.md#administrator-api).

A fresh deployment has no environments. The console prompts you to create the first one.

## What it can and cannot do

| Area | Can | Cannot |
| --- | --- | --- |
| Secrets | Browse and search the catalog, create, edit metadata and ACLs, write payloads, inspect revisions, archive | Show values in lists. A value loads only when you ask, and every such read is audited |
| Environments | List and create | Delete |
| Consumers | Enroll with an optional in-browser CSR generator, rotate or revoke client certificates, retire a consumer, see the issuing-root status | |
| Agent grants | Revoke a secret from an existing grant | Create a grant or issue a bootstrap token. Use the API, the [Pulumi provider](pulumi.md) or curl |
| PKI | List CAs and offline roots. Create a CA (an intermediate signed by your offline root in two phases, an intermediate signed by a Hemlig root, or a root held by Hemlig), activate it, download certificates and CRLs, upload a root CRL, retire, abandon or destroy the key. Edit grants with validate and evaluate. Revoke a certificate, or a consumer's certificates in bulk | Edit a CA's policy, revoke or distrust a CA, issue as an administrator, or migrate grants in bulk. Use the [CLI](cli.md) or [Pulumi](pulumi-pki.md) |
| Audit | Browse the audit archive | |

## Consumers

The Consumers list has a status switcher: Active (the default, which shows Active and Pending consumers), Retired and All. Retired consumers stay hidden until you choose Retired or All.

A consumer's API identities list has its own switcher: Active (the default), Revoked or other non-active states, and All.

"Retire consumer" on a consumer's page is a danger action. Its dialog lists the effects: every active API client certificate is revoked, grants stay but become inert, the change cannot be undone and the ID stays reserved. It requires a reason of up to 500 characters and asks you to type the consumer ID. A checkbox, off by default, also revokes the consumer's issued PKI certificates and shows their count. 

Tick it if the consumer is compromised, because retiring alone does not revoke them. If you skip it, a retired consumer's page keeps a notice with the count of issued certificates that are still valid and a "Revoke issued certificates" action. "Finish retirement" is offered on every retired consumer and safely re-runs the retirement.

A retired consumer shows a RETIRED banner with who retired it, when and why. Its grants and AgentGrant are read-only, and every editing action is hidden or disabled. A retired consumer that still has active identities shows a "Finish retirement" action, and per-identity Revoke stays available. In a secret's ACL a retired consumer shows a RETIRED badge with remove only; it cannot be added again. See [Decommission a consumer](../operations/decommission-consumer.md).

## PKI

The PKI page has two tabs. CAs (the default) lists the environment's certificate authorities and the offline roots they chain to. Certificates lists every certificate across the environment's CAs, filtered Active (the default), Expired, Revoked or All. It is addressable as `?tab=certificates`.

The server lists certificates one CA at a time, so the Certificates tab fetches the first page per CA, only when you open it or change the filter. "Load more" fetches the next page for each CA that has one, and the list is partial until it disappears.

Rows are ordered by expiry, soonest first, and rows beyond what every CA has loaded so far are held back so that Load more only appends. If a CA's page cursor expires (they last 15 minutes), the tab says the list is out of date and asks you to Refresh. A CA whose listing fails is named in an error, and the other CAs still show.

The CAs tab shows the hierarchy as a tree by default, built from each CA's issuer. A Tree | Flat control switches to the flat table. The status switcher (Active, Expired, Revoked, All) applies to both. Active is the default, so revoked CAs are hidden until you choose Revoked or All.

In the tree, a CA that the filter hides but that has a matching descendant stays as context. It is shown in gray with a "shown for context" tag, and it remains a link. The meta line says how many CAs match and how many are shown for context.

An offline root is a node labeled "Offline root", with its subject DN and CRL state. A CA whose parent is not in this environment's list sits under a "Parent not in this list" node. A CA awaiting its offline signature sits at the top, tagged "awaiting offline signature". Trees of any depth render.

The console remembers the Tree or Flat choice in this browser, and which nodes you collapsed separately for each environment. Chevrons toggle a node, and "Expand all" and "Collapse all" are in the card header. The tree is a single tab stop. Down and Up move between visible nodes, Right expands or enters a node, Left collapses or leaves it, Home and End jump to the ends, `*` expands the siblings, Enter opens a CA, and typing a name jumps to it.

Create a CA there, or roll one over: "Roll over" pre-fills the old CA's settings with an incremented name and common name, and blocks Create while the subject DN equals the old one, because a DN is never reused. See [Roll over a CA](../operations/pki-ca-rollover.md).

The create form's "Key custody" radio offers "Wrapped (default, no monthly cost)", where Hemlig generates the key and wraps it, and "AWS KMS". With AWS KMS you pick one of the keys the deployment declares in `pkiKmsCaKeys`. The picker lists only keys that no CA has claimed and whose use fits the CA: a root or a CA-issuing intermediate takes a `cas` key, and any other CA takes a `leaves` key.

Choosing a key locks the key algorithm to the key's. The form always notes that the key never leaves AWS KMS and that each declared key costs about $1 per month plus $0.15 per 10,000 signatures. If no key fits, it says to declare one in `pkiKmsCaKeys` and redeploy. A wrapped request sends no custody field. The server still enforces the one-key-one-CA claim and every other check.

Rolling over a KMS CA keeps AWS KMS custody with no key selected, because a key binds to one CA forever. Pick a different unbound key. A KMS CA's tree row carries a "KMS" tag. Its detail page shows the key's name and ARN, and "Destroy key" on a disabled KMS CA opens a "Release the KMS key" dialog. Releasing only stops Hemlig from using the key. Schedule its deletion in AWS KMS yourself and remove it from `pkiKmsCaKeys`.

The kind picker offers three choices. "Intermediate signed by your offline root (recommended)" is `EXTERNAL_INTERMEDIATE`: Hemlig creates the key and a CSR, you sign the CSR with your root, and you paste back the certificate.

"Intermediate signed by a Hemlig root" is `INTERMEDIATE`.

"Root held by Hemlig (not recommended)" is `ROOT`; selecting it shows the server's recommendation to use an offline root, and asks you to acknowledge it before Create. An intermediate signed by your offline root shows its CSR after creation.

The activation panel has two tabs, EZ (the default) and Manual. EZ shows copy-ready [`hemlig pki ez`](cli.md#offline-root-pki-ez) commands with the CA's ID and environment filled in: one for the machine that holds the root, and an air-gapped variant that pins the CSR with its SPKI SHA-256, followed by the `activate` command for an online machine.

Manual is the paste-the-certificate form: sign the CSR yourself, then paste the certificate and the root chain.

The root-CRL upload dialog has the same two tabs: EZ shows the `renew-crl` and `upload-crl` commands. The console remembers your last tab in this browser. A root CRL is optional at activation. Without one, the root CRL state is `MISSING` until you upload it.

Retiring a CA asks for the CA name when grants still reference it. Abandoning a pending CA and destroying a disabled key always ask you to type the CA name. A grant's editor validates against the server and tests the saved grant with a dry-run evaluation. An unsaved draft is not tested.

A consumer's "Certificate grants" tab lists its grants and the certificates they issued, and creates new grants. Deleting a grant does not revoke its certificates. Revoke them from the same tab, which asks you to type the consumer ID and can limit the revocation to one grant, or to one generation of a deleted grant.

::: warning PKI reads are audited
Every PKI read and evaluation writes an audit event, unlike routine secret metadata. The console therefore never refetches PKI data on focus or reconnect, loads details only when you open them, and runs validate and evaluate only when you ask. Reload deliberately.
:::

## CLI authorization

The `/cli-login` page lets a signed-in administrator hand a token to `hemlig login` on this computer, or, with `mode=code` for SSH sessions, copy a login code to paste into the terminal; see [CLI sign in](cli.md#sign-in-with-hemlig-login).

## Local development

See the [quickstart](quickstart.md). From `packages/console`:

```sh
yarn dev      # vite dev server on 127.0.0.1:5273
yarn build    # type-check and bundle to dist/
yarn lint     # vue-tsc --noEmit
yarn test     # vitest
```

Contributor invariants, such as never fetching payloads to render lists and never retrying a `412`, live in the [package README](https://github.com/zyno-io/hemlig/blob/main/packages/console/README.md).

## Next steps

- [Validate it with the acceptance gates](../operations/acceptance.md)
- [Manage secrets](managing-secrets.md)
