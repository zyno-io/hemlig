---
title: Upgrades and migrations
description: Every Hemlig maintenance script with when to run it, how to dry-run it, how to apply it, and the order to run them in.
pageType: how-to
---

# Upgrades and migrations

Upgrade the server first, then run any maintenance scripts your starting version needs, then upgrade the Kubernetes controller. This page lists all seven scripts with their dry-run and apply commands.

**Before you start:** the role is platform administrator. You need a checkout of the release tag you deployed, Node.js 26, and AWS credentials for the deployment account. If you deploy from your own CDK app, it needs `aws-cdk-lib` 2.278.0 or later and CDK CLI 2.1149.0 or later from the Node.js 26 release onward. Budget 10 minutes per script plus any quiet window.

## Upgrade order

```mermaid
flowchart LR
  deploy["1. cdk deploy the new tag"] --> scripts["2. Run the scripts your version needs"]
  scripts --> controller["3. Upgrade the controller"]
  controller --> verify["4. Verify"]
```

1. Deploy the new release with the [same procedure as a first deploy](../guide/deploying.md#_4-deploy).
2. Run the scripts below that apply to the version you came from.
3. Upgrade the controller. It needs a server that supports `GET /v1/agent/sync`, so [`backfill:agent-sync`](#backfill-agent-sync) must have run first. Moving from a chart whose CRDs use the `hemlig.io` API group needs the offline [API group migration](crd-group-migration.md).
4. Verify a secret can still be read and an import still syncs.

**Retiring consumers:** controllers up to v0.4.0 do not know the `consumer_retired` code and reconnect their live-update (MQTT) connection every second on the 403. Upgrade the controller to a version with the fix, or uninstall it, before you [retire its consumer](decommission-consumer.md#a-kubernetes-controller-s-consumer).

New deployments need none of the scripts: new records are written in the current shape.

**Upgrading from a release before v0.6.0:** read [Retire the legacy API Gateway domains](#retire-the-legacy-api-gateway-domains) first. Before v0.6.0 an unset edge mode meant `off`, so an unset `adminEdge` or `apiEdge` also needs the bridge. v0.6.0 refuses `off` and `parallel` at synth, and treats unset as `primary`.

### One new index per table update

DynamoDB allows one global secondary index to be created per table update, and CloudFormation fails the stack update if one update adds two. The release that adds the PKI adds exactly one, `pki-directory`. If you upgrade from a release that lacks another recently added index, deploy through each index-adding release in turn rather than jumping straight to the newest tag.

Creating the index backfills it by scanning the whole table, even though no existing item is indexed, so the update can take a while on a large table. The table stays available throughout. CloudFormation does not wait for the backfill, so the first scheduled `pki-maintenance` pass can run while the index is still `CREATING`.

The Lambda treats that as idle: it logs `pki_maintenance_idle` with `reason` `index_not_ready` and succeeds, so the errors alarm stays quiet. Passes resume doing work once the index is `ACTIVE`. The deny statements added to the existing Lambdas' roles are policy-only updates.

The new `pki-maintenance-missed` alarm shows `ALARM` from creation until the first scheduled invocation, up to 15 minutes. That is expected: see [Gate PKI-0](acceptance.md#gate-pki-0-pki-resources-deploy-and-stay-inert).

## Retire the legacy API Gateway domains

Hemlig v0.6.0 serves the admin API and the consumer API only through [CloudFront](../guide/deploying.md#the-cloudfront-edges). It deletes the legacy API Gateway custom domains for `adminFqdn` and `apiFqdn`, and it stops publishing truststores. Run this section before you upgrade from any release before v0.6.0. v0.5.0 is the last release that supports `adminEdge` and `apiEdge` set to `off` or `parallel`.

### What changes and what does not

- **Unchanged:** DNS, clients and controllers. `adminFqdn` and `apiFqdn` already point at CloudFront on a deployment whose edges are `primary`, so callers keep using the same names. The alias records, the distributions and the Lambda environments do not change. The legacy data stays in place.
- **Deleted:** five CloudFormation resources, in the cleanup phase after the update succeeds: `ApiCertificate`, `AdminDomain`, `ConsumerDomain`, `AdminMapping` and `ConsumerMapping`. The truststore publisher IAM and the `apigateway.amazonaws.com` statement on the truststore bucket's `truststores/*` go with them.
- **Changed:** enrollment no longer publishes a truststore. It returns `201` at once, with no wait for mutual TLS to attach. The API Gateway truststore now exists only on the two edge-only origin domains and holds only the edge CA.

### The bridge path

If `adminEdge` or `apiEdge` is unset, `off` or `parallel` (unset meant `off` before v0.6.0), go through v0.5.0 first. Deploy through each release in turn, as with [the index-adding releases](#one-new-index-per-table-update), rather than jumping to v0.6.0.

1. Deploy v0.5.0.
2. On v0.5.0, move each edge you have to `parallel`, deploy, then to `primary`, and deploy again.
3. Verify that `adminFqdn` and `apiFqdn` resolve to CloudFront (alias records of the distribution, not an `execute-api` or regional API Gateway name):

   ```sh
   dig +short ADMIN_FQDN API_FQDN
   curl -sI https://admin.example.com/ | grep -i '^x-cache\|^via'
   ```

4. Upgrade to v0.6.0.

A deployment whose edges are already explicitly `primary` skips steps 1 to 3.

### New required inputs

Fresh installs and upgrades both need all three, because the edges are no longer optional:

- `edgeCertificateArn`: an ACM certificate in us-east-1 that covers `adminFqdn` and `apiFqdn`.
- `adminOriginFqdn` and `apiOriginFqdn`: the edge-only origin names. See [the CloudFront edges](../guide/deploying.md#the-cloudfront-edges).

The canary names stay optional.

### Partitions

GovCloud and China have no CloudFront, so v0.6.0 does not support them. Stay on v0.5.0 there.

### The synth error

Synth refuses the retired modes before anything deploys:

```text
adminEdge "parallel" is no longer supported: since Hemlig v0.6.0 the admin API is served only through CloudFront. On v0.5.0, move adminEdge to "parallel" and then "primary" before upgrading. See docs/operations/upgrades.md#retire-the-legacy-api-gateway-domains.
```

`off` gets the same message with `"off"`, and `apiEdge` the same with "consumer API". There is no guard inside the stack: the synth error and this page are the protection. Nothing in v0.6.0 checks where `adminFqdn` and `apiFqdn` point at deploy time, so confirm it yourself in step 3 above.

### Roll out and roll back

v0.6.0 ships as one release with no soak: a single deploy removes the legacy domains and the publishing code together. Deploy to a non-production environment first.

To roll back, redeploy the previous artifact. CloudFormation recreates the deleted certificate, domains and mappings, which takes 10 to 20 minutes while ACM validates. DNS is never touched, so traffic through CloudFront is unaffected throughout.

Rolling back to a release before v0.6.0 also needs the legacy truststore data to reattach mutual TLS. Allow about 5 to 10 minutes for the recovery runs, plus about 5.5 minutes while the domain shows `UPDATING`.

If CloudFront is unusable, see [CloudFront is unusable](troubleshooting.md#cloudfront-is-unusable).

### Keep the legacy data for 30 days

Keep `SYSTEM#TRUSTSTORE/STATE`, the `TRUSTSTORE#ROOTS` items and the `truststores/` object versions for at least 30 days after production reaches v0.6.0. A rollback to a release before v0.6.0 needs them. They are a few items and a few kilobytes, and enrollment no longer writes `SYSTEM#TRUSTSTORE`. A later release removes the unused environment variables and the `TRUSTSTORE#ROOTS` writes, and an optional manual cleanup of this data comes with it. Until then, leave it alone.

### A brief AccessDenied window during the deploy

On every upgrade to v0.6.0, CloudFormation updates the IAM policy before the function code. An old-code truststore publish or recovery reconcile in flight at that moment can get one `AccessDenied`. It is noisy and harmless: the old code leaves the enrollment `PREPARED`, and the new code resumes and completes it.

### Before you deploy

- **Viewer certificate validation records.** The ACM certificate for the legacy names is deleted by CloudFormation. Hand-made viewer certificates for the same names can share its DNS validation CNAMEs, so deleting it can remove records the viewer certificate needs to renew. Record the validation CNAMEs of both viewer certificates (`edgeCertificateArn` and `apiEdgeCertificateArn`, when they differ) before the deploy:

  ```sh
  aws acm describe-certificate --region us-east-1 --certificate-arn VIEWER_CERTIFICATE_ARN \
    --query 'Certificate.DomainValidationOptions[].ResourceRecord'
  ```

  After the deploy, confirm each record is still in the zone. Re-create any that is missing with the same name, type and value. Never delete the viewer certificate.
- **An orphaned legacy certificate.** ACM refuses to delete a certificate while API Gateway is still removing the domains that use it. Cleanup then reports `ApiCertificate` as `DELETE_FAILED`, but the stack still ends `UPDATE_COMPLETE`. Once `InUseBy` is empty, delete it with `aws acm delete-certificate`. See [the orphaned certificate](troubleshooting.md#orphaned-legacy-certificate). This does not touch DNS.
- **Required inputs.** Confirm the three inputs above are set.

## Common setup

Run every script from a clone of the release tag. Each `yarn` script rebuilds the project first.

```sh
git clone --branch v0.3.2 --depth 1 https://github.com/zyno-io/hemlig.git
cd hemlig
npm install --global corepack && corepack enable
yarn install
export AWS_REGION=us-east-1
export CONTROL_TABLE_NAME=hml-prod-control
export REVISION_BUCKET_NAME=REPLACE_WITH_REVISION_BUCKET_NAME
```

Set `AWS_REGION` to the deployment's region. Use `RevisionBucketName` from the [stack outputs](../reference/aws-resources.md#stack-outputs). The credentials need access to the table and, for some scripts, the buckets and AWS IoT. A role with at least the admin Lambda's [permissions](../reference/aws-resources.md#permissions-by-lambda) is enough.

Three rules hold for every script:

- **Dry run first.** Every script except `reconcile:agent-grant-access` is a dry run unless you pass `--apply`. Output contains counts only, never secret contents.
- **Quiesce for data migrations.** `--apply` on `migrate:secret-identity` and `migrate:secret-uids`, and every run of `reconcile:agent-grant-access`, refuses to start unless `HEMLIG_UPGRADE_QUIESCED=1`. Set it only after stopping all writers and readers.
- **Scripts are idempotent.** Rerunning after an interruption is safe, as long as you keep the service quiesced where required.

## Which scripts do I need?

| Script | Run it if you upgrade from | Quiesce | Dry run |
| --- | --- | --- | --- |
| [`migrate:secret-identity`](#migrate-secret-identity) | A release before environment-scoped secrets | `--apply` | Default |
| [`backfill:secret-id-folders`](#backfill-secret-id-folders) | A release before folders derived from secret IDs | No | Default |
| [`migrate:secret-uids`](#migrate-secret-uids) | A release before immutable secret UIDs | `--apply` | Default |
| [`reconcile:agent-grant-access`](#reconcile-agent-grant-access) | Right after `migrate:secret-uids` | Always | None |
| [`backfill:console-indexes`](#backfill-console-indexes) | A release before the console list and history indexes | No | Default |
| [`backfill:agent-sync`](#backfill-agent-sync) | A release before agent sync, before upgrading controllers | No | Default |
| [`revoke:iot-for-revoked-identities`](#revoke-iot-for-revoked-identities) | A release before `v0.3.0` | No | Default |
| [`scrub:payload-ciphertext`](#scrub-payload-ciphertext) | A release that stored ciphertext in payload workflow rows | No | Default |

Run them in the table's order. The first three and `reconcile` form one chain: each assumes the previous shape of the data.

## `migrate:secret-identity`

Moves secret records from names keyed by secret ID alone to records scoped by environment and secret ID. It copies the immutable S3 revisions to the new keys, moves access records, and backfills the environment on pending change-hint records.

Needs `CONTROL_TABLE_NAME`, `REVISION_BUCKET_NAME` and, to apply, `HEMLIG_UPGRADE_QUIESCED=1`.

```sh
yarn migrate:secret-identity
HEMLIG_UPGRADE_QUIESCED=1 yarn migrate:secret-identity --apply
```

Expected dry-run output:

```text
Dry run: 12 secret record(s), 4 access record(s), and 30 immutable object(s) require migration (prod:6 secret head(s)).
Pending notification records: 0; environment backfills required: 0.
```

Apply ends with `Secret identity migration completed successfully.` It verifies that no legacy record remains. With nothing to migrate it changes nothing.

## `backfill:secret-id-folders`

Writes the catalog path that [folders](../reference/glossary.md#folder) are derived from, on every secret head that lacks it. Run it before the console shows correct folders on old data.

Needs `CONTROL_TABLE_NAME`.

```sh
yarn backfill:secret-id-folders
yarn backfill:secret-id-folders --apply
```

Expected dry-run output:

```text
Dry run: 6 secret head(s) need ID-derived catalog paths. Re-run with --apply to write them.
```

A head changed by a concurrent writer is skipped, because the writer already installed a correct one.

## `migrate:secret-uids`

Gives every secret an immutable [secret UID](../reference/glossary.md#secret-uid) and replaces AgentGrant prefix scopes with exact secret grants. It has its own procedure with backups and verification: follow [Upgrade: immutable secret UIDs](upgrade-secret-uids.md).

Needs `CONTROL_TABLE_NAME` and, to apply, `HEMLIG_UPGRADE_QUIESCED=1`.

```sh
yarn migrate:secret-uids
HEMLIG_UPGRADE_QUIESCED=1 yarn migrate:secret-uids --apply
```

## `reconcile:agent-grant-access`

Rebuilds the read-delivery projection from every active AgentGrant. It removes ACL-only access held by agents and adds missing delivery rows. Run it straight after `migrate:secret-uids`.

Unlike the others it has no dry run and no `--apply`. It always writes, so it always requires `HEMLIG_UPGRADE_QUIESCED=1`. Needs `CONTROL_TABLE_NAME` and `REVISION_BUCKET_NAME`.

```sh
HEMLIG_UPGRADE_QUIESCED=1 yarn reconcile:agent-grant-access
```

Expected output:

```text
Reconciled derived delivery access for 3 active AgentGrant(s).
```

## `backfill:console-indexes`

Adds the derived attributes behind the three sparse indexes that the console's consumer directory, identity list and revision history read. It only adds attributes. It never changes secret, identity or certificate material.

Run it after deploying a release that introduces those indexes, before relying on the list and history routes against old data. New records are indexed automatically.

Needs `CONTROL_TABLE_NAME`.

```sh
yarn backfill:console-indexes
yarn backfill:console-indexes --apply
```

Expected dry-run output:

```text
Dry run: 18 item(s) need console index attributes. Re-run with --apply to write them.
```

## `backfill:agent-sync`

Publishes every ready secret head into the agent sync index and marks each environment's index ready. Run it **once, before upgrading controllers**, on any deployment that existed before agent sync. New environments initialize their index automatically.

Needs `CONTROL_TABLE_NAME`. It fails, without marking anything ready, if a head still needs the identity or UID migrations above, so run those first.

```sh
yarn backfill:agent-sync
yarn backfill:agent-sync --apply
```

Expected output, JSON on one line, first the dry run and then the apply:

```text
{"mode":"dry-run","heads":6,"environments":1}
{"mode":"apply","heads":6,"environments":1}
```

::: warning Do not upgrade controllers first
A controller talking to an index that is not ready fails visibly and backs off. It never falls back to per-secret polling.
:::

## `revoke:iot-for-revoked-identities`

<Badge type="tip" text="v0.3.0+" />

Revokes the AWS IoT certificate of every revoked API identity. Identities revoked before the API revoked IoT certificates stay active in IoT, so run this once after upgrading. See [Rotate identities](identity-rotation.md).

It is a dry run unless you pass `--apply`. Needs `CONTROL_TABLE_NAME` and `AWS_REGION` (it defaults to `us-east-1`, which is wrong for any other region). It needs IoT access to update certificates.

```sh
yarn revoke:iot-for-revoked-identities
yarn revoke:iot-for-revoked-identities --apply
```

Expected output: the dry run prints the first line, `--apply` the second.

```text
Dry run: 2 revoked API identities found; re-run with --apply to revoke their AWS IoT certificates.
Revoked the AWS IoT certificate of 2 revoked API identities.
```

A certificate that was never registered counts as already revoked.

## `scrub:payload-ciphertext`

Removes the encrypted payload that earlier releases copied into each `PAYLOAD#` workflow row (`serialized.payload`). Nothing reads that copy: payloads are read from their immutable S3 object. New releases no longer write it, and retention removes it when it deletes the S3 version. This script clears the rows written before that change.

It is a dry run unless you pass `--apply`; `--dry-run` is accepted and means the same as the default. It needs `CONTROL_TABLE_NAME`, needs no quiesce, and is safe to rerun. It scans the whole table, so run it off-peak on a large table.

Each removal is conditional on the row being `READY`, `DELETED`, `RETRYABLE` or `FAILED`. A row still `PREPARED` belongs to an in-flight write and is skipped. Rerun later to pick it up. Progress goes to standard error, one line per scanned page. The summary goes to standard output.

```sh
yarn scrub:payload-ciphertext
yarn scrub:payload-ciphertext --apply
```

Expected output: the dry run prints the first line, `--apply` the second.

```text
Dry run: 42 payload workflow item(s) carry removable ciphertext, 18350211 bytes (17.50 MiB). Re-run with --apply to remove it. Found 42 with inline ciphertext; skipped 0 in flight; 0 changed or were locked during the run.
Scrubbed 42 payload workflow item(s), freeing 18350211 bytes (17.50 MiB). Found 42 with inline ciphertext; skipped 0 in flight; 0 changed or were locked during the run.
```

A second run reports zero found. A row that changed state or was locked by a transaction during the run is counted as changed and left alone. A rerun picks it up.

::: warning Point-in-time recovery
The control table has point-in-time recovery enabled, so the scrubbed ciphertext stays restorable from a backup for up to 35 days. Scrubbing does not purge it sooner.
:::

## Next steps

- [Upgrade: immutable secret UIDs](upgrade-secret-uids.md)
- [Roll out controller upgrades with Flux](flux-rollout.md)
- [Environment variables](../reference/configuration.md#maintenance-script-environment-variables)
