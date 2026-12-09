---
title: "PKI: certificate authorities and CRLs"
description: "How Hemlig holds an intermediate CA signed by your offline root, grants consumers the right to issue leaf certificates, revokes them and publishes CRLs."
pageType: explanation
---

# PKI: certificate authorities and CRLs

Hemlig can hold an intermediate certificate authority (CA) that your offline root signs (`EXTERNAL_INTERMEDIATE`), and publishes that CA's certificate revocation lists (CRLs). It can also hold a root and sign intermediates under it (`ROOT` and `INTERMEDIATE`); see [A Hemlig root and intermediates](#a-hemlig-root-and-intermediates).

Consumers get leaf certificates through issuance grants. [cert-manager](cert-manager.md) can request and renew them unattended. [Trust bundles](trust-bundles.md) deliver CA anchors, intermediates and CRLs to Kubernetes. This page covers the CA lifecycle, grants, issuance, revocation and CRLs.

## The topology

Your organization keeps a root offline. Hemlig generates the intermediate's key, hands you a certificate signing request (CSR), and never sees the root key.

```mermaid
flowchart LR
  root["Offline root (your machine)"]
  csr["CSR: CA:TRUE, pathlen 0"]
  ca["Hemlig CA: prod-issuing-1"]
  crl["Generated CRL"]
  rcrl["Root CRL (uploaded)"]
  ca -->|"admin JWT: create"| csr
  csr -->|"you carry it"| root
  root -->|"signed certificate"| ca
  root -->|"openssl ca -gencrl"| rcrl
  rcrl -->|"admin JWT: upload"| ca
  ca --> crl
```

The CA is an intermediate signed by your offline root (`EXTERNAL_INTERMEDIATE`): its path length is 0, so it can sign leaf certificates but not other CAs. Its key is wrapped by KMS and decrypted only to sign, unless you opt in to [KMS custody](#key-custody).

## Create, sign and activate

All steps use the [CLI](cli.md). Set the environment once:

```sh
export HEMLIG_ENVIRONMENT=prod
```

1. **Create the CA.** Hemlig returns a CSR. Name constraints and extended key usages in the request limit what the CA may ever certify.

   ```sh
   hemlig pki ca create --name prod-issuing-1 --key-algorithm ECDSA_P256 \
     --subject 'CN=Example Prod Issuing CA 1,O=Example Corp' \
     --permit-dns example.com --csr-out issuing.csr
   ```

2. **Sign it offline** with the root, then issue the root's first CRL. With the EZ tooling this is one command, `hemlig pki ez sign-cert prod-issuing-1`, which also activates the CA (step 3); see [Offline root](../operations/pki-offline-root.md#ez-hemlig-pki-ez). The OpenSSL recipe is in the same page.
3. **Activate** with the signed certificate, the root certificate and the root CRL:

   ```sh
   hemlig pki ca activate prod-issuing-1 --certificate issuing.pem \
     --chain root.pem --root-crl root.crl.pem
   ```

Activation checks the chain, the CA certificate, its constraints and the root CRL before anything is written. Then it signs the CA's empty CRL number 1. A failed check returns `chain_invalid` or `crl_invalid` with a `details.reason`; see [Admin: PKI](../reference/api/admin-pki.md#errors).

Hemlig CA names and subject DNs are claimed permanently, so a new CA, even after a failed one, needs a new DN.

You can also do these steps in the [console](console.md#pki), which shows the CSR and takes the pasted certificate and chain, or declare the CA in [Pulumi](pulumi-pki.md), which activates it on the second apply.

## CA states

| State                 | Meaning                                                                                           |
| --------------------- | ------------------------------------------------------------------------------------------------- |
| `PENDING_CERTIFICATE` | Created, waiting for the signed certificate. `DELETE` moves it to `FAILED` and destroys its key   |
| `ACTIVE`              | Activated and able to publish CRLs                                                                |
| `RETIRED`             | Retired by an administrator, or its certificate expired. CRLs keep publishing until it is drained |
| `REVOKED`             | Your root's CRL lists the CA. Its key is disabled and its last CRL stays served                   |
| `FAILED`              | Abandoned while pending                                                                           |

`REVOKED` has two other meanings for a Hemlig CA. An `INTERMEDIATE` is `REVOKED` by `hemlig pki ca revoke`, or because its root was distrusted. A `ROOT` is `REVOKED` when you distrust it locally. In both cases the key is disabled.

A retired CA is drained once every certificate it could have issued has expired. Hemlig then disables its key. `destroy-key` removes the wrapped key for good, and works only after the key is disabled.

## Grant a consumer

An issuance grant says what one consumer may get from one CA. The consumer is a direct consumer or an agent's consumer. A grant can be created before an agent bootstraps. Everything is denied unless the grant allows it.

Write the policy as JSON. This one lets a consumer request server certificates for one DNS zone:

```json
{
  "names": { "dns": { "allow": ["*.payments.example.com"] }, "maxSans": 10 },
  "keyUsages": ["digitalSignature", "keyEncipherment"],
  "extendedKeyUsages": { "allow": ["serverAuth"], "default": ["serverAuth"] },
  "lifetime": { "defaultSeconds": 7776000, "maxSeconds": 7776000, "minSeconds": 3600 },
  "quotas": { "perHour": 100, "perDay": 1000 }
}
```

```sh
hemlig pki grant create payments-prod web --ca prod-issuing-1 --file grant.json --validate-only
hemlig pki grant create payments-prod web --ca prod-issuing-1 --file grant.json
```

`--validate-only` writes nothing and prints errors and warnings. A rule outside the CA's name constraints is an error, and a partial overlap is a warning. See the [grant fields](../reference/api/admin-pki.md#issuance-grants).

Before you rely on a grant, dry-run a request against it. `evaluate` returns the decision, the engine trace and the planned certificate without issuing anything:

```sh
hemlig pki grant evaluate payments-prod web --dns api.payments.example.com --key-algorithm ECDSA_P256
```

The console grant editor runs the same validation and evaluation; the evaluation tests the saved grant, not an unsaved draft. You can also declare grants in [Pulumi](pulumi-pki.md).

A consumer can hold up to 20 grants. A delete leaves a tombstone, and creating the name again makes a new grant identity, so old certificates never point at a different policy. Disable a grant by updating its `status` to `DISABLED`.

## Issue and renew

The consumer sends a CSR with its mTLS client certificate. Hemlig takes the names from the CSR, checks them against the grant and the CA's constraints, signs, and returns the leaf, the chain and the anchor.

```sh
curl --cert consumer.crt --key consumer.key -H 'content-type: application/json' \
  -H 'idempotency-key: web-renew-0001' --data @request.json \
  https://api.example.com/v1/pki/issuance-grants/web/certificates
```

Use one `Idempotency-Key` per intended certificate. Retrying with it returns the same certificate while it is valid, and never charges the quota twice. A replay of a certificate that was revoked or is about to expire fails instead of redelivering it. Renewal is a new request with a new key and a new CSR, ideally with a new key pair.

Hemlig clamps the lifetime to the grant's maximum, the CA's maximum and the CA certificate's remaining validity. The response says so with `lifetimeClamped`. The details are in [PKI consumer routes](../reference/api/pki.md).

## Admin issuance

An administrator can issue a certificate without a grant, for infrastructure that has no consumer:

```sh
hemlig pki cert issue prod-issuing-1 --csr server.csr --dns api.example.com \
  --duration 24h --out leaf.pem --chain-out chain.pem --ca-out root.pem
```

Use `--use-csr-names` to take the names from the CSR. The CA's constraints, the Hemlig ceilings and the reserved names still apply. Administrators have their own quota of 100 certificates per hour per CA.

## Revoke

Revoke one certificate, or every certificate of a consumer:

```sh
hemlig pki cert revoke prod-issuing-1 4f1c --reason keyCompromise
hemlig pki consumer revoke-certificates payments-prod --reason keyCompromise
```

Revocation is one transaction that marks the certificate, writes its CRL entry and publishes a fresh CRL, usually within seconds. If inline publication fails, the next maintenance pass publishes it within 15 minutes. Expired certificates, and certificates under a revoked CA, are only marked in the inventory because no CRL needs them.

A consumer-wide revoke commits in batches and stops after about 20 seconds. The CLI repeats the call with the same idempotency key until it reports `complete`. Revoking a consumer's leaves does not revoke its client certificate: do that too if the consumer itself is compromised.

`hemlig pki cert revoke` refuses a row that is a CA certificate with `409 use_ca_revoke`. Revoke an intermediate with `hemlig pki ca revoke`, which puts it on its root's CRL; see [A Hemlig root and intermediates](#a-hemlig-root-and-intermediates).

The console revokes one certificate from its detail page, and a consumer's certificates in bulk from the consumer's Certificate grants tab. Deleting a grant or removing it in Pulumi never revokes.

List what a CA or consumer holds with `hemlig pki cert list`, and read one certificate with `hemlig pki cert get`.

## ML-DSA hierarchies

A CA can use a post-quantum key: `ML_DSA_44`, `ML_DSA_65` or `ML_DSA_87` (ML-DSA, RFC 9881). The key is `WRAPPED` by default, like any other, or it can be held in AWS KMS: see [Key custody](#key-custody).

- **Pick a level.** ML-DSA-65 is the usual choice. Use ML-DSA-87 for CNSA 2.0.
- **Runtime.** ML-DSA needs Node 26 with OpenSSL 3.5 or later. Without it, every ML-DSA operation fails with `503 algorithm_unavailable`.
- **Compatibility.** Browsers, most TLS stacks and public trust stores don't verify ML-DSA yet. Creating an ML-DSA CA adds an `ml_dsa_compatibility` warning.
- **Leaves are opt-in.** List `ML_DSA_44`, `ML_DSA_65` or `ML_DSA_87` in the CA's `leafKeyAlgorithms` and in a grant's `keyAlgorithms`. The default grant denies them, like P-521 and Ed25519. ML-DSA leaves never carry `keyEncipherment`.
- **Mixed hierarchies are valid.** An ML-DSA CA can issue classical leaves, and a classical CA can issue ML-DSA leaves. A chain is only as quantum-resistant as its weakest signing key plus the leaf key. An ML-DSA CA under a classical parent adds a `weak_pq_chain` warning: at creation for an `INTERMEDIATE`, and when you activate an `EXTERNAL_INTERMEDIATE` whose external root has a classical key (the warning comes back in the activation response, also on a replay).
- **Size.** An ML-DSA-65 leaf plus its intermediate is about 15 KB of PEM (11 KB DER), and ML-DSA-87 about 20 KB, against about 1.4 KB of PEM for P-256. A full CRL stays under 1,000,000 bytes even with ML-DSA-87. In a deeper hierarchy every CA certificate in the chain adds to this. A signature takes 2.4 to 4.6 KB of the 16 KiB certificate limit, so a leaf with very many SANs is denied (`certificate_too_large`) before signing, and a CA request whose name constraints overflow is a `400`.
- **Keep it separate.** Put ML-DSA hierarchies in their own [trust bundle](trust-bundles.md). Never feed one to an AWS trust store (ALB, API Gateway or CloudFront), and don't use ML-DSA leaves where AWS IoT or API Gateway must verify them.

Run ML-DSA hierarchies in parallel with the classical ones, and move consumers over when every verifier supports ML-DSA. The consumer identity CA stays classical. Hemlig's own mTLS and IoT paths don't accept ML-DSA certificates.

```sh
hemlig pki ca create --kind ROOT --name pq-root-1 --key-algorithm ML_DSA_65 \
  --subject 'CN=Example PQ Root CA 1,O=Example Corp'
hemlig pki ca create --kind INTERMEDIATE --parent pq-root-1 --name pq-issuing-1 \
  --key-algorithm ML_DSA_65 --leaf-key-algorithm ML_DSA_65 --subject 'CN=Example PQ Issuing CA 1,O=Example Corp'
```

## Key custody

Every CA key has one of two custodies. `WRAPPED` is the default and costs nothing: Hemlig generates the key, wraps it under the application key and decrypts it only to sign.

`KMS` is opt-in for each CA and never the default: the private key lives in an AWS KMS key, can't be exported, and every signature is made by KMS.

A KMS key is declared in the deployment, never created by Hemlig. List it in `pkiKmsCaKeys` (see [Configuration](../reference/configuration.md)) with a `name`, a `keySpec` and a `use`, then bind a CA to it when you create the CA:

```sh
hemlig pki kms-key list
hemlig pki ca create --kind INTERMEDIATE --parent prod-root --name prod-issuing-1 \
  --subject 'CN=Prod Issuing CA 1,O=Example Corp' --kms-key pq-int
```

- **Key specs.** `ECC_NIST_P256`, `ECC_NIST_P384`, `RSA_3072`, `RSA_4096`, `ML_DSA_44`, `ML_DSA_65` and `ML_DSA_87`. Ed25519 is refused: AWS KMS signs it only over a raw message of up to 4,096 bytes, and a CRL is larger. The CA's key algorithm must equal the key's (`400 kms_key_algorithm_mismatch`).
- **`use` is `leaves` or `cas`.** A `leaves` key (the default) fits a CA that issues leaves: an external intermediate, or an intermediate with path length 0. A `cas` key fits a root or a CA-issuing intermediate. Only `leaves` keys are reachable by the issuer Lambda that faces consumers, so root and CA-issuing keys stay out of its reach. A mismatch is `400 kms_key_use_mismatch`.
- **Cost.** Each declared key costs about $1 per month plus $0.15 per 10,000 signatures, whether or not a CA uses it. WRAPPED custody has no monthly cost.
- **One key, one CA, forever.** The claim is per deployment and is never released, even when the CA is abandoned. A second CA that names the key gets `409 kms_key_in_use`.
- **Signatures are checked.** Hemlig verifies every KMS signature against the key's public key before anything is committed. A bad signature is `503 kms_signature_invalid` and nothing is written.
- **Humans can't sign.** For a key the stack creates, the key policy denies `kms:Sign` to everyone except the PKI roles, so the key can't be used from a console or CLI. A compromised PKI role can still sign while it is compromised, so an offline root remains the recommendation.

**Never rename a key entry or change its `keySpec`.** The key's identity derives from its name, and CloudFormation refuses a `keySpec` change on an existing key. To use a different spec, add a new entry under a new name and bind a new CA to it.

Removing an entry never deletes the key: the key is retained and keeps costing about $1 per month, and any CA bound to it fails with `409 ca_key_unavailable` (reason `kms_key_not_configured`). To recover it, re-declare the key with `keyArn` under any name. That works only while the same PKI roles exist, because the key policy's deny pins their ARNs.

**Releasing a key is a human step.** Hemlig makes no KMS lifecycle call. Revoking or draining a CA only changes its logical key state.

`hemlig pki ca destroy-key` (and abandoning a pending CA) mark the key released: Hemlig never signs with it again, and the receipt carries a `kms_key_release_manual` warning with the key's ARN. Then schedule the key's deletion in AWS KMS yourself (30 days is the safe window) and remove the entry from `pkiKmsCaKeys`. Rolling over a KMS CA needs a new key entry: see [Roll over a CA](../operations/pki-ca-rollover.md#roll-over-a-kms-ca).

The key policy, IAM grants and resources are in [KMS CA keys](../reference/aws-resources.md#kms-ca-keys), and the limits in [Limits](../reference/limits.md).

The [CLI](cli.md), the [console](console.md#pki) and [Pulumi](pulumi-pki.md#use-a-kms-key) all take the key by name.

## Capacity and rate

A CRL must stay deliverable, so Hemlig bounds how many certificates a CA can hold.

| Setting | Default | Meaning |
| --- | --- | --- |
| `capacity` | 8,000 | Issuance is refused (`ca_capacity_exceeded`) once the CA's count reaches this. The count covers certificates of every status that are not yet expired |
| `issuancePerHour` | 2,000 | Certificates per clock hour for the whole CA, across all grants and administrators (`ca_hour`) |

`capacity + 2 x issuancePerHour` stays at or below 12,000, so no CRL exceeds 12,000 entries.

- Maintenance recounts every active CA each pass. An issuance recounts when the stored count is older than 30 minutes.
- The per-CA hourly counter bounds what is issued between counts.
- The CA detail shows `capacity.count` and `capacity.countedAt`. The `pki-capacity-high` alarm fires above 80%.
- Revocation is never refused for capacity.

See [Limits](../reference/limits.md#pki).

Grants also have their own `perHour` and `perDay` quotas, 100 and 1,000 by default. They are per grant only. Deleting and recreating a grant cannot bypass the CA's hourly counter.

## Roles

Three optional identity-provider roles narrow who may change PKI state. Reads need only the normal administrator token.

| Role setting           | Required for                                                                                                                                                                       |
| ---------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `oidcPkiCaAdminRole`   | Create, update, delete, activate, retire, destroy-key and revoke of a CA, and root CRL upload                                                                                      |
| `oidcPkiOperatorRole`  | Issuance grants, administrator issuance, certificate revoke, bulk revoke, CRL publish                                                                                              |
| `oidcPkiRootAdminRole` | Additionally, creating any CA (a root, an intermediate under any parent, an external intermediate) and activating a pending one, and changing a root (update, retire, revoke, destroy-key) |

The root admin role is required on top of the route's own role, so creating or activating a CA needs both `oidcPkiCaAdminRole` and `oidcPkiRootAdminRole`. Changing an intermediate (update, retire, revoke, destroy-key) stays with `oidcPkiCaAdminRole`. CRL publish stays with `oidcPkiOperatorRole`. The check runs before anything else, so a replayed create by someone without the role is refused too, and every refusal is audited as `pki_role_required`.

When a role is unset, any administrator may perform those operations. Leaving `oidcPkiRootAdminRole` unset keeps that behavior: no extra requirement applies. Production should set it, and assign it to as few people as possible. The [Pulumi provider's](pulumi-pki.md) CA resources create and change CAs, so their token needs it as well. See [Configuration](../reference/configuration.md).

## The root CRL

Relying parties check your root's CRL as well as the CA's. Hemlig stores the latest root CRL you upload and revokes any CA that CRL lists, whatever the reason, including `certificateHold`. A hold is permanent in Hemlig: removing it later does not restore the CA.

Refresh the root CRL before its `nextUpdate`. With EZ:

```sh
hemlig pki ez renew-crl --if-due
```

With the OpenSSL recipe:

```sh
openssl ca -config root-ca.cnf -gencrl -out root.crl.pem
hemlig pki external-ca upload-crl --for-ca prod-issuing-1 --crl root.crl.pem
```

An upload must be newer than the stored CRL. An identical retry succeeds without changes. Maintenance alarms 30 days before the stored CRL's `nextUpdate`, and when a CA has had no root CRL for 24 hours. This is the one recurring offline step. Upload it with the CLI or from the console's offline roots card; Pulumi never uploads a root CRL.

## Generated CRLs

Hemlig signs a full CRL for each CA and stores each one as an immutable object. It refreshes a CRL well before `nextUpdate`: a third of its validity before, within 45 minutes and half of the validity. With the 7-day default that is about 2.3 days. Maintenance runs every 15 minutes, and `hemlig pki ca crl publish` forces a publication. See [Limits](../reference/limits.md#pki).

Download a CRL, for either a CA or a root, with `hemlig pki ca crl get`. A [trust bundle](trust-bundles.md) delivers the generated and root CRLs to your workloads.

## If the intermediate's key is compromised

Revoke the intermediate at the root (`hemlig pki ez revoke-cert prod-issuing-1 --reason caCompromise`, or `openssl ca -revoke` with the recipe), regenerate the root CRL and upload it. Hemlig marks the CA `REVOKED` and disables its key. A [trust bundle](trust-bundles.md) picks up the new root CRL on its next refresh, so workloads reject the revoked CA's certificates. Then roll over to a new CA; see [Roll over a CA](../operations/pki-ca-rollover.md).

If the CA is a Hemlig `INTERMEDIATE`, run `hemlig pki ca revoke <ca> --reason caCompromise` instead. Hemlig revokes it, disables its key, writes it into its root's generated CRL and publishes that CRL at once. Bundles that list the root deliver the new CRL on their next refresh.

## A Hemlig root and intermediates

The console names the three kinds "Intermediate signed by your offline root" (`EXTERNAL_INTERMEDIATE`), "Intermediate signed by a Hemlig CA" (`INTERMEDIATE`) and "Root held by Hemlig" (`ROOT`).

::: warning An external offline root is strongly recommended
A Hemlig `ROOT` key is online. If it is `WRAPPED`, anyone who can use the PKI roles' decrypt can copy it and mint certificates inside its constraints. A root in [KMS](#key-custody) can't be copied, but a compromised PKI role can still sign with it.

The only remedy is local distrust, which reaches only relying parties that use Hemlig trust bundles. Use a Hemlig root for test, lab or short-lived internal hierarchies, and keep production roots offline with the [recipe](../operations/pki-offline-root.md).
:::

Hemlig can generate a self-signed root and sign intermediates under it, with no offline step. By default the hierarchy is two deep: a `ROOT` (path length 1) signs an `INTERMEDIATE` (path length 0), which issues leaves through grants as in the rest of this page. A deeper hierarchy sets the path lengths: see [Deeper hierarchies](#deeper-hierarchies).

```mermaid
flowchart LR
  root["Hemlig ROOT: prod-root-1"]
  int1["INTERMEDIATE: prod-int-1"]
  int2["INTERMEDIATE: prod-int-2"]
  leaf["Leaf certificates"]
  rcrl["Generated root CRL"]
  root -->|"signs"| int1
  root -->|"signs"| int2
  int1 -->|"grants"| leaf
  root --> rcrl
  rcrl -.->|"lists revoked intermediates"| int1
```

Create the root, then an intermediate under it. Both are `ACTIVE` as soon as the call returns, with no CSR and no `activate` step.

```sh
hemlig pki ca create --kind ROOT --name prod-root-1 --key-algorithm ECDSA_P384 \
  --subject 'CN=Example Prod Root CA 1,O=Example Corp' --permit-dns example.com --validity 3650d
hemlig pki ca create --kind INTERMEDIATE --parent prod-root-1 --name prod-int-1 \
  --key-algorithm ECDSA_P256 --subject 'CN=Example Prod Intermediate CA 1,O=Example Corp' --validity 365d
```

A root refuses the leaf policy fields `--max-leaf-lifetime` and `--leaf-key-algorithm`, because it issues no leaves. Creating a root prints the warning above on stderr.

When `oidcPkiRootAdminRole` is set, creating any CA needs the `root-admin` role as well; see [Roles](#roles).

Creating an intermediate checks the parent first:

- The parent is an `ACTIVE` `ROOT` or CA-issuing `INTERMEDIATE` in the same environment, with a usable key, and an end date that leaves the intermediate at least 30 days of validity.
- The intermediate's name constraints and extended key usages are no broader than the root's. When you omit them it inherits the root's.
- It is a subordinate of a root, or of a CA-issuing intermediate (see below). A default intermediate has path length 0 and cannot sign another CA.

The validity defaults to 3,650 days for a root and 365 days for an intermediate, and an intermediate's is clamped to its root's remaining validity. The creation counts against the root's hourly counters and its capacity, so a root with many intermediates is a bounded CA like any other. See [Limits](../reference/limits.md#pki).

### Deeper hierarchies

`--path-len` sets how many CA tiers sit below a CA. The Hemlig limit is 4.

| Kind | `--path-len` | Default | Meaning |
| --- | --- | --- | --- |
| `ROOT` | 1 to 4 | 1 | CA tiers below the root |
| `INTERMEDIATE` | 0 to 3, and at most the parent's path length minus 1 | 0 | 0 issues leaves; 1 or more issues CAs only |
| `EXTERNAL_INTERMEDIATE` | 0 | 0 | Only 0 until externally signed CAs can issue CAs |

An intermediate with a path length of 1 or more issues CAs only. It refuses the leaf policy fields and grants (`leaves_not_permitted`). Only a path length 0 CA issues leaves, so every chain ends in a leaf-issuing CA.

```sh
hemlig pki ca create --kind ROOT --name prod-root-1 --key-algorithm ECDSA_P384 \
  --subject 'CN=Example Prod Root CA 1,O=Example Corp' --permit-dns example.com --path-len 2
hemlig pki ca create --kind INTERMEDIATE --parent prod-root-1 --name prod-mid-1 --path-len 1 \
  --key-algorithm ECDSA_P256 --subject 'CN=Example Prod Mid CA 1,O=Example Corp'
hemlig pki ca create --kind INTERMEDIATE --parent prod-mid-1 --name prod-svc-1 \
  --key-algorithm ECDSA_P256 --subject 'CN=Example Prod Service CA 1,O=Example Corp'
```

A path length is part of the certificate, so it cannot change. An existing root has path length 1 and cannot take a CA-issuing tier: create a new root with a longer path length and roll the hierarchy over. A request that exceeds the parent's allowance answers `400 path_len_exceeds_parent` with the parent's `parentPathLen`. Every CA in a chain publishes its own CRL, and a trust bundle carries all of them.

Revoke an intermediate with `hemlig pki ca revoke`. Hemlig marks it `REVOKED`, disables its key and puts it on the root's generated CRL, which it publishes at once. Revoking a root is local distrust instead: there is no CRL above it. The root and each of its intermediates become `REVOKED` with disabled keys, and a trust bundle drops the root from `ca.crt`.

```sh
hemlig pki ca revoke prod-int-1 --reason caCompromise
hemlig pki ca revoke prod-root-1 --reason caCompromise
```

Issuance under a distrusted root stops at once, because every issuance and replay checks that no ancestor is `REVOKED`. The walk that flips the children is best effort, and maintenance finishes it within 15 minutes.

A root revoke reports `revokedCaIds` and `complete`. The walk flips every level below the root, and revoking a CA that issues subordinates flips the CAs below it the same way. `complete` means every descendant the directory listed is `REVOKED`; the listing is eventually consistent, so maintenance also finishes any child created just before the revoke. Repeat the revoke with the same idempotency key while `complete` is `false`.

A retired root keeps signing its CRL and drains only after its longest intermediate lifetime has passed. Rolling a hierarchy is in [Roll over a CA](../operations/pki-ca-rollover.md#hemlig-hierarchy).

## Alarms

| Alarm                                             | Fires when                                                              |
| ------------------------------------------------- | ----------------------------------------------------------------------- |
| `pki-generated-crl-stale`                         | An active or undrained CA's CRL is close to its `nextUpdate`            |
| `pki-external-crl-stale`                          | A root CRL with a live dependent is within 30 days of `nextUpdate`      |
| `pki-external-crl-missing`                        | A root with a live dependent has had no CRL for 24 hours                |
| `pki-ca-expiring`                                 | An active CA is within its longest leaf lifetime (30 days for a CA-issuing CA) plus 30 days of expiry |
| `pki-capacity-high`                               | An active CA holds more than 80% of its capacity                        |
| `pki-crl-over-capacity`                           | A CRL carries more entries than the CA's capacity                       |
| `pki-ca-key-unavailable`, `pki-kms-access-denied` | Signing failed because the key or KMS access is unusable                |
| `pki-maintenance-errors`                          | A maintenance pass failed for at least one CA                           |

## Next steps

- [Offline root recipe](../operations/pki-offline-root.md)
- [Roll over a CA](../operations/pki-ca-rollover.md)
- [Admin: PKI](../reference/api/admin-pki.md)
