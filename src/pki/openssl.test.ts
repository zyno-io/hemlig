import { spawnSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import {
  createHash,
  createPublicKey,
  verify as cryptoVerify,
  type KeyObject,
} from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  crlPem,
  csrPem,
  leafKey,
  makeCert,
  makeCrl,
  makeCsrDer,
  newKey,
  rootExtensions,
  skiExtension,
  subjectDer,
  type TestKey,
} from "./__fixtures__/testkit";
// The EZ offline-root library is MIT, in the CLI package; this AGPL-side test imports it (never the reverse) to check
// that what `hemlig pki ez` writes is accepted by OpenSSL.
import { prepareCrl, prepareIntermediate, prepareRoot, signPrepared } from "../../packages/cli/src/ez-issue";
import { readPrivateKey } from "../../packages/cli/src/ez-keyfile";
import { SoftwareSigner, generateSoftwareKey } from "../../packages/cli/src/ez-signer";
import { makeTestCsr } from "../../packages/cli/src/ez-testkit";
import { validateCsr, validateRootCertificate } from "../../packages/cli/src/ez-x509";
import { mlDsaAvailable } from "./algorithm-support";
import { mlDsaExternalMu, mlDsaRawPublicKey } from "./ml-dsa-mu";
import {
  caSignatureAlgorithmIdentifier,
  describePublicKey,
} from "./asn1/algorithms";
import {
  assembleCertificate,
  buildCaTbs,
  buildLeafTbs,
  buildRootTbs,
  generateSerial,
  parseCertificate,
  verifyCertificateSignature,
} from "./asn1/certificate";
import { assembleCrl, buildTbsCertList } from "./asn1/crl";
import { buildExternalIntermediateCsr } from "./asn1/csr";
import {
  authorityKeyIdentifierValue,
  basicConstraintsValue,
  EKU,
  EXT,
  extension,
  keyUsageValue,
} from "./asn1/extensions";
import { fromPem, toPem } from "./asn1/pem";
import {
  computeLeafValidity,
  verifyActivationChain,
  earliestNotAfter,
} from "./chain";
import { parseCsr } from "./csr";
import { hierarchyHarness } from "./__fixtures__/hierarchy-harness";
import { issuanceHarness, makeCsr, samplePolicy } from "./__fixtures__/issuance-harness";
import { verifyRootCrl } from "./crl-verify";
import { buildSignedCrl } from "./crl-service";
import { pkcs8Signer } from "./signer";
import { buildCaSubject } from "./subject";
import type { NameConstraintSet } from "./types";

const haveOpenssl = spawnSync("openssl", ["version"]).status === 0;
if (!haveOpenssl) {
  // eslint-disable-next-line no-console
  console.warn(
    "openssl cross-checks SKIPPED: the `openssl` binary is not on PATH.",
  );
}
const suite = haveOpenssl ? describe : describe.skip;
if (!haveOpenssl && process.env.CI) {
  // CI must not silently lose the cross-checks.
  it("requires openssl on PATH when CI is set", () => {
    throw new Error(
      "openssl is not on PATH, but CI requires the cross-checks.",
    );
  });
}

// ML-DSA needs OpenSSL 3.5 or later. Older versions skip these checks, except where the environment demands them
// (the CI job that runs this file on Alpine sets HEMLIG_REQUIRE_OPENSSL_ML_DSA).
const opensslVersion = /OpenSSL (\d+)\.(\d+)/.exec(
  haveOpenssl
    ? (spawnSync("openssl", ["version"]).stdout?.toString() ?? "")
    : "",
);
const haveMlDsaOpenssl =
  opensslVersion !== null &&
  (Number(opensslVersion[1]) > 3 ||
    (Number(opensslVersion[1]) === 3 && Number(opensslVersion[2]) >= 5)) &&
  mlDsaAvailable();
const mlDsaSuite = haveMlDsaOpenssl ? describe : describe.skip;
if (!haveMlDsaOpenssl) {
  if (process.env.HEMLIG_REQUIRE_OPENSSL_ML_DSA) {
    it("requires OpenSSL 3.5+ and ML-DSA in node:crypto when HEMLIG_REQUIRE_OPENSSL_ML_DSA is set", () => {
      throw new Error(
        "OpenSSL 3.5+ with ML-DSA is required but not available.",
      );
    });
  } else {
    // eslint-disable-next-line no-console
    console.warn(
      "openssl ML-DSA cross-checks SKIPPED: OpenSSL 3.5+ and ML-DSA in node:crypto are required.",
    );
  }
}

/** The offline root recipe's configuration from the PKI plan, with an absolute `dir`. */
const rootConfig = (dir: string): string => `
[ ca ]
default_ca = root_ca

[ root_ca ]
dir              = ${dir}
database         = $dir/index.txt
new_certs_dir    = $dir/certs
serial           = $dir/serial
crlnumber        = $dir/crlnumber
certificate      = $dir/root.pem
private_key      = $dir/private/root.key
default_md       = sha384
default_days     = 730
default_crl_days = 180
policy           = policy_hemlig
preserve         = yes
unique_subject   = no
copy_extensions  = copyall
x509_extensions  = intermediate_ext
crl_extensions   = crl_ext

[ policy_hemlig ]
countryName            = optional
stateOrProvinceName    = optional
localityName           = optional
organizationName       = optional
organizationalUnitName = optional
commonName             = supplied

[ intermediate_ext ]
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always

[ crl_ext ]
authorityKeyIdentifier = keyid:always

[ req ]
prompt             = no
default_md         = sha384
string_mask        = utf8only
distinguished_name = root_dn
x509_extensions    = root_ext

[ root_dn ]
O  = Example Corp
CN = Example Offline Root CA 1

[ root_ext ]
basicConstraints     = critical, CA:true
keyUsage             = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
`;

suite("openssl cross-checks", () => {
  let dir: string;
  let caKey: TestKey;
  const permitted: NameConstraintSet = {
    permitted: [
      { type: "dns", value: "example.com" },
      { type: "ip", value: "10.0.0.0/8" },
    ],
    excluded: [],
  };
  const subject = { O: "Example Corp", CN: "Example Prod Issuing CA 1" };

  const openssl = (
    args: string[],
    options: { allowFailure?: boolean } = {},
  ): { status: number; output: string } => {
    const result = spawnSync("openssl", args, { cwd: dir, encoding: "utf8" });
    const output = `${result.stdout}${result.stderr}`;
    if (result.status !== 0 && options.allowFailure !== true) {
      throw new Error(`openssl ${args.join(" ")} failed:\n${output}`);
    }
    return { status: result.status ?? -1, output };
  };
  const file = (name: string): string => join(dir, name);
  const read = (name: string): string => readFileSync(file(name), "utf8");
  const write = (name: string, data: string | Uint8Array): void =>
    writeFileSync(file(name), data);

  const issueLeaf = (dnsNames: string[], options: { serial?: Buffer } = {}) => {
    const issuer = parseCertificate(
      fromPem(read("issuing.pem"), "CERTIFICATE"),
    );
    const key = leafKey({ type: "ec", curve: "prime256v1" });
    const validity = computeLeafValidity({
      now: new Date(),
      requestedSeconds: 90 * 86_400,
      ceilingsSeconds: [397 * 86_400],
      caNotBefore: issuer.notBefore,
      chainNotAfters: [
        issuer.notAfter,
        parseCertificate(fromPem(read("root.pem"), "CERTIFICATE")).notAfter,
      ],
    });
    const { tbs, signatureAlgorithm } = buildLeafTbs({
      issuer,
      serial: options.serial ?? generateSerial(),
      notBefore: validity.notBefore,
      notAfter: validity.notAfter,
      subjectDer: subjectDer({ CN: dnsNames[0] ?? "leaf.example.com" }),
      spkiDer: key.spkiDer,
      keyUsage: ["digitalSignature"],
      extendedKeyUsage: [EKU.serverAuth],
      san: { dns: dnsNames },
      subjectEmpty: false,
    });
    const der = assembleCertificate(tbs, signatureAlgorithm, caKey.sign(tbs));
    return {
      der,
      pem: toPem(der, "CERTIFICATE"),
      parsed: parseCertificate(der),
    };
  };

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "hemlig-pki-openssl-"));
    mkdirSync(join(dir, "certs"));
    mkdirSync(join(dir, "private"));
    write("root-ca.cnf", rootConfig(dir));
    write("index.txt", "");
    write("crlnumber", "01\n");
    write("serial", `${openssl(["rand", "-hex", "16"]).output.trim()}\n`);
    // The offline root recipe, step 1 (unencrypted key for the test).
    openssl([
      "genpkey",
      "-algorithm",
      "EC",
      "-pkeyopt",
      "ec_paramgen_curve:P-384",
      "-pkeyopt",
      "ec_param_enc:named_curve",
      "-out",
      "private/root.key",
    ]);
    openssl([
      "req",
      "-config",
      "root-ca.cnf",
      "-new",
      "-x509",
      "-key",
      "private/root.key",
      "-days",
      "7300",
      "-out",
      "root.pem",
    ]);

    // Hemlig creates the intermediate key and CSR; the root signs it (recipe step 2).
    caKey = await newKey("ECDSA_P256");
    const csr = await buildExternalIntermediateCsr({
      subjectDer: buildCaSubject(subject).der,
      spkiDer: caKey.spkiDer,
      keyAlgorithm: "ECDSA_P256",
      nameConstraints: permitted,
      extendedKeyUsage: [EKU.serverAuth, EKU.clientAuth],
      sign: async (info) => caKey.sign(info),
    });
    write("issuing.csr", toPem(csr, "CERTIFICATE REQUEST"));
  }, 120_000);

  afterAll(() => {
    if (dir !== undefined) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("accepts the Hemlig CSR in OpenSSL and has it signed by the offline root", () => {
    expect(
      openssl(["req", "-in", "issuing.csr", "-noout", "-verify"]).output,
    ).toMatch(/verify OK/i);
    const text = openssl([
      "req",
      "-in",
      "issuing.csr",
      "-noout",
      "-text",
    ]).output;
    expect(text).toContain("CA:TRUE, pathlen:0");
    expect(text).toContain("Certificate Sign, CRL Sign");
    expect(text).toContain("Permitted:");
    openssl([
      "ca",
      "-config",
      "root-ca.cnf",
      "-in",
      "issuing.csr",
      "-out",
      "issuing.pem",
      "-notext",
      "-batch",
    ]);

    // The returned certificate passes Hemlig's activation checks.
    const caSpki = caKey.spkiDer;
    const result = verifyActivationChain({
      certificatePem: read("issuing.pem"),
      chainPem: read("root.pem"),
      now: new Date(),
      caSpkiDer: caSpki,
      requestedSubjectKey: buildCaSubject(subject).key,
      requested: {
        pathLen: 0,
        nameConstraints: permitted,
        extendedKeyUsages: [EKU.serverAuth, EKU.clientAuth],
      },
      deploymentName: "test",
    });
    expect(result.broaderThanRequested).toBe(false);
    expect(result.effective.nameConstraints).toEqual(permitted);
    expect(result.certificate.basicConstraints).toMatchObject({
      ca: true,
      pathLen: 0,
      critical: true,
    });
    expect(
      earliestNotAfter([result.certificate, result.root]).getTime(),
    ).toBeGreaterThan(Date.now());
  });

  it("verifies a Hemlig leaf under -x509_strict -purpose sslserver", () => {
    const leaf = issueLeaf(["api.example.com"]);
    write("leaf.pem", leaf.pem);
    const result = openssl([
      "verify",
      "-x509_strict",
      "-purpose",
      "sslserver",
      "-CAfile",
      "root.pem",
      "-untrusted",
      "issuing.pem",
      "leaf.pem",
    ]);
    expect(result.output).toContain("leaf.pem: OK");
    // The profile prints as intended.
    const text = openssl(["x509", "-in", "leaf.pem", "-noout", "-text"]).output;
    expect(text).toContain("CA:FALSE");
    expect(text).toContain("DNS:api.example.com");
    expect(text).toContain("TLS Web Server Authentication");
  });

  it("rejects a NameConstraints violation", () => {
    const leaf = issueLeaf(["api.evil.org"]);
    write("evil.pem", leaf.pem);
    const result = openssl(
      [
        "verify",
        "-x509_strict",
        "-purpose",
        "sslserver",
        "-CAfile",
        "root.pem",
        "-untrusted",
        "issuing.pem",
        "evil.pem",
      ],
      { allowFailure: true },
    );
    expect(result.status).not.toBe(0);
    expect(result.output).toMatch(/permitted subtree violation/i);
  });

  it("verifies a Hemlig-generated CRL with openssl crl -verify, and enforces it across the chain", () => {
    const revoked = issueLeaf(["revoked.example.com"]);
    const good = issueLeaf(["good.example.com"]);
    write("revoked.pem", revoked.pem);
    write("good.pem", good.pem);

    const issuer = parseCertificate(
      fromPem(read("issuing.pem"), "CERTIFICATE"),
    );
    const algorithm = caSignatureAlgorithmIdentifier("ECDSA_P256");
    const tbs = buildTbsCertList({
      signatureAlgorithm: algorithm,
      issuerDer: issuer.subjectDer,
      thisUpdate: new Date(),
      nextUpdate: new Date(Date.now() + 7 * 86_400_000),
      crlNumber: 5n,
      authorityKeyId: issuer.subjectKeyIdentifier ?? Buffer.alloc(0),
      entries: [
        {
          serialHex: revoked.parsed.serialHex,
          revokedAt: new Date(),
          reason: "keyCompromise",
          invalidityDate: new Date(Date.now() - 3_600_000),
        },
      ],
    });
    write(
      "hemlig.crl.pem",
      toPem(assembleCrl(tbs, algorithm, caKey.sign(tbs)), "X509 CRL"),
    );
    expect(
      openssl([
        "crl",
        "-in",
        "hemlig.crl.pem",
        "-CAfile",
        "issuing.pem",
        "-verify",
        "-noout",
      ]).output,
    ).toMatch(/verify OK/i);
    const text = openssl([
      "crl",
      "-in",
      "hemlig.crl.pem",
      "-noout",
      "-text",
    ]).output;
    expect(text).toContain("Key Compromise");
    expect(text).toContain("X509v3 CRL Number");
    expect(text).toContain(revoked.parsed.serialHex.toUpperCase());

    // Full-chain revocation checking needs the root CRL too (recipe step 3).
    openssl([
      "ca",
      "-config",
      "root-ca.cnf",
      "-gencrl",
      "-out",
      "root.crl.pem",
    ]);
    write("crls.pem", `${read("root.crl.pem")}${read("hemlig.crl.pem")}`);
    const args = (leaf: string): string[] => [
      "verify",
      "-crl_check_all",
      "-x509_strict",
      "-purpose",
      "sslserver",
      "-CAfile",
      "root.pem",
      "-untrusted",
      "issuing.pem",
      "-CRLfile",
      "crls.pem",
      leaf,
    ];
    expect(openssl(args("good.pem")).output).toContain("good.pem: OK");
    const refused = openssl(args("revoked.pem"), { allowFailure: true });
    expect(refused.status).not.toBe(0);
    expect(refused.output).toMatch(/certificate revoked/i);
  });

  it("accepts the recipe CRL from openssl ca -gencrl, before and after revoking the intermediate", () => {
    const root = parseCertificate(fromPem(read("root.pem"), "CERTIFICATE"));
    const issuing = parseCertificate(
      fromPem(read("issuing.pem"), "CERTIFICATE"),
    );

    const first = verifyRootCrl({
      crl: read("root.crl.pem"),
      issuer: root,
      now: new Date(),
    });
    expect(first.numberHex).toBe("0000000000000000000000000000000000000001");
    expect(first.entries).toEqual([]);

    // Recipe step 4: revoke the intermediate, then reissue the CRL.
    openssl([
      "ca",
      "-config",
      "root-ca.cnf",
      "-revoke",
      "issuing.pem",
      "-crl_reason",
      "keyCompromise",
    ]);
    openssl([
      "ca",
      "-config",
      "root-ca.cnf",
      "-gencrl",
      "-out",
      "root2.crl.pem",
    ]);
    const second = verifyRootCrl({
      crl: read("root2.crl.pem"),
      issuer: root,
      now: new Date(),
    });
    expect(second.numberHex).toBe("0000000000000000000000000000000000000002");
    expect(second.numberHex > first.numberHex).toBe(true);
    expect(second.entries).toHaveLength(1);
    expect(second.entries[0]?.serialHex).toBe(issuing.serialHex);
    expect(second.entries[0]?.reason).toBe(1);
    expect(
      second.parsed.authorityKeyIdentifier?.equals(
        root.subjectKeyIdentifier ?? Buffer.alloc(0),
      ),
    ).toBe(true);
  });

  it("parses CSRs produced by openssl req", () => {
    openssl([
      "req",
      "-new",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:P-256",
      "-nodes",
      "-keyout",
      "ec.key",
      "-subj",
      "/CN=api.example.com",
      "-addext",
      "subjectAltName=DNS:api.example.com,DNS:www.example.com,IP:10.0.0.1",
      "-out",
      "ec.csr",
    ]);
    const ec = parseCsr(read("ec.csr"));
    expect(ec.keyAlgorithm).toBe("ECDSA_P256");
    expect(ec.san.dns).toEqual(["api.example.com", "www.example.com"]);
    expect(ec.san.ip).toEqual(["10.0.0.1"]);
    expect(ec.subject).toEqual([{ oid: "2.5.4.3", value: "api.example.com" }]);

    openssl([
      "req",
      "-new",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-keyout",
      "rsa.key",
      "-subj",
      "/CN=rsa.example.com",
      "-out",
      "rsa.csr",
    ]);
    expect(parseCsr(read("rsa.csr")).keyAlgorithm).toBe("RSA_2048");

    openssl(["genpkey", "-algorithm", "ED25519", "-out", "ed.key"]);
    openssl([
      "req",
      "-new",
      "-key",
      "ed.key",
      "-subj",
      "/CN=ed.example.com",
      "-out",
      "ed.csr",
    ]);
    expect(parseCsr(read("ed.csr")).keyAlgorithm).toBe("ED25519");
  });

  it("verifies a Hemlig ROOT, INTERMEDIATE and leaf, enforces the root's NameConstraints and its CRL", async () => {
    const rootKey = await newKey("ECDSA_P384");
    const childKey = await newKey("ECDSA_P256");
    const notBefore = new Date(Date.now() - 60_000);
    const notAfter = new Date(Date.now() + 3650 * 86_400_000);
    const constraints: NameConstraintSet = {
      permitted: [{ type: "dns", value: "example.com" }],
      excluded: [],
    };
    const rootName = buildCaSubject({ O: "Example Corp", CN: "Hemlig Root 1" });
    const rootTbs = buildRootTbs({
      algorithm: "ECDSA_P384",
      serial: generateSerial(),
      notBefore,
      notAfter,
      subjectDer: rootName.der,
      spkiDer: rootKey.spkiDer,
      pathLen: 1,
      nameConstraints: constraints,
    });
    const rootDer = assembleCertificate(
      rootTbs.tbs,
      rootTbs.signatureAlgorithm,
      rootKey.sign(rootTbs.tbs),
    );
    const root = parseCertificate(rootDer);
    const sign = (
      key: TestKey,
      tbs: { tbs: Buffer; signatureAlgorithm: Buffer },
    ) =>
      assembleCertificate(tbs.tbs, tbs.signatureAlgorithm, key.sign(tbs.tbs));
    const childOf = (name: string, nameConstraints?: NameConstraintSet) => {
      const built = buildCaTbs({
        issuer: root,
        serial: generateSerial(),
        notBefore,
        notAfter: new Date(notAfter.getTime() - 86_400_000),
        subjectDer: buildCaSubject({ O: "Example Corp", CN: name }).der,
        spkiDer: childKey.spkiDer,
        pathLen: 0,
        ...(nameConstraints === undefined ? {} : { nameConstraints }),
      });
      return parseCertificate(sign(rootKey, built));
    };
    const leafOf = (
      child: ReturnType<typeof parseCertificate>,
      dns: string,
    ) => {
      const leaf = leafKey({ type: "ec", curve: "prime256v1" });
      const built = buildLeafTbs({
        issuer: child,
        serial: generateSerial(),
        notBefore,
        notAfter: new Date(Date.now() + 30 * 86_400_000),
        subjectDer: subjectDer({ CN: dns }),
        spkiDer: leaf.spkiDer,
        keyUsage: ["digitalSignature"],
        extendedKeyUsage: [EKU.serverAuth],
        san: { dns: [dns] },
        subjectEmpty: false,
      });
      return toPem(sign(childKey, built), "CERTIFICATE");
    };
    const crlOf = async (
      ca: ReturnType<typeof parseCertificate>,
      key: TestKey,
      number: number,
      entries: Parameters<typeof buildSignedCrl>[2]["entries"] = [],
    ) =>
      toPem(
        (
          await buildSignedCrl(
            {
              subjectDer: ca.subjectDer.toString("base64"),
              subjectKeyIdentifier: ca.subjectKeyIdentifier!.toString("hex"),
              spkiDer: ca.spkiDer,
            },
            pkcs8Signer(key.algorithm, key.pkcs8),
            {
              number,
              thisUpdate: new Date(),
              nextUpdate: new Date(Date.now() + 7 * 86_400_000),
              entries,
            },
          )
        ).der,
        "X509 CRL",
      );

    const child = childOf("Hemlig Issuing 1", constraints);
    write("h-root.pem", toPem(rootDer, "CERTIFICATE"));
    write("h-child.pem", toPem(child.der, "CERTIFICATE"));
    write("h-leaf.pem", leafOf(child, "api.example.com"));
    // The profile: CA:TRUE, pathlen:1 and no AKI on the root.
    const text = openssl([
      "x509",
      "-in",
      "h-root.pem",
      "-noout",
      "-text",
    ]).output;
    expect(text).toMatch(/CA:TRUE, pathlen:1/);
    expect(text).not.toContain("X509v3 Authority Key Identifier");
    const verify = (...extra: string[]) =>
      openssl(
        [
          "verify",
          "-x509_strict",
          "-purpose",
          "sslserver",
          "-CAfile",
          "h-root.pem",
          "-untrusted",
          "h-child.pem",
          ...extra,
          "h-leaf.pem",
        ],
        { allowFailure: true },
      );
    expect(verify().output).toContain("h-leaf.pem: OK");

    // Both CRLs, checked along the whole chain.
    write(
      "h-crls.pem",
      `${await crlOf(root, rootKey, 1)}${await crlOf(child, childKey, 1)}`,
    );
    const checked = verify("-crl_check_all", "-CRLfile", "h-crls.pem");
    expect(checked.status).toBe(0);
    expect(checked.output).toContain("h-leaf.pem: OK");

    // The root's CRL #2 lists the child: caCompromise rejects at depth 1.
    write(
      "h-crls-revoked.pem",
      `${await crlOf(root, rootKey, 2, [
        {
          caId: "ca-root",
          serial: child.serialHex,
          revokedAt: new Date().toISOString(),
          reason: "caCompromise",
          notAfter: child.notAfter.toISOString(),
        },
      ])}${await crlOf(child, childKey, 1)}`,
    );
    const revoked = verify("-crl_check_all", "-CRLfile", "h-crls-revoked.pem");
    expect(revoked.status).not.toBe(0);
    expect(revoked.output).toMatch(/at 1 depth/);
    expect(revoked.output).toMatch(/certificate revoked/);

    // A child without NameConstraints cannot widen the root's.
    const wide = childOf("Hemlig Issuing 2");
    write("h-wide.pem", toPem(wide.der, "CERTIFICATE"));
    write("h-outside.pem", leafOf(wide, "x.example.org"));
    const outside = openssl(
      [
        "verify",
        "-x509_strict",
        "-purpose",
        "sslserver",
        "-CAfile",
        "h-root.pem",
        "-untrusted",
        "h-wide.pem",
        "h-outside.pem",
      ],
      { allowFailure: true },
    );
    expect(outside.status).not.toBe(0);
    expect(outside.output).toMatch(/permitted subtree violation/);
  });

  describe("an N-tier Hemlig chain", () => {
    interface Tier {
      key: TestKey;
      cert: ReturnType<typeof parseCertificate>;
      pem: string;
      file: string;
    }

    /** Builds root(pathLens[0]) -> ... -> a CA per entry, with the real builders, and a leaf under the last CA. */
    const buildChain = async (pathLens: number[]) => {
      const notBefore = new Date(Date.now() - 60_000);
      const notAfter = new Date(Date.now() + 3650 * 86_400_000);
      const sign = (
        key: TestKey,
        built: { tbs: Buffer; signatureAlgorithm: Buffer },
      ) =>
        assembleCertificate(
          built.tbs,
          built.signatureAlgorithm,
          key.sign(built.tbs),
        );
      const tiers: Tier[] = [];
      for (const [index, pathLen] of pathLens.entries()) {
        const key = await newKey("ECDSA_P256");
        const subject = buildCaSubject({
          O: "Example Corp",
          CN: `Tier ${index}`,
        }).der;
        const parent = tiers[index - 1];
        const built =
          parent === undefined
            ? buildRootTbs({
                algorithm: "ECDSA_P256",
                serial: generateSerial(),
                notBefore,
                notAfter,
                subjectDer: subject,
                spkiDer: key.spkiDer,
                pathLen,
              })
            : buildCaTbs({
                issuer: parent.cert,
                serial: generateSerial(),
                notBefore,
                notAfter: new Date(notAfter.getTime() - (index + 1) * 86_400_000),
                subjectDer: subject,
                spkiDer: key.spkiDer,
                pathLen,
              });
        const der = sign(parent?.key ?? key, built);
        const file = `n-tier-${pathLens.length}-${index}-${pathLen}.pem`;
        const pem = toPem(der, "CERTIFICATE");
        write(file, pem);
        tiers.push({ key, cert: parseCertificate(der), pem, file });
      }
      const issuer = tiers.at(-1)!;
      const leaf = leafKey({ type: "ec", curve: "prime256v1" });
      const leafBuilt = buildLeafTbs({
        issuer: issuer.cert,
        serial: generateSerial(),
        notBefore,
        notAfter: new Date(Date.now() + 30 * 86_400_000),
        subjectDer: subjectDer({ CN: "api.example.com" }),
        spkiDer: leaf.spkiDer,
        keyUsage: ["digitalSignature"],
        extendedKeyUsage: [EKU.serverAuth],
        san: { dns: ["api.example.com"] },
        subjectEmpty: false,
      });
      const leafFile = `n-tier-${pathLens.length}-leaf.pem`;
      write(leafFile, toPem(sign(issuer.key, leafBuilt), "CERTIFICATE"));
      return { tiers, leafFile };
    };

    const crlOf = async (
      ca: Tier,
      number: number,
      entries: Parameters<typeof buildSignedCrl>[2]["entries"] = [],
    ) =>
      toPem(
        (
          await buildSignedCrl(
            {
              subjectDer: ca.cert.subjectDer.toString("base64"),
              subjectKeyIdentifier: ca.cert.subjectKeyIdentifier!.toString("hex"),
              spkiDer: ca.cert.spkiDer,
            },
            pkcs8Signer(ca.key.algorithm, ca.key.pkcs8),
            {
              number,
              thisUpdate: new Date(),
              nextUpdate: new Date(Date.now() + 7 * 86_400_000),
              entries,
            },
          )
        ).der,
        "X509 CRL",
      );

    const verifyChain = (
      chain: { tiers: Tier[]; leafFile: string },
      ...extra: string[]
    ) =>
      openssl(
        [
          "verify",
          "-x509_strict",
          "-purpose",
          "sslserver",
          "-CAfile",
          chain.tiers[0]!.file,
          ...chain.tiers.slice(1).flatMap((tier) => ["-untrusted", tier.file]),
          ...extra,
          chain.leafFile,
        ],
        { allowFailure: true },
      );

    const crlFile = async (
      name: string,
      tiers: Tier[],
      revoke?: { by: number; target: number },
    ) => {
      const pems: string[] = [];
      for (const [index, tier] of tiers.entries()) {
        pems.push(
          await crlOf(
            tier,
            revoke?.by === index ? 2 : 1,
            revoke?.by === index
              ? [
                  {
                    caId: `ca-tier-${index}`,
                    serial: tiers[revoke.target]!.cert.serialHex,
                    revokedAt: new Date().toISOString(),
                    reason: "caCompromise",
                    notAfter: tiers[revoke.target]!.cert.notAfter.toISOString(),
                  },
                ]
              : [],
          ),
        );
      }
      write(name, pems.join(""));
      return name;
    };

    it("verifies root(2) -> mid(1) -> svc(0) -> leaf with every CA's CRL", async () => {
      const chain = await buildChain([2, 1, 0]);
      expect(chain.tiers.map((tier) => tier.cert.basicConstraints?.pathLen)).toEqual([
        2, 1, 0,
      ]);
      expect(verifyChain(chain).output).toContain(`${chain.leafFile}: OK`);
      const crls = await crlFile("n-tier-3-crls.pem", chain.tiers);
      const checked = verifyChain(chain, "-crl_check_all", "-CRLfile", crls);
      expect(checked.status).toBe(0);
      expect(checked.output).toContain(`${chain.leafFile}: OK`);
    });

    it("verifies the deepest hierarchy: root(4) -> t1(3) -> t2(2) -> t3(1) -> svc(0) -> leaf", async () => {
      const chain = await buildChain([4, 3, 2, 1, 0]);
      expect(verifyChain(chain).output).toContain(`${chain.leafFile}: OK`);
      const crls = await crlFile("n-tier-5-crls.pem", chain.tiers);
      const checked = verifyChain(chain, "-crl_check_all", "-CRLfile", crls);
      expect(checked.status).toBe(0);
      expect(checked.output).toContain(`${chain.leafFile}: OK`);
    });

    it("verifies a chain built through the CA API: root(3) -> mid(2) -> mid(1) -> svc(0) -> leaf, with every CRL", async () => {
      // Every CA is created by CaService.create with requestedConstraints.pathLen; each CRL is the one it published.
      const h = hierarchyHarness();
      const root = await h.createTier("api-root", 3);
      const mid2 = await h.createTier("api-mid-2", 2, root.caId);
      const mid1 = await h.createTier("api-mid-1", 1, mid2.caId);
      const svc = await h.createChild(mid1.caId, {
        name: "api-svc",
        subject: { commonName: "API Service CA", organization: "Example Corp" },
      });
      const cas = [root, mid2, mid1, svc];
      expect(
        cas.map((ca) =>
          parseCertificate(fromPem(ca.certificatePem!, "CERTIFICATE")).basicConstraints?.pathLen,
        ),
      ).toEqual([3, 2, 1, 0]);
      cas.forEach((ca, index) => write(`api-${index}.pem`, ca.certificatePem!));
      write(
        "api-crls.pem",
        cas
          .map((ca) =>
            toPem(h.state.objects.get(h.state.crls.get(ca.caId)!.published!.objectKey)!, "X509 CRL"),
          )
          .join(""),
      );
      // The leaf is signed by the service CA's real (wrapped) key, through the same signer the service uses.
      const issuer = parseCertificate(fromPem(svc.certificatePem!, "CERTIFICATE"));
      const leaf = leafKey({ type: "ec", curve: "prime256v1" });
      const built = buildLeafTbs({
        issuer,
        serial: generateSerial(),
        notBefore: new Date(Date.now() - 60_000),
        notAfter: new Date(Date.now() + 30 * 86_400_000),
        subjectDer: subjectDer({ CN: "api.example.com" }),
        spkiDer: leaf.spkiDer,
        keyUsage: ["digitalSignature"],
        extendedKeyUsage: [EKU.serverAuth],
        san: { dns: ["api.example.com"] },
        subjectEmpty: false,
      });
      write(
        "api-leaf.pem",
        toPem(
          assembleCertificate(
            built.tbs,
            built.signatureAlgorithm,
            await h.deps.signerFor(svc).sign(built.tbs),
          ),
          "CERTIFICATE",
        ),
      );
      const verify = (...extra: string[]) =>
        openssl(
          [
            "verify",
            "-x509_strict",
            "-purpose",
            "sslserver",
            "-CAfile",
            "api-0.pem",
            "-untrusted",
            "api-1.pem",
            "-untrusted",
            "api-2.pem",
            "-untrusted",
            "api-3.pem",
            ...extra,
            "api-leaf.pem",
          ],
          { allowFailure: true },
        );
      const checked = verify("-crl_check_all", "-CRLfile", "api-crls.pem");
      expect(checked.status).toBe(0);
      expect(checked.output).toContain("api-leaf.pem: OK");
      // Without CRL checking the chain verifies too.
      expect(verify().output).toContain("api-leaf.pem: OK");
    });

    it("fails with path length constraint exceeded under a root with pathLen 1", async () => {
      const chain = await buildChain([1, 1, 0]);
      const result = verifyChain(chain);
      expect(result.status).not.toBe(0);
      expect(result.output).toMatch(/path length constraint exceeded/);
    });

    it("fails with path length constraint exceeded when a mid's own pathLen is too short", async () => {
      const chain = await buildChain([4, 3, 0, 0]);
      const result = verifyChain(chain);
      expect(result.status).not.toBe(0);
      expect(result.output).toMatch(/path length constraint exceeded/);
    });

    it("fails at depth 2 when the root's CRL lists the mid", async () => {
      const chain = await buildChain([2, 1, 0]);
      const crls = await crlFile("n-tier-3-revoked-mid.pem", chain.tiers, {
        by: 0,
        target: 1,
      });
      const result = verifyChain(chain, "-crl_check_all", "-CRLfile", crls);
      expect(result.status).not.toBe(0);
      expect(result.output).toMatch(/at 2 depth/);
      expect(result.output).toMatch(/certificate revoked/);
    });

    it("fails at depth 3 when the deepest hierarchy's t1 is listed on the root's CRL", async () => {
      const chain = await buildChain([4, 3, 2, 1, 0]);
      const crls = await crlFile("n-tier-5-revoked-t1.pem", chain.tiers, {
        by: 0,
        target: 1,
      });
      const result = verifyChain(chain, "-crl_check_all", "-CRLfile", crls);
      expect(result.status).not.toBe(0);
      expect(result.output).toMatch(/at 4 depth/);
      expect(result.output).toMatch(/certificate revoked/);
    });
  });
});

mlDsaSuite.each([44, 65, 87] as const)(
  "openssl ML-DSA-%d cross-checks",
  (level) => {
    const algorithm = `ML_DSA_${level}` as const;
    let dir: string;
    const openssl = (
      args: string[],
      options: { allowFailure?: boolean } = {},
    ): { status: number; output: string } => {
      const result = spawnSync("openssl", args, { cwd: dir, encoding: "utf8" });
      const output = `${result.stdout}${result.stderr}`;
      if (result.status !== 0 && options.allowFailure !== true) {
        throw new Error(`openssl ${args.join(" ")} failed:\n${output}`);
      }
      return { status: result.status ?? -1, output };
    };
    const file = (name: string): string => join(dir, name);
    const read = (name: string): string => readFileSync(file(name), "utf8");
    const write = (name: string, data: string | Uint8Array): void =>
      writeFileSync(file(name), data);

    beforeAll(() => {
      dir = mkdtempSync(join(tmpdir(), "hemlig-pki-openssl-mldsa-"));
    });
    afterAll(() => {
      if (dir !== undefined) {
        rmSync(dir, { recursive: true, force: true });
      }
    });

    it("parses Node's seed-only PKCS#8 and agrees on the public key and signatures", async () => {
      const key = await newKey(algorithm);
      expect(key.pkcs8).toHaveLength(54);
      write("node.key", toPem(key.pkcs8, "PRIVATE KEY"));
      openssl([
        "pkey",
        "-in",
        "node.key",
        "-pubout",
        "-out",
        "node.pub.der",
        "-outform",
        "DER",
      ]);
      expect(readFileSync(file("node.pub.der")).equals(key.spkiDer)).toBe(true);
      // OpenSSL signs with Node's key; Node verifies. And the reverse.
      write("message", "to be signed");
      openssl([
        "pkeyutl",
        "-sign",
        "-inkey",
        "node.key",
        "-rawin",
        "-in",
        "message",
        "-out",
        "message.sig",
      ]);
      const publicKey = createPublicKey({
        key: key.spkiDer,
        format: "der",
        type: "spki",
      });
      expect(
        cryptoVerify(
          null,
          Buffer.from("to be signed"),
          publicKey,
          readFileSync(file("message.sig")),
        ),
      ).toBe(true);
      write("node.pub", toPem(key.spkiDer, "PUBLIC KEY"));
      write("node.sig", key.sign(Buffer.from("to be signed")));
      expect(
        openssl([
          "pkeyutl",
          "-verify",
          "-pubin",
          "-inkey",
          "node.pub",
          "-rawin",
          "-in",
          "message",
          "-sigfile",
          "node.sig",
        ]).output,
      ).toMatch(/Signature Verified Successfully/i);
    });

    it("verifies Hemlig's ML-DSA root, CRL, CSR and an EC intermediate and leaf under the root", async () => {
      const rootKey = await newKey(algorithm);
      const rootCert = makeCert({
        key: rootKey,
        subject: subjectDer({ O: "Example Corp", CN: `ML-DSA-${level} Root` }),
        extensions: rootExtensions(rootKey),
      });
      write("root.pem", rootCert.pem);
      expect(
        openssl(["verify", "-x509_strict", "-check_ss_sig", "-CAfile", "root.pem", "root.pem"])
          .output,
      ).toContain("root.pem: OK");
      const text = openssl([
        "x509",
        "-in",
        "root.pem",
        "-noout",
        "-text",
      ]).output;
      expect(text).toContain(`ML-DSA-${level}`);

      write("root.crl.pem", crlPem(makeCrl({ ca: rootCert })));
      expect(
        openssl([
          "crl",
          "-in",
          "root.crl.pem",
          "-CAfile",
          "root.pem",
          "-verify",
          "-noout",
        ]).output,
      ).toMatch(/verify OK/i);

      const csrKey = leafKey({ type: "ml-dsa", level });
      write("ml.csr", csrPem(makeCsrDer({ key: csrKey })));
      expect(
        openssl(["req", "-in", "ml.csr", "-noout", "-verify"]).output,
      ).toMatch(/verify OK/i);

      // An EC intermediate and an EC leaf under the ML-DSA root.
      const intermediateKey = await newKey("ECDSA_P256");
      const intermediate = makeCert({
        issuer: rootCert,
        key: intermediateKey,
        subject: subjectDer({ O: "Example Corp", CN: "Example Issuing CA 1" }),
        extensions: [
          extension(EXT.basicConstraints, true, basicConstraintsValue(true, 0)),
          extension(
            EXT.keyUsage,
            true,
            keyUsageValue(["keyCertSign", "cRLSign"]),
          ),
          skiExtension(intermediateKey),
          extension(
            EXT.authorityKeyIdentifier,
            false,
            authorityKeyIdentifierValue(
              rootCert.cert.subjectKeyIdentifier ?? Buffer.alloc(0),
            ),
          ),
        ],
      });
      write("issuing.pem", intermediate.pem);
      const leaf = leafKey({ type: "ec", curve: "prime256v1" });
      const built = buildLeafTbs({
        issuer: intermediate.cert,
        serial: generateSerial(),
        notBefore: new Date(Date.now() - 60_000),
        notAfter: new Date(Date.now() + 30 * 86_400_000),
        subjectDer: subjectDer({ CN: "api.example.com" }),
        spkiDer: leaf.spkiDer,
        keyUsage: ["digitalSignature"],
        extendedKeyUsage: [EKU.serverAuth],
        san: { dns: ["api.example.com"] },
        subjectEmpty: false,
      });
      write(
        "leaf.pem",
        toPem(
          assembleCertificate(
            built.tbs,
            built.signatureAlgorithm,
            intermediateKey.sign(built.tbs),
          ),
          "CERTIFICATE",
        ),
      );
      expect(
        openssl([
          "verify",
          "-x509_strict",
          "-purpose",
          "sslserver",
          "-CAfile",
          "root.pem",
          "-untrusted",
          "issuing.pem",
          "leaf.pem",
        ]).output,
      ).toContain("leaf.pem: OK");
    });

    it("accepts an OpenSSL ML-DSA offline root, its CRL and its signature over a Hemlig EC intermediate", async () => {
      mkdirSync(join(dir, "certs"));
      mkdirSync(join(dir, "private"));
      // ML-DSA signs without a pre-hash, so the recipe's digest is "default".
      write("root-ca.cnf", rootConfig(dir).replace(/sha384/g, "default"));
      write("index.txt", "");
      write("crlnumber", "01\n");
      write("serial", `${openssl(["rand", "-hex", "16"]).output.trim()}\n`);
      openssl([
        "genpkey",
        "-algorithm",
        `ML-DSA-${level}`,
        "-out",
        "private/root.key",
      ]);
      openssl([
        "req",
        "-config",
        "root-ca.cnf",
        "-new",
        "-x509",
        "-key",
        "private/root.key",
        "-days",
        "7300",
        "-out",
        "oroot.pem",
      ]);
      write("root.pem", read("oroot.pem"));
      const root = parseCertificate(fromPem(read("oroot.pem"), "CERTIFICATE"));
      expect(root.signatureAlgorithm.parameters).toBeUndefined();
      expect(describePublicKey(root.spkiDer)).toEqual({
        kind: "ml-dsa",
        level,
      });
      expect(verifyCertificateSignature(root, root.spkiDer)).toBe(true);

      // Hemlig creates the EC intermediate key and CSR; the ML-DSA root signs it.
      const subject = { O: "Example Corp", CN: "Example Prod Issuing CA 1" };
      const caKey = await newKey("ECDSA_P256");
      const csr = await buildExternalIntermediateCsr({
        subjectDer: buildCaSubject(subject).der,
        spkiDer: caKey.spkiDer,
        keyAlgorithm: "ECDSA_P256",
        sign: async (info) => caKey.sign(info),
      });
      write("issuing.csr", toPem(csr, "CERTIFICATE REQUEST"));
      openssl([
        "ca",
        "-config",
        "root-ca.cnf",
        "-in",
        "issuing.csr",
        "-out",
        "issuing.pem",
        "-notext",
        "-batch",
      ]);
      const result = verifyActivationChain({
        certificatePem: read("issuing.pem"),
        chainPem: read("root.pem"),
        now: new Date(),
        caSpkiDer: caKey.spkiDer,
        requestedSubjectKey: buildCaSubject(subject).key,
        requested: { pathLen: 0 },
        deploymentName: "test",
      });
      expect(result.root.fingerprint).toBe(root.fingerprint);

      // The root CRL, before and after revoking the intermediate.
      openssl([
        "ca",
        "-config",
        "root-ca.cnf",
        "-gencrl",
        "-out",
        "root.crl.pem",
      ]);
      expect(
        verifyRootCrl({
          crl: read("root.crl.pem"),
          issuer: root,
          now: new Date(),
        }).entries,
      ).toEqual([]);
      openssl([
        "ca",
        "-config",
        "root-ca.cnf",
        "-revoke",
        "issuing.pem",
        "-crl_reason",
        "keyCompromise",
      ]);
      openssl([
        "ca",
        "-config",
        "root-ca.cnf",
        "-gencrl",
        "-out",
        "root2.crl.pem",
      ]);
      const second = verifyRootCrl({
        crl: read("root2.crl.pem"),
        issuer: root,
        now: new Date(),
      });
      expect(second.entries).toHaveLength(1);
      expect(second.entries[0]?.reason).toBe(1);
    });

    it("parses an OpenSSL ML-DSA CSR", () => {
      openssl(["genpkey", "-algorithm", `ML-DSA-${level}`, "-out", "ml.key"]);
      openssl([
        "req",
        "-new",
        "-key",
        "ml.key",
        "-subj",
        "/CN=ml.example.com",
        "-addext",
        "subjectAltName=DNS:ml.example.com",
        "-out",
        "ml-openssl.csr",
      ]);
      const parsed = parseCsr(read("ml-openssl.csr"));
      expect(parsed.keyAlgorithm).toBe(algorithm);
      expect(parsed.san.dns).toEqual(["ml.example.com"]);
    });
  },
);

/**
 * KMS `EXTERNAL_MU` signs a μ that Hemlig computes itself (src/pki/ml-dsa-mu.ts). OpenSSL's `mu:1` option signs a
 * caller-supplied μ, so a deterministic signature over our μ must be byte-identical to OpenSSL's deterministic
 * signature over the message M. This tests our μ computation, which the ACVP external-μ groups cannot (they supply
 * μ directly).
 */
mlDsaSuite.each([44, 65, 87] as const)(
  "openssl ML-DSA-%d external-μ equality",
  (level) => {
    let dir: string;
    const openssl = (args: string[]): string => {
      const result = spawnSync("openssl", args, { cwd: dir, encoding: "utf8" });
      const output = `${result.stdout}${result.stderr}`;
      if (result.status !== 0) {
        throw new Error(`openssl ${args.join(" ")} failed:\n${output}`);
      }
      return output;
    };
    const file = (name: string): string => join(dir, name);
    let publicKey: KeyObject;
    let rawPublicKey: Buffer;

    beforeAll(() => {
      dir = mkdtempSync(join(tmpdir(), "hemlig-pki-openssl-mu-"));
      openssl(["genpkey", "-algorithm", `ML-DSA-${level}`, "-out", "k.pem"]);
      openssl([
        "pkey",
        "-in",
        "k.pem",
        "-pubout",
        "-outform",
        "DER",
        "-out",
        "k.pub.der",
      ]);
      const spki = readFileSync(file("k.pub.der"));
      publicKey = createPublicKey({ key: spki, format: "der", type: "spki" });
      rawPublicKey = mlDsaRawPublicKey(spki);
    });
    afterAll(() => {
      if (dir !== undefined) {
        rmSync(dir, { recursive: true, force: true });
      }
    });

    const content = (length: number): Buffer =>
      Buffer.from(Array.from({ length }, (_, index) => (index * 31 + 7) & 0xff));

    it.each([0, 1, 4096, 4097, 100_000, 1_048_576])(
      "signs the same bytes over μ (mu:1) as over a %d-byte message",
      (length) => {
        const message = content(length);
        const mu = mlDsaExternalMu(rawPublicKey, message);
        expect(mu).toHaveLength(64);
        writeFileSync(file("message"), message);
        writeFileSync(file("mu"), mu);
        openssl([
          "pkeyutl",
          "-sign",
          "-inkey",
          "k.pem",
          "-rawin",
          "-in",
          "mu",
          "-pkeyopt",
          "mu:1",
          "-pkeyopt",
          "deterministic:1",
          "-out",
          "mu.sig",
        ]);
        // `pkeyutl -rawin` cannot sign an empty input ("Could not allocate 0 bytes"); `dgst -sign` signs the same
        // pure ML-DSA message, deterministically.
        openssl(
          length === 0
            ? [
                "dgst",
                "-sign",
                "k.pem",
                "-sigopt",
                "deterministic:1",
                "-out",
                "message.sig",
                "message",
              ]
            : [
                "pkeyutl",
                "-sign",
                "-inkey",
                "k.pem",
                "-rawin",
                "-in",
                "message",
                "-pkeyopt",
                "deterministic:1",
                "-out",
                "message.sig",
              ],
        );
        const viaMu = readFileSync(file("mu.sig"));
        const viaMessage = readFileSync(file("message.sig"));
        expect(viaMu.equals(viaMessage)).toBe(true);
        expect(cryptoVerify(null, message, publicKey, viaMu)).toBe(true);
      },
    );

    it("signs differently over a μ built with a context-length byte of 1", () => {
      const message = content(100);
      const trace = createHash("shake256", { outputLength: 64 })
        .update(rawPublicKey)
        .digest();
      const wrongMu = createHash("shake256", { outputLength: 64 })
        .update(trace)
        .update(Buffer.from([0x00, 0x01]))
        .update(message)
        .digest();
      writeFileSync(file("message"), message);
      writeFileSync(file("wrong-mu"), wrongMu);
      openssl([
        "pkeyutl",
        "-sign",
        "-inkey",
        "k.pem",
        "-rawin",
        "-in",
        "wrong-mu",
        "-pkeyopt",
        "mu:1",
        "-pkeyopt",
        "deterministic:1",
        "-out",
        "wrong.sig",
      ]);
      openssl([
        "pkeyutl",
        "-sign",
        "-inkey",
        "k.pem",
        "-rawin",
        "-in",
        "message",
        "-pkeyopt",
        "deterministic:1",
        "-out",
        "message.sig",
      ]);
      const wrong = readFileSync(file("wrong.sig"));
      expect(wrong.equals(readFileSync(file("message.sig")))).toBe(false);
      expect(cryptoVerify(null, message, publicKey, wrong)).toBe(false);
    });
  },
);

mlDsaSuite("openssl ML-DSA-65 hierarchy made by the CA service", () => {
  let dir: string;
  const openssl = (
    args: string[],
    options: { allowFailure?: boolean } = {},
  ): { status: number; output: string } => {
    const result = spawnSync("openssl", args, { cwd: dir, encoding: "utf8" });
    const output = `${result.stdout}${result.stderr}`;
    if (result.status !== 0 && options.allowFailure !== true) {
      throw new Error(`openssl ${args.join(" ")} failed:\n${output}`);
    }
    return { status: result.status ?? -1, output };
  };
  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), "hemlig-pki-openssl-pq-chain-"));
  });
  afterAll(() => {
    if (dir !== undefined) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("verifies root, intermediate, ML-DSA leaf and a CRL that revokes the leaf", async () => {
    const h = await issuanceHarness({
      caAlgorithm: "ML_DSA_65",
      rootAlgorithm: "ML_DSA_65",
      policy: samplePolicy({ keyAlgorithms: ["ML_DSA_65"] }),
      caPolicy: { leafKeyAlgorithms: ["ECDSA_P256", "ML_DSA_65"] as never },
    });
    const issued = await h.issuance.issueForConsumer(
      h.ctx({
        body: {
          certificateSigningRequestPem: makeCsr({
            key: leafKey({ type: "ml-dsa", level: 65 }),
          }),
        },
      }),
    );
    writeFileSync(join(dir, "root.pem"), h.root.pem);
    writeFileSync(join(dir, "int.pem"), h.ca.certificatePem!);
    writeFileSync(join(dir, "leaf.pem"), issued.body.certificatePem as string);
    const leaf = parseCertificate(
      fromPem(issued.body.certificatePem as string, "CERTIFICATE"),
    );
    expect(openssl(["x509", "-in", "leaf.pem", "-noout", "-text"]).output).toMatch(
      /Signature Algorithm: ML-DSA-65/,
    );
    openssl([
      "verify",
      "-x509_strict",
      "-check_ss_sig",
      "-purpose",
      "sslserver",
      "-CAfile",
      "root.pem",
      "-untrusted",
      "int.pem",
      "leaf.pem",
    ]);

    // A CRL from the intermediate's own signer: empty verifies, revoking the leaf makes openssl reject the leaf.
    const intermediate = parseCertificate(
      fromPem(h.ca.certificatePem!, "CERTIFICATE"),
    );
    const crl = async (
      number: number,
      entries: Parameters<typeof buildSignedCrl>[2]["entries"],
    ) =>
      toPem(
        (
          await buildSignedCrl(
            {
              subjectDer: intermediate.subjectDer.toString("base64"),
              subjectKeyIdentifier:
                intermediate.subjectKeyIdentifier!.toString("hex"),
              spkiDer: intermediate.spkiDer,
            },
            h.deps.signerFor(h.ca),
            {
              number,
              thisUpdate: new Date(Date.now() - 60_000),
              nextUpdate: new Date(Date.now() + 7 * 86_400_000),
              entries,
            },
          )
        ).der,
        "X509 CRL",
      );
    writeFileSync(join(dir, "empty.crl"), await crl(1, []));
    openssl(["crl", "-in", "empty.crl", "-CAfile", "int.pem", "-noout", "-verify"]);
    writeFileSync(
      join(dir, "revoked.crl"),
      await crl(2, [
        {
          caId: h.ca.caId,
          serial: leaf.serialHex,
          revokedAt: new Date().toISOString(),
          reason: "keyCompromise",
          notAfter: leaf.notAfter.toISOString(),
        },
      ]),
    );
    const verifyCrl = openssl([
      "crl",
      "-in",
      "revoked.crl",
      "-CAfile",
      "int.pem",
      "-noout",
      "-verify",
    ]);
    expect(verifyCrl.output).toMatch(/verify OK/);
    writeFileSync(join(dir, "crls.pem"), `${readFileSync(join(dir, "revoked.crl"), "utf8")}`);
    const revoked = openssl(
      [
        "verify",
        "-crl_check",
        "-CAfile",
        "root.pem",
        "-untrusted",
        "int.pem",
        "-CRLfile",
        "crls.pem",
        "leaf.pem",
      ],
      { allowFailure: true },
    );
    expect(revoked.status).not.toBe(0);
    expect(revoked.output).toMatch(/certificate revoked/);
  });

  it("verifies Hemlig-created ML-DSA-65 root and intermediate, and their CRLs", async () => {
    const h = hierarchyHarness();
    const root = await h.createRoot({ keyAlgorithm: "ML_DSA_65" });
    const child = await h.createChild(root.caId, { keyAlgorithm: "ML_DSA_65" });
    writeFileSync(join(dir, "h-root.pem"), root.certificatePem!);
    writeFileSync(join(dir, "h-int.pem"), child.certificatePem!);
    for (const [name, ca] of [
      ["h-root", root],
      ["h-int", child],
    ] as const) {
      const published = h.state.crls.get(ca.caId)!.published!;
      writeFileSync(
        join(dir, `${name}.crl`),
        toPem(h.state.objects.get(published.objectKey)!, "X509 CRL"),
      );
    }
    openssl(["verify", "-x509_strict", "-check_ss_sig", "-CAfile", "h-root.pem", "h-int.pem"]);
    openssl(["crl", "-in", "h-root.crl", "-CAfile", "h-root.pem", "-noout", "-verify"]);
    openssl(["crl", "-in", "h-int.crl", "-CAfile", "h-int.pem", "-noout", "-verify"]);
  });
});

mlDsaSuite.each([44, 65, 87] as const)(
  "openssl ML-DSA-%d cross-checks of the EZ CLI output",
  (level) => {
    const algorithm = `ML_DSA_${level}` as const;
    let dir: string;
    const openssl = (
      args: string[],
      options: { allowFailure?: boolean } = {},
    ): { status: number; output: string } => {
      const result = spawnSync("openssl", args, { cwd: dir, encoding: "utf8" });
      const output = `${result.stdout}${result.stderr}`;
      if (result.status !== 0 && options.allowFailure !== true) {
        throw new Error(`openssl ${args.join(" ")} failed:\n${output}`);
      }
      return { status: result.status ?? -1, output };
    };
    beforeAll(() => {
      dir = mkdtempSync(join(tmpdir(), "hemlig-ez-openssl-mldsa-"));
    });
    afterAll(() => {
      if (dir !== undefined) {
        rmSync(dir, { recursive: true, force: true });
      }
    });

    /** Verifies a CLI-signed chain, then a CRL before and after a revocation, for one signer. */
    const checkChain = async (
      tag: string,
      signer: SoftwareSigner,
      rootCertificate: Parameters<typeof prepareIntermediate>[1],
      rootPem: string,
    ) => {
      writeFileSync(join(dir, `${tag}.root.pem`), rootPem);
      const now = new Date();
      const intermediates = [
        { name: "ec", csr: makeTestCsr({ curve: "P-256" }) },
        { name: "ml", csr: makeTestCsr({ mlDsa: level }) },
      ];
      const issued = [];
      for (const { name, csr } of intermediates) {
        const [cert] = await signPrepared(signer, [
          prepareIntermediate(signer, rootCertificate, validateCsr(csr.der), {
            now,
          }),
        ] as const);
        writeFileSync(join(dir, `${tag}.${name}.pem`), cert.pem);
        issued.push(cert);
        const verified = openssl([
          "verify",
          "-x509_strict",
          "-CAfile",
          `${tag}.root.pem`,
          `${tag}.${name}.pem`,
        ]);
        expect(verified.output).toContain("OK");
      }
      const t0 = new Date(Math.floor(Date.now() / 1000) * 1000 - 60_000);
      const [empty] = await signPrepared(signer, [
        prepareCrl(signer, rootCertificate, { number: 1, thisUpdate: t0, entries: [] }),
      ] as const);
      const [revoked] = await signPrepared(signer, [
        prepareCrl(signer, rootCertificate, {
          number: 2,
          thisUpdate: new Date(t0.getTime() + 1000),
          entries: [
            { serial: issued[0]!.certificate.serialHex, revokedAt: t0, reason: "keyCompromise" },
          ],
        }),
      ] as const);
      writeFileSync(join(dir, `${tag}.crl1.pem`), empty.pem);
      writeFileSync(join(dir, `${tag}.crl2.pem`), revoked.pem);
      for (const crl of ["crl1", "crl2"]) {
        expect(
          openssl([
            "crl", "-in", `${tag}.${crl}.pem`, "-CAfile", `${tag}.root.pem`, "-verify", "-noout",
          ]).output,
        ).toContain("verify OK");
      }
      const base = ["verify", "-x509_strict", "-crl_check", "-CAfile", `${tag}.root.pem`];
      expect(
        openssl([...base, "-CRLfile", `${tag}.crl1.pem`, `${tag}.ec.pem`]).output,
      ).toContain("OK");
      const bad = openssl(
        [...base, "-CRLfile", `${tag}.crl2.pem`, `${tag}.ec.pem`],
        { allowFailure: true },
      );
      expect(bad.status).not.toBe(0);
      expect(bad.output).toMatch(/certificate revoked/);
      // The second intermediate is not listed, so it still verifies under the revoking CRL.
      expect(
        openssl([...base, "-CRLfile", `${tag}.crl2.pem`, `${tag}.ml.pem`]).output,
      ).toContain("OK");
      const text = openssl(["x509", "-in", `${tag}.root.pem`, "-noout", "-text"]).output;
      expect(text).toContain(`Signature Algorithm: ML-DSA-${level}`);
      expect(text).toContain("CA:TRUE");
    };

    it("verifies a CLI-generated root, the intermediates it signs, and its CRLs", async () => {
      const key = generateSoftwareKey(algorithm);
      const signer = new SoftwareSigner(key.privateKey);
      const [root] = await signPrepared(signer, [
        prepareRoot(signer, {
          subject: { O: "Example Corp", CN: `Example EZ ML-DSA-${level} Root` },
          now: new Date(),
        }),
      ] as const);
      await checkChain("gen", signer, root.certificate, root.pem);
    });

    it("adopts an OpenSSL-made ML-DSA root: the CLI reads its key, validates it and signs under it", async () => {
      writeFileSync(
        join(dir, "recipe.cnf"),
        "[req]\nprompt=no\nstring_mask=utf8only\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\nO=Example Corp\nCN=Example OpenSSL ML-DSA Root\n[ext]\nbasicConstraints=critical,CA:true\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n",
      );
      openssl(["genpkey", "-algorithm", `ML-DSA-${level}`, "-out", "recipe.key"]);
      openssl(["req", "-new", "-x509", "-key", "recipe.key", "-config", "recipe.cnf", "-days", "3650", "-out", "recipe.pem"]);
      const rootPem = readFileSync(join(dir, "recipe.pem"), "utf8");
      const rootDer = Buffer.from(rootPem.replace(/-----[A-Z ]+-----|\s/g, ""), "base64");
      const validation = validateRootCertificate(rootDer, { minimumRemainingDays: 90 });
      expect(validation.reasons).toEqual([]);
      const signer = new SoftwareSigner(
        readPrivateKey(readFileSync(join(dir, "recipe.key"), "utf8")).key,
      );
      await checkChain("adopted", signer, validation.certificate, rootPem);
    });
  },
);
