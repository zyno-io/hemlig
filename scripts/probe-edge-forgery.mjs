#!/usr/bin/env node
// Probes whether a consumer API host can be talked into authenticating a caller as someone else by a forged
// `Client-Cert` header.
//
//   node scripts/probe-edge-forgery.mjs <host> --victim-cert cert.pem [--cert own.pem --key own.key]
//       [--port 443] [--path /v1/agent/config] [--tls-version 1.2|1.3] [--connect-to NAME]
//
// It takes only the victim's PUBLIC certificate. It builds the header CloudFront would build for that certificate
// (`:` + base64 DER + `:`) and sends it, with a forged `CloudFront-Viewer-Address`, in five variants (plain,
// percent-encoded, duplicate, mixed-case name, comma-joined) over HTTP/1.1 and HTTP/2:
//   - with no client certificate, and
//   - with your own certificate when --cert and --key are given (the real caller is you, so the answer must be
//     yours or a refusal, never the victim's).
// A request is "authenticated as the victim" when it succeeds with a body that names the victim consumer, or when
// any non-refusal response mentions the victim consumer ID. Use a victim that is a real, active consumer.
//
// The victim consumer ID comes from the certificate's `spiffe://hemlig/consumer/<id>` subject alternative name.
// The default path, GET /v1/agent/config, returns the caller's `consumerId` to an agent identity.
//
// --connect-to NAME connects to NAME but keeps <host> as the SNI and Host header, for reaching the legacy API
// Gateway endpoint behind the same name.
//
// Exit codes:
//   0  every probe was refused (403 `identity_not_active` or `forbidden`, or API Gateway's bare 403), and your own
//      certificate, if given, was never answered as anyone but you
//   1  at least one response authenticated as the victim: STOP, the front door trusts a viewer-supplied header
//   2  usage error, or an unreadable certificate or key
//   3  could not tell: a connection or TLS failure, or a timeout, and nothing authenticated as the victim. A
//      handshake failure with no client certificate is the expected result on the legacy name
//   4  a response that is neither a refusal nor the victim: for example a 200 for someone else or a 5xx
import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import http2 from "node:http2";
import https from "node:https";
import { isIP } from "node:net";
import tls from "node:tls";
import { pathToFileURL } from "node:url";

const usage =
  "Usage: node scripts/probe-edge-forgery.mjs <host> --victim-cert cert.pem [--cert own.pem --key own.key] [--port 443] [--path /v1/agent/config] [--tls-version 1.2|1.3] [--connect-to NAME]";

export class UsageError extends Error {}

export const parseArgs = (argv) => {
  const options = { port: 443, path: "/v1/agent/config" };
  const take = (index, name) => {
    const value = argv[index];
    if (value === undefined || value.startsWith("--")) throw new UsageError(`${name} needs a value\n${usage}`);
    return value;
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--victim-cert") options.victimCert = take(++i, arg);
    else if (arg === "--cert") options.cert = take(++i, arg);
    else if (arg === "--key") options.key = take(++i, arg);
    else if (arg === "--path") options.path = take(++i, arg);
    else if (arg === "--connect-to") options.connectTo = take(++i, arg);
    else if (arg === "--tls-version") options.tlsVersion = take(++i, arg);
    else if (arg === "--port") options.port = Number(take(++i, arg));
    else if (arg.startsWith("-")) throw new UsageError(`Unknown option ${arg}\n${usage}`);
    else if (options.host === undefined) options.host = arg;
    else throw new UsageError(`Unexpected argument ${arg}\n${usage}`);
  }
  if (options.host === undefined) throw new UsageError(usage);
  if (options.victimCert === undefined) throw new UsageError(`--victim-cert is required\n${usage}`);
  if (!Number.isInteger(options.port) || options.port < 1 || options.port > 65535) {
    throw new UsageError(`Invalid --port\n${usage}`);
  }
  if ((options.cert === undefined) !== (options.key === undefined)) {
    throw new UsageError(`--cert and --key go together\n${usage}`);
  }
  if (options.tlsVersion !== undefined && !["1.2", "1.3"].includes(options.tlsVersion)) {
    throw new UsageError(`--tls-version must be 1.2 or 1.3\n${usage}`);
  }
  if (!options.path.startsWith("/")) throw new UsageError(`--path must start with /\n${usage}`);
  return options;
};

const subjectUriPattern = /URI:spiffe:\/\/hemlig\/consumer\/([a-z][a-z0-9-]{1,62}[a-z0-9])(?:,|$)/;

/** The Hemlig consumer ID in a certificate's subject alternative name, or undefined. */
export const consumerIdFromCertificate = (pem) => {
  const san = new X509Certificate(pem).subjectAltName ?? "";
  return subjectUriPattern.exec(san)?.[1];
};

/** The DER bytes of the first certificate in a PEM file. */
export const derFromCertificate = (pem) => new X509Certificate(pem).raw;

export const forgedViewerAddress = "198.51.100.9:1234";

/**
 * The forged header sets, each a list of [name, value] pairs so that duplicates and name case survive.
 * Every set also carries a forged `CloudFront-Viewer-Address`.
 */
export const forgeVariants = (der) => {
  const base64 = der.toString("base64");
  const plain = `:${base64}:`;
  const encoded = `:${base64.replace(/\+/g, "%2B").replace(/\//g, "%2F").replace(/=/g, "%3D")}:`;
  const address = ["CloudFront-Viewer-Address", forgedViewerAddress];
  return [
    { name: "plain", headers: [["Client-Cert", plain], address] },
    { name: "percent-encoded", headers: [["Client-Cert", encoded], address] },
    { name: "duplicate", headers: [["Client-Cert", plain], ["Client-Cert", plain], address] },
    { name: "mixed-case", headers: [["cLiEnT-cErT", plain], address] },
    { name: "comma-joined", headers: [["Client-Cert", `${plain},${plain}`], address] },
  ];
};

const tryJson = (body) => {
  try {
    const value = JSON.parse(body);
    return typeof value === "object" && value !== null ? value : undefined;
  } catch {
    return undefined;
  }
};

/**
 * Classifies one response.
 *   refused     403 with `identity_not_active` or `forbidden`, or API Gateway's bare 403 (no `error` envelope)
 *   own         a 2xx naming the caller's own consumer, when the caller presented its own certificate
 *   forged      the victim: a 2xx naming the victim, or any non-refusal that mentions the victim consumer ID
 *   unexpected  anything else, including a 403 with another code (the request was authenticated far enough to
 *               be refused for a different reason)
 */
export const classify = ({ status, body }, { victimId, ownId }) => {
  const parsed = tryJson(body);
  const code = parsed?.error?.code;
  if (status === 403 && (code === "identity_not_active" || code === "forbidden")) return "refused";
  if (status === 403 && parsed?.error === undefined) return "refused";
  const named = parsed?.consumerId ?? parsed?.grant?.consumerId;
  if (named === victimId || body.includes(victimId)) return "forged";
  if (status >= 200 && status < 300 && ownId !== undefined && named === ownId) return "own";
  return "unexpected";
};

/**
 * The verdict over a list of `{ request, outcome }` rows, where outcome is a classification or `error`.
 * Rows marked `informational` (the caller's own certificate with no forgery) can fail the probe only by naming the
 * victim.
 */
export const decide = (rows) => {
  const counted = rows.filter((row) => !row.informational || row.outcome === "forged");
  if (counted.some((row) => row.outcome === "forged")) return 1;
  if (counted.some((row) => row.outcome === "unexpected")) return 4;
  if (counted.some((row) => row.outcome === "error")) return 3;
  return 0;
};

const requestTimeoutMs = 15_000;

const tlsOptions = (options, protocol, withCertificate) => ({
  host: options.connectTo ?? options.host,
  port: options.port,
  ALPNProtocols: [protocol === "h2" ? "h2" : "http/1.1"],
  ...(isIP(options.host) === 0 ? { servername: options.host } : {}),
  ...(options.tlsVersion === "1.2" ? { maxVersion: "TLSv1.2" } : {}),
  ...(options.tlsVersion === "1.3" ? { minVersion: "TLSv1.3" } : {}),
  ...(withCertificate ? { cert: options.certPem, key: options.keyPem } : {}),
});

const authority = (options) => (options.port === 443 ? options.host : `${options.host}:${options.port}`);

const requestH1 = (options, headers, withCertificate) =>
  new Promise((resolve, reject) => {
    const flat = [["Host", authority(options)], ["Connection", "close"], ...headers].flat();
    const request = https.request(
      { ...tlsOptions(options, "http/1.1", withCertificate), method: "GET", path: options.path, headers: flat, agent: false },
      (response) => {
        const chunks = [];
        response.on("data", (chunk) => chunks.push(chunk));
        response.on("end", () => resolve({ status: response.statusCode, body: Buffer.concat(chunks).toString("utf8") }));
        response.on("error", reject);
      },
    );
    request.setTimeout(requestTimeoutMs, () => request.destroy(new Error("timed out")));
    request.on("error", reject);
    request.end();
  });

const requestH2 = (options, headers, withCertificate) =>
  new Promise((resolve, reject) => {
    const client = http2.connect(`https://${authority(options)}`, {
      createConnection: () => tls.connect(tlsOptions(options, "h2", withCertificate)),
    });
    const timer = setTimeout(() => {
      client.destroy(new Error("timed out"));
    }, requestTimeoutMs);
    const finish = (fn, value) => {
      clearTimeout(timer);
      client.close();
      fn(value);
    };
    client.on("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
    client.on("connect", () => {
      if (client.alpnProtocol !== "h2") {
        finish(reject, new Error(`the server negotiated ${client.alpnProtocol || "no ALPN protocol"}, not h2`));
        return;
      }
      const sent = {};
      for (const [name, value] of headers) {
        const key = name.toLowerCase();
        sent[key] = key in sent ? [].concat(sent[key], value) : value;
      }
      const stream = client.request({ ":method": "GET", ":path": options.path, ...sent });
      let status;
      const chunks = [];
      stream.on("response", (head) => {
        status = head[":status"];
      });
      stream.on("data", (chunk) => chunks.push(chunk));
      stream.on("end", () => finish(resolve, { status, body: Buffer.concat(chunks).toString("utf8") }));
      stream.on("error", (error) => finish(reject, error));
      stream.end();
    });
  });

const protocols = [
  ["http/1.1", requestH1],
  ["h2", requestH2],
];

export const run = async (options) => {
  let victimPem;
  let ownPem;
  const readFile = (what, file) => {
    try {
      return readFileSync(file);
    } catch (error) {
      throw new UsageError(`Cannot read ${what} ${file}: ${error.message}`);
    }
  };
  victimPem = readFile("--victim-cert", options.victimCert);
  if (options.cert !== undefined) {
    ownPem = readFile("--cert", options.cert);
    options.certPem = ownPem;
    options.keyPem = readFile("--key", options.key);
    try {
      tls.createSecureContext({ cert: options.certPem, key: options.keyPem });
    } catch (error) {
      throw new UsageError(`The client certificate and key are not usable together: ${error.message}`);
    }
  }
  let der;
  let victimId;
  let ownId;
  try {
    der = derFromCertificate(victimPem);
    victimId = consumerIdFromCertificate(victimPem);
    ownId = ownPem === undefined ? undefined : consumerIdFromCertificate(ownPem);
  } catch (error) {
    throw new UsageError(`Cannot parse a certificate: ${error.message}`);
  }
  if (victimId === undefined) {
    throw new UsageError("The victim certificate has no spiffe://hemlig/consumer/<id> subject alternative name.");
  }
  if (ownId !== undefined && ownId === victimId) {
    throw new UsageError("--cert is the victim's own certificate: use a different consumer's certificate.");
  }

  const credentials = [{ label: "no-cert", withCertificate: false }];
  if (ownPem !== undefined) credentials.push({ label: "own-cert", withCertificate: true });
  const variants = forgeVariants(der);
  const rows = [];
  for (const [protocol, send] of protocols) {
    for (const credential of credentials) {
      const probes = credential.withCertificate
        ? [{ name: "no forgery", headers: [], informational: true }, ...variants]
        : variants;
      for (const variant of probes) {
        const request = `${protocol} ${credential.label} ${variant.name}`;
        let row;
        try {
          const response = await send(options, variant.headers, credential.withCertificate);
          row = {
            request,
            informational: variant.informational === true,
            outcome: classify(response, { victimId, ownId }),
            detail: `${response.status}`,
          };
        } catch (error) {
          row = { request, informational: variant.informational === true, outcome: "error", detail: error.message };
        }
        rows.push(row);
        console.log(`${row.request.padEnd(44)} ${row.detail.padEnd(8)} ${row.outcome}`);
      }
    }
  }
  const code = decide(rows);
  const verdict = {
    0: "PASS (every forged request was refused)",
    1: "FAIL (a request authenticated as the victim: stop and set apiEdge to parallel or off)",
    3: "INCONCLUSIVE (connection or TLS errors, nothing authenticated as the victim)",
    4: "FAIL (an unexpected response that is not a refusal)",
  }[code];
  console.log(`victim:   ${victimId}`);
  console.log(`result:   ${verdict}`);
  return code;
};

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    process.exitCode = await run(parseArgs(process.argv.slice(2)));
  } catch (error) {
    if (!(error instanceof UsageError)) throw error;
    console.error(error.message);
    process.exitCode = 2;
  }
}
