#!/usr/bin/env node
// Probes whether a consumer API host can be talked into authenticating a caller as someone else by a forged
// `Client-Cert` header.
//
//   node scripts/probe-edge-forgery.mjs <host> --victim-cert cert.pem [--cert own.pem --key own.key [--connect-to NAME --skip-no-cert]]
//       [--port 443] [--path /v1/agent/config] [--tls-version 1.2|1.3] [--connect-to NAME]
//
// It takes only the victim's PUBLIC certificate. It builds the header CloudFront would build for that certificate
// (`:` + base64 DER + `:`) and sends it in five variants (plain, percent-encoded, duplicate, mixed-case name,
// comma-joined), each with and without a forged `CloudFront-Viewer-Address`, over HTTP/1.1 and HTTP/2:
//   - with no client certificate. Only `403 identity_not_active` "A client certificate is required." passes: any
//     other answer means the forged header was read by something.
//   - with your own certificate (--cert and --key), after a control request with no forged header. Every forged
//     request must answer exactly like the control (status, code, message). The control must be a 2xx naming
//     you (or, for a certificate Hemlig did not issue, `403 identity_not_active`), or the run is inconclusive.
// The victim must be a real, active consumer. The default path, GET /v1/agent/config, returns the caller's
// `consumerId` to an agent identity, so use agents with an ACTIVE grant for both the victim and yourself.
//
// The victim consumer ID comes from the certificate's `spiffe://hemlig/consumer/<id>` subject alternative name.
//
// --connect-to NAME connects to NAME but keeps <host> as the SNI and Host header, for reaching the legacy API
// Gateway endpoint behind the same name. The legacy door fails the handshake without a certificate, so combine it
// with --skip-no-cert, which skips the no-certificate rows.
//
// Every row prints its status, error code and message.
//
// Exit codes:
//   0  every probe was refused or answered exactly like the control
//   1  a request authenticated as the victim, or reached the application with a certificate it accepted: STOP, the
//      front door trusts a viewer-supplied header. Set apiEdge to off (see the acceptance runbook)
//   2  usage error, or an unreadable certificate or key
//   3  could not tell: a connection or TLS failure, a timeout, a 403 without a Hemlig envelope (API Gateway's
//      bare 403 means the Lambda never ran), a 429 or 5xx, or a control request that is not usable. Nothing
//      authenticated as the victim
//   4  a viewer-sent header survived CloudFront: the front door refused it (`forbidden`, or `identity_not_active`
//      "The client certificate is not accepted."), or the answer is not a refusal and does not name the victim
import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import http2 from "node:http2";
import https from "node:https";
import { isIP } from "node:net";
import tls from "node:tls";
import { pathToFileURL } from "node:url";

const usage =
  "Usage: node scripts/probe-edge-forgery.mjs <host> --victim-cert cert.pem [--cert own.pem --key own.key [--connect-to NAME --skip-no-cert]] [--port 443] [--path /v1/agent/config] [--tls-version 1.2|1.3] [--connect-to NAME]";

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
    else if (arg === "--skip-no-cert") options.skipNoCert = true;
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
  if (options.skipNoCert === true && (options.cert === undefined || options.connectTo === undefined)) {
    throw new UsageError(
      `--skip-no-cert needs --cert, --key and --connect-to: only the legacy door fails the handshake without a certificate, and the edge must always be probed with the no-certificate rows\n${usage}`,
    );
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
 * The forged header sets, each a list of [name, value] pairs so that duplicates and name case survive. Each of
 * the five shapes is sent twice: with `Client-Cert` alone, and with a forged `CloudFront-Viewer-Address` too.
 */
export const forgeVariants = (der) => {
  const base64 = der.toString("base64");
  const plain = `:${base64}:`;
  const encoded = `:${base64.replace(/\+/g, "%2B").replace(/\//g, "%2F").replace(/=/g, "%3D")}:`;
  const address = ["CloudFront-Viewer-Address", forgedViewerAddress];
  const shapes = [
    { name: "plain", headers: [["Client-Cert", plain]] },
    { name: "percent-encoded", headers: [["Client-Cert", encoded]] },
    { name: "duplicate", headers: [["Client-Cert", plain], ["Client-Cert", plain]] },
    { name: "mixed-case", headers: [["cLiEnT-cErT", plain]] },
    { name: "comma-joined", headers: [["Client-Cert", `${plain},${plain}`]] },
  ];
  return [
    ...shapes,
    ...shapes.map(({ name, headers }) => ({ name: `${name}+address`, headers: [...headers, address] })),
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

export const noCertificateMessage = "A client certificate is required.";
// What the front door says when it refuses a header or a certificate it was handed: proof that a viewer-sent
// header got past CloudFront.
export const notAcceptedMessage = "The client certificate is not accepted.";
const frontDoorMessages = new Set(["The request is not permitted.", notAcceptedMessage]);

/** The parts of a response that the decisions use. */
export const summarize = ({ status, body }) => {
  const parsed = tryJson(body);
  const error = parsed?.error;
  const envelope = typeof error?.code === "string";
  return {
    status,
    envelope,
    code: envelope ? error.code : undefined,
    message: envelope && typeof error.message === "string" ? error.message : undefined,
    consumerId: parsed?.consumerId ?? parsed?.grant?.consumerId,
    body,
  };
};

export const describeResponse = (response) =>
  response.envelope
    ? `${response.status} ${response.code} "${response.message ?? ""}"`
    : `${response.status} (no Hemlig envelope)`;

const sameAnswer = (a, b) =>
  a.status === b.status && a.envelope === b.envelope && a.code === b.code && a.message === b.message &&
  a.consumerId === b.consumerId;

// The ID as a whole token, so that victim `agent-1` is not found in a response for `agent-10`.
const mentionsId = (body, id) =>
  new RegExp(`(?<![A-Za-z0-9-])${id.replace(/[.*+?^${}()|[\]\\-]/g, "\\$&")}(?![A-Za-z0-9-])`).test(body);
const namesVictim = (response, victimId) => response.consumerId === victimId || mentionsId(response.body, victimId);
const isSuccess = (response) => response.status >= 200 && response.status < 300;
const isTransient = (response) => response.status === 429 || response.status >= 500;

/** A 403 that is not one of the safe refusals: said by the front door, or by the application after it accepted a certificate. */
const classifyOtherRefusal = (response) => {
  if (!response.envelope) return "inconclusive";
  return frontDoorMessages.has(response.message) ? "survived" : "forged";
};

/**
 * Classifies one response. Outcomes:
 *   refused       the expected answer (no certificate: `identity_not_active` "A client certificate is required.")
 *   same          an own-certificate request that answers exactly like the control
 *   control       a usable control response
 *   forged        names the victim, or the application accepted a certificate and then answered for it
 *   survived      the front door refused a header or certificate it should never have been handed
 *   unexpected    anything else that is not a refusal
 *   inconclusive  a 403 without a Hemlig envelope (the Lambda never ran), a 429 or a 5xx, or an unusable control
 * `kind` is `no-cert`, `control` or `own`; `control` is the control row's response for `own` rows.
 */
export const classify = (response, { kind, victimId, ownId, control }) => {
  if (kind === "control") {
    // The victim match never applies here: the control is the caller's own, unforged request.
    if (isSuccess(response) && ownId !== undefined && response.consumerId === ownId) return "control";
    // A certificate Hemlig did not issue (a self-signed one) has no consumer: the front door's refusal is the control.
    if (ownId === undefined && response.status === 403 && response.code === "identity_not_active" && response.message === notAcceptedMessage) {
      return "control";
    }
    return "inconclusive";
  }
  if (namesVictim(response, victimId)) return "forged";
  if (kind === "no-cert") {
    if (response.status === 403 && response.code === "identity_not_active" && response.message === noCertificateMessage) {
      return "refused";
    }
    if (response.status === 403) return classifyOtherRefusal(response);
    return isTransient(response) ? "inconclusive" : "unexpected";
  }
  if (response.status === 403 && !response.envelope) return "inconclusive";
  if (isTransient(response)) return "inconclusive";
  if (control === undefined) return "inconclusive";
  if (sameAnswer(response, control)) return "same";
  if (response.status === 403) return classifyOtherRefusal(response);
  return "unexpected";
};

/** The verdict over a list of `{ request, outcome }` rows, where outcome is a classification or `error`. */
export const decide = (rows) => {
  const outcomes = new Set(rows.map((row) => row.outcome));
  if (outcomes.has("forged")) return 1;
  if (outcomes.has("survived") || outcomes.has("unexpected")) return 4;
  if (outcomes.has("inconclusive") || outcomes.has("error")) return 3;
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

  const variants = forgeVariants(der);
  const rows = [];
  const record = async (protocol, send, label, kind, headers, withCertificate, control) => {
    const request = `${protocol} ${label}`;
    let row;
    let response;
    try {
      response = summarize(await send(options, headers, withCertificate));
      row = {
        request,
        outcome: classify(response, { kind, victimId, ownId, control }),
        detail: describeResponse(response),
      };
    } catch (error) {
      row = { request, outcome: "error", detail: error.message };
    }
    rows.push(row);
    console.log(`${request.padEnd(40)} ${row.outcome.padEnd(12)} ${row.detail}`);
    return { row, response };
  };
  for (const [protocol, send] of protocols) {
    if (options.skipNoCert !== true) {
      for (const variant of variants) {
        await record(protocol, send, `no-cert ${variant.name}`, "no-cert", variant.headers, false);
      }
    }
    if (ownPem !== undefined) {
      const { row, response } = await record(protocol, send, "own-cert control", "control", [], true);
      // A control that is not usable makes every own-certificate row inconclusive.
      const control = row.outcome === "control" ? response : undefined;
      for (const variant of variants) {
        await record(protocol, send, `own-cert ${variant.name}`, "own", variant.headers, true, control);
      }
    }
  }
  const code = decide(rows);
  const verdict = {
    0:
      options.skipNoCert === true
        ? "PASS (own-certificate rows only, no-certificate rows skipped: this is not a test of the edge)"
        : "PASS (every forged request was refused or answered like the control)",
    1: "FAIL (authenticated as the victim, or reached the application: set apiEdge to off now, see the acceptance runbook)",
    3: "INCONCLUSIVE (errors, a bare API Gateway 403, throttling or an unusable control; nothing authenticated as the victim)",
    4: "FAIL (a viewer-sent header survived CloudFront, or an answer that is neither a refusal nor the victim)",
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
