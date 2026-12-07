#!/usr/bin/env node
// Probes whether a host negotiates a hybrid post-quantum TLS key exchange.
//
//   node scripts/probe-pq-tls.mjs <host> [--port 443] [--cert file --key file]
//
// Offers only X25519MLKEM768 and SecP256r1MLKEM768 over TLS 1.3, prints what was negotiated, and exits 0 only when
// a hybrid group was negotiated. No dependencies.
//
// Exit codes:
//   0  a hybrid group was negotiated
//   1  no hybrid group: the server answered a hybrid-only offer with a TLS alert, or negotiated a classical group.
//      This is the expected result for an endpoint that is not post-quantum yet. A connection reset before the
//      server's hello also lands here (a middlebox dropping the large hybrid ClientHello is a real failure), with
//      a hint to rule out a wrong port or a broken endpoint.
//   2  usage error, unreadable or mismatched --cert/--key, or a runtime that cannot offer or report hybrid groups
//      (needs Node 26.5 or newer with OpenSSL 3.5 or newer)
//   3  the probe could not tell: connection refused, DNS failure, timeout, not a TLS server, or the server
//      certificate did not verify
//   4  a hybrid group was negotiated, but the server then rejected the client certificate (or required one).
//      Best effort: only when the server sends a TLS alert within 1 s of the handshake. Some servers just close the
//      connection, so exit 0 does not prove the certificate was accepted.
import { readFileSync } from "node:fs";
import { isIP } from "node:net";
import tls from "node:tls";

const usage = "Usage: node scripts/probe-pq-tls.mjs <host> [--port 443] [--cert file --key file]";
const fail = (code, message) => {
  console.error(message);
  process.exit(code);
};

const args = process.argv.slice(2);
let host;
let port = 443;
let certFile;
let keyFile;
for (let i = 0; i < args.length; i += 1) {
  const arg = args[i];
  if (arg === "--port") port = Number(args[++i]);
  else if (arg === "--cert") certFile = args[++i];
  else if (arg === "--key") keyFile = args[++i];
  else if (arg.startsWith("-")) fail(2, `Unknown option ${arg}\n${usage}`);
  else if (host === undefined) host = arg;
  else fail(2, `Unexpected argument ${arg}\n${usage}`);
}
if (host === undefined) fail(2, usage);
if (!Number.isInteger(port) || port < 1 || port > 65535) fail(2, `Invalid --port\n${usage}`);
if ((certFile === undefined) !== (keyFile === undefined)) fail(2, `--cert and --key go together\n${usage}`);

const fileError = (what, file, error) => fail(2, `Cannot read ${what} ${file}: ${error.message}`);

const options = {
  host,
  port,
  minVersion: "TLSv1.3",
  ecdhCurve: "X25519MLKEM768:SecP256r1MLKEM768",
};
if (isIP(host) === 0) options.servername = host;

// Capability first, so that a bad certificate or key is never blamed on the runtime.
// Node 26.0–26.4 negotiate hybrid groups but report them as `{}`, so the result could not be read.
const [nodeMajor = 0, nodeMinor = 0] = process.versions.node.split(".").map(Number);
if (nodeMajor < 26 || (nodeMajor === 26 && nodeMinor < 5)) {
  fail(2, `This probe needs Node 26.5 or newer to report the negotiated group; this is Node ${process.versions.node}.`);
}
try {
  tls.createSecureContext({ ecdhCurve: options.ecdhCurve });
} catch (error) {
  fail(2, `This runtime cannot offer hybrid groups (OpenSSL ${process.versions.openssl}): ${error.message}`);
}
if (certFile !== undefined) {
  try {
    options.cert = readFileSync(certFile);
  } catch (error) {
    fileError("--cert", certFile, error);
  }
  try {
    options.key = readFileSync(keyFile);
  } catch (error) {
    fileError("--key", keyFile, error);
  }
  try {
    tls.createSecureContext({ cert: options.cert, key: options.key });
  } catch (error) {
    fail(2, `The client certificate and key are not usable together: ${error.message}`);
  }
}

// How long after the handshake to wait for a TLS 1.3 client-certificate rejection, which arrives afterwards.
const POST_HANDSHAKE_WAIT_MS = 1_000;
// A TLS alert from the server: it understood the offer and refused it.
const isAlert = (error) =>
  /_ALERT_/.test(error.code ?? "") || (error.code === "EPROTO" && /alert/i.test(error.message));
const verifyFailure = /^(ERR_TLS_CERT|CERT_|DEPTH_ZERO|SELF_SIGNED|UNABLE_TO|HOSTNAME_MISMATCH|ERR_TLS_)/;

let settled = false;
// Set once the handshake completes and a hybrid group is negotiated; the error handler then judges the alert.
let postHandshake;
const finish = (code) => {
  settled = true;
  socket.setTimeout(0);
  socket.destroy();
  process.exitCode = code;
};
const header = () => console.log(`host:     ${host}:${port}`);

const socket = tls.connect(options);
socket.setTimeout(15_000, () => {
  if (settled) return;
  header();
  console.log("result:   INCONCLUSIVE (connection timed out)");
  finish(3);
});
socket.on("error", (error) => {
  if (settled) return;
  if (postHandshake !== undefined) {
    postHandshake(error);
    return;
  }
  header();
  const code = error.code ?? "";
  if (isAlert(error)) {
    console.log("result:   FAIL (no hybrid group negotiated)");
    console.error(`The server refused a hybrid-only handshake: ${error.message}`);
    finish(1);
  } else if (code === "ECONNRESET") {
    console.log("result:   FAIL (no hybrid group negotiated)");
    console.error(
      `The connection was reset before the server's hello: ${error.message}. A server or middlebox that cannot handle a hybrid-only offer does this; so does a wrong port or a broken endpoint, so check that a default TLS client can connect.`,
    );
    finish(1);
  } else if (code.startsWith("ERR_SSL")) {
    console.log("result:   INCONCLUSIVE (not a TLS handshake the probe understood)");
    console.error(`${code}: ${error.message}`);
    finish(3);
  } else if (verifyFailure.test(code)) {
    console.log("result:   INCONCLUSIVE (server certificate did not verify)");
    console.error(`${code}: ${error.message}`);
    finish(3);
  } else {
    console.log("result:   INCONCLUSIVE (could not connect)");
    console.error(`${code || "error"}: ${error.message}`);
    finish(3);
  }
});
socket.on("secureConnect", () => {
  const group = socket.getEphemeralKeyInfo()?.name;
  const hybrid = typeof group === "string" && /MLKEM/i.test(group);
  header();
  console.log(`protocol: ${socket.getProtocol()}`);
  console.log(`cipher:   ${socket.getCipher().name}`);
  console.log(`group:    ${group ?? "unknown"}`);
  if (!hybrid) {
    console.log("result:   FAIL (classical key exchange)");
    finish(1);
    return;
  }
  // From here the result is decided; only a client-certificate rejection changes the exit code.
  const timer = setTimeout(() => {
    console.log("result:   PASS (hybrid post-quantum key exchange)");
    finish(0);
  }, POST_HANDSHAKE_WAIT_MS);
  postHandshake = (error) => {
    clearTimeout(timer);
    if (/certificate|alert/i.test(`${error.code ?? ""} ${error.message}`)) {
      console.log("result:   hybrid negotiated; client certificate rejected");
      console.error(`${error.code ?? "error"}: ${error.message}`);
      finish(4);
    } else {
      console.log("result:   PASS (hybrid post-quantum key exchange)");
      finish(0);
    }
  };
  socket.on("close", () => {
    if (settled) return;
    clearTimeout(timer);
    console.log("result:   PASS (hybrid post-quantum key exchange)");
    finish(0);
  });
});
