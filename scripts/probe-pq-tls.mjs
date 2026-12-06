#!/usr/bin/env node
// Probes whether a host negotiates a hybrid post-quantum TLS key exchange.
//
//   node scripts/probe-pq-tls.mjs <host> [--port 443] [--cert file --key file]
//
// Offers only X25519MLKEM768 and SecP256r1MLKEM768 over TLS 1.3, prints what was negotiated, and exits 0 only when
// a hybrid group was negotiated. Exit 1: not negotiated or handshake refused. Exit 2: bad usage or an unsupported
// runtime (needs OpenSSL 3.5 or newer, as in Node 26). No dependencies.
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

const options = {
  host,
  port,
  minVersion: "TLSv1.3",
  ecdhCurve: "X25519MLKEM768:SecP256r1MLKEM768",
  timeout: 15_000,
};
if (isIP(host) === 0) options.servername = host;
if (certFile !== undefined) {
  options.cert = readFileSync(certFile);
  options.key = readFileSync(keyFile);
}

let socket;
try {
  socket = tls.connect(options);
} catch (error) {
  fail(2, `This runtime cannot offer hybrid groups (OpenSSL ${process.versions.openssl}): ${error.message}`);
}
socket.on("timeout", () => socket.destroy(new Error("connection timed out")));
socket.on("error", (error) => {
  console.log(`host:     ${host}:${port}`);
  console.log("result:   FAIL (no hybrid group negotiated)");
  fail(1, `The handshake failed when offering only hybrid groups: ${error.message}`);
});
socket.on("secureConnect", () => {
  const group = socket.getEphemeralKeyInfo()?.name;
  const hybrid = typeof group === "string" && /MLKEM/i.test(group);
  console.log(`host:     ${host}:${port}`);
  console.log(`protocol: ${socket.getProtocol()}`);
  console.log(`cipher:   ${socket.getCipher().name}`);
  console.log(`group:    ${group ?? "unknown"}`);
  console.log(`result:   ${hybrid ? "PASS (hybrid post-quantum key exchange)" : "FAIL (classical key exchange)"}`);
  socket.end();
  process.exitCode = hybrid ? 0 : 1;
});
