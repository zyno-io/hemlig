import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import http2 from "node:http2";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { classify, consumerIdFromCertificate, decide, derFromCertificate, forgeVariants, parseArgs, UsageError } from "./probe-edge-forgery.mjs";

const probe = new URL("./probe-edge-forgery.mjs", import.meta.url).pathname;
const dir = mkdtempSync(join(tmpdir(), "hemlig-forgery-"));
const makeCert = (name, subject, san) => {
  execFileSync(
    "openssl",
    ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", join(dir, `${name}.key`),
     "-out", join(dir, `${name}.pem`), "-days", "1", "-subj", subject, "-addext", `subjectAltName=${san}`],
    { stdio: "ignore" },
  );
  return { pem: readFileSync(join(dir, `${name}.pem`)), file: join(dir, `${name}.pem`), key: join(dir, `${name}.key`) };
};
const server = makeCert("server", "/CN=127.0.0.1", "IP:127.0.0.1");
const victim = makeCert("victim", "/CN=victim", "URI:spiffe://hemlig/consumer/victim-one");
const own = makeCert("own", "/CN=own", "URI:spiffe://hemlig/consumer/own-one");

const refusal = { error: { code: "identity_not_active", message: "A client certificate is required." } };

test("parseArgs reads options and rejects bad input", () => {
  const options = parseArgs(["h.example.com", "--victim-cert", "v.pem", "--cert", "c.pem", "--key", "k.pem", "--port", "8443", "--tls-version", "1.2"]);
  assert.deepEqual(options, { host: "h.example.com", victimCert: "v.pem", cert: "c.pem", key: "k.pem", port: 8443, tlsVersion: "1.2", path: "/v1/agent/config" });
  for (const argv of [
    [],
    ["h"],
    ["h", "--victim-cert"],
    ["h", "--victim-cert", "v", "--cert", "c"],
    ["h", "--victim-cert", "v", "--port", "0"],
    ["h", "--victim-cert", "v", "--tls-version", "1.1"],
    ["h", "--victim-cert", "v", "--path", "v1"],
    ["h", "--victim-cert", "v", "--bogus"],
    ["h", "second", "--victim-cert", "v"],
  ]) {
    assert.throws(() => parseArgs(argv), UsageError, JSON.stringify(argv));
  }
});

test("the victim ID comes from the spiffe subject alternative name", () => {
  assert.equal(consumerIdFromCertificate(victim.pem), "victim-one");
  assert.equal(consumerIdFromCertificate(server.pem), undefined);
});

test("forged variants carry the victim certificate in the five required shapes", () => {
  const der = derFromCertificate(victim.pem);
  const variants = forgeVariants(der);
  assert.deepEqual(variants.map((v) => v.name), ["plain", "percent-encoded", "duplicate", "mixed-case", "comma-joined"]);
  const certHeaders = (variant) => variant.headers.filter(([name]) => name.toLowerCase() === "client-cert");
  const decode = (value) => Buffer.from(value.slice(1, -1).replace(/%2B/g, "+").replace(/%2F/g, "/").replace(/%3D/g, "="), "base64");
  const [plain, encoded, duplicate, mixed, comma] = variants;
  assert.ok(decode(certHeaders(plain)[0][1]).equals(der));
  assert.ok(decode(certHeaders(encoded)[0][1]).equals(der));
  assert.doesNotMatch(certHeaders(encoded)[0][1], /[+/=]/);
  assert.equal(certHeaders(duplicate).length, 2);
  assert.equal(certHeaders(mixed)[0][0], "cLiEnT-cErT");
  assert.equal(certHeaders(comma).length, 1);
  assert.match(certHeaders(comma)[0][1], /^:[^:]+:,:[^:]+:$/);
  for (const variant of variants) {
    assert.ok(variant.headers.some(([name]) => name === "CloudFront-Viewer-Address"));
  }
});

test("classify separates refusals, the caller, the victim and the unexpected", () => {
  const ids = { victimId: "victim-one", ownId: "own-one" };
  const body = (value) => JSON.stringify(value);
  assert.equal(classify({ status: 403, body: body(refusal) }, ids), "refused");
  assert.equal(classify({ status: 403, body: body({ error: { code: "forbidden" } }) }, ids), "refused");
  assert.equal(classify({ status: 403, body: '{"message":"Forbidden"}' }, ids), "refused");
  assert.equal(classify({ status: 200, body: body({ consumerId: "victim-one" }) }, ids), "forged");
  assert.equal(classify({ status: 200, body: body({ consumerId: "own-one" }) }, ids), "own");
  assert.equal(classify({ status: 200, body: body({ consumerId: "own-one" }) }, { victimId: "victim-one" }), "unexpected");
  assert.equal(classify({ status: 200, body: body({ consumerId: "someone-else" }) }, ids), "unexpected");
  // Refused for another reason means the identity was resolved: the victim got through the front door.
  assert.equal(classify({ status: 403, body: body({ error: { code: "source_ip_not_allowed" } }) }, ids), "unexpected");
  assert.equal(classify({ status: 404, body: body({ error: { message: "no grant for victim-one" } }) }, ids), "forged");
  assert.equal(classify({ status: 502, body: "" }, ids), "unexpected");
  assert.equal(classify({ status: 200, body: "not json" }, ids), "unexpected");
});

test("decide ranks forged over unexpected over error, and spares informational rows", () => {
  const row = (outcome, informational = false) => ({ request: "x", outcome, informational });
  assert.equal(decide([row("refused"), row("refused")]), 0);
  assert.equal(decide([row("refused"), row("own", true)]), 0);
  assert.equal(decide([row("refused"), row("error", true)]), 0);
  assert.equal(decide([row("refused"), row("error")]), 3);
  assert.equal(decide([row("error"), row("unexpected")]), 4);
  assert.equal(decide([row("unexpected"), row("forged")]), 1);
  assert.equal(decide([row("forged", true)]), 1);
});

// A stand-in for the consumer API. `trusting` models the failure the probe exists to catch: it believes a
// viewer-supplied Client-Cert header.
const serve = async ({ trusting }) => {
  const server_ = http2.createSecureServer(
    { key: readFileSync(server.key), cert: server.pem, allowHTTP1: true, requestCert: true, rejectUnauthorized: false },
    (req, res) => {
      const peer = req.socket.getPeerCertificate?.();
      const hasPeer = peer !== undefined && Object.keys(peer).length > 0;
      const send = (status, value) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(value));
      };
      if (trusting && req.headers["client-cert"] !== undefined) {
        send(200, { consumerId: "victim-one" });
      } else if (hasPeer) {
        send(200, { consumerId: "own-one" });
      } else {
        send(403, refusal);
      }
    },
  );
  server_.on("tlsClientError", () => {});
  await new Promise((resolve) => server_.listen(0, "127.0.0.1", resolve));
  return server_;
};

const run = (port, extra = []) =>
  new Promise((resolve) => {
    const child = spawn(
      process.execPath,
      [probe, "127.0.0.1", "--port", String(port), "--victim-cert", victim.file, ...extra],
      { env: { ...process.env, NODE_EXTRA_CA_CERTS: server.file } },
    );
    let out = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (out += d));
    child.on("close", (status) => resolve({ status, out }));
  });

test("exits 0 when every forged request is refused, over HTTP/1.1 and HTTP/2, with and without a certificate", async () => {
  const s = await serve({ trusting: false });
  try {
    const result = await run(s.address().port, ["--cert", own.file, "--key", own.key]);
    assert.equal(result.status, 0, result.out);
    assert.match(result.out, /http\/1\.1 no-cert plain\s+403\s+refused/);
    assert.match(result.out, /h2 no-cert mixed-case\s+403\s+refused/);
    assert.match(result.out, /h2 own-cert comma-joined\s+200\s+own/);
    assert.match(result.out, /PASS/);
  } finally {
    s.close();
  }
});

test("exits 1 when a viewer-supplied header authenticates as the victim", async () => {
  const s = await serve({ trusting: true });
  try {
    const result = await run(s.address().port);
    assert.equal(result.status, 1, result.out);
    assert.match(result.out, /no-cert plain\s+200\s+forged/);
    assert.match(result.out, /FAIL/);
  } finally {
    s.close();
  }
});

test("exits 3 when the connection is refused and 2 on a usage error", async () => {
  const s = await serve({ trusting: false });
  const { port } = s.address();
  s.close();
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal((await run(port)).status, 3);
  const unreadable = await run(port, ["--cert", join(dir, "missing.pem"), "--key", own.key]);
  assert.equal(unreadable.status, 2, unreadable.out);
});

test("exits 2 for a victim certificate without a Hemlig subject", async () => {
  const s = await serve({ trusting: false });
  try {
    const result = await new Promise((resolve) => {
      const child = spawn(process.execPath, [probe, "127.0.0.1", "--port", String(s.address().port), "--victim-cert", server.file]);
      let out = "";
      child.stderr.on("data", (d) => (out += d));
      child.on("close", (status) => resolve({ status, out }));
    });
    assert.equal(result.status, 2, result.out);
    assert.match(result.out, /spiffe/);
  } finally {
    s.close();
  }
});
