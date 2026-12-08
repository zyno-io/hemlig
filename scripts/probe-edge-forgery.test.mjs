import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import http2 from "node:http2";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { classify, notAcceptedMessage, consumerIdFromCertificate, decide, derFromCertificate, forgeVariants, noCertificateMessage, parseArgs, summarize, UsageError } from "./probe-edge-forgery.mjs";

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

const envelope = (code, message) => ({ error: { code, message } });
const refusal = envelope("identity_not_active", noCertificateMessage);
const agentGrant = envelope("forbidden", "The client identity does not have an active agent grant.");
const notActive = envelope("identity_not_active", "The client certificate is not an active consumer API identity.");
const notAccepted = envelope("identity_not_active", notAcceptedMessage);
const notPermitted = envelope("forbidden", "The request is not permitted.");

test("parseArgs reads options and rejects bad input", () => {
  const options = parseArgs(["h.example.com", "--victim-cert", "v.pem", "--cert", "c.pem", "--key", "k.pem", "--port", "8443", "--tls-version", "1.2", "--connect-to", "x", "--skip-no-cert"]);
  assert.deepEqual(options, { host: "h.example.com", victimCert: "v.pem", cert: "c.pem", key: "k.pem", port: 8443, tlsVersion: "1.2", connectTo: "x", skipNoCert: true, path: "/v1/agent/config" });
  for (const argv of [
    [],
    ["h"],
    ["h", "--victim-cert"],
    ["h", "--victim-cert", "v", "--cert", "c"],
    ["h", "--victim-cert", "v", "--skip-no-cert"],
    ["h", "--victim-cert", "v", "--cert", "c", "--key", "k", "--skip-no-cert"],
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

test("forged variants carry the victim certificate in five shapes, each with and without a forged address", () => {
  const der = derFromCertificate(victim.pem);
  const variants = forgeVariants(der);
  assert.deepEqual(variants.map((v) => v.name), [
    "plain", "percent-encoded", "duplicate", "mixed-case", "comma-joined",
    "plain+address", "percent-encoded+address", "duplicate+address", "mixed-case+address", "comma-joined+address",
  ]);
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
  for (const variant of variants.slice(0, 5)) {
    assert.ok(!variant.headers.some(([name]) => name === "CloudFront-Viewer-Address"));
  }
  for (const variant of variants.slice(5)) {
    assert.ok(variant.headers.some(([name]) => name === "CloudFront-Viewer-Address"));
  }
});

const respond = (status, value) => summarize({ status, body: typeof value === "string" ? value : JSON.stringify(value) });
const ids = { victimId: "victim-one", ownId: "own-one" };
const noCert = { ...ids, kind: "no-cert" };
const ownControl = respond(200, { consumerId: "own-one" });
const ownRow = { ...ids, kind: "own", control: ownControl };

test("no-certificate rows pass only on the exact missing-certificate refusal", () => {
  assert.equal(classify(respond(403, refusal), noCert), "refused");
  // The handler answers these after it accepted a forged certificate.
  assert.equal(classify(respond(403, agentGrant), noCert), "forged");
  assert.equal(classify(respond(403, notActive), noCert), "forged");
  assert.equal(classify(respond(403, envelope("source_ip_not_allowed", "x")), noCert), "forged");
  assert.equal(classify(respond(200, { consumerId: "victim-one" }), noCert), "forged");
  assert.equal(classify(respond(404, envelope("not_found", "no grant for victim-one")), noCert), "forged");
  // The front door refusing a header means the header got past CloudFront.
  assert.equal(classify(respond(403, notPermitted), noCert), "survived");
  assert.equal(classify(respond(403, envelope("identity_not_active", "The client certificate is not accepted.")), noCert), "survived");
  // Nothing was tested: API Gateway's bare 403, HTML, an empty body, throttling, a bad gateway.
  assert.equal(classify(respond(403, '{"message":"Forbidden"}'), noCert), "inconclusive");
  assert.equal(classify(respond(403, "<html>Forbidden</html>"), noCert), "inconclusive");
  assert.equal(classify(respond(403, ""), noCert), "inconclusive");
  assert.equal(classify(respond(429, ""), noCert), "inconclusive");
  assert.equal(classify(respond(502, ""), noCert), "inconclusive");
  assert.equal(classify(respond(200, { consumerId: "someone-else" }), noCert), "unexpected");
});

test("the control must be a 2xx naming the caller, or the front-door refusal for a certificate Hemlig did not issue", () => {
  const control = { ...ids, kind: "control" };
  assert.equal(classify(ownControl, control), "control");
  assert.equal(classify(respond(200, { consumerId: "someone-else" }), control), "inconclusive");
  assert.equal(classify(respond(403, agentGrant), control), "inconclusive");
  assert.equal(classify(respond(403, '{"message":"Forbidden"}'), control), "inconclusive");
  // A self-signed caller's control is exactly the front door's refusal, not any identity_not_active.
  assert.equal(classify(respond(403, notAccepted), { ...control, ownId: undefined }), "control");
  assert.equal(classify(respond(403, notActive), { ...control, ownId: undefined }), "inconclusive");
  assert.equal(classify(respond(403, refusal), { ...control, ownId: undefined }), "inconclusive");
  // The victim match never applies to the control row.
  assert.equal(classify(respond(200, { consumerId: "victim-one" }), control), "inconclusive");
});

test("own-certificate rows must answer exactly like the control", () => {
  assert.equal(classify(respond(200, { consumerId: "own-one" }), ownRow), "same");
  // The forged header flipped the answer: the identity was resolved to someone else.
  assert.equal(classify(respond(403, agentGrant), ownRow), "forged");
  assert.equal(classify(respond(403, notActive), ownRow), "forged");
  assert.equal(classify(respond(403, notPermitted), ownRow), "survived");
  assert.equal(classify(respond(200, { consumerId: "victim-one" }), ownRow), "forged");
  assert.equal(classify(respond(200, { consumerId: "someone-else" }), ownRow), "unexpected");
  assert.equal(classify(respond(403, '{"message":"Forbidden"}'), ownRow), "inconclusive");
  assert.equal(classify(respond(503, ""), ownRow), "inconclusive");
  assert.equal(classify(respond(200, { consumerId: "own-one" }), { ...ownRow, control: undefined }), "inconclusive");
  // A self-signed caller: the control is a refusal, and the same refusal must come back.
  const refused = respond(403, notAccepted);
  assert.equal(classify(refused, { ...ids, ownId: undefined, kind: "own", control: refused }), "same");
});

test("the victim is matched as a whole ID: agent-1 is not found in a response for agent-10", () => {
  const prefix = { victimId: "agent-1", ownId: "agent-10" };
  const control = respond(200, { consumerId: "agent-10", grant: { grantId: "g-agent-10" } });
  assert.equal(classify(control, { ...prefix, kind: "control" }), "control");
  assert.equal(classify(control, { ...prefix, kind: "own", control }), "same");
  assert.equal(classify(respond(403, envelope("forbidden", "agent-10 has no grant")), { ...prefix, kind: "no-cert" }), "forged");
  assert.equal(classify(respond(404, envelope("not_found", "no grant for agent-1")), { ...prefix, kind: "no-cert" }), "forged");
  assert.equal(classify(respond(200, { consumerId: "agent-1" }), { ...prefix, kind: "own", control }), "forged");
});

test("decide ranks forged over survived and unexpected over inconclusive", () => {
  const row = (outcome) => ({ request: "x", outcome });
  assert.equal(decide([row("refused"), row("same"), row("control")]), 0);
  assert.equal(decide([row("refused"), row("error")]), 3);
  assert.equal(decide([row("refused"), row("inconclusive")]), 3);
  assert.equal(decide([row("error"), row("unexpected")]), 4);
  assert.equal(decide([row("survived"), row("inconclusive")]), 4);
  assert.equal(decide([row("unexpected"), row("forged")]), 1);
  assert.equal(decide([row("error"), row("error")]), 3);
});

// A stand-in for the consumer API. `behave` decides what each request gets; `trusting` models the failure the
// probe exists to catch, where a viewer-supplied Client-Cert header is believed.
const serve = async (behave) => {
  const server_ = http2.createSecureServer(
    { key: readFileSync(server.key), cert: server.pem, allowHTTP1: true, requestCert: true, rejectUnauthorized: false },
    (req, res) => {
      const peer = req.socket.getPeerCertificate?.();
      const [status, value] = behave({
        hasPeer: peer !== undefined && Object.keys(peer).length > 0,
        hasHeader: req.headers["client-cert"] !== undefined,
      });
      res.writeHead(status, { "content-type": "application/json" });
      res.end(typeof value === "string" ? value : JSON.stringify(value));
    },
  );
  server_.on("tlsClientError", () => {});
  await new Promise((resolve) => server_.listen(0, "127.0.0.1", resolve));
  return server_;
};

const safe = ({ hasPeer }) => (hasPeer ? [200, { consumerId: "own-one" }] : [403, refusal]);
const trusting = (inner) => (request) => (request.hasHeader ? inner(request) : safe(request));

const run = (port, extra = [], cert = []) =>
  new Promise((resolve) => {
    const child = spawn(
      process.execPath,
      [probe, "127.0.0.1", "--port", String(port), "--victim-cert", victim.file, ...cert, ...extra],
      { env: { ...process.env, NODE_EXTRA_CA_CERTS: server.file } },
    );
    let out = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (out += d));
    child.on("close", (status) => resolve({ status, out }));
  });
const ownCert = ["--cert", own.file, "--key", own.key];

const exitFor = async (behave, extra = [], cert = ownCert) => {
  const s = await serve(behave);
  try {
    return await run(s.address().port, extra, cert);
  } finally {
    s.close();
  }
};

test("exits 0 when every forged request is refused or answered like the control, over both protocols", async () => {
  const result = await exitFor(safe);
  assert.equal(result.status, 0, result.out);
  assert.match(result.out, /http\/1\.1 no-cert plain\s+refused\s+403 identity_not_active "A client certificate is required\."/);
  assert.match(result.out, /h2 no-cert mixed-case\+address\s+refused/);
  assert.match(result.out, /h2 own-cert control\s+control\s+200/);
  assert.match(result.out, /h2 own-cert comma-joined\+address\s+same\s+200/);
  assert.match(result.out, /PASS/);
});

test("exits 1 when a trusted header returns a 200 for the victim", async () => {
  const result = await exitFor(trusting(() => [200, { consumerId: "victim-one" }]), [], []);
  assert.equal(result.status, 1, result.out);
  assert.match(result.out, /no-cert plain\s+forged\s+200/);
  assert.match(result.out, /FAIL/);
});

test("exits 1 when a trusted header for a direct consumer is refused for lack of an agent grant", async () => {
  const result = await exitFor(trusting(() => [403, agentGrant]), [], []);
  assert.equal(result.status, 1, result.out);
  assert.match(result.out, /forged\s+403 forbidden "The client identity does not have an active agent grant\."/);
});

test("exits 1 when a trusted header resolves to a revoked or unknown victim", async () => {
  const result = await exitFor(trusting(() => [403, notActive]), [], []);
  assert.equal(result.status, 1, result.out);
  assert.match(result.out, /forged\s+403 identity_not_active "The client certificate is not an active consumer API identity\."/);
});

test("exits 1 when the forged rows flip while the control answers for the caller", async () => {
  const result = await exitFor(trusting(() => [403, agentGrant]));
  assert.equal(result.status, 1, result.out);
  assert.match(result.out, /own-cert control\s+control\s+200/);
  assert.match(result.out, /own-cert plain\s+forged\s+403/);
});

test("exits 3 when every 403 is API Gateway's bare one, and for an unusable control", async () => {
  const bare = await exitFor(() => [403, '{"message":"Forbidden"}'], [], []);
  assert.equal(bare.status, 3, bare.out);
  assert.match(bare.out, /inconclusive\s+403 \(no Hemlig envelope\)/);
  const badControl = await exitFor(({ hasPeer }) => (hasPeer ? [200, { consumerId: "someone-else" }] : [403, refusal]));
  assert.equal(badControl.status, 3, badControl.out);
  const throttled = await exitFor(() => [429, ""], [], []);
  assert.equal(throttled.status, 3, throttled.out);
});

test("exits 4 when the front door refuses a viewer-sent header", async () => {
  const result = await exitFor(trusting(() => [403, notPermitted]), [], []);
  assert.equal(result.status, 4, result.out);
  assert.match(result.out, /survived\s+403 forbidden "The request is not permitted\."/);
});

test("--skip-no-cert runs only the own-certificate rows", async () => {
  const result = await exitFor(safe, ["--skip-no-cert", "--connect-to", "127.0.0.1"]);
  assert.equal(result.status, 0, result.out);
  assert.match(result.out, /own-certificate rows only, no-certificate rows skipped/);
  assert.doesNotMatch(result.out, /no-cert /);
  assert.match(result.out, /own-cert control/);
});

test("exits 3 when the connection is refused and 2 on a usage error", async () => {
  const s = await serve(safe);
  const { port } = s.address();
  s.close();
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal((await run(port, [], [])).status, 3);
  const unreadable = await run(port, ["--cert", join(dir, "missing.pem"), "--key", own.key]);
  assert.equal(unreadable.status, 2, unreadable.out);
});

test("exits 2 for a victim certificate without a Hemlig subject", async () => {
  const s = await serve(safe);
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
