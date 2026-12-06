import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import tls from "node:tls";
import test from "node:test";

const probe = new URL("./probe-pq-tls.mjs", import.meta.url).pathname;
const dir = mkdtempSync(join(tmpdir(), "hemlig-probe-"));
execFileSync(
  "openssl",
  ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", join(dir, "k.pem"),
   "-out", join(dir, "c.pem"), "-days", "1", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"],
  { stdio: "ignore" },
);
const material = { key: readFileSync(join(dir, "k.pem")), cert: readFileSync(join(dir, "c.pem")) };

const serve = async (ecdhCurve) => {
  const server = tls.createServer({ ...material, ecdhCurve, minVersion: "TLSv1.3" }, (socket) => socket.end());
  server.on("tlsClientError", () => {});
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return server;
};
const run = (port) =>
  new Promise((resolve) => {
    const child = spawn(process.execPath, [probe, "127.0.0.1", "--port", String(port)], {
      env: { ...process.env, NODE_EXTRA_CA_CERTS: join(dir, "c.pem") },
    });
    let out = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (out += d));
    child.on("close", (status) => resolve({ status, out }));
  });

test("exits 0 against a hybrid server", async () => {
  const server = await serve("X25519MLKEM768");
  try {
    const result = await run(server.address().port);
    assert.equal(result.status, 0, result.out);
    assert.match(result.out, /group:\s+X25519MLKEM768/);
  } finally {
    server.close();
  }
});

test("exits 1 against an X25519-only server", async () => {
  const server = await serve("X25519");
  try {
    const result = await run(server.address().port);
    assert.equal(result.status, 1, result.out);
    assert.match(result.out, /FAIL/);
    assert.match(result.out, /handshake failure|alert/i);
  } finally {
    server.close();
  }
});

test("exits 2 on bad usage", () => {
  assert.equal(spawnSync(process.execPath, [probe]).status, 2);
  assert.equal(spawnSync(process.execPath, [probe, "h", "--cert", "x"]).status, 2);
});

test.after(() => rmSync(dir, { recursive: true, force: true }));
