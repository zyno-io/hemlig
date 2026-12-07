import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import * as fs from "node:fs";
import { createRequire } from "node:module";
import * as https from "node:https";
import * as net from "node:net";
import * as os from "node:os";
import * as tls from "node:tls";
import * as path from "node:path";
import test from "node:test";
import { NodeHttpsTransport, enforcePostQuantum, negotiatedTlsGroup, postQuantumTlsAvailable } from "./node";

// A TCP peer that accepts the connection and never answers: the TLS handshake cannot finish.
const silentServer = async (): Promise<{
  readonly port: number;
  readonly closed: Promise<void>;
  readonly stop: () => void;
}> => {
  let markClosed: () => void = () => {};
  const closed = new Promise<void>((resolve) => {
    markClosed = resolve;
  });
  const sockets = new Set<net.Socket>();
  const server = net.createServer((socket) => {
    // Only the first connection is the client's: a stray local probe must not resolve `closed`.
    if (sockets.size === 0) socket.on("close", markClosed);
    sockets.add(socket);
    socket.on("error", () => {});
    // Read, so that the peer's close is observed.
    socket.resume();
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    port: (server.address() as net.AddressInfo).port,
    closed,
    stop: () => {
      server.close();
      for (const socket of sockets) socket.destroy();
    },
  };
};

test("timeoutMs destroys a stalled request and rejects with a transport error", { timeout: 30_000 }, async () => {
  const peer = await silentServer();
  try {
    const transport = new NodeHttpsTransport({ timeoutMs: 100 });
    const started = Date.now();
    await assert.rejects(
      transport.request({
        method: "GET",
        url: new URL(`https://127.0.0.1:${peer.port}/v1/ping`),
      }),
      (error: NodeJS.ErrnoException) => {
        assert.equal(error.code, "ETIMEDOUT");
        return true;
      },
    );
    assert.ok(Date.now() - started < 5_000);
    // The socket is closed, not left open behind the rejection. Bounded, so `finally` always runs.
    await Promise.race([
      peer.closed,
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error("the client socket was not closed")), 5_000).unref(),
      ),
    ]);
  } finally {
    peer.stop();
  }
});

test("without timeoutMs the options still reach https.request", () => {
  assert.doesNotThrow(() => new NodeHttpsTransport({ rejectUnauthorized: false }));
  assert.doesNotThrow(() => new NodeHttpsTransport());
});

// A self-signed certificate for 127.0.0.1, generated with the openssl CLI.
const selfSigned = (): { readonly key: string; readonly cert: string } => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "hemlig-pq-"));
  try {
    execFileSync(
      "openssl",
      [
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
        "-keyout", path.join(dir, "k.pem"), "-out", path.join(dir, "c.pem"),
        "-days", "1", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
      ],
      { stdio: "ignore" },
    );
    return {
      key: fs.readFileSync(path.join(dir, "k.pem"), "utf8"),
      cert: fs.readFileSync(path.join(dir, "c.pem"), "utf8"),
    };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
};

// An HTTPS server that offers only the given key-exchange groups.
const groupServer = async (
  ecdhCurve: string,
): Promise<{ readonly port: number; readonly connections: () => number; readonly stop: () => void }> => {
  let connections = 0;
  const server = https.createServer({ ...selfSigned(), ecdhCurve, minVersion: "TLSv1.3" }, (_req, res) => {
    res.setHeader("content-type", "application/json");
    res.end("{}");
  });
  server.on("tlsClientError", () => {});
  server.on("secureConnection", () => {
    connections += 1;
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    port: (server.address() as net.AddressInfo).port,
    connections: () => connections,
    stop: () => {
      server.closeAllConnections();
      server.close();
    },
  };
};

// The group a default TLS client negotiates with the peer.
const groupOf = (port: number): Promise<string | undefined> =>
  new Promise((resolve, reject) => {
    const socket = tls.connect({ host: "127.0.0.1", port, rejectUnauthorized: false }, () => {
      const group = negotiatedTlsGroup(socket);
      socket.end();
      resolve(group);
    });
    socket.on("error", reject);
  });

const ping = (transport: NodeHttpsTransport, port: number) =>
  transport.request({ method: "GET", url: new URL(`https://127.0.0.1:${port}/v1/ping`) });

test("postQuantumTlsAvailable is true on Node 26", () => {
  assert.equal(postQuantumTlsAvailable(), true);
});

test("require routes through HTTPS_PROXY when Node's env proxy is on", { timeout: 30_000 }, async () => {
  let connectTarget: string | undefined;
  const proxy = net.createServer((socket) => {
    socket.once("data", (chunk) => {
      connectTarget = /^CONNECT (\S+)/.exec(chunk.toString())?.[1];
      socket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
    });
    socket.on("error", () => {});
  });
  await new Promise<void>((resolve) => proxy.listen(0, "127.0.0.1", resolve));
  try {
    const proxyPort = (proxy.address() as net.AddressInfo).port;
    // A fresh process: the shared agent reads the proxy setting when it is first created.
    const script = `
      const { NodeHttpsTransport } = require(${JSON.stringify(path.join(__dirname, "node.js"))});
      new NodeHttpsTransport({ postQuantum: "require" })
        .request({ method: "GET", url: new URL("https://hemlig.example.test/v1/ping") })
        .catch(() => undefined);
    `;
    await new Promise<void>((resolve) => {
      execFile(process.execPath, ["-e", script], {
        env: { ...process.env, NODE_USE_ENV_PROXY: "1", HTTPS_PROXY: `http://127.0.0.1:${proxyPort}`, NO_PROXY: "" },
        timeout: 20_000,
      }, () => resolve());
    });
    assert.equal(connectTarget, "hemlig.example.test:443");
  } finally {
    proxy.close();
  }
});

test("the default transport negotiates X25519MLKEM768 with a hybrid-only server", { timeout: 30_000 }, async () => {
  const peer = await groupServer("X25519MLKEM768");
  try {
    const response = await ping(new NodeHttpsTransport({ rejectUnauthorized: false }), peer.port);
    assert.equal(response.status, 200);
    // The server offers only the hybrid group, so success means it was negotiated; confirm what a client sees.
    assert.equal(await groupOf(peer.port), "X25519MLKEM768");
  } finally {
    peer.stop();
  }
});

test("require succeeds against a hybrid server", { timeout: 30_000 }, async () => {
  const peer = await groupServer("X25519MLKEM768");
  try {
    const response = await ping(
      new NodeHttpsTransport({ rejectUnauthorized: false, postQuantum: "require" }),
      peer.port,
    );
    assert.equal(response.status, 200);
  } finally {
    peer.stop();
  }
});

test("require keeps connections alive across requests and transports", { timeout: 30_000 }, async () => {
  const peer = await groupServer("X25519MLKEM768");
  try {
    const first = new NodeHttpsTransport({ rejectUnauthorized: false, postQuantum: "require" });
    for (let i = 0; i < 3; i += 1) assert.equal((await ping(first, peer.port)).status, 200);
    // The controller builds a transport per reconcile; the shared agent keeps the pooled connection.
    const second = new NodeHttpsTransport({ rejectUnauthorized: false, postQuantum: "require" });
    assert.equal((await ping(second, peer.port)).status, 200);
    assert.equal(peer.connections(), 1);
  } finally {
    peer.stop();
  }
});

test("require fails with a clear error against an X25519-only server", { timeout: 30_000 }, async () => {
  const peer = await groupServer("X25519");
  try {
    await assert.rejects(
      ping(new NodeHttpsTransport({ rejectUnauthorized: false, postQuantum: "require" }), peer.port),
      /post-quantum key exchange required/,
    );
  } finally {
    peer.stop();
  }
});

test("prefer falls back to X25519 with a classical-only server", { timeout: 30_000 }, async () => {
  const peer = await groupServer("X25519");
  try {
    const response = await ping(new NodeHttpsTransport({ rejectUnauthorized: false }), peer.port);
    assert.equal(response.status, 200);
    assert.equal(await groupOf(peer.port), "X25519");
  } finally {
    peer.stop();
  }
});

test("require rejects secureContext and agent at construction", () => {
  assert.throws(
    () => new NodeHttpsTransport({ postQuantum: "require", secureContext: tls.createSecureContext() }),
    /secureContext/,
  );
  assert.throws(
    () => new NodeHttpsTransport({ postQuantum: "require", agent: new https.Agent() } as never),
    /agent/,
  );
});

test("require ignores a replaced https.globalAgent with its own TLS options", { timeout: 30_000 }, async () => {
  const peer = await groupServer("X25519");
  // The real module object (an `import *` namespace may be a copy), so the replacement is what Node reads.
  const httpsModule = createRequire(__filename)("node:https") as { globalAgent: https.Agent };
  const original = httpsModule.globalAgent;
  httpsModule.globalAgent = new https.Agent({ ecdhCurve: "auto", rejectUnauthorized: false });
  try {
    await assert.rejects(
      ping(new NodeHttpsTransport({ rejectUnauthorized: false, postQuantum: "require" }), peer.port),
      /post-quantum key exchange required/,
    );
  } finally {
    httpsModule.globalAgent = original;
    peer.stop();
  }
});

test("enforcePostQuantum destroys a socket that negotiated a classical group", () => {
  const destroyed: Error[] = [];
  const fake = (name: string | null) => ({
    getEphemeralKeyInfo: () => (name === null ? null : { type: "TLSGroup", name }),
    destroy: (error?: Error) => void destroyed.push(error as Error),
  });
  assert.equal(enforcePostQuantum(fake("X25519MLKEM768") as never), true);
  assert.equal(destroyed.length, 0);
  assert.equal(enforcePostQuantum(fake("X25519") as never), false);
  assert.equal(enforcePostQuantum(fake(null) as never), false);
  assert.equal(destroyed.length, 2);
  assert.equal((destroyed[0] as NodeJS.ErrnoException).code, "ERR_HEMLIG_PQ_REQUIRED");
  assert.match(destroyed[0]!.message, /X25519/);
});

test("require does not blame post-quantum for unrelated TLS failures", { timeout: 30_000 }, async () => {
  const peer = await groupServer("X25519MLKEM768");
  try {
    // The certificate is self-signed and untrusted: a verification failure, not a key-exchange one.
    await assert.rejects(ping(new NodeHttpsTransport({ postQuantum: "require" }), peer.port), (error: Error) => {
      assert.doesNotMatch(error.message, /post-quantum/);
      return true;
    });
  } finally {
    peer.stop();
  }
});

test("require rejects conflicting options at construction", () => {
  assert.throws(() => new NodeHttpsTransport({ postQuantum: "require", ecdhCurve: "X25519" }), /ecdhCurve/);
  assert.throws(() => new NodeHttpsTransport({ postQuantum: "require", minVersion: "TLSv1.2" }), /TLS 1\.3/);
  assert.throws(() => new NodeHttpsTransport({ postQuantum: "require", maxVersion: "TLSv1.2" }), /TLS 1\.3/);
  assert.doesNotThrow(() => new NodeHttpsTransport({ postQuantum: "require", minVersion: "TLSv1.3" }));
  assert.doesNotThrow(() => new NodeHttpsTransport({ postQuantum: "prefer", ecdhCurve: "X25519" }));
  assert.throws(() => new NodeHttpsTransport({ postQuantum: "bogus" as never }), /postQuantum must be/);
});
