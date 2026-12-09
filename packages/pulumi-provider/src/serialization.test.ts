import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import Module from "node:module";
import { join } from "node:path";
import test from "node:test";
import * as pulumi from "@pulumi/pulumi";
import { FetchTransport, HemligClient } from "@zyno-io/hemlig-client";

/**
 * Pulumi serializes the provider closure, including the SDK client and its retry
 * module, into stack state and evaluates it later. Module-level Set/Map state
 * serializes to `{}` and then fails on first use, so this evaluates the
 * serialized text and issues a real request that has to be retried.
 */
test("a serialized client evaluates and retries a transient 502 against a local server", async () => {
  const seen: Array<{ url: string; key: string | undefined }> = [];
  const server = createServer((request, response) => {
    seen.push({
      url: request.url ?? "",
      key: request.headers["idempotency-key"] as string | undefined,
    });
    if (seen.length === 1) {
      response.writeHead(502, { "content-type": "text/html" });
      response.end("<html>We can't connect to the server</html>");
      return;
    }
    response.writeHead(200, { "content-type": "application/json" });
    response.end(JSON.stringify({ config: { ok: true } }));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  assert.ok(address !== null && typeof address === "object");
  const baseUrl = `http://127.0.0.1:${address.port}`;
  try {
    const makeClient = () =>
      new HemligClient(new URL(baseUrl), new FetchTransport());
    const serialized = await pulumi.runtime.serializeFunction(() => makeClient);
    // The client must be captured by value (its code is inlined into the text). A
    // `require` of the package would resolve through node_modules and pass vacuously.
    assert.doesNotMatch(
      serialized.text,
      /require\(["'][^"']*hemlig-client[^"']*["']\)/,
    );
    assert.match(serialized.text, /sendWithRetry|isTransientNetworkError/);
    assert.match(serialized.text, /RETRY_STATUSES/);
    // Load the text the way Pulumi does: as a module whose relative requires
    // resolve from the working directory.
    const filename = join(process.cwd(), "serialized-client-under-test.js");
    const loaded = new Module(filename);
    loaded.filename = filename;
    loaded.paths = (
      Module as unknown as { _nodeModulePaths(path: string): string[] }
    )._nodeModulePaths(process.cwd());
    (
      loaded as unknown as {
        _compile(code: string, file: string): void;
      }
    )._compile(serialized.text, filename);
    const handler = (loaded.exports as { handler: () => () => HemligClient })
      .handler;
    const client = handler()();
    assert.notEqual(client, undefined);
    const config = await client.getAgentConfig();
    assert.deepEqual(config, { config: { ok: true } });
    assert.equal(seen.length, 2, "the 502 was retried once");
  } finally {
    server.close();
  }
});
