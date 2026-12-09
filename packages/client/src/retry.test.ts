import assert from "node:assert/strict";
import test, { mock } from "node:test";
import {
  FetchTransport,
  HemligClient,
  HemligError,
  type HemligClientOptions,
  type HemligTransport,
  type TransportRequest,
  type TransportResponse,
} from "./index";

const origin = new URL("https://api.example.test");

type Step = TransportResponse | Error;

const response = (
  status: number,
  headers: Record<string, string> = {},
  body?: unknown,
): TransportResponse => ({ status, headers, body });

/** Replays `steps` in order (the last one repeats) and records every request and wait. */
const harness = (
  steps: readonly Step[],
  retry: HemligClientOptions["retry"] = {},
) => {
  const requests: TransportRequest[] = [];
  const sleeps: number[] = [];
  const transport: HemligTransport = {
    request: async (request) => {
      requests.push(request);
      const step = steps[Math.min(requests.length, steps.length) - 1];
      if (step instanceof Error) {
        throw step;
      }
      return step as TransportResponse;
    },
  };
  const options: HemligClientOptions =
    retry === false
      ? { retry }
      : {
          retry: {
            random: () => 0.5,
            sleep: async (ms) => {
              sleeps.push(ms);
            },
            ...retry,
          },
        };
  return {
    client: new HemligClient(origin, transport, options),
    requests,
    sleeps,
  };
};

const ok = response(200, {}, { config: {} });
const read = (client: HemligClient) => client.getAgentConfig();
const archive = (client: HemligClient, key = "op-key-12345678") =>
  client.archiveAdminSecret("t", "prod", "s1", "v1", key);
const networkError = (code: string, message = code) =>
  Object.assign(new Error(message), { code });

for (const status of [429, 502, 503, 504]) {
  test(`a GET is retried after HTTP ${status}`, async () => {
    const { client, requests } = harness([response(status), ok]);
    await read(client);
    assert.equal(requests.length, 2);
  });
}

for (const status of [400, 403, 409, 500]) {
  test(`HTTP ${status} is not retried and keeps its error`, async () => {
    const { client, requests } = harness([
      response(status, {}, { error: { code: "c", message: "m" } }),
      ok,
    ]);
    await assert.rejects(
      read(client),
      (error) =>
        error instanceof HemligError &&
        error.status === status &&
        error.code === "c",
    );
    assert.equal(requests.length, 1);
  });
}

test("a non-JSON CloudFront 502 is retried, then surfaces as the same generic HemligError", async () => {
  const html = { status: 502, headers: { "x-cache": "Error from cloudfront" } };
  const { client, requests } = harness([html]);
  await assert.rejects(
    read(client),
    (error) =>
      error instanceof HemligError &&
      error.status === 502 &&
      error.message === "Hemlig request failed with status 502." &&
      error.code === undefined,
  );
  assert.equal(requests.length, 3);
});

test("GET, HEAD and OPTIONS are always safe to repeat", async () => {
  for (const method of ["GET", "HEAD", "OPTIONS"]) {
    const requests: number[] = [];
    const transport: HemligTransport = {
      request: async () => {
        requests.push(1);
        return requests.length === 1 ? response(503) : ok;
      },
    };
    const { sendWithRetry } = await import("./retry");
    await sendWithRetry(
      transport,
      { method: method as TransportRequest["method"], url: origin },
      { sleep: async () => {}, random: () => 0 },
    );
    assert.equal(requests.length, 2, method);
  }
});

test("a write without an Idempotency-Key is never retried", async () => {
  const { client, requests } = harness([response(503), ok]);
  await assert.rejects(client.redeemBootstrap("b", "csr"), HemligError);
  assert.equal(requests.length, 1);
  const net = harness([new TypeError("fetch failed"), ok]);
  await assert.rejects(net.client.redeemBootstrap("b", "csr"), TypeError);
  assert.equal(net.requests.length, 1);
});

test("a keyed write is retried and resends the same key and conditions", async () => {
  const { client, requests } = harness([response(502), response(503), ok]);
  await archive(client, "same-key-12345678");
  assert.equal(requests.length, 3);
  for (const request of requests) {
    assert.equal(request.headers?.["idempotency-key"], "same-key-12345678");
    assert.equal(request.headers?.["if-match"], '"v1"');
    assert.equal(request.method, "POST");
  }
});

test("PUT, PATCH and DELETE need the key too", async () => {
  const { sendWithRetry } = await import("./retry");
  for (const [method, headers, expected] of [
    ["PUT", undefined, 1],
    ["PUT", { "Idempotency-Key": "k-12345678" }, 2],
    ["PATCH", undefined, 1],
    ["PATCH", { "idempotency-key": "k-12345678" }, 2],
    ["DELETE", undefined, 1],
    ["DELETE", { "idempotency-key": "k-12345678" }, 2],
  ] as const) {
    let calls = 0;
    await sendWithRetry(
      {
        request: async () => (++calls === 1 ? response(503) : ok),
      },
      {
        method: method as TransportRequest["method"],
        url: origin,
        ...(headers === undefined ? {} : { headers }),
      },
      { sleep: async () => {}, random: () => 0 },
    );
    assert.equal(calls, expected, `${method} ${JSON.stringify(headers)}`);
  }
});

test("network errors are retried: reset, refused, hang up and fetch TypeError", async () => {
  for (const error of [
    networkError("ECONNRESET"),
    networkError("ECONNREFUSED"),
    new Error("socket hang up"),
    new TypeError("fetch failed"),
  ]) {
    const { client, requests } = harness([error, ok]);
    await read(client);
    assert.equal(requests.length, 2, error.message);
  }
});

test("the last network error is rethrown unwrapped", async () => {
  const error = networkError("ECONNRESET", "read ECONNRESET");
  const { client, requests } = harness([error]);
  await assert.rejects(read(client), (thrown) => thrown === error);
  assert.equal(requests.length, 3);
});

test("a timeout or abort is never retried", async () => {
  for (const error of [
    networkError("ETIMEDOUT", "request timed out after 1000ms"),
    new DOMException("The operation timed out.", "TimeoutError"),
    new DOMException("This operation was aborted", "AbortError"),
    new Error("boom"),
  ]) {
    const { client, requests } = harness([error, ok]);
    await assert.rejects(read(client), (thrown) => thrown === error);
    assert.equal(requests.length, 1, error.message);
  }
});

test("backoff is full jitter: random() times min(2000, 250 * 2^n)", async () => {
  const { client, sleeps } = harness([response(503)], {
    maxAttempts: 8,
    random: () => 0.999,
  });
  await assert.rejects(read(client), HemligError);
  assert.deepEqual(sleeps, [249, 499, 999, 1_999, 1_999, 1_999, 1_999]);
  const low = harness([response(503)], { random: () => 0 });
  await assert.rejects(read(low.client), HemligError);
  assert.deepEqual(low.sleeps, [0, 0]);
});

test("Retry-After in seconds replaces the backoff when it is 10 or less", async () => {
  const { client, requests, sleeps } = harness([
    response(429, { "retry-after": "7" }),
    response(503, { "retry-after": "10" }),
    ok,
  ]);
  await read(client);
  assert.equal(requests.length, 3);
  assert.deepEqual(sleeps, [7_000, 10_000]);
});

test("Retry-After above 10 seconds is not waited out and surfaces retryAfterSeconds", async () => {
  const { client, requests, sleeps } = harness([
    response(429, { "retry-after": "11" }, { error: { code: "rate_limited", message: "m" } }),
    ok,
  ]);
  await assert.rejects(
    read(client),
    (error) =>
      error instanceof HemligError &&
      error.status === 429 &&
      error.retryAfterSeconds === 11 &&
      error.code === "rate_limited",
  );
  assert.equal(requests.length, 1);
  assert.deepEqual(sleeps, []);
});

test("an HTTP-date Retry-After is ignored and the jittered backoff is used", async () => {
  const { client, sleeps } = harness([
    response(503, { "retry-after": "Wed, 21 Oct 2026 07:28:00 GMT" }),
    ok,
  ]);
  await read(client);
  assert.deepEqual(sleeps, [125]);
});

test("maxAttempts bounds the total attempts", async () => {
  for (const [maxAttempts, expected] of [
    [1, 1],
    [2, 2],
    [5, 5],
  ] as const) {
    const { client, requests } = harness([response(503)], { maxAttempts });
    await assert.rejects(read(client), HemligError);
    assert.equal(requests.length, expected);
  }
  const { client, requests } = harness([response(503)]);
  await assert.rejects(read(client), HemligError);
  assert.equal(requests.length, 3, "default is three attempts in total");
});

test("an invalid maxAttempts is rejected when the client is built", () => {
  for (const maxAttempts of [0, -1, 1.5, Number.NaN]) {
    assert.throws(
      () =>
        new HemligClient(origin, { request: async () => ok }, {
          retry: { maxAttempts },
        }),
      RangeError,
    );
  }
});

test("retry: false disables retries", async () => {
  const { client, requests } = harness([response(503), ok], false);
  await assert.rejects(read(client), HemligError);
  assert.equal(requests.length, 1);
  const net = harness([new TypeError("fetch failed"), ok], false);
  await assert.rejects(read(net.client), TypeError);
  assert.equal(net.requests.length, 1);
});

test("the default is retries on, with no options", async () => {
  let calls = 0;
  const client = new HemligClient(origin, {
    request: async () => (++calls < 3 ? response(502) : ok),
  });
  mock.timers.enable({ apis: ["setTimeout"] });
  try {
    const pending = read(client);
    for (let i = 0; i < 4; i += 1) {
      await new Promise((resolve) => setImmediate(resolve));
      mock.timers.tick(2_000);
    }
    await pending;
  } finally {
    mock.timers.reset();
  }
  assert.equal(calls, 3);
});

test("an abort during a backoff stops the wait and the retries", async () => {
  const controller = new AbortController();
  const requests: number[] = [];
  const client = new HemligClient(
    origin,
    {
      request: async () => {
        requests.push(1);
        return response(429, { "retry-after": "5" });
      },
    },
    { retry: { signal: controller.signal } },
  );
  mock.timers.enable({ apis: ["setTimeout"] });
  try {
    const pending = read(client);
    const settled = assert.rejects(
      pending,
      (error) => error === controller.signal.reason,
    );
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(requests.length, 1);
    controller.abort();
    await settled;
  } finally {
    mock.timers.reset();
  }
  assert.equal(requests.length, 1);
});

test("an already-aborted signal sends nothing", async () => {
  const controller = new AbortController();
  controller.abort();
  const { client, requests } = harness([ok], { signal: controller.signal });
  await assert.rejects(read(client));
  assert.equal(requests.length, 0);
});

test("a failure after the caller aborts is not retried", async () => {
  const controller = new AbortController();
  const requests: number[] = [];
  const client = new HemligClient(
    origin,
    {
      request: async () => {
        requests.push(1);
        controller.abort();
        throw new TypeError("fetch failed");
      },
    },
    { retry: { signal: controller.signal, sleep: async () => {} } },
  );
  await assert.rejects(read(client), TypeError);
  assert.equal(requests.length, 1);
});

test("the FetchTransport path retries too: one place serves both transports", async () => {
  const statuses = [502, 200];
  const fetchCalls: string[] = [];
  const transport = new FetchTransport(async (url) => {
    fetchCalls.push(String(url));
    const status = statuses[fetchCalls.length - 1] ?? 200;
    return new Response(status === 502 ? "<html>CloudFront</html>" : "{}", {
      status,
    });
  });
  const client = new HemligClient(origin, transport, {
    retry: { sleep: async () => {}, random: () => 0 },
  });
  await read(client);
  assert.equal(fetchCalls.length, 2);
});
