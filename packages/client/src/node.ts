import * as https from "node:https";
import * as tls from "node:tls";
import {
  decodeTransportBody,
  type HemligTransport,
  type TransportRequest,
  type TransportResponse,
} from "./index";

/** The hybrid key-exchange groups `postQuantum: "require"` offers, in preference order. */
export const POST_QUANTUM_GROUPS = "X25519MLKEM768:SecP256r1MLKEM768";

export type PostQuantumMode = "prefer" | "require";

/** Parses `HEMLIG_TLS_POST_QUANTUM`: "prefer" (the default when unset or empty) or "require"; anything else throws. */
export const postQuantumModeFromEnvironment = (value: string | undefined): PostQuantumMode => {
  const mode = value === undefined || value === "" ? "prefer" : value;
  if (mode !== "prefer" && mode !== "require") {
    throw new Error(`HEMLIG_TLS_POST_QUANTUM must be "prefer" or "require", not ${JSON.stringify(value)}.`);
  }
  return mode;
};

let postQuantumAvailable: boolean | undefined;

/** Node 26.0–26.4 negotiate hybrid groups but report them as `{}`, so the group cannot be checked. */
const reportsTlsGroups = (): boolean => {
  const [major = 0, minor = 0] = process.versions.node.split(".").map(Number);
  return major > 26 || (major === 26 && minor >= 5);
};

/**
 * Whether the running Node can offer hybrid ML-KEM key exchange and report it: Node 26.5 or newer, OpenSSL 3.5 or
 * newer, and a TLS stack that accepts the hybrid group names. Distro builds of Node link the system OpenSSL (often
 * 3.0) and return false. Memoized.
 */
export const postQuantumTlsAvailable = (): boolean => {
  if (postQuantumAvailable !== undefined) return postQuantumAvailable;
  const match = /^(\d+)\.(\d+)/.exec(process.versions.openssl ?? "");
  let available = false;
  if (match !== null && reportsTlsGroups()) {
    const major = Number(match[1]);
    const minor = Number(match[2]);
    if (major > 3 || (major === 3 && minor >= 5)) {
      try {
        tls.createSecureContext({ ecdhCurve: POST_QUANTUM_GROUPS });
        available = true;
      } catch {
        available = false;
      }
    }
  }
  postQuantumAvailable = available;
  return available;
};

/**
 * The key-exchange group negotiated on a connected TLS socket, such as `X25519MLKEM768` or `X25519`, or
 * undefined when it is not reported. For logging and tests.
 */
export const negotiatedTlsGroup = (socket: tls.TLSSocket): string | undefined => {
  // Reported on the client side of a connection; a server-side socket returns null.
  const info = socket.getEphemeralKeyInfo() as { name?: string } | null;
  return typeof info?.name === "string" ? info.name : undefined;
};

/** True when the group is a hybrid post-quantum group (ML-KEM combined with a classical exchange). */
export const isPostQuantumGroup = (group: string | undefined): boolean =>
  group !== undefined && /MLKEM/i.test(group);

/** The destroy reason for a socket that completed a handshake without a hybrid group in require mode. */
export const classicalGroupError = (group: string | undefined): Error =>
  Object.assign(
    new Error(
      `postQuantum "require": the TLS connection negotiated ${group ?? "an unknown group"}, not a hybrid post-quantum group`,
    ),
    { code: "ERR_HEMLIG_PQ_REQUIRED" },
  );

/**
 * Defense in depth for require mode: destroys a connected TLS socket whose negotiated group is not hybrid.
 * Returns whether the socket was acceptable.
 */
export const enforcePostQuantum = (socket: Pick<tls.TLSSocket, "getEphemeralKeyInfo" | "destroy">): boolean => {
  const group = negotiatedTlsGroup(socket as tls.TLSSocket);
  if (isPostQuantumGroup(group)) return true;
  socket.destroy(classicalGroupError(group));
  return false;
};

const isPostQuantumHandshakeFailure = (error: NodeJS.ErrnoException): boolean =>
  error.code === "ERR_SSL_SSLV3_ALERT_HANDSHAKE_FAILURE" ||
  (error.code === "EPROTO" && /alert handshake failure|SSL alert number 40/.test(error.message));

/** Node-only mTLS transport. Import from `@zyno-io/hemlig-client/node`. */
export interface NodeHttpsTransportOptions extends https.AgentOptions {
  /**
   * Post-quantum key exchange policy. `"prefer"` (the default) changes nothing: Node's default groups apply, and
   * OpenSSL 3.5 or newer offers the hybrid X25519MLKEM768 first. `"require"` offers only the hybrid groups and
   * requires TLS 1.3, so a server without hybrid support fails the handshake instead of falling back to a classical
   * exchange. It cannot be combined with `ecdhCurve` or a `minVersion` other than TLSv1.3, and the constructor
   * throws when the runtime cannot do it.
   */
  readonly postQuantum?: PostQuantumMode;
  /**
   * A deadline for the whole request, in milliseconds. When it passes, the request is destroyed (the socket is
   * closed) and the call rejects with a transport error. Unset means no deadline.
   */
  readonly timeoutMs?: number;
}

let sharedRequireAgent: https.Agent | undefined;

/** Whether Node's global agent routes through HTTP(S)_PROXY (`NODE_USE_ENV_PROXY=1` or `--use-env-proxy`). */
const envProxyEnabled = (): boolean =>
  process.env.NODE_USE_ENV_PROXY === "1" ||
  process.execArgv.includes("--use-env-proxy") ||
  (process.env.NODE_OPTIONS ?? "").split(/\s+/).includes("--use-env-proxy");

/**
 * One agent shared by every require-mode transport, so a replaced `https.globalAgent` cannot override the TLS
 * options, while connections stay pooled across transports (the controller builds one per reconcile). It holds only
 * pooling and proxy settings, matching Node's global agent; the TLS options travel with each request and are part
 * of the pool key, so sockets with different groups, versions or client certificates are never shared.
 */
const requireModeAgent = (): https.Agent =>
  (sharedRequireAgent ??= new https.Agent({
    keepAlive: true,
    scheduling: "lifo",
    timeout: 5_000,
    ...(envProxyEnabled() ? { proxyEnv: process.env } : {}),
  }));

export class NodeHttpsTransport implements HemligTransport {
  private readonly options: https.AgentOptions;
  private readonly timeoutMs: number | undefined;
  private readonly postQuantum: PostQuantumMode;
  /** In require mode, a dedicated agent that carries the TLS options, so a replaced `https.globalAgent` cannot override them. */
  /** Require mode's shared agent; undefined (Node's global agent) in prefer mode. */
  private readonly agent: https.Agent | undefined;

  public constructor(options: NodeHttpsTransportOptions = {}) {
    const { timeoutMs, postQuantum = "prefer", ...agentOptions } = options;
    if (postQuantum !== "prefer" && postQuantum !== "require") {
      throw new Error(`postQuantum must be "prefer" or "require", not ${JSON.stringify(postQuantum)}.`);
    }
    if (postQuantum === "require") {
      if (agentOptions.ecdhCurve !== undefined) {
        throw new Error('postQuantum "require" sets the key-exchange groups itself; do not also pass ecdhCurve.');
      }
      if (
        (agentOptions.minVersion !== undefined && agentOptions.minVersion !== "TLSv1.3") ||
        (agentOptions.maxVersion !== undefined && agentOptions.maxVersion !== "TLSv1.3")
      ) {
        throw new Error('postQuantum "require" needs TLS 1.3; it conflicts with the minVersion/maxVersion you passed.');
      }
      if (agentOptions.secureContext !== undefined) {
        throw new Error(
          'postQuantum "require" cannot be combined with secureContext: a prebuilt context ignores the key-exchange groups. Pass cert/key/ca instead.',
        );
      }
      if ("agent" in agentOptions && (agentOptions as { agent?: unknown }).agent !== undefined) {
        throw new Error('postQuantum "require" uses its own agent; do not also pass agent.');
      }
      if (!postQuantumTlsAvailable()) {
        throw new Error(
          `postQuantum "require" needs Node 26.5 or newer with OpenSSL 3.5 or newer; this runtime is Node ${process.versions.node} with OpenSSL ${process.versions.openssl ?? "unknown"}. Use an official Node 26.5+ build.`,
        );
      }
      agentOptions.ecdhCurve = POST_QUANTUM_GROUPS;
      agentOptions.minVersion = "TLSv1.3";
      this.agent = requireModeAgent();
    }
    this.postQuantum = postQuantum;
    this.options = agentOptions;
    this.timeoutMs = timeoutMs;
  }

  public async request(request: TransportRequest): Promise<TransportResponse> {
    const body =
      request.body === undefined ? undefined : JSON.stringify(request.body);
    const headers: Record<string, string> = {
      accept:
        request.responseType === "binary"
          ? "application/pkix-crl, application/json"
          : "application/json",
      ...request.headers,
    };
    if (body !== undefined) {
      headers["content-type"] = "application/json";
      headers["content-length"] = String(Buffer.byteLength(body));
    }
    const { signal } = request;
    return new Promise((resolve, reject) => {
      if (signal?.aborted) {
        reject(signal.reason);
        return;
      }
      const response = https.request(
        request.url,
        {
          method: request.method,
          headers,
          ...this.options,
          ...(this.agent === undefined ? {} : { agent: this.agent }),
        },
        (incoming) => {
          const chunks: Buffer[] = [];
          incoming.on("data", (chunk: Buffer) => chunks.push(chunk));
          incoming.on("error", reject);
          incoming.on("end", () => {
            const responseHeaders: Record<string, string | undefined> = {};
            for (const [name, value] of Object.entries(incoming.headers)) {
              responseHeaders[name] = Array.isArray(value)
                ? value.join(",")
                : value;
            }
            const status = incoming.statusCode ?? 500;
            const decoded = decodeTransportBody(
              status,
              responseHeaders,
              Buffer.concat(chunks),
              request.responseType,
            );
            resolve({ status, headers: responseHeaders, ...decoded });
          });
        },
      );
      if (this.postQuantum === "require") {
        response.on("socket", (socket) => {
          const tlsSocket = socket as tls.TLSSocket;
          if (tlsSocket.getProtocol() !== null && !tlsSocket.connecting) enforcePostQuantum(tlsSocket);
          else tlsSocket.once("secureConnect", () => enforcePostQuantum(tlsSocket));
        });
      }
      response.on("error", (error: NodeJS.ErrnoException) => {
        const code = error.code ?? "";
        if (this.postQuantum === "require" && isPostQuantumHandshakeFailure(error)) {
          reject(
            Object.assign(
              new Error(
                `TLS handshake failed with post-quantum key exchange required (the server may not support X25519MLKEM768 or SecP256r1MLKEM768): ${error.message}`,
                { cause: error },
              ),
              { code },
            ),
          );
          return;
        }
        reject(error);
      });
      if (this.timeoutMs !== undefined) {
        const timeoutMs = this.timeoutMs;
        const timer = setTimeout(() => {
          response.destroy(
            Object.assign(new Error(`request timed out after ${timeoutMs}ms`), {
              code: "ETIMEDOUT",
            }),
          );
        }, timeoutMs);
        // The timer ends with the request.
        response.once("close", () => clearTimeout(timer));
      }
      if (signal !== undefined) {
        const onAbort = () => response.destroy(signal.reason);
        signal.addEventListener("abort", onAbort, { once: true });
        response.once("close", () =>
          signal.removeEventListener("abort", onAbort),
        );
      }
      if (body !== undefined) {
        response.write(body);
      }
      response.end();
    });
  }
}
