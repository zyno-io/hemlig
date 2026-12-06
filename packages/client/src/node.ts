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

/**
 * Whether the running Node can offer hybrid ML-KEM key exchange: OpenSSL 3.5 or newer, and a TLS stack that
 * accepts the hybrid group names. Distro builds of Node link the system OpenSSL (often 3.0) and return false.
 * Memoized.
 */
export const postQuantumTlsAvailable = (): boolean => {
  if (postQuantumAvailable !== undefined) return postQuantumAvailable;
  const match = /^(\d+)\.(\d+)/.exec(process.versions.openssl ?? "");
  let available = false;
  if (match !== null) {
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

export class NodeHttpsTransport implements HemligTransport {
  private readonly options: https.AgentOptions;
  private readonly timeoutMs: number | undefined;
  private readonly postQuantum: PostQuantumMode;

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
      if (!postQuantumTlsAvailable()) {
        throw new Error(
          `postQuantum "require" needs OpenSSL 3.5 or newer with ML-KEM; this runtime has OpenSSL ${process.versions.openssl ?? "unknown"}. Use an official Node 26 build.`,
        );
      }
      agentOptions.ecdhCurve = POST_QUANTUM_GROUPS;
      agentOptions.minVersion = "TLSv1.3";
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
    return new Promise((resolve, reject) => {
      const response = https.request(
        request.url,
        { method: request.method, headers, ...this.options },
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
      response.on("error", (error: NodeJS.ErrnoException) => {
        const code = error.code ?? "";
        if (this.postQuantum === "require" && (code === "EPROTO" || code.startsWith("ERR_SSL") || code.startsWith("ERR_TLS"))) {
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
      if (body !== undefined) {
        response.write(body);
      }
      response.end();
    });
  }
}
