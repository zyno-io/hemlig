#!/usr/bin/env node
import { postQuantumTlsAvailable } from "@zyno-io/hemlig-client/node";
import {
  HemligV1BetaController,
  v1BetaControllerConfigFromEnvironment,
} from "./v1beta";

const config = v1BetaControllerConfigFromEnvironment();
const pqAvailable = postQuantumTlsAvailable();
process.stdout.write(
  `OpenSSL ${process.versions.openssl}; post-quantum TLS ${pqAvailable ? "available" : "unavailable"}; HEMLIG_TLS_POST_QUANTUM=${config.tlsPostQuantum ?? "prefer"}\n`,
);
if (!pqAvailable) {
  process.stderr.write(
    "Warning: this Node cannot offer hybrid ML-KEM key exchange (needs OpenSSL 3.5 or newer). Hemlig HTTPS calls use classical key exchange.\n",
  );
  if (config.tlsPostQuantum === "require") {
    process.stderr.write(
      "HEMLIG_TLS_POST_QUANTUM=require cannot be satisfied by this runtime; exiting.\n",
    );
    process.exit(1);
  }
}
const controller = HemligV1BetaController.fromDefaultConfig(config);
const abort = new AbortController();
process.once("SIGTERM", () => abort.abort());
process.once("SIGINT", () => abort.abort());

void controller.run(abort.signal).catch((error: unknown) => {
  process.stderr.write(`${error instanceof Error ? error.stack : String(error)}\n`);
  process.exitCode = 1;
});
