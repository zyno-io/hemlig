import { randomUUID } from "node:crypto";
import { createReadStream } from "node:fs";
import { parseArgs } from "node:util";
import {
  HemligClient,
  type ConsumerDetail,
  type ConsumerStatus,
  type ControlRevision,
  type SecretPayload,
} from "@zyno-io/hemlig-client";
import {
  DEFAULT_LOGIN_TIMEOUT_MS,
  defaultConfigDir,
  loginViaConsole,
  loginViaCode,
  openInBrowser,
  removeCachedToken,
  writeCachedLogin,
} from "./login";
import {
  CliError,
  adminOrigin,
  clientOptions,
  createTransport,
  httpsOrigin,
  isObject,
  loadCachedLogin,
  parseTimeoutMs,
  readText,
  resolveAdminOrigin,
  resolveAdminToken,
  classifyError,
  resolveIdempotencyKey,
  usage,
  type CliDependencies,
} from "./common";
import { pkiFirstPositional, pkiHelp, revokeConsumerCertificatesUntilComplete, runPkiCli } from "./pki";
import { emitHelp, helpPath, indexHelpPage, optionHelp, type IndexHelpContext } from "./help";
import { loginResult, logoutResult, renderResult } from "./human";
import { displaySafe, emitResult, reportFailureFor, resolveMode, renderHuman } from "./output";
import { runEzCli, openControllingTerminal } from "./ez";
import { EzError } from "./ez-error";
import { Prompter } from "./ez-prompt";
import type { TerminalInput } from "./tty";
import {
  ConsumerInputError,
  consumerCommands,
  resolveFingerprint,
  validConsumerId,
  validFingerprint,
  validRetireReason,
  validStatusFilter,
  type ConsumerCommand,
} from "./consumer";

const commands = [
  "create",
  "update",
  "write-payload",
  "read",
  "read-payload",
  "archive",
] as const;
type Command = (typeof commands)[number];

/** What each `hemlig secret` command does, for terminal help (the JSON help lists only the names). */
const secretCommandHelp: Record<Command, string> = {
  create: "Create a secret's control record (metadata and access list) from --input. The value is written separately with write-payload.",
  update: "Change a secret's metadata and/or access list from --input. Needs --if-match.",
  "write-payload": "Write the secret's value (payload entries) from --input. Needs --if-match. The value is never printed.",
  read: "Read a secret's control record: metadata, access list and versions. Never the value. Use --secret-uid for an archived record.",
  "read-payload": "Print the secret's current value as the raw JSON receipt, on a terminal too. The only command that prints a value.",
  archive: "Archive a secret so it can no longer be read or written. Needs --if-match.",
};

const help = {
  usage:
    "hemlig secret <command> [options] | hemlig pki <ca|external-ca|kms-key|grant|cert|consumer|ez> <command> [options] | hemlig consumer <list|get|set-source-ips|identities|revoke-identity|retire> [options] | hemlig login [--console-url <url>] [--no-browser] [--no-localhost|--localhost] | hemlig logout | hemlig idempotency-key",
  commands,
  consumerCommands: {
    list: "List consumers in --environment. Optional --status (comma-separated ACTIVE, PENDING, FAILED, RETIRED; default all) and --cursor from the previous page's nextCursor.",
    get: "Read one consumer. Needs --consumer-id; no environment.",
    "set-source-ips": "Replace a consumer's source IP allowlist from --input. Pass an empty allowedSourceIps array to clear it.",
    identities:
      "List a consumer's API identities (client certificates). Needs --consumer-id; optional --cursor.",
    "revoke-identity":
      "Revoke one API identity. Needs --consumer-id and --fingerprint; mutation with an idempotency key.",
    retire:
      "Retire a consumer permanently. Needs --consumer-id and --reason (1-500 characters); mutation with an idempotency key. Revokes every active API client certificate (mTLS identity) and cannot be undone; issued PKI certificates are revoked only with --revoke-issued-certificates (a separate PKI call after retirement, needing the PKI operator role; add --compromised for reason keyCompromise instead of cessationOfOperation) or by hemlig pki consumer revoke-certificates (without the flag, the receipt shows a best-effort count of issued PKI certificates still valid); grants and any AgentGrant are kept but inert, and the consumer ID stays reserved. Shows what will happen on stderr and asks you to type the consumer ID at a terminal; --yes skips the question, and without a terminal --yes is required.",
  },
  pki: pkiHelp,
  topLevelCommands: {
    login:
      "Authorize via the web console's SSO session and cache a short-lived admin token. Opens a browser. The localhost callback never prompts; --no-localhost (default over SSH) asks for a login code.",
    logout: "Delete the cached login token.",
    "idempotency-key": "Print a newly minted UUID operation key.",
  },
  options: optionHelp,
  output:
    "One JSON receipt on stdout; one JSON error on stderr. No prompts. Transient failures (network errors, HTTP 429, 502, 503, 504) are retried up to three attempts for reads and for replay-safe PKI and consumer mutations, never for secret writes or timeouts. Exceptions: login prints its sign-in URL and confirmation code on stderr on success, and with --no-localhost (default over SSH) also prints a prompt on stderr and reads the login code from stdin; pki ez prompts on stderr for passphrases and the typed confirm and reads them from the terminal.",
  exitCodes: {
    "0": "Success",
    "2": "Usage or invalid local input",
    "3": "Authentication/authorization (401/403)",
    "4": "Not found (404)",
    "5": "Conflict (409)",
    "6": "Stale revision (412)",
    "7": "Service/protocol or unexpected internal error",
    "8": "Network/timeout error",
    "9": "Local input/output error",
  },
};

export type { CliDependencies };

/** Runs one operation. Secret material is emitted only by the explicit payload-read command. */
export async function runCli(
  args: readonly string[],
  dependencies: CliDependencies = {},
): Promise<number> {
  const env = dependencies.env ?? process.env;
  const stdin = dependencies.stdin ?? process.stdin;
  const stdout =
    dependencies.stdout ?? ((text: string) => process.stdout.write(text));
  const stderr =
    dependencies.stderr ?? ((text: string) => process.stderr.write(text));
  const now = dependencies.now ?? Date.now;
  const configDir = dependencies.configDir ?? defaultConfigDir(env);
  const mode = resolveMode(dependencies, args, env);
  const pkiAt = pkiTokenIndex(args);
  if (pkiAt >= 0) {
    const rest = [...args.slice(0, pkiAt), ...args.slice(pkiAt + 1)];
    const first = pkiFirstPositional(rest);
    // `pki ez` has its own flag set and prompts, so it is routed before the strict `pki` parser sees it.
    if (first >= 0 && rest[first] === "ez")
      return runEzCli(
        [...rest.slice(0, first), ...rest.slice(first + 1)],
        dependencies,
      );
    return runPkiCli(rest, dependencies);
  }
  let idempotencyKey: string | undefined;
  let ifMatch: string | undefined;
  let mutationAttempted = false;
  let group: string | undefined;
  try {
    let parsed;
    try {
      parsed = parseArgs({
        args: [...args],
        allowPositionals: true,
        strict: true,
        tokens: true,
        options: {
          help: { type: "boolean" },
          json: { type: "boolean" },
          "admin-url": { type: "string" },
          "console-url": { type: "string" },
          "no-browser": { type: "boolean" },
          "no-localhost": { type: "boolean" },
          localhost: { type: "boolean" },
          environment: { type: "string" },
          "token-file": { type: "string" },
          "secret-id": { type: "string" },
          "secret-uid": { type: "string" },
          "consumer-id": { type: "string" },
          reason: { type: "string" },
          status: { type: "string" },
          yes: { type: "boolean" },
          "revoke-issued-certificates": { type: "boolean" },
          compromised: { type: "boolean" },
          fingerprint: { type: "string" },
          cursor: { type: "string" },
          input: { type: "string" },
          "if-match": { type: "string" },
          "idempotency-key": { type: "string" },
          "timeout-ms": { type: "string" },
        },
      });
    } catch {
      usage(
        "Invalid arguments. Run hemlig --help for the JSON command reference.",
      );
    }
    const seen = new Set<string>();
    for (const token of parsed.tokens) {
      if (token.kind !== "option") continue;
      if (seen.has(token.name)) usage("An option was supplied more than once.");
      seen.add(token.name);
    }
    // --json only picks the output format (see resolveMode); it is no option of any command.
    seen.delete("json");
    if (parsed.values.help) {
      const path = helpPath(args.filter((a) => a !== "--help" && a !== "--json"), globalValueFlags);
      await emitHelp(mode, stdout, help, () => indexHelpPage(path, helpContext));
      return 0;
    }
    if (
      parsed.positionals.length === 1 &&
      parsed.positionals[0] === "idempotency-key"
    ) {
      if (seen.size !== 0) usage("idempotency-key does not accept options.");
      const idempotencyKey = randomUUID();
      // A terminal gets the bare key, ready to copy; a pipe gets the JSON object.
      if (mode.human) await stdout(`${idempotencyKey}\n`);
      else await stdout(`${JSON.stringify({ idempotencyKey })}\n`);
      return 0;
    }
    if (parsed.positionals.length === 1 && parsed.positionals[0] === "logout") {
      if (seen.size !== 0) usage("logout does not accept options.");
      await removeCachedToken(configDir);
      await emitResult(mode, stdout, { loggedIn: false }, (style) => renderHuman(logoutResult(), style));
      return 0;
    }
    if (parsed.positionals.length === 1 && parsed.positionals[0] === "login") {
      for (const name of seen) {
        if (
          name !== "console-url" &&
          name !== "no-browser" &&
          name !== "no-localhost" &&
          name !== "localhost"
        )
          usage("An option is not supported by login.");
      }
      if (parsed.values["no-localhost"] && parsed.values.localhost)
        usage("--no-localhost and --localhost cannot be combined.");
      const overSsh = Boolean(env.SSH_CONNECTION || env.SSH_TTY);
      const noLocalhost =
        parsed.values["no-localhost"] === true ||
        (parsed.values.localhost !== true && overSsh);
      const consoleOrigin = httpsOrigin(
        parsed.values["console-url"] ?? env.HEMLIG_CONSOLE_URL,
        "Supply --console-url or HEMLIG_CONSOLE_URL.",
        "Console URL",
        true,
      );
      const url = async (target: string, code: string): Promise<void> => {
        await stderr(
          `Open this URL to sign in to the Hemlig CLI:\n${target}\nConfirm the browser shows code ${code}\n`,
        );
      };
      // With the copy-the-code flow over SSH a browser opened here would be on the remote host.
      const open =
        parsed.values["no-browser"] || (noLocalhost && overSsh)
          ? undefined
          : (dependencies.openBrowser ?? openInBrowser);
      const timeoutMs = dependencies.loginTimeoutMs ?? DEFAULT_LOGIN_TIMEOUT_MS;
      const fetchImpl = dependencies.fetch ?? globalThis.fetch;
      const result = noLocalhost
        ? await loginViaCode({
            consoleOrigin,
            timeoutMs,
            now,
            fetch: fetchImpl,
            open,
            announce: url,
            prompt: async () => {
              await stderr(
                "Paste the login code from the console, then press Enter:\n",
              );
            },
            stdin,
          })
        : await loginViaConsole({
            consoleOrigin,
            timeoutMs,
            now,
            fetch: fetchImpl,
            open,
            announce: url,
          });
      await writeCachedLogin(configDir, {
        token: result.token,
        consoleOrigin: consoleOrigin.origin,
        adminOrigin: result.adminOrigin,
      });
      const loggedIn = { loggedIn: true, adminUrl: result.adminOrigin, expiresAt: result.expiresAt.toISOString() };
      await emitResult(mode, stdout, loggedIn, (style) =>
        renderHuman(loginResult(result.adminOrigin, loggedIn.expiresAt, new Date(now())), style),
      );
      return 0;
    }
    const candidate = parsed.positionals[1];
    group = parsed.positionals[0];
    const isConsumer = group === "consumer";
    if (
      parsed.positionals.length !== 2 ||
      (parsed.positionals[0] !== "secret" && !isConsumer) ||
      !(isConsumer ? consumerCommands : commands).includes(
        candidate as Command & ConsumerCommand,
      )
    )
      usage(
        "Expected hemlig secret <command> or hemlig consumer <command>. Run hemlig --help.",
      );
    const command: string = candidate!;
    const mutation = isConsumer
      ? command === "revoke-identity" || command === "retire"
      : ["create", "update", "write-payload", "archive"].includes(command);
    const needsInput = isConsumer
      ? command === "set-source-ips"
      : ["create", "update", "write-payload"].includes(command);
    const needsMatch = !isConsumer && mutation && command !== "create";
    const allowed = new Set(allowedOptions(isConsumer, command));
    for (const name of seen) {
      if (!allowed.has(name))
        usage("An option is not supported by this command.");
    }
    const values = parsed.values;
    const cachedLogin = await loadCachedLogin(values, env, configDir);
    const origin = resolveAdminOrigin(values, env, cachedLogin);
    const requestedEnvironment = values.environment ?? env.HEMLIG_ENVIRONMENT;
    const needsEnvironment = !isConsumer || command === "list";
    if (
      needsEnvironment &&
      (!requestedEnvironment ||
        !/^[a-z][a-z0-9-]{0,63}$/.test(requestedEnvironment))
    ) {
      usage("Supply a valid logical --environment or HEMLIG_ENVIRONMENT.");
    }
    // Undefined only for consumer commands that take no environment.
    const environment = requestedEnvironment as string;
    const secretId = values["secret-id"];
    const secretUid = values["secret-uid"];
    let consumerId: string | undefined;
    let fingerprint: string | undefined;
    let reason: string | undefined;
    let statusFilter: ConsumerStatus[] | undefined;
    if (isConsumer) {
      try {
        if (command !== "list")
          consumerId = validConsumerId(values["consumer-id"]);
        if (command === "revoke-identity")
          fingerprint = validFingerprint(values.fingerprint);
        if (command === "retire") {
          reason = validRetireReason(values.reason);
          if (values.compromised === true && values["revoke-issued-certificates"] !== true)
            throw new ConsumerInputError("--compromised requires --revoke-issued-certificates.");
        }
        if (command === "list" && values.status !== undefined)
          statusFilter = validStatusFilter(values.status);
      } catch (error) {
        if (error instanceof ConsumerInputError) usage(error.message);
        throw error;
      }
      const cursor = values.cursor;
      if (cursor !== undefined && (!cursor || cursor.length > 2048))
        usage("--cursor must be a nextCursor value from the previous page.");
    } else if (secretUid !== undefined) {
      if (secretId !== undefined)
        usage("Use exactly one of --secret-id or --secret-uid.");
      if (!/^sec-[A-Za-z0-9-]+$/.test(secretUid))
        usage("Supply a valid --secret-uid from an archive receipt.");
    } else if (
      !secretId ||
      secretId.length > 256 ||
      !/^[a-z][a-z0-9-]{2,63}(\/[a-z][a-z0-9-]{2,63})*$/.test(secretId)
    ) {
      usage("Supply a valid --secret-id.");
    } else if (
      !isConsumer &&
      command === "create" &&
      (/^(?:tree|new|browse)$/.test(secretId) ||
        /^browse\//.test(secretId) ||
        /^archived\/[^/]+$/.test(secretId) ||
        /\/(?:payload|revisions|archive|control|metadata)$/.test(secretId))
    ) {
      // Mirrors reservedSecretIds and secretRouteSuffixes in src/domain/validation.ts.
      usage(
        "--secret-id is reserved: it must not be tree, new or browse, start with browse/, or have a parent and end in payload, revisions, archive, control or metadata.",
      );
    }
    const timeoutMs = parseTimeoutMs(values["timeout-ms"]);
    if (needsMatch) {
      if (!values["if-match"])
        usage(
          "Supply --if-match with a known ETag, or current to fetch it once.",
        );
      if (values["if-match"] !== "current")
        ifMatch = controlVersion(values["if-match"]);
    }
    const inputPath = values.input;
    if (needsInput && !inputPath)
      usage("This command requires --input <file|->.");
    if (inputPath === "-" && stdin.isTTY)
      usage("--input - requires piped stdin; the CLI never prompts.");
    const input =
      inputPath === undefined ? undefined : await readJson(inputPath, stdin);
    let controlInput:
      Partial<Pick<ControlRevision, "metadata" | "acl">> | undefined;
    let payload: SecretPayload | undefined;
    if (command === "create" || command === "update") {
      controlInput = validateControlInput(input, command === "create");
    } else if (command === "write-payload") {
      payload = validatePayload(input);
    }
    const token = await resolveAdminToken(
      values,
      env,
      cachedLogin,
      origin,
      now,
    );
    if (mutation) {
      idempotencyKey = resolveIdempotencyKey(values["idempotency-key"]);
    }
    const transport = createTransport(dependencies, timeoutMs);
    const client = new HemligClient(origin, transport, clientOptions(dependencies, timeoutMs));
    if (needsMatch && values["if-match"] === "current") {
      const current = await client.getAdminSecret(
        token,
        environment,
        secretId!,
      );
      ifMatch = responseVersion(current);
    }
    if (isConsumer) {
      let result: unknown;
      switch (command as ConsumerCommand) {
        case "list":
          result = await client.listConsumers(token, {
            environment,
            cursor: values.cursor,
            status: statusFilter,
          });
          break;
        case "get":
          result = await client.getConsumer(token, consumerId!);
          break;
        case "set-source-ips": {
          const sourceIps = isObject(input) ? input.allowedSourceIps : undefined;
          if (!Array.isArray(sourceIps) || !sourceIps.every((ip) => typeof ip === "string")) {
            usage("--input must contain an allowedSourceIps array of strings.");
          }
          result = await client.setConsumerSourceIps(token, consumerId!, sourceIps);
          break;
        }
        case "identities":
          result = await client.listApiIdentities(
            token,
            consumerId!,
            values.cursor,
          );
          break;
        case "revoke-identity": {
          let resolved: string;
          try {
            resolved = await resolveFingerprint(
              client,
              token,
              consumerId!,
              fingerprint!,
            );
          } catch (error) {
            if (error instanceof ConsumerInputError) usage(error.message);
            throw error;
          }
          mutationAttempted = true;
          result = await client.revokeApiIdentity(
            token,
            consumerId!,
            resolved,
            idempotencyKey!,
          );
          break;
        }
        case "retire": {
          const revokeCertificates = values["revoke-issued-certificates"] === true;
          const compromised = values.compromised === true;
          const detail = await client.getConsumer(token, consumerId!);
          // A consumer that is already retired changes nothing, so the retry needs no confirmation.
          if (detail.status !== "RETIRED" && values.yes !== true)
            await confirmRetire(dependencies, stderr, consumerId!, detail, revokeCertificates, compromised);
          mutationAttempted = true;
          const retired = await client.retireConsumer(
            token,
            consumerId!,
            { reason: reason! },
            idempotencyKey!,
          );
          if (!revokeCertificates) {
            result = {
              ...retired,
              ...(await countStillValidPkiCertificates(client, token, consumerId!, now())),
            };
            break;
          }
          // The retire route does not revoke PKI-issued certificates (separate Lambda and operator role), so finish here.
          const pkiReason = compromised ? "keyCompromise" : "cessationOfOperation";
          const pkiKey = `${idempotencyKey!.slice(0, 124)}-pki`;
          const retireEnvelope = { data: retired, idempotencyKey };
          let revoked;
          try {
            revoked = await revokeConsumerCertificatesUntilComplete(
              client,
              token,
              consumerId!,
              { reason: pkiReason },
              pkiKey,
            );
          } catch (error) {
            await emitResult(mode, stdout, retireEnvelope, (style) =>
              renderResult("consumer retire", retireEnvelope, { now: new Date(now()) }, style),
            );
            const failure = classifyError(error, "pki", true);
            throw new CliError(
              failure.exitCode === 0 ? 1 : failure.exitCode,
              "certificate_revocation_failed",
              `Consumer ${consumerId} IS retired, but its issued PKI certificates were NOT revoked (${failure.code}: ${failure.message}). ` +
                `Finish with: hemlig pki consumer revoke-certificates ${consumerId} --reason ${pkiReason} --idempotency-key ${pkiKey}`,
            );
          }
          result = {
            ...retired,
            revokedPkiCertificateCount: revoked.revokedTotal,
            alreadyRevokedPkiCertificateCount: revoked.alreadyRevoked,
            pkiRevocationReason: pkiReason,
          };
          break;
        }
      }
      const envelope = { data: result, idempotencyKey };
      await emitResult(mode, stdout, envelope, (style) =>
        renderResult(`consumer ${command}`, envelope, { now: new Date(now()) }, style),
      );
      return 0;
    }
    let data:
      | ControlRevision
      | Awaited<ReturnType<HemligClient["getAdminSecretPayload"]>>;
    switch (command as Command) {
      case "read":
        data =
          secretUid === undefined
            ? await client.getAdminSecret(token, environment, secretId!)
            : await client.getArchivedAdminSecret(
                token,
                environment,
                secretUid,
              );
        break;
      case "read-payload":
        data = await client.getAdminSecretPayload(
          token,
          environment,
          secretId!,
        );
        break;
      case "create":
        mutationAttempted = true;
        data = await client.createAdminSecret(
          token,
          {
            secretId: secretId!,
            environment,
            metadata: controlInput!.metadata!,
            acl: controlInput!.acl!,
          },
          idempotencyKey!,
        );
        break;
      case "update":
        mutationAttempted = true;
        data = await client.updateAdminSecret(
          token,
          environment,
          secretId!,
          ifMatch!,
          controlInput!,
          idempotencyKey!,
        );
        break;
      case "write-payload":
        mutationAttempted = true;
        data = await client.putAdminPayload(
          token,
          environment,
          secretId!,
          ifMatch!,
          payload!,
          idempotencyKey!,
        );
        break;
      case "archive":
        mutationAttempted = true;
        data = await client.archiveAdminSecret(
          token,
          environment,
          secretId!,
          ifMatch!,
          idempotencyKey!,
        );
        break;
    }
    const etag = responseVersion(data);
    const envelope = { data, etag, idempotencyKey, ifMatch };
    // The payload read stays the raw JSON receipt even on a terminal: it is the one command that prints a secret value.
    if (command === "read-payload") await stdout(`${JSON.stringify(envelope)}\n`);
    else
      await emitResult(mode, stdout, envelope, (style) =>
        renderResult(`secret ${command}`, envelope, { now: new Date(now()) }, style),
      );
    return 0;
  } catch (error) {
    return reportFailureFor(
      mode,
      error,
      { group, idempotencyKey, ifMatch, mutationAttempted },
      stderr,
    );
  }
}

/** Option names (no dashes) a secret or consumer command accepts: the validation and the terminal help both read this. */
function allowedOptions(isConsumer: boolean, command: string): string[] {
  const mutation = isConsumer ? command === "revoke-identity" || command === "retire" : ["create", "update", "write-payload", "archive"].includes(command);
  const needsInput = isConsumer
    ? command === "set-source-ips"
    : ["create", "update", "write-payload"].includes(command);
  const needsMatch = !isConsumer && mutation && command !== "create";
  const allowed = ["admin-url", "token-file", "timeout-ms"];
  if (isConsumer) {
    if (command === "list") allowed.push("environment");
    else allowed.push("consumer-id");
    if (command === "list" || command === "identities") allowed.push("cursor");
    if (command === "list") allowed.push("status");
    if (command === "retire") allowed.push("reason", "yes", "revoke-issued-certificates", "compromised");
    if (command === "revoke-identity") allowed.push("fingerprint");
  } else {
    allowed.push("environment", "secret-id");
  }
  if (command === "read" && !isConsumer) allowed.push("secret-uid");
  if (mutation) allowed.push("idempotency-key");
  if (needsInput) allowed.push("input");
  if (needsMatch) allowed.push("if-match");
  return allowed;
}

/** Options a command cannot run without (the environment may come from HEMLIG_ENVIRONMENT instead). */
function requiredOptions(isConsumer: boolean, command: string): string[] {
  if (isConsumer) {
    if (command === "list") return ["environment"];
    if (command === "set-source-ips") return ["consumer-id", "input"];
    if (command === "retire") return ["consumer-id", "reason"];
    return command === "revoke-identity" ? ["consumer-id", "fingerprint"] : ["consumer-id"];
  }
  return [
    "environment",
    "secret-id",
    ...(["create", "update", "write-payload"].includes(command) ? ["input"] : []),
    ...(["update", "write-payload", "archive"].includes(command) ? ["if-match"] : []),
  ];
}

const helpContext: IndexHelpContext = {
  help: help as unknown as IndexHelpContext["help"],
  secretCommands: secretCommandHelp,
  optionsOf: (group, command) => allowedOptions(group === "consumer", command),
  requiredOf: (group, command) => requiredOptions(group === "consumer", command),
  loginOptions: ["console-url", "no-browser", "no-localhost", "localhost"],
};

/**
 * Shows what retiring does, then makes the operator type the consumer ID. Like `pki ez`, the answer is read from the
 * keyboard (or the controlling terminal when stdin is piped), never from a pipe; `--yes` is the unattended path.
 */
const STILL_VALID_MAX_PAGES = 3;

/**
 * Best-effort count of a consumer's issued, unrevoked, unexpired PKI certificates, for the retire
 * receipt when they were not revoked. Never throws (the caller may lack the PKI role); pages are
 * capped, and a cut-off count means "at least".
 */
async function countStillValidPkiCertificates(
  client: HemligClient,
  token: string,
  consumerId: string,
  nowMs: number,
): Promise<Record<string, unknown>> {
  try {
    let count = 0;
    let cursor: string | undefined;
    for (let page = 0; page < STILL_VALID_MAX_PAGES; page += 1) {
      const list = await client.listConsumerPkiCertificates(token, consumerId, { cursor });
      if (!Array.isArray(list.certificates)) throw new Error("unexpected response");
      count += list.certificates.filter((c) => c.status === "ISSUED" && Date.parse(c.notAfter) > nowMs).length;
      cursor = list.nextCursor;
      if (cursor === undefined || cursor === "") return { issuedPkiCertificatesStillValid: count };
    }
    return { issuedPkiCertificatesStillValid: count, issuedPkiCertificatesStillValidAtLeast: true };
  } catch {
    return { issuedPkiCertificatesStillValidUnavailable: true };
  }
}

async function confirmRetire(
  dependencies: CliDependencies,
  stderr: (text: string) => unknown,
  consumerId: string,
  detail: ConsumerDetail,
  revokeCertificates = false,
  compromised = false,
): Promise<void> {
  const prompter = new Prompter({
    stdin: (dependencies.stdin ?? process.stdin) as TerminalInput,
    write: async (text) => {
      await stderr(text);
    },
    confirmArmMs: dependencies.confirmArmMs,
    openTerminal:
      (dependencies.openTerminal as (() => Promise<TerminalInput | undefined>) | undefined) ??
      openControllingTerminal,
  });
  const count = detail.activeApiIdentityCount;
  await prompter.print(
    [
      `Retiring consumer ${displaySafe(consumerId)} (${displaySafe(detail.environment)}) cannot be undone:`,
      typeof count === "number"
        ? `  - ${count} active API client ${count === 1 ? "certificate (mTLS identity) is" : "certificates (mTLS identities) are"} revoked; the consumer can no longer call the API.`
        : "  - Every active API client certificate (mTLS identity) is revoked; the consumer can no longer call the API.",
      revokeCertificates
        ? `  - Its issued PKI certificates are also revoked (reason ${compromised ? "keyCompromise" : "cessationOfOperation"}), as a separate step after retirement.`
        : "  - Issued PKI certificates are NOT revoked; pass --revoke-issued-certificates or run hemlig pki consumer revoke-certificates separately.",
      "  - Secret grants and any AgentGrant are kept but have no effect.",
      "  - The consumer ID stays reserved and cannot be enrolled again.",
      "",
      "",
    ].join("\n"),
  );
  try {
    await prompter.acknowledge(consumerId, `Type the consumer ID (${consumerId}) to retire it; anything else aborts: `);
  } catch (error) {
    if (error instanceof EzError && error.code === "terminal_required")
      throw new EzError(2, "terminal_required", "Retiring a consumer asks you to type its ID at a terminal. Pass --yes to confirm without one.");
    throw error;
  }
}

function controlVersion(value: string): string {
  const raw =
    value.startsWith('"') && value.endsWith('"') ? value.slice(1, -1) : value;
  if (
    !raw ||
    raw === "*" ||
    raw.startsWith("W/") ||
    !/^[\x21\x23-\x5b\x5d-\x7e]+$/.test(raw)
  ) {
    usage(
      "--if-match must be a controlVersionId or strong ETag; wildcard and weak ETags are forbidden.",
    );
  }
  return raw;
}

function responseVersion(value: unknown): string {
  if (!isObject(value) || typeof value.controlVersionId !== "string") {
    throw new CliError(
      7,
      "invalid_response",
      "Administrator API returned an invalid revision response.",
    );
  }
  try {
    return controlVersion(value.controlVersionId);
  } catch {
    throw new CliError(
      7,
      "invalid_response",
      "Administrator API returned an invalid revision response.",
    );
  }
}

function validateControlInput(
  value: unknown,
  create: boolean,
): Partial<Pick<ControlRevision, "metadata" | "acl">> {
  if (
    !isObject(value) ||
    Object.keys(value).some((key) => key !== "metadata" && key !== "acl")
  ) {
    usage(
      "Control input must be a JSON object containing only metadata and/or acl.",
    );
  }
  if (create && (value.metadata === undefined || value.acl === undefined))
    usage("Create input requires metadata and acl.");
  if (value.metadata === undefined && value.acl === undefined)
    usage("Update input requires metadata and/or acl.");
  if (value.metadata !== undefined) {
    if (
      !isObject(value.metadata) ||
      Object.keys(value.metadata).some(
        (key) => key !== "description" && key !== "tags",
      )
    )
      usage("metadata accepts description and tags only.");
    if (
      value.metadata.description !== undefined &&
      typeof value.metadata.description !== "string"
    )
      usage("metadata.description must be a string.");
    if (
      value.metadata.tags !== undefined &&
      (!isObject(value.metadata.tags) ||
        Object.values(value.metadata.tags).some(
          (tag) => typeof tag !== "string",
        ))
    )
      usage("metadata.tags must be a string map.");
  }
  if (
    value.acl !== undefined &&
    (!Array.isArray(value.acl) ||
      value.acl.some((grant) => {
        return (
          !isObject(grant) ||
          Object.keys(grant).some(
            (key) => key !== "consumerId" && key !== "permissions",
          ) ||
          typeof grant.consumerId !== "string" ||
          !Array.isArray(grant.permissions) ||
          grant.permissions.length !== 1 ||
          grant.permissions[0] !== "read"
        );
      }))
  )
    usage("acl must be an array of consumerId/read-permission grants.");
  return value as Partial<Pick<ControlRevision, "metadata" | "acl">>;
}

function validatePayload(value: unknown): SecretPayload {
  if (
    !isObject(value) ||
    Object.entries(value).some(([key, entry]) => {
      return (
        !/^[A-Za-z0-9._-]+$/.test(key) ||
        !isObject(entry) ||
        Object.keys(entry).some(
          (field) => field !== "encoding" && field !== "value",
        ) ||
        (entry.encoding !== "utf8" && entry.encoding !== "base64") ||
        typeof entry.value !== "string" ||
        (entry.encoding === "base64" &&
          Buffer.from(entry.value, "base64").toString("base64") !== entry.value)
      );
    })
  )
    usage(
      "Payload input must map valid entry names to encoding=utf8|base64 and a string value; base64 must be canonical.",
    );
  // Measured as the server measures it: the compact serialized payload.
  if (Buffer.byteLength(JSON.stringify(value), "utf8") > 256000)
    usage("Serialized payload exceeds 256000 bytes.");
  return value as SecretPayload;
}

async function readJson(
  path: string,
  stdin: AsyncIterable<string | Uint8Array>,
): Promise<unknown> {
  const text = await readText(
    path === "-" ? stdin : createReadStream(path),
    // Pretty-printed input and create/update metadata can exceed the payload
    // limit; the payload itself is measured compactly after parsing.
    1_048_576,
    "Cannot read JSON input.",
  );
  try {
    return JSON.parse(text);
  } catch {
    return usage("Input is not valid JSON.");
  }
}

// Every value-taking option of the strict parser below, so an option value is never mistaken for the group.
const globalValueFlags = new Set([
  "--admin-url",
  "--console-url",
  "--token-file",
  "--timeout-ms",
  "--environment",
  "--secret-id",
  "--secret-uid",
  "--consumer-id",
  "--fingerprint",
  "--cursor",
  "--input",
  "--if-match",
  "--idempotency-key",
]);

/** Index of a `pki` first positional token, allowing global flags before it; -1 if absent. */
function pkiTokenIndex(args: readonly string[]): number {
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index]!;
    if (!arg.startsWith("-")) return arg === "pki" ? index : -1;
    if (globalValueFlags.has(arg)) index += 1;
  }
  return -1;
}
