# Hemlig administrator CLI

`@zyno-io/hemlig-cli` is a small, machine-friendly CLI for the Hemlig
**administrator API**. It installs the `hemlig` executable (Node.js 26 or later), emits
one JSON object per invocation when piped (or with `--json`), and retries only transient failures (network errors, HTTP 429, 502, 503, 504) of reads and of replay-safe PKI and consumer mutations, at most three attempts, never a timeout and never a secret write. On a terminal it prints a short human-readable result instead (see below). It prompts only for the login code in `hemlig login --no-localhost`.

```sh
npm install --global @zyno-io/hemlig-cli
export HEMLIG_ADMIN_URL=https://admin.example.com
export HEMLIG_ENVIRONMENT=production
export HEMLIG_ADMIN_TOKEN_FILE=/run/secrets/hemlig-admin-oidc-token   # raw OIDC JWT

printf '%s\n' '{"metadata":{"description":"Payments API"},"acl":[]}' |
  hemlig secret create --secret-id payments/stripe/api-key --input -
hemlig secret read --secret-id payments/stripe/api-key
```

Interactive sign-in reuses your web console SSO session and caches a short-lived
token (no OAuth in the CLI):

```sh
export HEMLIG_CONSOLE_URL=https://console.example.com
hemlig login     # opens a browser; confirm the code shown matches your terminal
hemlig login --no-localhost   # default over SSH: copy the login code from the console and paste it here
hemlig logout
```

`--console-url` overrides `HEMLIG_CONSOLE_URL`; `--no-browser` only prints the URL.
Token sources, in order: `--token-file`, `HEMLIG_ADMIN_TOKEN_FILE`,
`HEMLIG_ADMIN_TOKEN`, then the cached login (bound to its admin API).

Commands: `secret create | update | write-payload | read | read-payload | archive`,
`consumer list | get | identities | revoke-identity`, `login`, `logout` and
`idempotency-key`. `update`, `write-payload` and `archive` take `--if-match <etag>`
(or `current`) and an optional `--idempotency-key`. `consumer revoke-identity` takes
`--idempotency-key` only, not `--if-match`. Run `hemlig --help`, `hemlig <group> --help` or `hemlig <group> <command> --help` for the command reference.

It uses the typed [`@zyno-io/hemlig-client`](https://github.com/zyno-io/hemlig/tree/main/packages/client),
does not provision Hemlig infrastructure, enroll consumers, redeem bootstrap tokens,
or manage Kubernetes resources.

Consumers and identities (`consumer list` needs `--environment`; the others take
`--consumer-id`):

```sh
hemlig consumer identities --consumer-id payments-prod
hemlig consumer revoke-identity --consumer-id payments-prod --fingerprint 41ab9c0d7e12
```

`--fingerprint` is the full 64-hex SHA-256 or a unique prefix of at least 12 hex
characters; an unknown or ambiguous prefix exits 2 without revoking anything.

Offline root (`hemlig pki ez`): `generate-ca`, `adopt-ca` (bring an existing OpenSSL or YubiKey root into Hemlig), `import-key`, `sign-cert`, `activate`,
`revoke-cert`, `renew-crl`, `upload-crl` and `status` create and run the offline root that signs
`EXTERNAL_INTERMEDIATE` CAs, with a software key in an encrypted file or a key in a YubiKey PIV slot (`--yubikey`,
needs `ykman` 5.5 or later). On a terminal,
`generate-ca` and `sign-cert` show a settings form, and signing or revoking always
asks you to type `confirm` (`--yes` does not skip it). Run `hemlig pki ez --help`.

## Output modes

On a terminal every command, its `--help` and its errors print as readable text: a `✓`
headline and facts for a change, an aligned table with a row count and a `--cursor` note
for a list, a facts block for a read, and `✗ message (code, exit N)` with a hint for a
failure. When stdout is piped or redirected, or with `--json` (accepted by every
command), output is the JSON object scripts have always received, byte for byte, and the
exit codes never depend on the mode. An error is text only when stderr is a terminal.

`hemlig secret read-payload` always prints its raw JSON receipt, so `$(hemlig ...)` keeps
working; no other command prints a secret value. Color is off with `NO_COLOR` or
`TERM=dumb`. Server-provided text is escaped before it reaches a terminal.

## Documentation

- [CLI guide](https://zyno-io.github.io/hemlig/guide/cli): authentication, JSON
  formats, ETags and idempotency, exit codes.
- [HTTP API reference](https://zyno-io.github.io/hemlig/reference/api/)
- [Hemlig repository](https://github.com/zyno-io/hemlig) (MIT licensed package)
