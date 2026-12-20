# certcheck

[![CI](https://github.com/shivang-jindal/certcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/shivang-jindal/certcheck/actions/workflows/ci.yml)

A zero-dependency TLS certificate inspector for Node 24. It connects to a host, reads the certificate chain, and tells you exactly why TLS fails: expired, self-signed, wrong hostname, incomplete chain, or an untrusted issuer.

No build step, no install step: the source is TypeScript that Node 24 runs directly.

## Why

`openssl s_client -connect host:443` prints a wall of PEM and leaves the diagnosis to you. Browser error pages hide the chain. `certcheck` prints the facts that matter (subject, issuer, SAN, validity, days left, chain length, negotiated protocol and cipher) and a short list of concrete problems.

## Install

Requires Node.js 24 or newer.

```sh
git clone https://github.com/shivang-jindal/certcheck.git
cd certcheck
node src/cli.ts --help
```

Optionally make the command global:

```sh
npm link
certcheck --help
```

There are no runtime or development dependencies.

## Usage

```sh
certcheck <host> [--port 443] [--json | --markdown <report.md>]
```

Check a site:

```sh
node src/cli.ts github.com
```

Check a non-standard port:

```sh
node src/cli.ts localhost --port 8443
```

Machine-readable output:

```sh
node src/cli.ts github.com --json
```

A Markdown report you can paste into an issue or a ticket (use `-` for stdout):

```sh
node src/cli.ts github.com --markdown report.md
node src/cli.ts github.com --markdown -
```

### Options

| Option | Meaning |
| --- | --- |
| `--port <n>` | Port to connect to. Default `443`. Also accepts `--port=8443`. |
| `--json` | Print JSON instead of text. |
| `--markdown <file>` | Write a Markdown report (facts table, problems, chain) instead of text. `-` prints it to stdout. |
| `-h`, `--help` | Show help. |
| `-v`, `--version` | Show the version. |

`--json` and `--markdown` are mutually exclusive.

## What it checks

- **Identity:** subject and issuer of the leaf certificate, plus the SAN list.
- **Validity:** `validFrom`/`validTo`, whether it is expired or not yet valid, and days left.
- **Hostname:** exact, wildcard (`*.example.com` matches exactly one label) and IP SANs, with CN fallback when there is no SAN.
- **Chain:** how many certificates the server sent, and whether the chain looks incomplete (a single non-self-signed certificate, or a TLS "unable to verify the first certificate" error).
- **Trust:** self-signed detection (subject equals issuer), and the TLS verification error when it is not one of the already-explained problems.
- **Handshake:** negotiated protocol and cipher.

Verification is deliberately not enforced during the connection, so a broken certificate can still be inspected instead of aborting the handshake.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Certificate is fine |
| `1` | Problems found, or the connection failed |
| `2` | Invalid usage, or the report could not be written |

## Limits

- It is a client-side view: it trusts the chain the server sends. It does not check Certificate Transparency logs, revocation (CRL/OCSP), or pinning.
- Hostname matching covers DNS names, wildcards in the leftmost label, and IP SANs. IDNs are compared as written; punycode conversion is not applied.
- `daysLeft` is whole days, rounded down, and negative after expiry.
- Chain length counts what the server sent. Many servers include the root; many do not. An omitted root is normal and is not reported as a problem.
- The connection timeout is 10 seconds and is not configurable.
- `--port` accepts only TCP ports; there is no STARTTLS support (SMTP, IMAP, LDAP).
- Client certificates, SNI overrides, and custom CA stores are not supported.

## Development

```sh
npm test
node src/cli.ts github.com
```

The test suite uses an injected TLS session fixture, so it needs no network. CI runs on Node 24.

## Layout

```
src/cert.ts   pure analysis: hostname matching, chain summaries, problem detection
src/tls.ts    node:tls connection and certificate chain collection
src/main.ts   argument parsing, report rendering, injectable IO
src/cli.ts    the executable entry point
test/         node:test suites for the core and the CLI
```

## License

MIT. See [LICENSE](LICENSE).
