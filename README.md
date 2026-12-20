# certcheck

[![CI](https://github.com/shivang-jindal/certcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/shivang-jindal/certcheck/actions/workflows/ci.yml)

A zero-dependency TLS certificate inspector for Node 24. It connects to a host, reads the certificate chain, and tells you exactly why TLS fails: expired, self-signed, wrong hostname, incomplete chain, or an untrusted issuer.

No build step, no install step: the source is TypeScript that Node 24 runs directly.

## What it solves

TLS fails with a message that names nothing useful:

```
$ curl https://api.example.com
curl: (60) SSL certificate problem: unable to get local issuer certificate
```

Is it expired? Wrong hostname? Missing intermediate? `openssl s_client -connect host:443` prints a wall of PEM and leaves the diagnosis to you; browser error pages hide the chain. `certcheck` prints the facts that matter (subject, issuer, SAN, validity, days left, chain length, negotiated protocol and cipher) and a short list of concrete problems - and `--chain` shows every certificate the server sent with its own expiry.

## Before / after

Before - a vague TLS failure and a wall of PEM:

```
$ openssl s_client -connect api.example.com:443
CONNECTED(00000003)
depth=0 CN = api.example.com
...
```

After - the facts and the actual problems:

```
$ certcheck api.example.com
certcheck: api.example.com:443
  connection    TLSv1.3, TLS_AES_256_GCM_SHA384 (TLSv1.3)
  subject       CN=api.example.com
  issuer        C=US, O=Let's Encrypt, CN=R11
  valid         2026-09-01 to 2026-12-01 (12 days left)
  SAN           DNS:api.example.com
  chain         1 certificate(s)
  hostname      matches
  verified      no: unable to verify the first certificate
  problems
    - [incomplete-chain] only 1 certificate(s) in the chain; the server is probably not sending its intermediate certificate
```

And when you want to see the whole chain with per-cert expiry:

```
$ certcheck api.example.com --chain
certcheck: api.example.com:443 chain (2 certificates)
  0  CN=api.example.com  [leaf]
     issuer   C=US, O=Let's Encrypt, CN=R11
     expires  2026-12-01  (12 days left)
  1  C=US, O=Let's Encrypt, CN=R11  [last sent]
     issuer   C=US, O=ISRG, CN=ISRG Root X1
     expires  2027-03-12  (112 days left)
```

## When to use it

- `curl` / a browser / a deploy fails TLS and you need the actual reason.
- A certificate is about to expire and you want per-cert days left
  (`--chain`).
- After moving to a new host or proxy: is the intermediate still sent?
- A wildcard or SAN does not match the hostname you actually call.
- You need a report to paste into a ticket (`--markdown`).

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
certcheck <host> [--port 443] --chain [--json]
```

Check a site:

```sh
node src/cli.ts github.com
```

The chain only, with per-cert expiry:

```sh
node src/cli.ts github.com --chain
node src/cli.ts github.com --chain --json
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
| `--chain` | Print only the certificate chain, one block per certificate with its expiry, days left and expired flag. With `--json`: `{ host, port, chainLength, chain }`. |
| `--json` | Print JSON instead of text. |
| `--markdown <file>` | Write a Markdown report (facts table, problems, chain) instead of text. `-` prints it to stdout. |
| `-h`, `--help` | Show help. |
| `-v`, `--version` | Show the version. |

`--json` and `--markdown` are mutually exclusive, and so are `--chain` and
`--markdown` (the Markdown report already includes the chain).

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
