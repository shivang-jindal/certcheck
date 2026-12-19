import type { CertReport, TlsSessionInfo } from "./cert.ts";
import { analyzeSession } from "./cert.ts";

export interface CertIO {
  connect(host: string, port: number): Promise<TlsSessionInfo>;
  stdout(text: string): void;
  stderr(text: string): void;
  now(): Date;
}

export interface ParsedArgs {
  host: string | null;
  port: number;
  json: boolean;
  help: boolean;
  version: boolean;
}

export const HELP = `certcheck - find out why TLS fails for a host

Usage:
  certcheck <host> [--port 443] [--json]

Connects with node:tls (verification is not enforced, so broken
certificates can still be inspected) and reports:

  subject, issuer, SAN, validity dates and days left, chain length,
  protocol and cipher negotiated, self-signed, expired, not yet valid,
  hostname mismatch, incomplete chain and the TLS verification error.

Options:
  --port <n>     Port to connect to. Default 443.
  --json         Print a machine-readable report.
  -h, --help     Show this help.
  -v, --version  Show the version.

Exit codes:
  0  certificate is fine
  1  problems found, or the connection failed
  2  invalid usage
`;

export const VERSION = "0.1.0";

export class UsageError extends Error {}

export function parseArgs(argv: string[]): ParsedArgs {
  const parsed: ParsedArgs = { host: null, port: 443, json: false, help: false, version: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--json") parsed.json = true;
    else if (arg === "-h" || arg === "--help") parsed.help = true;
    else if (arg === "-v" || arg === "--version") parsed.version = true;
    else if (arg === "--port") {
      const value = argv[i + 1];
      if (value === undefined) throw new UsageError("--port needs a value");
      i += 1;
      parsed.port = parsePort(value);
    } else if (arg.startsWith("--port=")) {
      parsed.port = parsePort(arg.slice("--port=".length));
    } else if (arg.startsWith("-")) throw new UsageError(`unknown option: ${arg}`);
    else if (parsed.host === null) parsed.host = arg;
    else throw new UsageError(`only one host can be checked at a time (got "${parsed.host}" and "${arg}")`);
  }
  return parsed;
}

function parsePort(value: string): number {
  if (!/^\d+$/.test(value)) throw new UsageError(`invalid port: ${value}`);
  const port = Number(value);
  if (port < 1 || port > 65535) throw new UsageError(`port out of range: ${value}`);
  return port;
}

function dateOnly(iso: string | null): string {
  return iso === null ? "unknown" : iso.slice(0, 10);
}

export function renderText(report: CertReport): string {
  const lines: string[] = [];
  lines.push(`certcheck: ${report.host}:${report.port}`);
  const proto = report.protocol === null ? "unknown" : report.protocol;
  const cipher = report.cipher === null ? "unknown" : `${report.cipher}${report.cipherVersion ? ` (${report.cipherVersion})` : ""}`;
  lines.push(`  connection    ${proto}, ${cipher}`);
  lines.push(`  subject       ${report.subject ?? "none"}`);
  lines.push(`  issuer        ${report.issuer ?? "none"}`);
  lines.push(
    `  valid         ${dateOnly(report.validFrom)} to ${dateOnly(report.validTo)}${report.daysLeft === null ? "" : ` (${report.daysLeft} days left)`}`,
  );
  lines.push(`  SAN           ${report.subjectAltName ?? "none"}`);
  lines.push(`  chain         ${report.chainLength} certificate(s)`);
  lines.push(
    `  hostname      ${report.hostnameMatch === null ? "cannot be checked" : report.hostnameMatch ? "matches" : "does NOT match"}`,
  );
  lines.push(`  verified      ${report.authorized ? "yes" : `no${report.authorizationError ? `: ${report.authorizationError}` : ""}`}`);
  if (report.problems.length > 0) {
    lines.push("  problems");
    for (const problem of report.problems) lines.push(`    - [${problem.kind}] ${problem.message}`);
  } else {
    lines.push("  problems      none");
  }
  if (report.chain.length > 1) {
    lines.push("  chain detail");
    for (let i = 0; i < report.chain.length; i++) {
      const node = report.chain[i]!;
      lines.push(`    ${i}: ${node.subject} (issuer ${node.issuer}, expires ${dateOnly(node.validTo)})`);
    }
  }
  return lines.join("\n");
}

export async function main(argv: string[], io: CertIO): Promise<number> {
  let args: ParsedArgs;
  try {
    args = parseArgs(argv);
  } catch (error) {
    if (error instanceof UsageError) {
      io.stderr(`certcheck: ${error.message}\nTry --help for usage.`);
      return 2;
    }
    throw error;
  }
  if (args.help) {
    io.stdout(HELP);
    return 0;
  }
  if (args.version) {
    io.stdout(`${VERSION}\n`);
    return 0;
  }
  if (args.host === null) {
    io.stderr("certcheck: missing <host>\nTry --help for usage.");
    return 2;
  }

  let session: TlsSessionInfo;
  try {
    session = await io.connect(args.host, args.port);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    io.stderr(`certcheck: cannot connect to ${args.host}:${args.port}: ${message}`);
    return 1;
  }

  const report = analyzeSession(session, io.now());
  if (args.json) io.stdout(`${JSON.stringify(report, null, 2)}\n`);
  else io.stdout(`${renderText(report)}\n`);
  return report.problems.length > 0 ? 1 : 0;
}
