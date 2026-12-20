import type { CertReport, TlsSessionInfo } from "./cert.ts";
import { analyzeSession } from "./cert.ts";

export interface CertIO {
  connect(host: string, port: number): Promise<TlsSessionInfo>;
  writeFile(path: string, content: string): void;
  stdout(text: string): void;
  stderr(text: string): void;
  now(): Date;
}

export interface ParsedArgs {
  host: string | null;
  port: number;
  json: boolean;
  markdown: string | null;
  chain: boolean;
  help: boolean;
  version: boolean;
}

export const HELP = `certcheck - find out why TLS fails for a host

Usage:
  certcheck <host> [--port 443] [--json | --markdown <report.md>]
  certcheck <host> [--port 443] --chain [--json]

Connects with node:tls (verification is not enforced, so broken
certificates can still be inspected) and reports:

  subject, issuer, SAN, validity dates and days left, chain length,
  protocol and cipher negotiated, self-signed, expired, not yet valid,
  hostname mismatch, incomplete chain and the TLS verification error.

Options:
  --port <n>          Port to connect to. Default 443.
  --chain             Print only the certificate chain, one block per
                      certificate with its own expiry and days left.
  --json              Print a machine-readable report (with --chain: only
                      host, port, chainLength and chain).
  --markdown <file>   Write a Markdown report instead. Use - for stdout.
  -h, --help          Show this help.
  -v, --version       Show the version.

Exit codes:
  0  certificate is fine
  1  problems found, or the connection failed
  2  invalid usage, or the report could not be written
`;

export const VERSION = "0.1.0";

export class UsageError extends Error {}

export function parseArgs(argv: string[]): ParsedArgs {
  const parsed: ParsedArgs = { host: null, port: 443, json: false, markdown: null, chain: false, help: false, version: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--json") parsed.json = true;
    else if (arg === "--chain") parsed.chain = true;
    else if (arg === "-h" || arg === "--help") parsed.help = true;
    else if (arg === "-v" || arg === "--version") parsed.version = true;
    else if (arg === "--markdown") {
      const value = argv[i + 1];
      if (value === undefined) throw new UsageError("--markdown needs a file path (use - for stdout)");
      i += 1;
      parsed.markdown = value;
    } else if (arg.startsWith("--markdown=")) {
      parsed.markdown = arg.slice("--markdown=".length);
      if (!parsed.markdown) throw new UsageError("--markdown needs a file path (use - for stdout)");
    } else if (arg === "--port") {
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
  if (parsed.json && parsed.markdown !== null) throw new UsageError("--json and --markdown cannot be combined");
  if (parsed.chain && parsed.markdown !== null) throw new UsageError("--chain and --markdown cannot be combined (the Markdown report already includes the chain)");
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

function cell(value: string): string {
  return value.replace(/\|/g, "\\|");
}

/** A Markdown report that can be pasted into an issue, a ticket or a PR. */
export function renderMarkdown(report: CertReport): string {
  const lines: string[] = [];
  const cipher = `${report.cipher ?? "unknown"}${report.cipherVersion ? ` (${report.cipherVersion})` : ""}`;
  lines.push(`# certcheck: ${report.host}:${report.port}`, "");
  lines.push("| Fact | Value |", "| --- | --- |");
  lines.push(`| Connection | ${cell(`${report.protocol ?? "unknown"}, ${cipher}`)} |`);
  lines.push(`| Subject | ${cell(report.subject ?? "none")} |`);
  lines.push(`| Issuer | ${cell(report.issuer ?? "none")} |`);
  lines.push(
    `| Valid | ${cell(`${dateOnly(report.validFrom)} to ${dateOnly(report.validTo)}${report.daysLeft === null ? "" : ` (${report.daysLeft} days left)`}`)} |`,
  );
  lines.push(`| SAN | ${cell(report.subjectAltName ?? "none")} |`);
  lines.push(`| Chain | ${report.chainLength} certificate(s) |`);
  lines.push(
    `| Hostname | ${report.hostnameMatch === null ? "cannot be checked" : report.hostnameMatch ? "matches" : "does NOT match"} |`,
  );
  lines.push(`| Verified | ${report.authorized ? "yes" : cell(`no${report.authorizationError ? `: ${report.authorizationError}` : ""}`)} |`);

  lines.push("", "## Problems", "");
  if (report.problems.length === 0) {
    lines.push("No problems found.");
  } else {
    for (const problem of report.problems) lines.push(`- **[${problem.kind}]** ${problem.message}`);
  }

  if (report.chain.length > 1) {
    lines.push("", "## Chain", "", "| # | Subject | Issuer | Expires |", "| --- | --- | --- | --- |");
    report.chain.forEach((node, index) => {
      lines.push(`| ${index} | ${cell(node.subject)} | ${cell(node.issuer)} | ${dateOnly(node.validTo)} |`);
    });
  }

  lines.push("");
  return lines.join("\n");
}

/** Only the chain, one block per certificate, each with its own expiry. */
export function renderChain(report: CertReport): string {
  const count = report.chain.length;
  const lines: string[] = [`certcheck: ${report.host}:${report.port} chain (${count} certificate${count === 1 ? "" : "s"})`];
  if (count === 0) {
    lines.push("  the server did not present a certificate");
    return lines.join("\n");
  }
  report.chain.forEach((node, index) => {
    const role = index === 0 ? "leaf" : index === count - 1 ? "last sent" : "intermediate";
    lines.push(`  ${index}  ${node.subject}  [${role}]`);
    lines.push(`     issuer   ${node.issuer}`);
    if (node.validTo === null) {
      lines.push("     expires  unknown");
    } else if (node.expired) {
      const ago = node.daysLeft === null ? "" : `, ${Math.abs(node.daysLeft)} days ago`;
      lines.push(`     expires  ${dateOnly(node.validTo)}  EXPIRED${ago}`);
    } else {
      const left = node.daysLeft === null ? "" : `  (${node.daysLeft} days left)`;
      lines.push(`     expires  ${dateOnly(node.validTo)}${left}`);
    }
    if (node.selfSigned) lines.push("     note     self-signed (subject equals issuer)");
  });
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
  if (args.markdown !== null) {
    const document = renderMarkdown(report);
    if (args.markdown === "-") {
      io.stdout(document);
    } else {
      try {
        io.writeFile(args.markdown, document);
      } catch (error) {
        io.stderr(`certcheck: cannot write ${args.markdown}: ${(error as Error).message}`);
        return 2;
      }
      io.stdout(`certcheck: wrote ${args.markdown}\n`);
    }
  } else if (args.chain) {
    if (args.json) {
      io.stdout(`${JSON.stringify({ host: report.host, port: report.port, chainLength: report.chainLength, chain: report.chain }, null, 2)}\n`);
    } else {
      io.stdout(`${renderChain(report)}\n`);
    }
  } else if (args.json) io.stdout(`${JSON.stringify(report, null, 2)}\n`);
  else io.stdout(`${renderText(report)}\n`);
  return report.problems.length > 0 ? 1 : 0;
}
