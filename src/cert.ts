/**
 * Certificate chain analysis, hostname matching and problem detection.
 *
 * Pure on purpose: it takes a plain description of a TLS session, so tests
 * never need the network or real certificates.
 */
import { isIP } from "node:net";

export interface CertNode {
  subject: string;
  issuer: string;
  subjectAltName?: string;
  validFrom?: string;
  validTo?: string;
  fingerprint?: string;
  serialNumber?: string;
}

export interface TlsSessionInfo {
  host: string;
  port: number;
  protocol?: string;
  cipher?: string;
  cipherVersion?: string;
  authorized: boolean;
  authorizationError?: string;
  chain: CertNode[];
}

export type CertProblemKind =
  | "no-certificate"
  | "self-signed"
  | "expired"
  | "not-yet-valid"
  | "hostname-mismatch"
  | "incomplete-chain"
  | "untrusted";

export interface CertProblem {
  kind: CertProblemKind;
  message: string;
}

export interface ChainSummary {
  subject: string;
  issuer: string;
  validFrom: string | null;
  validTo: string | null;
  /** Whole days until validTo, rounded down and negative after expiry (null without `now`). */
  daysLeft: number | null;
  expired: boolean;
  selfSigned: boolean;
}

export interface CertReport {
  host: string;
  port: number;
  protocol: string | null;
  cipher: string | null;
  cipherVersion: string | null;
  authorized: boolean;
  authorizationError: string | null;
  subject: string | null;
  issuer: string | null;
  subjectAltName: string | null;
  validFrom: string | null;
  validTo: string | null;
  daysLeft: number | null;
  expired: boolean;
  notYetValid: boolean;
  selfSigned: boolean;
  hostnameMatch: boolean | null;
  chainLength: number;
  chain: ChainSummary[];
  incompleteChain: boolean;
  problems: CertProblem[];
}

export function nameToString(name: unknown): string {
  if (typeof name === "string") return name;
  if (name && typeof name === "object") {
    return Object.entries(name as Record<string, string>)
      .map(([key, value]) => `${key}=${value}`)
      .join(", ");
  }
  return "";
}

export function parseDate(value: string | undefined | null): Date | null {
  if (!value) return null;
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? null : new Date(parsed);
}

export interface SanNames {
  dns: string[];
  ip: string[];
}

/** Parse Node's "DNS:example.com, IP Address:1.2.3.4" form. */
export function parseSan(san: string | undefined): SanNames {
  const names: SanNames = { dns: [], ip: [] };
  if (!san) return names;
  for (const raw of san.split(",")) {
    const part = raw.trim();
    if (part === "") continue;
    const colon = part.indexOf(":");
    if (colon === -1) continue;
    const type = part.slice(0, colon).trim().toLowerCase();
    const value = part.slice(colon + 1).trim();
    if (value === "") continue;
    if (type === "dns") names.dns.push(value);
    else if (type === "ip address" || type === "ip") names.ip.push(value);
  }
  return names;
}

export function commonName(subject: string): string | null {
  const match = /(?:^|,\s*)CN=([^,]+)/.exec(subject);
  return match ? match[1]!.trim() : null;
}

function normalizeHost(host: string): string {
  return host.trim().toLowerCase().replace(/\.$/, "");
}

function matchDns(host: string, pattern: string): boolean {
  const name = normalizeHost(pattern);
  if (!name.includes("*")) return host === name;
  if (!name.startsWith("*.")) return host === name;
  const suffix = name.slice(1);
  if (!host.endsWith(suffix)) return false;
  const label = host.slice(0, host.length - suffix.length);
  return label.length > 0 && !label.includes(".");
}

/**
 * true/false when the certificate carries names, null when there is nothing
 * to compare against.
 */
export function matchHostname(host: string, san: string | undefined, subject: string): boolean | null {
  const normalized = normalizeHost(host);
  const names = parseSan(san);
  const hasSan = names.dns.length > 0 || names.ip.length > 0;
  const ipHost = isIP(normalized) !== 0;

  if (hasSan) {
    if (ipHost && names.ip.length > 0) {
      return names.ip.some((ip) => ip === normalized);
    }
    if (ipHost && names.ip.length === 0) return false;
    return names.dns.some((dns) => matchDns(normalized, dns));
  }

  const cn = commonName(subject);
  if (cn === null) return null;
  if (ipHost) return cn === normalized;
  return matchDns(normalized, cn);
}

function normalizeName(name: string): string {
  return name
    .toLowerCase()
    .split(",")
    .map((part) => part.trim())
    .sort()
    .join(",");
}

export function summarizeChain(chain: CertNode[], now: Date | null = null): ChainSummary[] {
  return chain.map((node) => {
    const validFrom = parseDate(node.validFrom);
    const validTo = parseDate(node.validTo);
    return {
      subject: node.subject,
      issuer: node.issuer,
      validFrom: validFrom?.toISOString() ?? null,
      validTo: validTo?.toISOString() ?? null,
      daysLeft: validTo === null || now === null ? null : Math.floor((validTo.getTime() - now.getTime()) / 86_400_000),
      expired: validTo !== null && now !== null && now.getTime() > validTo.getTime(),
      selfSigned: normalizeName(node.subject) === normalizeName(node.issuer),
    };
  });
}

const EXPLAINED_ERROR = /expired|self[- ]signed|hostname|altnames|unable to verify the first certificate|unable to get local issuer|certificate has expired/i;

export function analyzeSession(info: TlsSessionInfo, now: Date): CertReport {
  const chain = info.chain;
  const leaf = chain[0];
  const problems: CertProblem[] = [];
  const summarized = summarizeChain(chain, now);
  const authorizationError = info.authorizationError && info.authorizationError.length > 0
    ? info.authorizationError
    : null;

  if (!leaf) {
    problems.push({ kind: "no-certificate", message: "the server did not present a certificate" });
    return {
      host: info.host,
      port: info.port,
      protocol: info.protocol ?? null,
      cipher: info.cipher ?? null,
      cipherVersion: info.cipherVersion ?? null,
      authorized: info.authorized,
      authorizationError,
      subject: null,
      issuer: null,
      subjectAltName: null,
      validFrom: null,
      validTo: null,
      daysLeft: null,
      expired: false,
      notYetValid: false,
      selfSigned: false,
      hostnameMatch: null,
      chainLength: 0,
      chain: [],
      incompleteChain: false,
      problems,
    };
  }

  const validFrom = parseDate(leaf.validFrom);
  const validTo = parseDate(leaf.validTo);
  const selfSigned =
    summarizeChain([leaf])[0]!.selfSigned ||
    (chain.length > 1 && chain[1]!.fingerprint !== undefined && chain[1]!.fingerprint === leaf.fingerprint);
  const expired = validTo !== null && now.getTime() > validTo.getTime();
  const notYetValid = validFrom !== null && now.getTime() < validFrom.getTime();
  const daysLeft = validTo === null ? null : Math.floor((validTo.getTime() - now.getTime()) / 86_400_000);
  const hostnameMatch = matchHostname(info.host, leaf.subjectAltName, leaf.subject);
  const incompleteChain =
    (chain.length < 2 && !selfSigned) ||
    (authorizationError !== null && /unable to (verify the first certificate|get local issuer certificate)/i.test(authorizationError));

  if (expired) {
    problems.push({ kind: "expired", message: `certificate expired on ${validTo!.toISOString()}` });
  }
  if (notYetValid) {
    problems.push({ kind: "not-yet-valid", message: `certificate is not valid before ${validFrom!.toISOString()}` });
  }
  if (selfSigned) {
    problems.push({ kind: "self-signed", message: "self-signed certificate: subject and issuer are the same" });
  }
  if (hostnameMatch === false) {
    problems.push({
      kind: "hostname-mismatch",
      message: `certificate names do not match "${info.host}" (SAN: ${leaf.subjectAltName ?? "none"})`,
    });
  }
  if (incompleteChain) {
    problems.push({
      kind: "incomplete-chain",
      message: `only ${chain.length} certificate(s) in the chain; the server is probably not sending its intermediate certificate`,
    });
  }
  if (authorizationError !== null && !EXPLAINED_ERROR.test(authorizationError)) {
    problems.push({ kind: "untrusted", message: `TLS verification failed: ${authorizationError}` });
  }

  return {
    host: info.host,
    port: info.port,
    protocol: info.protocol ?? null,
    cipher: info.cipher ?? null,
    cipherVersion: info.cipherVersion ?? null,
    authorized: info.authorized,
    authorizationError,
    subject: leaf.subject || null,
    issuer: leaf.issuer || null,
    subjectAltName: leaf.subjectAltName ?? null,
    validFrom: validFrom?.toISOString() ?? null,
    validTo: validTo?.toISOString() ?? null,
    daysLeft,
    expired,
    notYetValid,
    selfSigned,
    hostnameMatch,
    chainLength: chain.length,
    chain: summarized,
    incompleteChain,
    problems,
  };
}
