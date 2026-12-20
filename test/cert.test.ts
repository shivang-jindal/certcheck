import { test } from "node:test";
import assert from "node:assert/strict";
import {
  analyzeSession,
  commonName,
  matchHostname,
  nameToString,
  parseDate,
  parseSan,
  summarizeChain,
} from "../src/cert.ts";
import type { CertNode, TlsSessionInfo } from "../src/cert.ts";

const NOW = new Date("2026-06-15T00:00:00Z");

function cert(overrides: Partial<CertNode> = {}): CertNode {
  return {
    subject: "CN=example.com",
    issuer: "CN=Test Intermediate, O=Test CA",
    subjectAltName: "DNS:example.com, DNS:www.example.com",
    validFrom: "2026-01-01T00:00:00Z",
    validTo: "2026-12-31T00:00:00Z",
    fingerprint: "AA:BB",
    ...overrides,
  };
}

function session(overrides: Partial<TlsSessionInfo> = {}): TlsSessionInfo {
  return {
    host: "example.com",
    port: 443,
    protocol: "TLSv1.3",
    cipher: "TLS_AES_256_GCM_SHA384",
    cipherVersion: "TLSv1.3",
    authorized: true,
    chain: [
      cert(),
      cert({
        subject: "CN=Test Intermediate, O=Test CA",
        issuer: "CN=Root",
        subjectAltName: undefined,
        fingerprint: "CC:DD",
      }),
    ],
    ...overrides,
  };
}

test("parseSan splits DNS and IP entries", () => {
  const names = parseSan("DNS:example.com, DNS:*.example.com, IP Address:127.0.0.1");
  assert.deepEqual(names.dns, ["example.com", "*.example.com"]);
  assert.deepEqual(names.ip, ["127.0.0.1"]);
});

test("parseSan ignores unknown entry types", () => {
  const names = parseSan("email:me@example.com, DNS:example.com");
  assert.deepEqual(names.dns, ["example.com"]);
  assert.deepEqual(names.ip, []);
});

test("commonName extracts CN from a subject string", () => {
  assert.equal(commonName("C=US, O=Acme, CN=example.com"), "example.com");
  assert.equal(commonName("CN=only.example.com"), "only.example.com");
  assert.equal(commonName("O=Acme"), null);
});

test("matchHostname matches an exact DNS name", () => {
  assert.equal(matchHostname("example.com", "DNS:example.com", "CN=other"), true);
});

test("matchHostname matches a wildcard for one label", () => {
  assert.equal(matchHostname("api.example.com", "DNS:*.example.com", "CN=x"), true);
});

test("matchHostname does not match the apex with a wildcard", () => {
  assert.equal(matchHostname("example.com", "DNS:*.example.com", "CN=x"), false);
});

test("matchHostname does not match nested labels with a wildcard", () => {
  assert.equal(matchHostname("a.b.example.com", "DNS:*.example.com", "CN=x"), false);
});

test("matchHostname prefers SAN over CN", () => {
  assert.equal(matchHostname("example.com", "DNS:other.com", "CN=example.com"), false);
});

test("matchHostname matches an IP SAN", () => {
  assert.equal(matchHostname("127.0.0.1", "IP Address:127.0.0.1", "CN=x"), true);
});

test("matchHostname rejects an IP host when only DNS SANs exist", () => {
  assert.equal(matchHostname("127.0.0.1", "DNS:example.com", "CN=x"), false);
});

test("matchHostname falls back to CN without SAN", () => {
  assert.equal(matchHostname("example.com", undefined, "CN=example.com"), true);
});

test("matchHostname returns null when there is nothing to compare", () => {
  assert.equal(matchHostname("example.com", undefined, "O=No CN"), null);
});

test("matchHostname ignores a trailing dot and case", () => {
  assert.equal(matchHostname("Example.COM.", "DNS:example.com", "CN=x"), true);
});

test("analyzeSession reports a healthy chain without problems", () => {
  const report = analyzeSession(session(), NOW);
  assert.deepEqual(report.problems, []);
  assert.equal(report.hostnameMatch, true);
  assert.equal(report.chainLength, 2);
  assert.equal(report.selfSigned, false);
  assert.equal(report.expired, false);
});

test("analyzeSession detects an expired certificate", () => {
  const report = analyzeSession(
    session({ chain: [cert({ validTo: "2026-06-01T00:00:00Z" }), cert({ subject: "CN=I", issuer: "CN=R" })] }),
    NOW,
  );
  assert.equal(report.expired, true);
  assert.ok(report.problems.some((problem) => problem.kind === "expired"));
});

test("analyzeSession detects a not-yet-valid certificate", () => {
  const report = analyzeSession(
    session({ chain: [cert({ validFrom: "2026-07-01T00:00:00Z" }), cert({ subject: "CN=I", issuer: "CN=R" })] }),
    NOW,
  );
  assert.equal(report.notYetValid, true);
  assert.ok(report.problems.some((problem) => problem.kind === "not-yet-valid"));
});

test("analyzeSession detects a self-signed certificate", () => {
  const report = analyzeSession(
    session({ chain: [cert({ subject: "CN=self", issuer: "CN=self" })] }),
    NOW,
  );
  assert.equal(report.selfSigned, true);
  assert.ok(report.problems.some((problem) => problem.kind === "self-signed"));
  assert.equal(report.incompleteChain, false);
});

test("analyzeSession detects a hostname mismatch", () => {
  const report = analyzeSession(
    session({ host: "other.com", chain: [cert(), cert({ subject: "CN=I", issuer: "CN=R" })] }),
    NOW,
  );
  assert.equal(report.hostnameMatch, false);
  assert.ok(report.problems.some((problem) => problem.kind === "hostname-mismatch"));
});

test("analyzeSession flags a single non-self-signed certificate as an incomplete chain", () => {
  const report = analyzeSession(session({ chain: [cert()], authorized: false }), NOW);
  assert.equal(report.incompleteChain, true);
  assert.ok(report.problems.some((problem) => problem.kind === "incomplete-chain"));
});

test("analyzeSession treats a full chain as complete", () => {
  const report = analyzeSession(session(), NOW);
  assert.equal(report.incompleteChain, false);
});

test("analyzeSession reports an unexplained TLS verification error", () => {
  const report = analyzeSession(
    session({ authorized: false, authorizationError: "CERT_REVOKED" }),
    NOW,
  );
  assert.ok(report.problems.some((problem) => problem.kind === "untrusted"));
});

test("analyzeSession does not double-report an explained TLS error", () => {
  const report = analyzeSession(
    session({
      authorized: false,
      authorizationError: "certificate has expired",
      chain: [cert({ validTo: "2026-06-01T00:00:00Z" }), cert({ subject: "CN=I", issuer: "CN=R" })],
    }),
    NOW,
  );
  assert.ok(report.problems.some((problem) => problem.kind === "expired"));
  assert.ok(!report.problems.some((problem) => problem.kind === "untrusted"));
});

test("analyzeSession computes days left", () => {
  const report = analyzeSession(session(), NOW);
  assert.equal(report.daysLeft, 199);
});

test("analyzeSession keeps protocol and cipher details", () => {
  const report = analyzeSession(session(), NOW);
  assert.equal(report.protocol, "TLSv1.3");
  assert.equal(report.cipher, "TLS_AES_256_GCM_SHA384");
  assert.equal(report.cipherVersion, "TLSv1.3");
});

test("analyzeSession summarizes every chain node", () => {
  const report = analyzeSession(session(), NOW);
  assert.equal(report.chain.length, 2);
  assert.equal(report.chain[0]!.subject, "CN=example.com");
  assert.equal(report.chain[1]!.subject, "CN=Test Intermediate, O=Test CA");
  assert.equal(report.chain[0]!.validTo, "2026-12-31T00:00:00.000Z");
});

test("analyzeSession handles a session without a certificate", () => {
  const report = analyzeSession(session({ chain: [] }), NOW);
  assert.equal(report.subject, null);
  assert.equal(report.chainLength, 0);
  assert.ok(report.problems.some((problem) => problem.kind === "no-certificate"));
});

test("summarizeChain marks self-issued nodes", () => {
  const summary = summarizeChain([
    cert({ subject: "CN=a", issuer: "CN=b" }),
    cert({ subject: "CN=b", issuer: "CN=b" }),
  ]);
  assert.equal(summary[0]!.selfSigned, false);
  assert.equal(summary[1]!.selfSigned, true);
});

test("summarizeChain computes per-node expiry when given now", () => {
  const summary = summarizeChain(
    [
      cert({ validTo: "2026-12-31T00:00:00Z" }),
      cert({ subject: "CN=old", issuer: "CN=root", validTo: "2026-06-01T00:00:00Z" }),
    ],
    NOW,
  );
  assert.equal(summary[0]!.daysLeft, 199);
  assert.equal(summary[0]!.expired, false);
  assert.equal(summary[1]!.daysLeft, -14);
  assert.equal(summary[1]!.expired, true);
  assert.equal(summary[1]!.validFrom, "2026-01-01T00:00:00.000Z");
});

test("summarizeChain leaves daysLeft null without now", () => {
  const summary = summarizeChain([cert()]);
  assert.equal(summary[0]!.daysLeft, null);
  assert.equal(summary[0]!.expired, false);
});

test("nameToString formats subject objects", () => {
  assert.equal(nameToString({ CN: "example.com", O: "Acme" }), "CN=example.com, O=Acme");
  assert.equal(nameToString("CN=plain"), "CN=plain");
  assert.equal(nameToString(undefined), "");
});

test("parseDate returns null for junk", () => {
  assert.equal(parseDate("not a date"), null);
  assert.equal(parseDate(undefined), null);
  assert.equal(parseDate("2026-01-01T00:00:00Z")?.toISOString(), "2026-01-01T00:00:00.000Z");
});
