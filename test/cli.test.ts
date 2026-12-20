import { test } from "node:test";
import assert from "node:assert/strict";
import { main } from "../src/main.ts";
import type { CertIO } from "../src/main.ts";
import type { CertNode, TlsSessionInfo } from "../src/cert.ts";

const NOW = new Date("2026-06-15T00:00:00Z");

function cert(overrides: Partial<CertNode> = {}): CertNode {
  return {
    subject: "CN=example.com",
    issuer: "CN=Test Intermediate, O=Test CA",
    subjectAltName: "DNS:example.com",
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
    chain: [cert(), cert({ subject: "CN=I", issuer: "CN=R", fingerprint: "CC:DD" })],
    ...overrides,
  };
}

interface Capture {
  io: CertIO;
  out: string[];
  err: string[];
  writes: Array<{ path: string; content: string }>;
  calls: Array<{ host: string; port: number }>;
}

function capture(result: TlsSessionInfo | Error): Capture {
  const out: string[] = [];
  const err: string[] = [];
  const writes: Array<{ path: string; content: string }> = [];
  const calls: Array<{ host: string; port: number }> = [];
  return {
    out,
    err,
    writes,
    calls,
    io: {
      connect: async (host, port) => {
        calls.push({ host, port });
        if (result instanceof Error) throw result;
        return result;
      },
      writeFile: (path, content) => writes.push({ path, content }),
      stdout: (text) => out.push(text),
      stderr: (text) => err.push(text),
      now: () => NOW,
    },
  };
}

test("cli text report shows connection and certificate details", async () => {
  const { io, out } = capture(session());
  const code = await main(["example.com"], io);
  assert.equal(code, 0);
  const text = out.join("");
  assert.match(text, /certcheck: example\.com:443/);
  assert.match(text, /TLSv1\.3/);
  assert.match(text, /subject {3,}CN=example\.com/);
  assert.match(text, /problems {3,}none/);
});

test("cli --json returns the structured report", async () => {
  const { io, out } = capture(session());
  const code = await main(["example.com", "--json"], io);
  assert.equal(code, 0);
  const report = JSON.parse(out.join(""));
  assert.equal(report.host, "example.com");
  assert.equal(report.chainLength, 2);
  assert.equal(report.hostnameMatch, true);
});

test("cli exits 0 for a healthy certificate", async () => {
  const { io } = capture(session());
  assert.equal(await main(["example.com"], io), 0);
});

test("cli exits 1 for certificate problems", async () => {
  const broken = session({ chain: [cert({ validTo: "2026-06-01T00:00:00Z" })] });
  const { io, out } = capture(broken);
  assert.equal(await main(["example.com"], io), 1);
  assert.match(out.join(""), /\[expired\]/);
});

test("cli exits 1 when the connection fails", async () => {
  const { io, err } = capture(new Error("getaddrinfo ENOTFOUND nope.invalid"));
  assert.equal(await main(["nope.invalid"], io), 1);
  assert.match(err.join(""), /cannot connect to nope\.invalid:443/);
});

test("cli exits 2 without a host", async () => {
  const { io, err } = capture(session());
  assert.equal(await main([], io), 2);
  assert.match(err.join(""), /missing <host>/);
});

test("cli exits 2 for an invalid port", async () => {
  const { io, err } = capture(session());
  assert.equal(await main(["example.com", "--port", "abc"], io), 2);
  assert.match(err.join(""), /invalid port/);
});

test("cli exits 2 for an out-of-range port", async () => {
  const { io } = capture(session());
  assert.equal(await main(["example.com", "--port", "70000"], io), 2);
});

test("cli exits 2 for an unknown flag", async () => {
  const { io, err } = capture(session());
  assert.equal(await main(["--nope"], io), 2);
  assert.match(err.join(""), /unknown option/);
});

test("cli --port without a value is a usage error", async () => {
  const { io, err } = capture(session());
  assert.equal(await main(["example.com", "--port"], io), 2);
  assert.match(err.join(""), /--port needs a value/);
});

test("cli passes --port and --port= through to the connector", async () => {
  const first = capture(session());
  await main(["example.com", "--port", "8443"], first.io);
  assert.deepEqual(first.calls[0], { host: "example.com", port: 8443 });
  const second = capture(session());
  await main(["example.com", "--port=9443"], second.io);
  assert.deepEqual(second.calls[0], { host: "example.com", port: 9443 });
});

test("cli --help prints usage and exits 0", async () => {
  const { io, out } = capture(session());
  assert.equal(await main(["--help"], io), 0);
  assert.match(out.join(""), /Usage:\n {2}certcheck/);
});

test("cli --version prints the version", async () => {
  const { io, out } = capture(session());
  assert.equal(await main(["--version"], io), 0);
  assert.equal(out.join("").trim(), "0.1.0");
});

test("cli rejects two hosts", async () => {
  const { io, err } = capture(session());
  assert.equal(await main(["a.com", "b.com"], io), 2);
  assert.match(err.join(""), /only one host/);
});

test("cli --chain prints only the chain with per-cert expiry", async () => {
  const { io, out } = capture(session());
  assert.equal(await main(["example.com", "--chain"], io), 0);
  const text = out.join("");
  assert.match(text, /^certcheck: example\.com:443 chain \(2 certificates\)$/m);
  assert.match(text, /0 {2}CN=example\.com {2}\[leaf\]/);
  assert.match(text, /expires {2}2026-12-31 {2}\(199 days left\)/);
  assert.match(text, /1 {2}CN=I {2}\[last sent\]/);
  assert.ok(!text.includes("connection"));
  assert.ok(!text.includes("problems"));
});

test("cli --chain marks an expired certificate", async () => {
  const broken = session({ chain: [cert({ validTo: "2026-06-01T00:00:00Z" }), cert({ subject: "CN=I", issuer: "CN=R" })] });
  const { io, out } = capture(broken);
  assert.equal(await main(["example.com", "--chain"], io), 1);
  assert.match(out.join(""), /expires {2}2026-06-01 {2}EXPIRED, 14 days ago/);
});

test("cli --chain --json prints only the chain", async () => {
  const { io, out } = capture(session());
  await main(["example.com", "--chain", "--json"], io);
  const data = JSON.parse(out.join(""));
  assert.deepEqual(Object.keys(data), ["host", "port", "chainLength", "chain"]);
  assert.equal(data.chain[0].daysLeft, 199);
  assert.equal(data.chain[0].expired, false);
});

test("cli rejects --chain with --markdown", async () => {
  const { io, err } = capture(session());
  assert.equal(await main(["example.com", "--chain", "--markdown", "-"], io), 2);
  assert.match(err.join(""), /cannot be combined/);
});

test("cli --markdown - prints a Markdown report", async () => {
  const { io, out } = capture(session());
  const code = await main(["example.com", "--markdown", "-"], io);
  assert.equal(code, 0);
  const text = out.join("");
  assert.match(text, /^# certcheck: example\.com:443$/m);
  assert.match(text, /\| Subject \| CN=example\.com \|/);
  assert.match(text, /\| Hostname \| matches \|/);
  assert.match(text, /## Problems\n\nNo problems found\./);
  assert.match(text, /## Chain/);
  assert.match(text, /\| 1 \| CN=I \| CN=R \|/);
});

test("cli --markdown <file> writes the report and says where", async () => {
  const broken = session({ chain: [cert({ validTo: "2026-06-01T00:00:00Z" })] });
  const { io, out, writes } = capture(broken);
  const code = await main(["example.com", "--markdown", "report.md"], io);
  assert.equal(code, 1);
  assert.equal(writes.length, 1);
  assert.equal(writes[0]!.path, "report.md");
  assert.match(writes[0]!.content, /\[expired\]/);
  assert.match(out.join(""), /wrote report\.md/);
});

test("cli --markdown escapes pipes in values", async () => {
  const weird = session({ chain: [cert({ subject: "CN=a|b" })] });
  const { io, out } = capture(weird);
  await main(["example.com", "--markdown", "-"], io);
  assert.match(out.join(""), /CN=a\\\|b/);
});

test("cli rejects --json with --markdown", async () => {
  const { io, err } = capture(session());
  assert.equal(await main(["example.com", "--json", "--markdown", "-"], io), 2);
  assert.match(err.join(""), /cannot be combined/);
});

test("cli --markdown without a value is a usage error", async () => {
  const { io, err } = capture(session());
  assert.equal(await main(["example.com", "--markdown"], io), 2);
  assert.match(err.join(""), /--markdown needs a file path/);
});

test("cli exits 2 when the Markdown report cannot be written", async () => {
  const captured = capture(session());
  const io: CertIO = {
    ...captured.io,
    writeFile: () => {
      throw new Error("disk full");
    },
  };
  assert.equal(await main(["example.com", "--markdown", "report.md"], io), 2);
  assert.match(captured.err.join(""), /cannot write report\.md: disk full/);
});
