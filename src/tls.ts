import tls from "node:tls";
import { isIP } from "node:net";
import type { CertNode, TlsSessionInfo } from "./cert.ts";
import { nameToString } from "./cert.ts";

interface RawPeerCert {
  subject?: unknown;
  issuer?: unknown;
  subjectaltname?: string;
  valid_from?: string;
  valid_to?: string;
  fingerprint256?: string;
  serialNumber?: string;
  issuerCertificate?: RawPeerCert;
}

function toCertNode(raw: RawPeerCert): CertNode {
  return {
    subject: nameToString(raw.subject),
    issuer: nameToString(raw.issuer),
    subjectAltName: raw.subjectaltname,
    validFrom: raw.valid_from,
    validTo: raw.valid_to,
    fingerprint: raw.fingerprint256,
    serialNumber: raw.serialNumber,
  };
}

/** Walk the issuer links, guarding against the self-signed loop. */
export function buildChain(raw: RawPeerCert | undefined): CertNode[] {
  const chain: CertNode[] = [];
  const seen = new Set<string>();
  let current = raw;
  while (current) {
    const key = current.fingerprint256 ?? `${chain.length}`;
    if (seen.has(key)) break;
    seen.add(key);
    chain.push(toCertNode(current));
    current = current.issuerCertificate;
  }
  return chain;
}

/**
 * Connect, collect the certificate chain and handshake details, then close.
 * Verification is deliberately left to the caller: we want to inspect
 * certificates that a normal client would reject.
 */
export function inspectTls(host: string, port: number, timeoutMs = 10_000): Promise<TlsSessionInfo> {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host,
      port,
      servername: isIP(host) !== 0 ? undefined : host,
      rejectUnauthorized: false,
      timeout: timeoutMs,
    });
    let settled = false;
    const fail = (error: Error): void => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(error);
    };
    socket.once("timeout", () => fail(new Error(`connection to ${host}:${port} timed out after ${timeoutMs}ms`)));
    socket.once("error", (error) => fail(error));
    socket.once("secureConnect", () => {
      if (settled) return;
      settled = true;
      const raw = socket.getPeerCertificate(true) as unknown as RawPeerCert | undefined;
      const cipher = socket.getCipher();
      const authError = socket.authorizationError;
      const info: TlsSessionInfo = {
        host,
        port,
        protocol: socket.getProtocol() ?? undefined,
        cipher: cipher?.name,
        cipherVersion: cipher?.version,
        authorized: socket.authorized,
        authorizationError:
          authError === null || authError === undefined
            ? undefined
            : authError instanceof Error
              ? authError.message
              : String(authError),
        chain: buildChain(raw),
      };
      socket.end();
      resolve(info);
    });
  });
}
