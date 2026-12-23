// Minimal pure-TypeScript X.509 v3 CA + leaf certificate generator for local TLS tests.
// Uses ECDSA P-256 so the same certificate pair works in both TLS 1.3 and TLS 1.2 servers.

import { Buffer } from "node:buffer";
import { generateKeyPairSync, type KeyObject, sign } from "node:crypto";

export interface TestPki {
  readonly caPem: string;
  readonly certPem: string;
  readonly keyPem: string;
}

export function makeTestPki(): TestPki {
  const ca = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const leaf = generateKeyPairSync("ec", { namedCurve: "prime256v1" });

  const caName = dnCommonName("Test Local Root CA");
  const leafName = dnCommonName("127.0.0.1");
  const validity = utcValidity();

  const caExts = seq([
    // basicConstraints (2.5.29.19), critical, CA:TRUE
    extension([2, 5, 29, 19], true, seq([derBoolean(true)])),
    // keyUsage (2.5.29.15), critical, keyCertSign (bit 5) | cRLSign (bit 6)
    extension([2, 5, 29, 15], true, bitString(Buffer.from([0x06]), 1)),
  ]);
  const caCertDer = signCert({
    serial: 1,
    issuer: caName,
    subject: caName,
    validity,
    subjectPublicKey: ca.publicKey,
    extensions: caExts,
    signer: ca.privateKey,
  });

  const leafExts = seq([
    // basicConstraints (2.5.29.19), critical, CA:FALSE
    extension([2, 5, 29, 19], true, seq([])),
    // keyUsage (2.5.29.15), critical, digitalSignature (bit 0)
    extension([2, 5, 29, 15], true, bitString(Buffer.from([0x80]), 7)),
    // extKeyUsage (2.5.29.37), serverAuth (1.3.6.1.5.5.7.3.1)
    extension([2, 5, 29, 37], false, seq([oid([1, 3, 6, 1, 5, 5, 7, 3, 1])])),
    // subjectAltName (2.5.29.17): DNS:localhost, IP:127.0.0.1
    extension(
      [2, 5, 29, 17],
      false,
      seq([tlv(0x82, Buffer.from("localhost", "ascii")), tlv(0x87, Buffer.from([127, 0, 0, 1]))]),
    ),
  ]);
  const leafCertDer = signCert({
    serial: 2,
    issuer: caName,
    subject: leafName,
    validity,
    subjectPublicKey: leaf.publicKey,
    extensions: leafExts,
    signer: ca.privateKey,
  });

  return {
    caPem: toPem("CERTIFICATE", caCertDer),
    certPem: toPem("CERTIFICATE", leafCertDer),
    keyPem: leaf.privateKey.export({ format: "pem", type: "pkcs8" }).toString(),
  };
}

// ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
const ECDSA_WITH_SHA256 = seq([oid([1, 2, 840, 10045, 4, 3, 2])]);

function signCert(params: {
  serial: number;
  issuer: Buffer;
  subject: Buffer;
  validity: Buffer;
  subjectPublicKey: KeyObject;
  extensions: Buffer;
  signer: KeyObject;
}): Buffer {
  const spki = params.subjectPublicKey.export({ format: "der", type: "spki" });
  const tbs = seq([
    explicitTag(0, derInteger(2)), // v3
    derInteger(params.serial),
    ECDSA_WITH_SHA256,
    params.issuer,
    params.validity,
    params.subject,
    spki,
    explicitTag(3, params.extensions),
  ]);
  const signature = sign("sha256", tbs, params.signer);
  return seq([tbs, ECDSA_WITH_SHA256, bitString(signature, 0)]);
}

function toPem(label: string, der: Buffer): string {
  const b64 = der.toString("base64").replace(/.{1,64}/g, "$&\n");
  return `-----BEGIN ${label}-----\n${b64}-----END ${label}-----\n`;
}

function tlv(tag: number, content: Buffer): Buffer {
  const len = content.length;
  let header: Buffer;
  if (len < 0x80) {
    header = Buffer.from([tag, len]);
  } else if (len < 0x100) {
    header = Buffer.from([tag, 0x81, len]);
  } else {
    header = Buffer.from([tag, 0x82, (len >> 8) & 0xff, len & 0xff]);
  }
  return Buffer.concat([header, content]);
}

function seq(items: readonly Buffer[]): Buffer {
  return tlv(0x30, Buffer.concat(items));
}

function set(items: readonly Buffer[]): Buffer {
  return tlv(0x31, Buffer.concat(items));
}

function explicitTag(num: number, inner: Buffer): Buffer {
  return tlv(0xa0 | num, inner);
}

function derBoolean(value: boolean): Buffer {
  return tlv(0x01, Buffer.from([value ? 0xff : 0x00]));
}

function derInteger(value: number): Buffer {
  const bytes: number[] = [];
  let rest = value;
  do {
    bytes.unshift(rest & 0xff);
    rest >>= 8;
  } while (rest > 0);
  if ((bytes[0] ?? 0) >= 0x80) bytes.unshift(0);
  return tlv(0x02, Buffer.from(bytes));
}

function bitString(bytes: Buffer, unusedBits: number): Buffer {
  return tlv(0x03, Buffer.concat([Buffer.from([unusedBits]), bytes]));
}

function octetString(bytes: Buffer): Buffer {
  return tlv(0x04, bytes);
}

function oid(arcs: readonly number[]): Buffer {
  const out: number[] = [(arcs[0] ?? 0) * 40 + (arcs[1] ?? 0)];
  for (let i = 2; i < arcs.length; i += 1) {
    const arc = arcs[i] ?? 0;
    if (arc < 0x80) {
      out.push(arc);
    } else {
      const enc: number[] = [arc & 0x7f];
      let v = arc >> 7;
      while (v > 0) {
        enc.unshift((v & 0x7f) | 0x80);
        v >>= 7;
      }
      out.push(...enc);
    }
  }
  return tlv(0x06, Buffer.from(out));
}

function dnCommonName(cn: string): Buffer {
  return seq([set([seq([oid([2, 5, 4, 3]), tlv(0x0c, Buffer.from(cn, "utf8"))])])]);
}

function extension(extOid: readonly number[], critical: boolean, value: Buffer): Buffer {
  const parts = [oid(extOid)];
  if (critical) parts.push(derBoolean(true));
  parts.push(octetString(value));
  return seq(parts);
}

function formatUtcTime(date: Date): Buffer {
  const pad = (n: number) => String(n).padStart(2, "0");
  const yy = pad(date.getUTCFullYear() % 100);
  const mm = pad(date.getUTCMonth() + 1);
  const dd = pad(date.getUTCDate());
  const hh = pad(date.getUTCHours());
  const mi = pad(date.getUTCMinutes());
  const ss = pad(date.getUTCSeconds());
  return tlv(0x17, Buffer.from(`${yy}${mm}${dd}${hh}${mi}${ss}Z`, "ascii"));
}

function utcValidity(): Buffer {
  const now = Date.now();
  const notBefore = new Date(now - 3_600_000);
  const notAfter = new Date(now + 86_400_000);
  return seq([formatUtcTime(notBefore), formatUtcTime(notAfter)]);
}
