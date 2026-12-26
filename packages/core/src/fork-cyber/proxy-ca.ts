export * as ForkCyberProxyCa from "./proxy-ca.js"

import "reflect-metadata"
import {
  AuthorityKeyIdentifierExtension,
  BasicConstraintsExtension,
  ExtendedKeyUsage,
  ExtendedKeyUsageExtension,
  KeyUsageFlags,
  KeyUsagesExtension,
  SubjectAlternativeNameExtension,
  SubjectKeyIdentifierExtension,
  X509Certificate,
  X509CertificateGenerator,
} from "@peculiar/x509"
import { createHash, createPublicKey, webcrypto } from "node:crypto"
import { isIP } from "node:net"
import { chmod, mkdir, readFile, writeFile } from "node:fs/promises"
import path from "node:path"

// The proxy CA is an operator-facing trust anchor. It is intentionally separate from engagement credentials and is
// never written to the evidence archive: exported evidence must not carry a key that can sign arbitrary hosts.
const algorithm = { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" }
const cryptoProvider = webcrypto as unknown as Crypto
const caValidity = 365 * 24 * 60 * 60 * 1000
const leafValidity = 7 * 24 * 60 * 60 * 1000
const leafCacheSize = 128

type Keys = { publicKey: CryptoKey; privateKey: CryptoKey }
type Certificate = { certificate: X509Certificate; keys: Keys; pem: string; file: string; spki: string }
export type Leaf = { certificate: string; key: string; expires: number }

export type Authority = {
  readonly file: string
  readonly pem: string
  readonly spki: string
  readonly leaf_spki: string
  leaf: (host: string) => Promise<Leaf>
}

export async function load(directory: string): Promise<Authority> {
  await mkdir(directory, { recursive: true, mode: 0o700 })
  const file = path.join(directory, "ca.pem")
  const keyFile = path.join(directory, "ca-key.pem")
  const certificate = await existing(file, keyFile)
  const current = certificate ?? (await create(file, keyFile))
  // Tighten permissions on every load, including directories or keys created by an older build or a permissive umask.
  // POSIX enforces the mode; on Windows chmod is a no-op and the profile directory ACL protects the key.
  await chmod(directory, 0o700).catch(() => undefined)
  await chmod(keyFile, 0o600).catch(() => undefined)
  // One leaf key for every host makes Chromium's per-SPKI exception possible. The CA still signs each host cert.
  const leafKeys = (await webcrypto.subtle.generateKey(algorithm, true, ["sign", "verify"])) as Keys
  const leaves = new Map<string, Leaf>()
  return {
    file: current.file,
    pem: current.pem,
    spki: current.spki,
    leaf_spki: await spkiOfKey(leafKeys.publicKey),
    leaf: async (host) => {
      const name = normalize(host)
      const cached = leaves.get(name)
      if (cached !== undefined && cached.expires > Date.now() + 60_000) return cached
      const leaf = await issue(current, leafKeys, name)
      leaves.set(name, leaf)
      if (leaves.size > leafCacheSize) leaves.delete(leaves.keys().next().value!)
      return leaf
    },
  }
}

async function existing(file: string, keyFile: string): Promise<Certificate | undefined> {
  const pem = await read(file)
  const key = await read(keyFile)
  if (pem === undefined || key === undefined) return undefined
  try {
    const certificate = new X509Certificate(pem)
    // Regenerate before expiry so a long-running engagement never presents a certificate that expires mid-session.
    if (certificate.notAfter.getTime() < Date.now() + 24 * 60 * 60 * 1000) return undefined
    const keys = {
      publicKey: await certificate.publicKey.export(algorithm, ["verify"]),
      privateKey: await webcrypto.subtle.importKey("pkcs8", der(key), algorithm, true, ["sign"]),
    }
    const text = certificate.toString("pem")
    return { certificate, keys, pem: text, file, spki: spki(text) }
  } catch {
    return undefined
  }
}

async function create(file: string, keyFile: string): Promise<Certificate> {
  const keys = (await webcrypto.subtle.generateKey(algorithm, true, ["sign", "verify"])) as Keys
  const subjectKeyIdentifier = await SubjectKeyIdentifierExtension.create(keys.publicKey, false, cryptoProvider)
  const certificate = await X509CertificateGenerator.createSelfSigned(
    {
      serialNumber: serial(),
      name: "CN=OpenCyber Proxy CA",
      notBefore: new Date(Date.now() - 60 * 60 * 1000),
      notAfter: new Date(Date.now() + caValidity),
      signingAlgorithm: algorithm,
      keys,
      extensions: [
        new BasicConstraintsExtension(true, 1, true),
        new KeyUsagesExtension(KeyUsageFlags.keyCertSign | KeyUsageFlags.cRLSign, true),
        subjectKeyIdentifier,
      ],
    },
    cryptoProvider,
  )
  const pem = certificate.toString("pem")
  const key = pemFrom("PRIVATE KEY", await webcrypto.subtle.exportKey("pkcs8", keys.privateKey))
  // The key is the sensitive half. POSIX modes are enforced here; on Windows the profile directory ACL applies.
  await writeFile(keyFile, key, { mode: 0o600 })
  await writeFile(file, pem, { mode: 0o644 })
  return { certificate, keys, pem, file, spki: spki(pem) }
}

async function issue(ca: Certificate, keys: Keys, host: string): Promise<Leaf> {
  const now = Date.now()
  const authorityKeyIdentifier = await AuthorityKeyIdentifierExtension.create(
    ca.certificate.publicKey,
    false,
    cryptoProvider,
  )
  const certificate = await X509CertificateGenerator.create(
    {
      serialNumber: serial(),
      subject: `CN=${host}`,
      issuer: ca.certificate.subject,
      notBefore: new Date(now - 60 * 60 * 1000),
      notAfter: new Date(now + leafValidity),
      signingAlgorithm: algorithm,
      publicKey: keys.publicKey,
      signingKey: ca.keys.privateKey,
      extensions: [
        new SubjectAlternativeNameExtension([{ type: isIP(host) === 0 ? "dns" : "ip", value: host }]),
        new BasicConstraintsExtension(false, undefined, true),
        new KeyUsagesExtension(KeyUsageFlags.digitalSignature, true),
        new ExtendedKeyUsageExtension([ExtendedKeyUsage.serverAuth], false),
        authorityKeyIdentifier,
      ],
    },
    cryptoProvider,
  )
  return {
    certificate: certificate.toString("pem"),
    key: pemFrom("PRIVATE KEY", await webcrypto.subtle.exportKey("pkcs8", keys.privateKey)),
    expires: now + leafValidity,
  }
}

function normalize(host: string) {
  return host
    .replace(/^\[|\]$/g, "")
    .toLowerCase()
    .replace(/\.$/, "")
}

function serial() {
  const bytes = webcrypto.getRandomValues(new Uint8Array(16))
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("")
}

// Chromium's --ignore-certificate-errors-spki-list expects the base64 SHA-256 of the SubjectPublicKeyInfo.
function spki(pem: string) {
  return createHash("sha256")
    .update(createPublicKey(pem).export({ type: "spki", format: "der" }))
    .digest("base64")
}

async function spkiOfKey(key: CryptoKey) {
  return createHash("sha256")
    .update(Buffer.from(await webcrypto.subtle.exportKey("spki", key)))
    .digest("base64")
}

function pemFrom(label: string, value: ArrayBuffer): string {
  const body = Buffer.from(value).toString("base64")
  return `-----BEGIN ${label}-----\n${body.match(/.{1,64}/g)?.join("\n") ?? body}\n-----END ${label}-----\n`
}

function der(pem: string): Uint8Array {
  const body = pem
    .replace(/-----BEGIN [^-]+-----/g, "")
    .replace(/-----END [^-]+-----/g, "")
    .replace(/\s+/g, "")
  return Buffer.from(body, "base64")
}

async function read(file: string): Promise<string | undefined> {
  try {
    return await readFile(file, "utf8")
  } catch {
    return undefined
  }
}
