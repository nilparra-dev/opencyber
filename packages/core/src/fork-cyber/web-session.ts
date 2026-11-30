export * as ForkCyberWebSession from "./web-session.js"

import { Effect, Schema } from "effect"
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto"

// One leased web identity is one origin plus the state that origin issued. The jar never widens to a parent
// domain: every request the lease injects into is checked against the same origin before a value is added.
export const Label = Schema.String.check(Schema.isPattern(/^[a-z][a-z0-9-]{0,62}$/))
const token = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,256}$/
const cookiePath = /^\/[^\s;]{0,1023}$/
export const HeaderName = Schema.String.check(Schema.isPattern(token))
export const Cookie = Schema.Struct({
  name: Schema.String.check(Schema.isPattern(token), Schema.isMaxLength(256)),
  value: Schema.String.check(Schema.isMaxLength(4096)),
  path: Schema.String.check(Schema.isPattern(cookiePath)),
  expires: Schema.NullOr(Schema.Number),
  secure: Schema.Boolean,
  http_only: Schema.Boolean,
})
export type Cookie = typeof Cookie.Type

// The state is the only value that is sealed. Descriptions and results only carry the names below.
export const State = Schema.Struct({
  cookies: Schema.Array(Cookie).check(Schema.isMaxLength(64)),
  headers: Schema.Record(Schema.String, Schema.String),
}).check(
  Schema.makeFilter(
    (value) => Object.keys(value.headers).length <= 32 || "At most 32 web session headers are supported",
  ),
)
export type State = typeof State.Type

export const Sealed = Schema.Struct({
  nonce: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(256)),
  ciphertext: Schema.String.check(Schema.isMinLength(1), Schema.isMaxLength(1024 * 1024)),
})
export type Sealed = typeof Sealed.Type

export type Binding = { owner: string; label: string; origin: string }

// The caller supplies the crypto: a key file, a fake in tests or a future OS keychain adapter. The cipher never
// returns a value to the model; only the lease does, and only to its own request builder.
export type Cipher = {
  seal: (plaintext: string) => Sealed
  open: (sealed: Sealed) => string
}

export type Stored = {
  owner: string
  label: string
  origin: string
  sealed: Sealed
  updated_at: number
}

// Durable storage for the sealed record. The provider owns expiry, revocation and engagement checks; a provider
// that returns another engagement's row breaks isolation, so it must filter by owner.
export type Provider = {
  read: (owner: string, label: string) => Effect.Effect<Stored | undefined, Error>
  write: (record: Stored) => Effect.Effect<void, Error>
}

export type Description = {
  lease: string
  label: string
  origin: string
  headers: ReadonlyArray<string>
  cookies: ReadonlyArray<string>
  restored: boolean
  updated_at: number
}

export type Lease = {
  readonly label: string
  readonly origin: string
  describe: () => Description
  inject: (url: URL, headers?: Record<string, string>, now?: number) => Record<string, string>
  cookie: (name: string, now?: number) => string | undefined
  capture: (url: URL, headers: ReadonlyArray<string>, now?: number) => void
  secrets: () => ReadonlyArray<string>
  release: () => Effect.Effect<void, Error>
}

// Framing, cookie and identity headers belong to the transport and the jar. Neither a step nor a session header
// may replace them.
export const reservedHeaders: ReadonlySet<string> = new Set([
  "host",
  "content-length",
  "transfer-encoding",
  "connection",
  "upgrade",
  "proxy-authorization",
  "expect",
  "cookie",
  "set-cookie",
])

// These names are valid header or value names but are unsafe as keys of a plain JavaScript object.
export const prototypeNames: ReadonlySet<string> = new Set(["__proto__", "constructor", "prototype"])

// Canonical origin for a lease. A session never takes a path or a credential in its origin.
export function origin(value: string) {
  const parsed = new URL(value)
  if (!["http:", "https:"].includes(parsed.protocol)) throw new Error("Web sessions use an HTTP(S) origin")
  if (parsed.username || parsed.password) throw new Error("A web session origin cannot include credentials")
  if (parsed.pathname !== "/" || parsed.search || parsed.hash)
    throw new Error("Use a bare HTTP(S) origin, for example https://app.example.test")
  return parsed.origin
}

// AES-256-GCM bound to the engagement, label and origin. A row copied to another origin does not open.
export function aes(key: Buffer, binding: Binding): Cipher {
  if (key.length !== 32) throw new Error("Web session key must be 32 bytes")
  const additional = Buffer.from(JSON.stringify([binding.owner, binding.label, binding.origin]))
  return {
    seal: (plaintext) => {
      const nonce = randomBytes(nonceBytes)
      const cipher = createCipheriv(algorithm, key, nonce)
      cipher.setAAD(additional)
      const body = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final(), cipher.getAuthTag()])
      return { nonce: nonce.toString("base64"), ciphertext: body.toString("base64") }
    },
    open: (sealed) => {
      const body = Buffer.from(sealed.ciphertext, "base64")
      const decipher = createDecipheriv(algorithm, key, Buffer.from(sealed.nonce, "base64"))
      decipher.setAAD(additional)
      decipher.setAuthTag(body.subarray(-tagBytes))
      return Buffer.concat([decipher.update(body.subarray(0, -tagBytes)), decipher.final()]).toString("utf8")
    },
  }
}

// A lease is opened once per sequence and released by the caller. Release persists the jar; it is idempotent,
// and a failed write leaves the lease usable so the caller can retry.
export const lease = Effect.fn("ForkCyberWebSession.lease")(function* (input: {
  provider: Provider
  cipher: Cipher
  owner: string
  label: string
  origin: string
  now?: number
}) {
  if (!Schema.is(Label)(input.label))
    return yield* Effect.fail(new Error("A web session label must be lowercase letters, digits and hyphens"))
  const allowed = yield* Effect.try({
    try: () => origin(input.origin),
    catch: (error) => (error instanceof Error ? error : new Error(String(error))),
  })
  const record = yield* input.provider.read(input.owner, input.label)
  if (record !== undefined && record.origin !== allowed)
    return yield* Effect.fail(new Error(`Web session ${input.label} belongs to ${record.origin}, not ${allowed}`))
  const loaded = record !== undefined ? yield* open(input.cipher, record.sealed) : { cookies: [], headers: {} }
  const headers = yield* Effect.try({
    try: () => requireHeaders(loaded.headers),
    catch: (error) => (error instanceof Error ? error : new Error(String(error))),
  })
  const cookies = yield* Effect.try({
    try: () => requireCookies(loaded.cookies),
    catch: (error) => (error instanceof Error ? error : new Error(String(error))),
  })
  let current: State = { cookies, headers }
  let released = false
  let updatedAt = record?.updated_at ?? input.now ?? Date.now()
  // Redaction keeps values that a later response replaced or deleted, bounded so a hostile jar cannot grow it.
  const seen = new Set<string>([...Object.values(headers), ...cookies.map((cookie) => cookie.value)])
  const id = crypto.randomUUID()

  const describe = (): Description => ({
    lease: id,
    label: input.label,
    origin: allowed,
    headers: [...new Set(Object.keys(current.headers).map((name) => name.toLowerCase()))].sort(),
    cookies: [...new Set(current.cookies.map((cookie) => cookie.name))].sort(),
    restored: record !== undefined,
    updated_at: updatedAt,
  })

  return {
    label: input.label,
    origin: allowed,
    describe,
    inject: (url: URL, initial: Record<string, string> = {}, now = Date.now()) => {
      requireOpen(released)
      if (url.origin !== allowed) throw new Error("A web session injects only into its leased origin")
      return inject(current, url, initial, now)
    },
    cookie: (name: string, now = Date.now()) => {
      requireOpen(released)
      return current.cookies
        .filter(
          (cookie) => cookie.name === name && !expired(cookie, now) && (!cookie.secure || allowed.startsWith("https:")),
        )
        .at(-1)?.value
    },
    capture: (url: URL, raw: ReadonlyArray<string>, now = Date.now()) => {
      requireOpen(released)
      if (url.origin !== allowed) throw new Error("A web session captures only from its leased origin")
      current = capture(current, url, raw, now)
      for (const cookie of current.cookies) if (seen.size < 256) seen.add(cookie.value)
    },
    secrets: () =>
      [
        ...new Set([...seen, ...Object.values(current.headers), ...current.cookies.map((cookie) => cookie.value)]),
      ].filter((value) => value.length > 0),
    release: () =>
      Effect.suspend(() => {
        if (released) return Effect.void
        return Effect.try({
          try: () => input.cipher.seal(JSON.stringify(current)),
          catch: () => new Error("The web session state could not be sealed"),
        }).pipe(
          Effect.flatMap((sealed) =>
            input.provider.write({
              owner: input.owner,
              label: input.label,
              origin: allowed,
              sealed,
              updated_at: Date.now(),
            }),
          ),
          Effect.tap(() =>
            Effect.sync(() => {
              released = true
              updatedAt = Date.now()
            }),
          ),
        )
      }),
  } satisfies Lease
})

// Replaces every exact secret value. Error text from a transport or a target can echo a cookie or token, so it
// passes through this before it reaches a result or a diagnostic.
export function redact(text: string, values: ReadonlyArray<string>) {
  return [...new Set(values.filter((value) => value.length > 0))]
    .sort((left, right) => right.length - left.length)
    .reduce((current, value) => current.split(value).join("[REDACTED]"), text)
}

const algorithm = "aes-256-gcm"
const nonceBytes = 12
const tagBytes = 16

const open = Effect.fn(function* (cipher: Cipher, sealed: Sealed) {
  // A corrupted or replaced row must not make the process allocate an arbitrary buffer before authentication.
  if (sealed.nonce.length > 256 || sealed.ciphertext.length > 1024 * 1024)
    return yield* Effect.fail(new Error("The sealed web session state is too large"))
  const plaintext = yield* Effect.try({
    try: () => cipher.open(sealed),
    catch: () => new Error("The sealed web session state is unreadable"),
  })
  return yield* Schema.decodeUnknownEffect(Schema.fromJsonString(State))(plaintext).pipe(
    Effect.mapError(() => new Error("The sealed web session state is invalid")),
  )
})

function requireHeaders(input: Record<string, string>) {
  const headers: Record<string, string> = {}
  for (const [rawName, value] of Object.entries(input)) {
    const name = rawName.toLowerCase()
    if (!Schema.is(HeaderName)(name)) throw new Error("A web session header name is invalid")
    if (prototypeNames.has(name)) throw new Error(`The web session cannot use the reserved name ${name}`)
    if (name in headers) throw new Error(`The web session repeats the header ${name}`)
    if (reservedHeaders.has(name)) throw new Error(`The web session cannot own the reserved header ${name}`)
    if (value.length > 8192 || /[\r\n]/.test(value))
      throw new Error(`The web session header ${name} is too long or contains a line break`)
    headers[name] = value
  }
  if (Object.keys(headers).length > 32) throw new Error("At most 32 web session headers are supported")
  return headers
}

function requireCookies(input: ReadonlyArray<Cookie>) {
  for (const cookie of input) {
    if (/[\r\n;]/.test(cookie.value) || !cookie.path.startsWith("/"))
      throw new Error("The sealed web session state contains an invalid cookie")
    if (cookie.expires !== null && !Number.isFinite(cookie.expires))
      throw new Error("The sealed web session state contains an invalid cookie expiry")
  }
  return input.map((cookie) => ({ ...cookie }))
}

function requireOpen(released: boolean) {
  if (released) throw new Error("The web session lease was released")
}

function inject(state: State, url: URL, initial: Record<string, string>, now: number) {
  if (url.username || url.password) throw new Error("A web session cannot inject into a URL with credentials")
  const headers = new Map<string, string>()
  for (const [name, value] of Object.entries(initial)) {
    const lower = name.toLowerCase()
    // The transport and the jar own framing and cookie headers; a caller cannot supply them.
    if (reservedHeaders.has(lower)) continue
    headers.set(lower, value)
  }
  for (const [name, value] of Object.entries(state.headers)) headers.set(name.toLowerCase(), value)
  const cookie = cookieHeader(state.cookies, url, now)
  if (cookie !== undefined) headers.set("cookie", cookie)
  return Object.fromEntries(headers)
}

function cookieHeader(cookies: ReadonlyArray<Cookie>, url: URL, now: number) {
  const values = cookies
    .filter(
      (cookie) =>
        !expired(cookie, now) &&
        (!cookie.secure || url.protocol === "https:") &&
        pathMatches(url.pathname, cookie.path),
    )
    .map((cookie) => `${cookie.name}=${cookie.value}`)
  return values.length === 0 ? undefined : values.join("; ")
}

function pathMatches(request: string, cookie: string) {
  if (request === cookie) return true
  if (!request.startsWith(cookie)) return false
  return cookie.endsWith("/") || request[cookie.length] === "/"
}

function expired(cookie: Cookie, now: number) {
  return cookie.expires !== null && cookie.expires <= now
}

function capture(state: State, url: URL, raw: ReadonlyArray<string>, now: number) {
  const cookies = [...state.cookies]
  for (let index = 0; index + 1 < raw.length; index += 2) {
    if (raw[index]!.toLowerCase() !== "set-cookie") continue
    const parsed = parseCookie(raw[index + 1]!, url, now)
    if (parsed === undefined) continue
    const existing = cookies.findIndex((cookie) => cookie.name === parsed.name && cookie.path === parsed.path)
    if (parsed.cookie === null) {
      if (existing !== -1) cookies.splice(existing, 1)
      continue
    }
    if (existing !== -1) cookies.splice(existing, 1)
    cookies.push(parsed.cookie)
    // A hostile target can name tens of thousands of cookies. Keep the jar bounded; the oldest entry leaves first.
    if (cookies.length > 64) cookies.shift()
  }
  return { cookies, headers: state.headers }
}

// Returns undefined for a cookie that is malformed or scoped to another host, and a null cookie for a deletion.
// Anything unexpected is ignored rather than surfaced: the value may be attacker-controlled.
function parseCookie(
  input: string,
  url: URL,
  now: number,
): { name: string; path: string; cookie: Cookie | null } | undefined {
  const parts = input.split(";")
  const pair = parts.shift()?.trim()
  if (pair === undefined) return undefined
  const separator = pair.indexOf("=")
  if (separator <= 0) return undefined
  const name = pair.slice(0, separator).trim()
  const value = pair.slice(separator + 1).trim()
  if (!Schema.is(HeaderName)(name) || value.length > 4096 || /[\r\n;]/.test(value)) return undefined
  let path = defaultPath(url.pathname)
  let expires: number | null = null
  let maxAge: number | undefined
  let secure = false
  let httpOnly = false
  for (const attribute of parts) {
    const at = attribute.indexOf("=")
    const key = (at === -1 ? attribute : attribute.slice(0, at)).trim().toLowerCase()
    const attributeValue = at === -1 ? "" : attribute.slice(at + 1).trim()
    if (key === "path" && attributeValue.startsWith("/") && attributeValue.length <= 1024) path = attributeValue
    if (key === "max-age" && /^-?\d+$/.test(attributeValue)) maxAge = Number(attributeValue)
    if (key === "expires") {
      const parsed = Date.parse(attributeValue)
      if (!Number.isNaN(parsed)) expires = parsed
    }
    if (key === "secure") secure = true
    if (key === "httponly") httpOnly = true
    if (key === "domain") {
      const domain = attributeValue.replace(/^\./, "").toLowerCase()
      if (!domainMatches(url.hostname.toLowerCase(), domain)) return undefined
    }
  }
  if (maxAge !== undefined) {
    if (maxAge <= 0) return { name, path, cookie: null }
    expires = now + maxAge * 1000
  }
  if (expires !== null && expires <= now) return { name, path, cookie: null }
  return { name, path, cookie: { name, value, path, expires, secure, http_only: httpOnly } }
}

function defaultPath(pathname: string) {
  if (!pathname.startsWith("/")) return "/"
  const last = pathname.lastIndexOf("/")
  return last <= 0 ? "/" : pathname.slice(0, last)
}

function domainMatches(host: string, domain: string) {
  if (domain.length === 0) return false
  return host === domain || host.endsWith(`.${domain}`)
}
