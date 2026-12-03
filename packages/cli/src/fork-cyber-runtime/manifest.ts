import { Effect, Schema } from "effect"

// The rootfs workflow publishes these assets under a stable prerelease tag, so the CLI does not need a new
// release to pick up a rebuilt runtime. The SHA-256 is mandatory; the signature assets are for audit only.
export const DEFAULT_MANIFEST_URL =
  "https://github.com/nilparra-dev/opencyber/releases/download/runtime-rootfs/opencyber-runtime-rootfs.json"

export const Manifest = Schema.Struct({
  format: Schema.Literal("opencyber-runtime-rootfs-v1"),
  rootfs: Schema.Struct({
    url: Schema.String,
    sha256: Schema.String.check(Schema.isPattern(/^[a-fA-F0-9]{64}$/)),
    size: Schema.optional(Schema.Number),
  }),
  image: Schema.Struct({
    reference: Schema.String,
  }),
})
export type Manifest = typeof Manifest.Type

export function manifestUrl(): string {
  return process.env.OPENCYBER_RUNTIME_MANIFEST_URL ?? DEFAULT_MANIFEST_URL
}

export function load(url = manifestUrl()): Effect.Effect<Manifest, Error> {
  return Effect.tryPromise({
    try: async (signal) => {
      const response = await fetch(url, { signal })
      if (response.status === 404)
        throw new Error("the runtime manifest is not published yet; wait for the fork-runtime-rootfs workflow")
      if (!response.ok) throw new Error(`manifest download failed with HTTP ${response.status}`)
      return await response.json()
    },
    catch: (error) =>
      new Error(
        "Cannot read the runtime manifest from " +
          url +
          ": " +
          (error instanceof Error ? error.message : String(error)),
      ),
  }).pipe(
    Effect.flatMap((input) =>
      Schema.decodeUnknownEffect(Manifest)(input).pipe(
        Effect.mapError((error) => new Error("The runtime manifest is invalid: " + String(error))),
      ),
    ),
  )
}
