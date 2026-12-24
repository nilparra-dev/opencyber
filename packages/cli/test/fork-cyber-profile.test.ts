import { expect, test } from "bun:test"
import { chmod, lstat } from "node:fs/promises"
import os from "node:os"
import path from "node:path"
import { createProfile, cyberProfile } from "../src/fork-cyber-profile"
import { tmpdir } from "./fixture/tmpdir"

test("isolates runtime paths before application imports and overrides inherited shared paths", async () => {
  const root = path.join(os.tmpdir(), "opencyber-profile-test", crypto.randomUUID())
  const env = cyberProfile(root, {
    ...process.env,
    OPENCODE_DB: "/shared.db",
    OPENCODE_CONFIG: "/shared.json",
    OPENCODE_CONFIG_CONTENT: "shared",
    OPENCODE_CONFIG_DIR: "/shared",
    OPENCODE_TUI_CHANNEL: "latest",
  })
  expect("OPENCODE_CONFIG" in env).toBe(false)
  expect("OPENCODE_CONFIG_CONTENT" in env).toBe(false)
  const child = Bun.spawn(
    [
      process.execPath,
      "-e",
      'import { Global } from "@opencode/util/global"; import { databasePath } from "./src/database-path"; console.log(JSON.stringify({data:Global.Path.data,config:Global.Path.config,state:Global.Path.state,tmp:Global.Path.tmp,database:databasePath(Global.Path.data)}))',
    ],
    { env, stdout: "pipe", stderr: "pipe" },
  )
  const output = await new Response(child.stdout).text()
  expect(await new Response(child.stderr).text()).toBe("")
  expect(await child.exited).toBe(0)
  expect(JSON.parse(output)).toEqual({
    data: path.join(root, "data", "opencode"),
    config: path.join(root, "config", "opencode"),
    state: path.join(root, "state", "opencode"),
    tmp: path.join(root, "tmp", "opencode"),
    database: path.join(root, "data", "opencode", "opencode.db"),
  })
  expect(env.OPENCODE_TUI_CHANNEL).toBe("cyber")
  expect(() => cyberProfile("relative", {})).toThrow("absolute")
})

test("selects the assessment policy before the child imports application code", async () => {
  const root = path.join(os.tmpdir(), "opencyber-profile-test", crypto.randomUUID())
  const env = cyberProfile(
    root,
    { OPENCODE_CONFIG: "target-config", OPENCODE_CONFIG_CONTENT: "target-content" },
    "assessment",
  )
  expect(env.OPENCYBER_MODE).toBe("assessment")
  expect("OPENCODE_CONFIG" in env).toBe(false)
  const child = Bun.spawn([process.execPath, "-e", "console.log(process.env.OPENCYBER_MODE)"], {
    env,
    stdout: "pipe",
    stderr: "pipe",
  })
  expect((await new Response(child.stdout).text()).trim()).toBe("assessment")
  expect(await child.exited).toBe(0)
})

test("the launcher overrides target configuration before child startup and preserves a valid inherited mode", async () => {
  await using temporary = await tmpdir()
  expect(cyberProfile(temporary.path, {}).OPENCYBER_MODE).toBe("free")
  expect(cyberProfile(temporary.path, { OPENCYBER_MODE: "assessment" }).OPENCYBER_MODE).toBe("assessment")
  expect(cyberProfile(temporary.path, { OPENCYBER_MODE: "free" }).OPENCYBER_MODE).toBe("free")
  expect(cyberProfile(temporary.path, {}, "free").OPENCYBER_MODE).toBe("free")
  for (const retired of ["review", "development"]) {
    expect(() => cyberProfile(temporary.path, { OPENCYBER_MODE: retired })).toThrow(
      "retired profiles are not upgraded automatically",
    )
    expect(() => cyberProfile(temporary.path, {}, retired as "free")).toThrow("--assessment or --free")
  }
  expect(() => cyberProfile(temporary.path, { OPENCYBER_MODE: "unknown" })).toThrow("Use --assessment or --free")
  const child = Bun.spawn(
    [
      process.execPath,
      "script/fork-cyber-assess.ts",
      "--profile",
      temporary.path,
      "--",
      process.execPath,
      "-e",
      "console.log(JSON.stringify({mode:process.env.OPENCYBER_MODE,config:process.env.OPENCODE_CONFIG,tmp:process.env.TMPDIR,database:process.env.OPENCODE_DB}))",
    ],
    {
      env: { ...process.env, OPENCODE_CONFIG: "target-config", OPENCYBER_MODE: "development" },
      stdout: "pipe",
      stderr: "pipe",
    },
  )
  const [code, output, error] = await Promise.all([
    child.exited,
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
  ])
  expect(code).toBe(0)
  expect(error).toBe("")
  expect(JSON.parse(output)).toEqual({
    mode: "assessment",
    tmp: path.join(temporary.path, "tmp"),
    database: path.join(temporary.path, "data", "opencode", "opencode.db"),
  })
  expect(await Bun.file(path.join(temporary.path, "tmp")).stat()).toMatchObject({ size: expect.any(Number) })
})

test("the profile root is user-only and a loose existing mode is tightened on POSIX", async () => {
  await using temporary = await tmpdir()
  const root = path.join(temporary.path, "profile")
  await createProfile(root)
  if (process.platform === "win32") return
  expect((await lstat(root)).mode & 0o777).toBe(0o700)
  await chmod(root, 0o755)
  await createProfile(root)
  expect((await lstat(root)).mode & 0o777).toBe(0o700)
})

test("the launcher script rejects retired modes and inherited values with guidance", async () => {
  await using temporary = await tmpdir()
  const root = path.join(temporary.path, "profile")
  const launcher = path.join(import.meta.dir, "../../../script/fork-cyber-profile.ts")
  for (const flag of ["--dev", "--development", "--review"]) {
    const child = Bun.spawn([process.execPath, launcher, flag, root, "--", process.execPath, "-e", "0"], {
      stdout: "pipe",
      stderr: "pipe",
    })
    const [code, output, error] = await Promise.all([
      child.exited,
      new Response(child.stdout).text(),
      new Response(child.stderr).text(),
    ])
    expect(code).toBe(1)
    expect(output).toBe("")
    expect(error).toContain(`Unsupported OpenCyber profile flag "${flag}"`)
    expect(error).toContain("--assessment or --free")
  }
  const inherited = Bun.spawn(
    [process.execPath, launcher, root, "--", process.execPath, "-e", "console.log(process.env.OPENCYBER_MODE)"],
    {
      env: { ...process.env, OPENCYBER_MODE: "review" },
      stdout: "pipe",
      stderr: "pipe",
    },
  )
  const [code, output, error] = await Promise.all([
    inherited.exited,
    new Response(inherited.stdout).text(),
    new Response(inherited.stderr).text(),
  ])
  expect(code).toBe(1)
  expect(output).toBe("")
  expect(error).toContain('Unsupported OpenCyber profile mode "review"')
  expect(error).toContain("not upgraded automatically")
  const free = Bun.spawn(
    [process.execPath, launcher, "--free", root, "--", process.execPath, "-e", "console.log(process.env.OPENCYBER_MODE)"],
    { stdout: "pipe", stderr: "pipe" },
  )
  expect((await new Response(free.stdout).text()).trim()).toBe("free")
  expect(await free.exited).toBe(0)
})

test("the launcher's umask keeps new profile data and files user-only on POSIX", async () => {
  if (process.platform === "win32") return
  await using temporary = await tmpdir()
  const root = path.join(temporary.path, "profile")
  const child = Bun.spawn(
    [
      process.execPath,
      path.join(import.meta.dir, "../../../script/fork-cyber-profile.ts"),
      root,
      "--",
      process.execPath,
      "-e",
      'import { mkdir } from "node:fs/promises"; import { Global } from "@opencode/util/global"; await mkdir(Global.Path.data, { recursive: true }); await Bun.write(Global.Path.data + "/probe", "x"); console.log(Global.Path.data)',
    ],
    { stdout: "pipe", stderr: "pipe" },
  )
  const [code, output, error] = await Promise.all([
    child.exited,
    new Response(child.stdout).text(),
    new Response(child.stderr).text(),
  ])
  expect(error).toBe("")
  expect(code).toBe(0)
  const data = output.trim()
  expect((await lstat(data)).mode & 0o777).toBe(0o700)
  expect((await lstat(path.join(data, "probe"))).mode & 0o777).toBe(0o600)
})
