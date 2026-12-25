import { describe, expect, test } from "bun:test"
import { ForkCyberDecision } from "@opencode/core/fork-cyber/decision"
import { ForkCyberRoles } from "@opencode/core/fork-cyber/roles"

const granted = new Set(ForkCyberRoles.Phase.literals.flatMap((role) => ForkCyberRoles.tools(role) ?? []))
const ungoverned = ["execute", "read", "glob", "grep", "subagent"]
const classes = [...granted].flatMap((tool) => {
  const governed = ForkCyberDecision.declaration(tool)
  if (governed === undefined) return []
  return typeof governed === "string" ? [governed] : Object.values(governed)
})
const verdict = (
  mode: "development" | "assessment" | "free",
  agent: string,
  tool: string,
  input: unknown = {},
) => ForkCyberDecision.decide({ mode, agent, tool, input })

describe("risk ceilings", () => {
  test.each([
    ["development", ["R0", "R1"]],
    ["assessment", ["R0", "R1", "R2"]],
    ["free", ["R0", "R1", "R2", "R3"]],
  ] as const)("%s allows %j", (mode, allowed) => {
    expect(ForkCyberDecision.ceiling(mode)).toEqual([...allowed])
  })

  test("development allows no R2 or R3 action", () => {
    expect(ForkCyberDecision.ceiling("development")).not.toContain("R2")
    expect(ForkCyberDecision.ceiling("development")).not.toContain("R3")
  })

  test("only free mode reaches R3", () => {
    expect(ForkCyberDecision.ceiling("assessment")).not.toContain("R3")
    expect(ForkCyberDecision.ceiling("free")).toContain("R3")
  })

  test("free mode allows actions without declarations and non-allowlisted Kali binaries", () => {
    expect(verdict("free", "cyber-free", "cyber_proxy", { action: "status" })).toMatchObject({
      decision: "allow",
    })
    expect(verdict("free", "cyber-free", "kali_run", { argv: ["bash", "-c", "id"] })).toMatchObject({
      decision: "allow",
    })
    expect(verdict("free", "build", "write", {})).toMatchObject({ decision: "allow" })
  })
})

describe("declarations", () => {
  test("every cyber tool the roles can grant declares a risk class", () => {
    const missing = [...granted].filter(
      (tool) => !ungoverned.includes(tool) && ForkCyberDecision.declaration(tool) === undefined,
    )
    expect(missing).toEqual([])
  })

  test("no action declares R3", () => {
    expect(classes).not.toContain("R3")
  })

  test("no native action declares R2 after local validation retirement", () => {
    const r2 = [...granted].flatMap((tool) => {
      const governed = ForkCyberDecision.declaration(tool)
      if (governed === undefined) return []
      if (typeof governed === "string") return governed === "R2" ? [tool] : []
      return Object.entries(governed)
        .filter(([, risk]) => risk === "R2")
        .map(([action]) => `${tool}:${action}`)
    })
    expect(r2.sort()).toEqual([])
  })
})

describe("decisions", () => {
  test("action identifiers name the tool and its variant", () => {
    expect(ForkCyberDecision.actionID("cyber_proxy", { action: "history" })).toBe("cyber_proxy.history")
  })

  test("approval targets are endpoints without query strings", () => {
    expect(ForkCyberDecision.approvalTarget({ url: "https://app.example.test/api/item?id=1' OR 1=1" })).toBe(
      "https://app.example.test/api/item",
    )
    expect(ForkCyberDecision.approvalTarget({ url: "https://app.example.test/x?a=1" })).not.toBe(
      ForkCyberDecision.approvalTarget({ url: "https://app.example.test/y?a=1" }),
    )
  })

  test("inputs without a URL or host are approved only as the exact input", () => {
    const first = ForkCyberDecision.approvalTarget({ source: "artifact-1" })
    expect(first).toStartWith("input:")
    expect(ForkCyberDecision.approvalTarget({ source: "artifact-1" })).toBe(first)
    expect(ForkCyberDecision.approvalTarget({ source: "artifact-2" })).not.toBe(first)
  })

  test("R0 read and offline comparison tools stay available in development mode", () => {
    expect(verdict("development", "cyber-code-review", "cyber_supply_chain", { action: "osv" }).decision).toBe("allow")
    expect(verdict("development", "cyber-code-review", "http_compare").decision).toBe("allow")
    expect(verdict("development", "cyber-code-review", "http_request")).toEqual({
      decision: "deny",
      reason: "outside_role_or_mode",
    })
  })

  test("ungoverned tools keep the role and mode rules", () => {
    expect(verdict("assessment", "cyber-recon", "read")).toEqual({ decision: "allow", reason: "allowed" })
    expect(verdict("assessment", "cyber-recon", "shell")).toEqual({
      decision: "deny",
      reason: "outside_role_or_mode",
    })
  })
})

describe("decision targets", () => {
  test("a URL is recorded as its origin, without path, query or credentials", () => {
    expect(
      ForkCyberDecision.target({
        url: "https://user:SECRET_PASS@app.example.test:8443/reset/SECRET_PATH?token=SECRET_TOKEN",
      }),
    ).toBe("https://app.example.test:8443")
  })

  test("a host is recorded only when it is a valid scope host", () => {
    expect(ForkCyberDecision.target({ host: "app.example.test" })).toBe("app.example.test")
    expect(ForkCyberDecision.target({ host: "SECRET_TOKEN with spaces" })).toBeUndefined()
  })

  test("inputs without a target record none", () => {
    expect(ForkCyberDecision.target({ action: "procedures" })).toBeUndefined()
    expect(ForkCyberDecision.target({ url: "not a url" })).toBeUndefined()
  })
})

describe("catalog availability", () => {
  test("retired analysis tools have no declaration and are not offered", () => {
    for (const tool of ["cyber_artifacts", "cyber_binary", "cyber_code_review", "cyber_local_validation"]) {
      expect(ForkCyberDecision.declaration(tool)).toBeUndefined()
      expect(ForkCyberDecision.available("assessment", "cyber-validate", tool)).toBe(false)
    }
  })

  test("remaining analysis tools are offered in assessment to permitted roles", () => {
    expect(ForkCyberDecision.available("assessment", "cyber-recon", "cyber_cloud")).toBe(true)
    expect(ForkCyberDecision.available("assessment", "cyber-code-review", "cyber_cloud")).toBe(false)
  })
})
