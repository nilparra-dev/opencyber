import { expect, test } from "bun:test"
import { DateTime } from "effect"
import { ForkCyberDelegation } from "@opencode/core/fork-cyber/delegation"

test("automatic delegation defaults to four concurrent children and sixteen per session", () => {
  expect(ForkCyberDelegation.caps()).toEqual({ concurrent: 4, session: 16 })
  expect(ForkCyberDelegation.caps({ concurrent: 2 })).toEqual({ concurrent: 2, session: 16 })
  expect(ForkCyberDelegation.caps({ session: 8 })).toEqual({ concurrent: 4, session: 8 })
})

test("the reached cap decides the refusal", () => {
  const caps = { concurrent: 2, session: 3 }
  expect(ForkCyberDelegation.exceeded({ caps, children: 1, active: 1 })).toBeUndefined()
  expect(ForkCyberDelegation.exceeded({ caps, children: 3, active: 1 })).toEqual({
    cap: "session",
    limit: 3,
    used: 3,
  })
  expect(ForkCyberDelegation.exceeded({ caps, children: 2, active: 2 })).toEqual({
    cap: "concurrent",
    limit: 2,
    used: 2,
  })
})

test("a child is draining only after its latest execution started past the previous finish", () => {
  expect(ForkCyberDelegation.draining({})).toBe(false)
  expect(ForkCyberDelegation.draining({ busy: DateTime.makeUnsafe(20), idle: DateTime.makeUnsafe(10) })).toBe(true)
  expect(ForkCyberDelegation.draining({ busy: DateTime.makeUnsafe(10), idle: DateTime.makeUnsafe(20) })).toBe(false)
  expect(ForkCyberDelegation.draining({ busy: DateTime.makeUnsafe(10) })).toBe(true)
})
