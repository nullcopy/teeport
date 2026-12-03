import { expect, test } from "bun:test"
import { executionBudget } from "./budget"

test("startup, session waits and titles consume one unchanged absolute SDK allocation", () => {
  let clock = 0
  const budget = executionBudget(180000, () => clock)
  clock = 70000
  expect(budget.remaining()).toBe(110000)
  expect(budget.signal().aborted).toBe(false)
  clock += 35000
  expect(budget.remaining()).toBe(75000)
  clock += 5000
  expect(budget.remaining()).toBe(70000)
  expect(budget.elapsed()).toBe(110000)
  clock = 180000
  expect(() => budget.signal()).toThrow("sdk-budget-exhausted")
  expect(() => budget.remaining()).toThrow("sdk-budget-exhausted")
})
