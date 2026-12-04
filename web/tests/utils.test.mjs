// Unit tests for src/lib/utils.ts, imported directly via Node's native
// TypeScript type stripping (Node >= 22.18 / 24).
import { test } from "node:test";
import assert from "node:assert/strict";
import { cn, formatTime, pct, shortId } from "../src/lib/utils.ts";

test("shortId truncates long ids to 8 chars", () => {
  assert.equal(shortId("0123456789abcdef"), "01234567");
});

test("shortId keeps short ids and dashes empty ones", () => {
  assert.equal(shortId("abc"), "abc");
  assert.equal(shortId("12345678"), "12345678");
  assert.equal(shortId(""), "—");
  assert.equal(shortId(null), "—");
  assert.equal(shortId(undefined), "—");
});

test("pct rounds and guards a zero total", () => {
  assert.equal(pct(1, 3), 33);
  assert.equal(pct(2, 3), 67);
  assert.equal(pct(5, 5), 100);
  assert.equal(pct(3, 0), 0);
});

test("formatTime dashes empty values", () => {
  assert.equal(formatTime(undefined), "—");
  assert.equal(formatTime(null), "—");
  assert.equal(formatTime(""), "—");
});

test("formatTime returns unparseable input unchanged", () => {
  assert.equal(formatTime("not-a-date"), "not-a-date");
});

test("formatTime formats a valid timestamp with the year", () => {
  const out = formatTime("2026-01-02T03:04:05Z");
  assert.notEqual(out, "—");
  assert.notEqual(out, "2026-01-02T03:04:05Z");
  assert.match(out, /2026/);
});

test("cn merges classes and resolves tailwind conflicts", () => {
  assert.equal(cn("px-2", false && "hidden", "text-xs"), "px-2 text-xs");
  assert.equal(cn("px-2", "px-4"), "px-4");
});
