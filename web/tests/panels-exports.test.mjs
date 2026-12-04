// Structural guard for the split panels module: the barrel must keep
// re-exporting every panel (so "@/components/panels" callers never break), and
// each panel must stay in its own, reasonably small file.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";

const dir = new URL("../src/components/", import.meta.url);
const PANELS = [
  "FindingsPanel",
  "EvidencePanel",
  "ReportsPanel",
  "CoveragePanel",
  "EndpointsPanel",
  "ExplorerPanel",
  "IDORPanel",
  "TestsPanel",
  "AIAssistPanel",
];
const MAX_LINES = 500;
const read = (rel) => readFileSync(new URL(rel, dir), "utf8");
const lines = (text) => text.split("\n").length;

test("barrel re-exports all 9 panels from their own modules", () => {
  const barrel = read("panels.tsx");
  for (const name of PANELS) {
    const re = new RegExp(`export\\s*\\{\\s*${name}\\s*\\}\\s*from\\s*["']\\./panels/${name}["']`);
    assert.match(barrel, re, `panels.tsx must re-export ${name} from ./panels/${name}`);
  }
});

test("barrel stays thin (re-exports only, no implementation)", () => {
  const barrel = read("panels.tsx");
  assert.ok(lines(barrel) < 40, "panels.tsx should be a thin barrel");
  assert.doesNotMatch(barrel, /^\s*(import\b|(export\s+)?(function|interface|const|let|class)\b)/m);
});

for (const name of PANELS) {
  test(`${name}.tsx exists, exports ${name} and is under ${MAX_LINES} lines`, () => {
    const rel = `panels/${name}.tsx`;
    assert.ok(existsSync(new URL(rel, dir)), `${rel} is missing`);
    const text = read(rel);
    assert.match(text, new RegExp(`export function ${name}\\(`), `${rel} must export ${name}`);
    assert.ok(lines(text) < MAX_LINES, `${rel} has ${lines(text)} lines (limit ${MAX_LINES})`);
  });
}

test("shared.tsx exists and is under the line limit", () => {
  const rel = "panels/shared.tsx";
  assert.ok(existsSync(new URL(rel, dir)), `${rel} is missing`);
  assert.ok(lines(read(rel)) < MAX_LINES);
});

test("no panel module imports the barrel (avoids cycles)", () => {
  for (const name of [...PANELS, "shared", "PayloadDoctor"]) {
    const rel = `panels/${name}.tsx`;
    if (!existsSync(new URL(rel, dir))) continue;
    assert.doesNotMatch(read(rel), /from\s+["']@\/components\/panels["']/, `${rel} imports the barrel`);
  }
});
