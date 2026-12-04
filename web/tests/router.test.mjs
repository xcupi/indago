// Unit tests for the pure route logic in src/lib/router.tsx.
//
// Node cannot strip types from .tsx, so the REAL source file is transpiled
// with the project's own TypeScript compiler (already a devDependency) and
// loaded as an ES module. Its "react" import is swapped for an inert stub —
// only the hooks use React, and the hooks are not exercised here.
import { test, before } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import ts from "typescript";

let router;

before(async () => {
  const src = await readFile(new URL("../src/lib/router.tsx", import.meta.url), "utf8");
  let js = ts.transpileModule(src, {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX },
    fileName: "router.tsx",
  }).outputText;
  const reactImport = /import\s*\{[^}]*\}\s*from\s*["']react["'];?/;
  assert.match(js, reactImport, "router.tsx no longer imports from react the expected way");
  js = js.replace(reactImport, "const useEffect = () => {}; const useState = (v) => [v, () => {}];");
  router = await import("data:text/javascript;base64," + Buffer.from(js).toString("base64"));
});

test("parseRoute splits hash path segments", () => {
  assert.deepEqual(router.parseRoute("#/scans/abc123"), ["scans", "abc123"]);
  assert.deepEqual(router.parseRoute("#scans/abc123"), ["scans", "abc123"]);
});

test("parseRoute ignores the query string and empty segments", () => {
  assert.deepEqual(router.parseRoute("#/scans/abc?tab=findings"), ["scans", "abc"]);
  assert.deepEqual(router.parseRoute("#//scans//abc/"), ["scans", "abc"]);
});

test("parseRoute of an empty hash is the root route", () => {
  assert.deepEqual(router.parseRoute(""), []);
  assert.deepEqual(router.parseRoute("#"), []);
  assert.deepEqual(router.parseRoute("#/"), []);
});

test("parseQuery reads hash query parameters", () => {
  const q = router.parseQuery("#/findings?project=x&tab=reports");
  assert.equal(q.get("project"), "x");
  assert.equal(q.get("tab"), "reports");
});

test("parseQuery with no query is empty", () => {
  assert.equal(router.parseQuery("#/scans").toString(), "");
  assert.equal(router.parseQuery("").toString(), "");
});

test("navigate normalizes the target into a #/ hash", () => {
  const prev = globalThis.window;
  try {
    for (const [to, want] of [
      ["scans", "#/scans"],
      ["/scans/1", "#/scans/1"],
      ["#/settings", "#/settings"],
    ]) {
      globalThis.window = { location: { hash: "" }, dispatchEvent() {} };
      router.navigate(to);
      assert.equal(globalThis.window.location.hash, want);
    }
  } finally {
    globalThis.window = prev;
  }
});

test("navigate to the current hash re-dispatches hashchange", () => {
  const prevWin = globalThis.window;
  const prevEvt = globalThis.HashChangeEvent;
  const events = [];
  try {
    globalThis.HashChangeEvent = class extends Event {};
    globalThis.window = { location: { hash: "#/scans" }, dispatchEvent: (e) => events.push(e.type) };
    router.navigate("/scans");
    assert.deepEqual(events, ["hashchange"]);
    assert.equal(globalThis.window.location.hash, "#/scans");
  } finally {
    globalThis.window = prevWin;
    globalThis.HashChangeEvent = prevEvt;
  }
});
