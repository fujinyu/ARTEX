import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import { DocsTab } from "../_tabs/docs-tab.tsx";
import { docsTabReducer, initialDocsTabState } from "./docs-tab.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialDocsTabState) => actions.reduce(docsTabReducer, state);

const doc = (id, over = {}) => ({
  id,
  name: `note-${id}.md`,
  ext: ".md",
  to_context: true,
  size_bytes: 2048,
  created_at: "2027-01-01T08:00:00Z",
  ...over,
});

test("the list is null until the first load; an identical reload keeps the same state object", () => {
  assert.equal(initialDocsTabState.items, null);
  const items = [doc(1), doc(2)];
  const s = reduce([{ type: "listLoaded", items }]);
  assert.equal(s.items.length, 2);
  assert.equal(reduce([{ type: "listLoaded", items: structuredClone(items) }], s), s);
  assert.equal(reduce([{ type: "listLoaded", items: [doc(1)] }], s).items.length, 1);
});

test("a load failure surfaces in error and the next successful load clears it", () => {
  const failed = reduce([{ type: "failed", error: "task not found" }]);
  assert.equal(failed.error, "task not found");
  assert.equal(reduce([{ type: "listLoaded", items: [] }], failed).error, "");
});

test("starting an upload batch clears the previous per-file errors; settling records the failures", () => {
  const withErrors = reduce([
    { type: "request/started", key: "upload" },
    { type: "uploadsSettled", errors: [{ name: "big.pdf", error: "file exceeds 16 MiB" }] },
  ]);
  assert.equal(withErrors.uploadErrors.length, 1);
  assert.equal(withErrors.requests.upload.pending, true);

  const restarted = reduce([{ type: "request/started", key: "upload" }], withErrors);
  assert.deepEqual(restarted.uploadErrors, []);
  assert.equal(restarted.requests.upload.pending, true);

  const settled = reduce(
    [
      { type: "uploadsSettled", errors: [{ name: "a.docx", error: "unsupported document type" }] },
      { type: "request/finished", key: "upload" },
    ],
    restarted,
  );
  assert.equal(settled.requests.upload.pending, false);
  assert.equal(settled.uploadErrors[0].name, "a.docx");
});

test("opening or closing the delete dialog clears a previous remove error", () => {
  const failed = reduce([
    { type: "request/started", key: "remove" },
    { type: "request/failed", key: "remove", error: "project doc not found" },
  ]);
  assert.equal(failed.requests.remove.error, "project doc not found");
  const reopened = reduce([{ type: "removeTargetChanged", doc: doc(3) }], failed);
  assert.equal(reopened.removeTarget.id, 3);
  assert.equal(reopened.requests.remove.error, "");
  assert.equal(reduce([{ type: "removeTargetChanged", doc: null }], reopened).removeTarget, null);
});

test("the picker is multi-select and limited to the extensions the server accepts", () => {
  const html = renderToStaticMarkup(createElement(DocsTab, { taskId: "1" }));
  const input = html.match(/<input[^>]*type="file"[^>]*>/)?.[0] ?? "";
  assert.match(input, /accept="\.md,\.txt,\.csv,\.json,\.yaml,\.yml,\.docx,\.pdf"/);
  assert.match(input, /multiple/);
});
