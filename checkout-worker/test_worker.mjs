import test from "node:test";
import assert from "node:assert/strict";
import worker, { TARGET_ORIGIN } from "./worker.js";

test("GET / permanently redirects buy.nuclide-research.com to https://www.nuclide-research.com/", async () => {
  const req = new Request("https://buy.nuclide-research.com/", { method: "GET" });
  const res = await worker.fetch(req);
  assert.equal(res.status, 301);
  assert.equal(res.headers.get("Location"), `${TARGET_ORIGIN}/`);
});

test("GET /api/checkout redirects cleanly to open-source downloads with zero paywall", async () => {
  const req = new Request("https://buy.nuclide-research.com/api/checkout?sku=gem-pro", { method: "GET" });
  const res = await worker.fetch(req);
  assert.equal(res.status, 301);
  assert.equal(res.headers.get("Location"), `${TARGET_ORIGIN}/`);
});

test("GET /sample-audit-report.pdf redirects to direct download on www.nuclide-research.com", async () => {
  const req = new Request("https://buy.nuclide-research.com/sample-audit-report.pdf", { method: "GET" });
  const res = await worker.fetch(req);
  assert.equal(res.status, 301);
  assert.equal(res.headers.get("Location"), `${TARGET_ORIGIN}/downloads/sample-audit-report.pdf`);
});
