import test from "node:test";
import assert from "node:assert/strict";
import worker, { TARGET_ORIGIN } from "./worker.js";

test("buy.nuclide-research.com permanently redirects all storefront and checkout paths to www.nuclide-research.com", async () => {
  for (const p of ["/", "/api/checkout?sku=gem-pro", "/pricing", "/audit-sprint-offer.pdf"]) {
    const resp = await worker.fetch(new Request(`https://buy.nuclide-research.com${p}`));
    assert.equal(resp.status, 301, `Expected 301 for ${p}`);
    assert.equal(resp.headers.get("Location"), `${TARGET_ORIGIN}/`);
  }
});

test("legacy sample audit deliverable URLs 301 redirect to first-party /downloads/ on www.nuclide-research.com", async () => {
  for (const [src, dst] of [
    ["/sample-audit-report.pdf", "/downloads/sample-audit-report.pdf"],
    ["/sample-audit-findings.sarif.json", "/downloads/sample-audit-findings.sarif.json"],
    ["/SHA384SUMS.sample-audit.txt", "/downloads/SHA384SUMS.sample-audit.txt"]
  ]) {
    const resp = await worker.fetch(new Request(`https://buy.nuclide-research.com${src}`));
    assert.equal(resp.status, 301);
    assert.equal(resp.headers.get("Location"), `${TARGET_ORIGIN}${dst}`);
  }
});
