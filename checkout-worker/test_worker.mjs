import test from "node:test";
import assert from "node:assert/strict";
import {
  computeHmacSha256Hex,
  handleRequest,
  parseStripeSignatureHeader,
  timingSafeEqualHex,
  verifyStripeWebhookSignature
} from "./worker.js";

test("GET / serves strict-CSP Obsidian GEM Pro storefront HTML with zero em dashes", async () => {
  const req = new Request("https://nuclide-checkout-worker.example.workers.dev/", { method: "GET" });
  const res = await handleRequest(req, { STRIPE_PAYMENT_LINK_PRO: "https://buy.stripe.com/test_abc123" });
  assert.equal(res.status, 200);
  assert.match(res.headers.get("Content-Type") || "", /text\/html/);
  assert.match(res.headers.get("Content-Security-Policy") || "", /default-src 'none'/);
  const html = await res.text();
  assert.equal(html.includes("\u2014"), false);
  assert.equal(html.includes("Nuclide Research |||"), true);
  assert.equal(html.includes("0.9538 AUROC"), true);
  assert.equal(html.includes("/api/checkout?sku=gem-pro"), true);
  assert.equal(html.includes("/sample-audit-report.pdf"), true);
  assert.equal(html.includes('property="og:image"'), true);
});

test("GET /sample-audit-report.pdf, /sample-audit-findings.sarif.json, and /SHA384SUMS.sample-audit.txt serve verified outputs", async () => {
  const pdfRes = await handleRequest(new Request("https://buy.nuclide-research.com/sample-audit-report.pdf"), {});
  assert.equal(pdfRes.status, 200);
  assert.equal(pdfRes.headers.get("Content-Type"), "application/pdf");
  const pdfBuf = new Uint8Array(await pdfRes.arrayBuffer());
  assert.equal(new TextDecoder().decode(pdfBuf.slice(0, 5)), "%PDF-");
  assert.ok(pdfBuf.length > 35000);

  const sarifRes = await handleRequest(new Request("https://buy.nuclide-research.com/sample-audit-findings.sarif.json"), {});
  assert.equal(sarifRes.status, 200);
  const sarif = await sarifRes.json();
  assert.equal(sarif.version, "2.1.0");
  assert.ok(Array.isArray(sarif.runs) && sarif.runs.length >= 1);

  const sumsRes = await handleRequest(new Request("https://buy.nuclide-research.com/SHA384SUMS.sample-audit.txt"), {});
  assert.equal(sumsRes.status, 200);
  const sums = await sumsRes.text();
  assert.equal(sums.includes("nuclide-gem-sample-audit-report.pdf"), true);

  const offerRes = await handleRequest(new Request("https://buy.nuclide-research.com/audit-sprint-offer.pdf"), {});
  assert.equal(offerRes.status, 200);
  assert.equal(offerRes.headers.get("Content-Type"), "application/pdf");
  const offerBuf = new Uint8Array(await offerRes.arrayBuffer());
  assert.equal(new TextDecoder().decode(offerBuf.slice(0, 5)), "%PDF-");
  assert.ok(offerBuf.length > 35000);
});

test("GET /api/checkout supports Payment Links, SKU aliases, and B2B invoice fallback", async () => {
  const linkReq = new Request("https://nuclide-checkout-worker.example.workers.dev/api/checkout?sku=gem-pro&email=ciso@acme.com", {
    method: "GET"
  });
  const linkRes = await handleRequest(linkReq, {
    STRIPE_PAYMENT_LINK_PRO: "https://buy.stripe.com/test_pro_link"
  });
  assert.equal(linkRes.status, 303);
  assert.match(linkRes.headers.get("Location") || "", /^https:\/\/buy\.stripe\.com\/test_pro_link/);

  const fallbackReq = new Request("https://nuclide-checkout-worker.example.workers.dev/api/checkout?sku=audit-sprint", {
    method: "GET"
  });
  const fallbackRes = await handleRequest(fallbackReq, {});
  assert.equal(fallbackRes.status, 200);
  const fallbackHtml = await fallbackRes.text();
  assert.equal(fallbackHtml.includes("48-Hour Open-Weight Model"), true);
  assert.equal(fallbackHtml.includes("mailto:ablation@nuclide-research.com"), true);
});

test("GET /api/health returns healthy metadata without leaking secrets", async () => {
  const req = new Request("https://nuclide-checkout-worker.example.workers.dev/api/health", {
    method: "GET",
    headers: { Origin: "https://www.nuclide-research.com" }
  });
  const res = await handleRequest(req, {
    STRIPE_ACCOUNT_ID: "acct_1UiPEa2MZSYvNNCq",
    STRIPE_SECRET_KEY: "sk_test_dummy_never_echoed",
    STRIPE_WEBHOOK_SECRET: "whsec_dummy_never_echoed",
    STRIPE_PRICE_PRO: "price_pro_123",
    STRIPE_PRICE_TEAM: "price_team_456"
  });
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("Access-Control-Allow-Origin"), "https://www.nuclide-research.com");
  const text = await res.text();
  assert.equal(text.includes("sk_test_dummy"), false);
  assert.equal(text.includes("whsec_dummy"), false);
  const body = JSON.parse(text);
  assert.equal(body.ok, true);
  assert.equal(body.contract, "nuclide-store-checkout/v3");
  assert.deepEqual(body.configured_skus, ["workbench-pro", "workbench-team"]);
  assert.equal(body.constitutional.advisory_only, true);
  assert.equal(body.constitutional.clinical_action_authorized, false);
});

test("HMAC-SHA256 Stripe webhook signature verification accepts valid, rejects tampered and expired", async () => {
  const secret = "whsec_unit_test_signing_key_0123456789";
  const now = 1765720000;
  const payload = JSON.stringify({
    id: "evt_test_001",
    type: "checkout.session.completed",
    data: {
      object: {
        id: "cs_test_001",
        payment_status: "paid",
        amount_total: 29900,
        currency: "usd",
        metadata: { sku: "workbench-pro", order_ref: "NUC-2026-ABCDEF" }
      }
    }
  });
  const sig = await computeHmacSha256Hex(secret, `${now}.${payload}`);
  const header = `t=${now},v1=${sig}`;

  const parsed = parseStripeSignatureHeader(header);
  assert.equal(parsed.timestamp, now);
  assert.equal(parsed.signatures.length, 1);
  assert.equal(timingSafeEqualHex(sig, sig), true);
  assert.equal(timingSafeEqualHex(sig, "0".repeat(64)), false);

  const ok = await verifyStripeWebhookSignature(payload, header, secret, now + 10);
  assert.equal(ok.valid, true);

  const tampered = await verifyStripeWebhookSignature(payload + " ", header, secret, now + 10);
  assert.equal(tampered.valid, false);
  assert.equal(tampered.reason, "signature_mismatch");

  const expired = await verifyStripeWebhookSignature(payload, header, secret, now + 601);
  assert.equal(expired.valid, false);
  assert.equal(expired.reason, "timestamp_outside_tolerance");

  const req = new Request("https://nuclide-checkout-worker.example.workers.dev/api/webhook/stripe", {
    method: "POST",
    headers: { "Content-Type": "application/json", "Stripe-Signature": `t=${Math.floor(Date.now() / 1000)},v1=${await computeHmacSha256Hex(secret, `${Math.floor(Date.now() / 1000)}.${payload}`)}` },
    body: payload
  });
  const res = await handleRequest(req, { STRIPE_WEBHOOK_SECRET: secret });
  assert.equal(res.status, 200);
  const resJson = await res.json();
  assert.equal(resJson.handled, true);
  assert.equal(resJson.sku, "workbench-pro");
});

test("POST /api/checkout rejects unknown SKU and reports missing secrets cleanly", async () => {
  const badReq = new Request("https://nuclide-checkout-worker.example.workers.dev/api/checkout", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ sku: "unknown-sku" })
  });
  const badRes = await handleRequest(badReq, {});
  assert.equal(badRes.status, 400);

  const missingKeyReq = new Request("https://nuclide-checkout-worker.example.workers.dev/api/checkout", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ sku: "gem-pro", email: "eng@example.com" })
  });
  const missingKeyRes = await handleRequest(missingKeyReq, {});
  assert.equal(missingKeyRes.status, 503);
});
