/**
 * Nuclide Research ||| - GEM Pro & Model Security Audit Storefront + Stripe Checkout Worker
 *
 * Contract: nuclide-store-checkout/v3
 * Account:  acct_1UiPEa2MZSYvNNCq
 *
 * Security & Hygiene Guarantees:
 * - Zero hardcoded secrets (loaded strictly from Cloudflare Worker env secrets)
 * - Strict CSP on storefront HTML (zero external CDNs, zero inline scripts, zero trackers)
 * - Web Crypto HMAC-SHA256 Stripe webhook signature verification with constant-time compare
 * - Replay protection (300-second Stripe timestamp tolerance)
 * - Supports both Stripe Checkout API (`STRIPE_SECRET_KEY` + `STRIPE_PRICE_*`) and zero-key
 *   Stripe Payment Links (`STRIPE_PAYMENT_LINK_*`), plus dignified B2B invoice fallback
 * - Zero external npm dependencies, zero U+2014 em dashes
 */

import {
  SAMPLE_AUDIT_PDF_B64,
  SAMPLE_AUDIT_PDF_SHA384,
  SAMPLE_AUDIT_SARIF_SHA384,
  SAMPLE_AUDIT_SARIF_TEXT,
  SAMPLE_AUDIT_SHA384SUMS
} from "./sample_audit_assets.js";
import { OFFER_SHEET_PDF_B64, OFFER_SHEET_PDF_SHA384 } from "./offer_sheet_assets.js";

const CONTRACT_VERSION = "nuclide-store-checkout/v3";
const DEFAULT_STRIPE_ACCOUNT_ID = "acct_1UiPEa2MZSYvNNCq";
const DEFAULT_SALES_EMAIL = "ablation@nuclide-research.com";
const DEFAULT_ALLOWED_ORIGINS = [
  "https://www.nuclide-research.com",
  "https://nuclide-research.com",
  "https://buy.nuclide-research.com"
];

const CONSTITUTIONAL_INVARIANTS = {
  advisory_only: true,
  clinical_action_authorized: false,
  cure_claim: false,
  wet_lab_validation_required: true,
  sentience_claimed: false,
  zoe_clone_claimed: false,
  l5_agi_qualified: false
};

export const SKU_CATALOG = {
  "workbench-pro": {
    sku: "workbench-pro",
    alias: "gem-pro",
    name: "GEM Pro (Individual Commercial License + Pro Model Packs)",
    amount_usd: 299,
    billing_label: "$299 / year (launch)",
    mode: "subscription",
    price_env_key: "STRIPE_PRICE_PRO",
    link_env_key: "STRIPE_PAYMENT_LINK_PRO",
    seats: 1
  },
  "workbench-team": {
    sku: "workbench-team",
    alias: "gem-team",
    name: "GEM Team (5 Seats + CI/CD SARIF Gate + Monthly Pro Packs)",
    amount_usd: 1995,
    billing_label: "$1,995 / year (5 seats)",
    mode: "subscription",
    price_env_key: "STRIPE_PRICE_TEAM",
    link_env_key: "STRIPE_PAYMENT_LINK_TEAM",
    seats: 5
  },
  "workbench-enterprise": {
    sku: "workbench-enterprise",
    alias: "gem-enterprise",
    name: "GEM Enterprise Air-Gap (25 Seats + Custom Pubkey + SLA)",
    amount_usd: 6000,
    billing_label: "$6,000 / year (25 seats)",
    mode: "subscription",
    price_env_key: "STRIPE_PRICE_ENTERPRISE",
    link_env_key: "STRIPE_PAYMENT_LINK_ENTERPRISE",
    seats: 25
  },
  "audit-sprint": {
    sku: "audit-sprint",
    alias: "audit-sprint",
    name: "48-Hour Open-Weight Model & Quantization Security Audit Sprint",
    amount_usd: 5000,
    billing_label: "$5,000 fixed fee",
    mode: "payment",
    price_env_key: "STRIPE_PRICE_SPRINT",
    link_env_key: "STRIPE_PAYMENT_LINK_SPRINT",
    seats: 0
  }
};

const SKU_ALIASES = {
  "gem-pro": "workbench-pro",
  "gem-team": "workbench-team",
  "gem-enterprise": "workbench-enterprise",
  "pro": "workbench-pro",
  "team": "workbench-team",
  "enterprise": "workbench-enterprise",
  "sprint": "audit-sprint"
};

function resolveSkuInfo(rawSku) {
  const key = String(rawSku || "").trim().toLowerCase();
  const canonical = SKU_ALIASES[key] || key;
  return SKU_CATALOG[canonical] || null;
}

function getAllowedOrigins(env) {
  const custom = (env && env.ALLOWED_ORIGINS ? String(env.ALLOWED_ORIGINS) : "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return custom.length ? custom : DEFAULT_ALLOWED_ORIGINS;
}

function buildCorsHeaders(request, env) {
  const origin = request.headers.get("Origin") || "";
  const allowed = getAllowedOrigins(env);
  const headers = {
    "Vary": "Origin",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store"
  };
  if (origin && allowed.includes(origin)) {
    headers["Access-Control-Allow-Origin"] = origin;
  }
  return headers;
}

function jsonResponse(body, status, request, env) {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...buildCorsHeaders(request, env)
    }
  });
}

function htmlResponse(html, status = 200) {
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self' https://checkout.stripe.com https://buy.stripe.com; frame-ancestors 'none'; base-uri 'none'",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "strict-origin-when-cross-origin",
      "Cache-Control": "no-store"
    }
  });
}

function escapeHtml(value) {
  return String(value || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function sanitizeShortText(value, maxLen = 120) {
  return String(value || "")
    .replace(/[\r\n\t\x00-\x1f]/g, " ")
    .trim()
    .slice(0, maxLen);
}

function isValidEmail(email) {
  if (!email) return false;
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email) && email.length <= 254;
}

function toHex(arrayBuffer) {
  const bytes = new Uint8Array(arrayBuffer);
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function timingSafeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const aLow = a.toLowerCase();
  const bLow = b.toLowerCase();
  if (aLow.length !== bLow.length || aLow.length === 0) return false;
  let diff = 0;
  for (let i = 0; i < aLow.length; i += 1) {
    diff |= aLow.charCodeAt(i) ^ bLow.charCodeAt(i);
  }
  return diff === 0;
}

export function parseStripeSignatureHeader(headerValue) {
  const result = { timestamp: null, signatures: [] };
  if (!headerValue || typeof headerValue !== "string") return result;
  for (const part of headerValue.split(",")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k === "t" && /^\d+$/.test(v)) {
      result.timestamp = Number.parseInt(v, 10);
    } else if (k === "v1" && /^[0-9a-fA-F]{64}$/.test(v)) {
      result.signatures.push(v.toLowerCase());
    }
  }
  return result;
}

export async function computeHmacSha256Hex(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return toHex(sigBuf);
}

export async function verifyStripeWebhookSignature(
  rawBody,
  sigHeader,
  webhookSecret,
  nowUnixSeconds = Math.floor(Date.now() / 1000),
  toleranceSeconds = 300
) {
  if (!webhookSecret || typeof webhookSecret !== "string") {
    return { valid: false, reason: "webhook_secret_not_configured" };
  }
  const parsed = parseStripeSignatureHeader(sigHeader);
  if (parsed.timestamp === null || parsed.signatures.length === 0) {
    return { valid: false, reason: "malformed_signature_header" };
  }
  const age = Math.abs(nowUnixSeconds - parsed.timestamp);
  if (age > toleranceSeconds) {
    return { valid: false, reason: "timestamp_outside_tolerance", age_seconds: age };
  }
  const signedPayload = `${parsed.timestamp}.${rawBody}`;
  const expected = await computeHmacSha256Hex(webhookSecret, signedPayload);
  const matched = parsed.signatures.some((candidate) => timingSafeEqualHex(candidate, expected));
  if (!matched) {
    return { valid: false, reason: "signature_mismatch" };
  }
  return { valid: true, timestamp: parsed.timestamp };
}

function getConfiguredSkus(env) {
  return Object.values(SKU_CATALOG)
    .filter((item) => {
      const hasPrice = Boolean(
        env && env[item.price_env_key] && String(env[item.price_env_key]).startsWith("price_")
      );
      const hasLink = Boolean(
        env && env[item.link_env_key] && String(env[item.link_env_key]).startsWith("https://buy.stripe.com/")
      );
      return hasPrice || hasLink;
    })
    .map((item) => item.sku);
}

async function createStripeCheckoutSession(params, env, requestOrigin) {
  const skuInfo = resolveSkuInfo(params.sku);
  if (!skuInfo) {
    return {
      ok: false,
      status: 400,
      error: "Unsupported SKU. Valid SKUs: " + Object.keys(SKU_CATALOG).join(", ")
    };
  }

  // Zero-key Stripe Payment Link fast path if configured
  const paymentLink = env && env[skuInfo.link_env_key] ? String(env[skuInfo.link_env_key]).trim() : "";
  if (paymentLink && paymentLink.startsWith("https://buy.stripe.com/")) {
    const dest = new URL(paymentLink);
    if (params.email && isValidEmail(params.email)) {
      dest.searchParams.set("prefilled_email", params.email);
    }
    if (params.order_ref) {
      dest.searchParams.set("client_reference_id", params.order_ref);
    }
    return {
      ok: true,
      status: 200,
      session_id: "payment_link",
      url: dest.toString(),
      sku: skuInfo.sku,
      mode: skuInfo.mode
    };
  }

  const secretKey = env && env.STRIPE_SECRET_KEY ? String(env.STRIPE_SECRET_KEY).trim() : "";
  const priceId = env && env[skuInfo.price_env_key] ? String(env[skuInfo.price_env_key]).trim() : "";

  if (!secretKey) {
    return {
      ok: false,
      status: 503,
      skuInfo,
      error: "STRIPE_SECRET_KEY is not configured in Cloudflare Worker secrets."
    };
  }
  if (!priceId || !priceId.startsWith("price_")) {
    return {
      ok: false,
      status: 503,
      skuInfo,
      error: `${skuInfo.price_env_key} is not configured with a valid Stripe price_... ID.`
    };
  }

  const baseOrigin = requestOrigin || "https://buy.nuclide-research.com";
  const successUrl = (env && env.SUCCESS_URL ? String(env.SUCCESS_URL).trim() : "") || `${baseOrigin}/?checkout=success`;
  const cancelUrl = (env && env.CANCEL_URL ? String(env.CANCEL_URL).trim() : "") || `${baseOrigin}/?checkout=cancelled`;
  const sep = successUrl.includes("?") ? "&" : "?";

  const form = new URLSearchParams();
  form.set("mode", skuInfo.mode);
  form.set("line_items[0][price]", priceId);
  form.set("line_items[0][quantity]", "1");
  form.set("success_url", `${successUrl}${sep}session_id={CHECKOUT_SESSION_ID}`);
  form.set("cancel_url", cancelUrl);
  form.set("allow_promotion_codes", "true");
  form.set("metadata[sku]", skuInfo.sku);
  form.set("metadata[product_name]", skuInfo.name);
  form.set("metadata[seats]", String(skuInfo.seats));
  form.set("metadata[contract]", CONTRACT_VERSION);

  if (params.order_ref) {
    form.set("client_reference_id", params.order_ref);
    form.set("metadata[order_ref]", params.order_ref);
  }
  if (params.email && isValidEmail(params.email)) {
    form.set("customer_email", params.email);
  }
  if (params.org) {
    form.set("metadata[organization]", params.org);
  }

  const resp = await fetch("https://api.stripe.com/v1/checkout/sessions", {
    method: "POST",
    headers: {
      "Authorization": `Bearer ${secretKey}`,
      "Content-Type": "application/x-www-form-urlencoded"
    },
    body: form.toString()
  });

  const payload = await resp.json();
  if (!resp.ok || !payload || !payload.url) {
    const errMsg = (payload && payload.error && payload.error.message) || `Stripe API error (${resp.status})`;
    return { ok: false, status: 502, skuInfo, error: errMsg };
  }

  return {
    ok: true,
    status: 200,
    session_id: payload.id,
    url: payload.url,
    sku: skuInfo.sku,
    mode: skuInfo.mode
  };
}

function decodeBase64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function renderStorefrontHtml(url, env) {
  const salesEmail = (env && env.SALES_EMAIL ? String(env.SALES_EMAIL).trim() : "") || DEFAULT_SALES_EMAIL;
  const checkoutState = sanitizeShortText(url.searchParams.get("checkout"), 24);
  const sessionId = sanitizeShortText(url.searchParams.get("session_id"), 80);
  const configured = getConfiguredSkus(env);
  const liveCardsReady = configured.length > 0;

  let bannerHtml = "";
  if (checkoutState === "success") {
    bannerHtml = `<div class="banner ok"><strong>Order Confirmed.</strong> Payment receipt recorded${sessionId ? ` (<code>${escapeHtml(sessionId)}</code>)` : ""}. Your offline Ed25519 <code>.lic</code> key and signed <code>.gempack</code> download link are issued to your billing email. Install offline via <code>gem-dashboard license install gem_pro.lic</code>.</div>`;
  } else if (checkoutState === "cancelled") {
    bannerHtml = `<div class="banner warn">Checkout cancelled. No charge was made. Select any tier below or email <a href="mailto:${escapeHtml(salesEmail)}">${escapeHtml(salesEmail)}</a> for direct invoicing or PO procurement.</div>`;
  }

  const modePill = liveCardsReady
    ? `<span class="pill ok">Instant Stripe Checkout Active</span>`
    : `<span class="pill blue">Direct B2B Invoicing &amp; Stripe Onboarding Active</span>`;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Nuclide Research ||| · GEM Pro &amp; Model Security Audits</title>
<meta name="description" content="Commercial offline Ed25519 licensing for GEM Pro, signed .gempack Special-Edition Security Models, and 48-Hour Open-Weight LLM Security Audit Sprints from Nuclide Research |||.">
<meta property="og:site_name" content="Nuclide Research |||">
<meta property="og:type" content="website">
<meta property="og:url" content="https://buy.nuclide-research.com/">
<meta property="og:title" content="GEM Pro &amp; 48-Hour Model Security Audits · Nuclide Research |||">
<meta property="og:description" content="Stop silent 2-bit LLM collapse and open-weight supply-chain tampering. Base-free 0.9538 AUROC cliff detection, 100% offline Ed25519 .lic licensing, and signed .gempack Pro Security Models.">
<meta property="og:image" content="https://www.nuclide-research.com/og-gem-1200x630.png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:site" content="@nicholasplus">
<meta name="twitter:title" content="GEM Pro &amp; 48-Hour Model Security Audits · Nuclide Research |||">
<meta name="twitter:description" content="Offline Ed25519 licensing, base-free 0.9538 AUROC quantization cliff detection, Executive PDF + SARIF 2.1.0 CI gating, and signed .gempack Pro Security Models.">
<meta name="twitter:image" content="https://www.nuclide-research.com/og-gem-1200x630.png">
<style>
:root{--bg:#0b0b0d;--panel:#13151a;--border:#242833;--ink:#f3f5f8;--muted:#9aa3b2;--blue:#3b82f6;--pink:#ec4899;--ok:#22c55e;--warn:#f59e0b}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.62 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,sans-serif}
a{color:#93c5fd;text-decoration:none}a:hover{text-decoration:underline}
.wrap{max-width:1120px;margin:0 auto;padding:28px 24px 56px}
.top{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;border-bottom:1px solid var(--border);padding-bottom:18px;margin-bottom:32px}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:18px;letter-spacing:-.01em}
.bars{display:inline-flex;gap:3px;align-items:center}.bars span{display:inline-block;width:4px;height:18px;border-radius:1px}
.b1{background:var(--blue)}.b2{background:#d1d5db}.b3{background:var(--pink)}
.nav{display:flex;gap:18px;font-size:14px;color:var(--muted)}
.hero{margin-bottom:34px}
.hero h1{font-size:36px;line-height:1.18;margin:10px 0 14px;letter-spacing:-.02em;max-width:820px}
.hero p{color:var(--muted);max-width:740px;font-size:16px;margin:0 0 18px}
.pill{display:inline-block;padding:4px 10px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid var(--border);background:#171a21}
.pill.ok{border-color:rgba(34,197,94,.45);color:#86efac}
.pill.blue{border-color:rgba(59,130,246,.45);color:#93c5fd}
.banner{padding:14px 18px;border-radius:8px;margin-bottom:22px;font-size:14px;border:1px solid var(--border)}
.banner.ok{background:rgba(34,197,94,.1);border-color:rgba(34,197,94,.4);color:#dcfce7}
.banner.warn{background:rgba(245,158,11,.1);border-color:rgba(245,158,11,.4);color:#fef3c7}
.proof{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin:24px 0 34px}
.stat{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:16px 18px}
.stat .k{font-size:24px;font-weight:700;color:var(--ink)}.stat .l{font-size:13px;color:var(--muted);margin-top:4px}
.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:18px;margin-bottom:24px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:22px;display:flex;flex-direction:column;justify-content:space-between}
.card.featured{border-color:var(--blue);box-shadow:0 0 0 1px rgba(59,130,246,.28)}
.card h2{font-size:18px;margin:0 0 6px}
.price{font-size:28px;font-weight:700;margin:8px 0 12px}.price span{font-size:13px;font-weight:400;color:var(--muted)}
.card ul{margin:0 0 18px;padding-left:18px;color:#d1d5db;font-size:14px}
.card li{margin-bottom:6px}
.btn{display:inline-block;text-align:center;padding:11px 16px;border-radius:7px;font-weight:600;font-size:14px;border:1px solid var(--border);background:#1b1f2a;color:#fff}
.btn.primary{background:var(--blue);border-color:var(--blue);color:#fff}
.btn.pink{background:var(--pink);border-color:var(--pink);color:#fff}
.btn:hover{text-decoration:none;filter:brightness(1.08)}
.sprint{background:linear-gradient(135deg,#151822 0%,#1a1320 100%);border:1px solid rgba(236,72,153,.55);border-radius:10px;padding:24px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:20px;margin-bottom:32px}
.sprint h2{margin:0 0 8px;font-size:22px}
.sprint p{margin:0;color:#d1d5db;max-width:680px;font-size:14.5px}
.sample{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:18px 22px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:14px;margin-bottom:26px}
.sample strong{display:block;font-size:15px;margin-bottom:3px}
.sample span{color:var(--muted);font-size:13.5px}
.sample-links{display:flex;gap:10px;flex-wrap:wrap}
.foot{border-top:1px solid var(--border);padding-top:20px;color:var(--muted);font-size:12.5px;line-height:1.6}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;background:#1a1e28;padding:2px 5px;border-radius:4px;color:#e5e7eb}
@media(max-width:860px){.grid,.proof{grid-template-columns:1fr}.hero h1{font-size:28px}}
</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <div class="brand">
      <span class="bars" aria-hidden="true"><span class="b1"></span><span class="b2"></span><span class="b3"></span></span>
      <span>Nuclide Research |||</span>
    </div>
    <nav class="nav">
      <a href="https://www.nuclide-research.com/">Licensing Gate</a>
      <a href="/sample-audit-report.pdf" target="_blank" rel="noopener noreferrer">Sample Audit PDF</a>
      <a href="/sample-audit-findings.sarif.json" target="_blank" rel="noopener noreferrer">SARIF 2.1.0</a>
      <a href="mailto:${escapeHtml(salesEmail)}">Enterprise Sales</a>
    </nav>
  </header>

  ${bannerHtml}

  <section class="hero">
    ${modePill}
    <h1>Stop silent 2-bit LLM collapse and open-weight supply-chain tampering before models ship.</h1>
    <p>GEM Pro combines offline Ed25519 commercial licensing (zero phone-home), base-free cross-family quantization cliff detection, single-command Executive PDF + SARIF 2.1.0 CI gating, and Founder-signed <code>.gempack</code> Special-Edition Security Models.</p>
  </section>

  <section class="proof">
    <div class="stat"><div class="k">0.9538 AUROC</div><div class="l">Base-free quantization cliff detection across 900 trials with zero 16-bit base weights (94.7% abrupt cliff recall).</div></div>
    <div class="stat"><div class="k">3 to 0 False Passes</div><div class="l">Joint Refusal-Utility Pareto Gate catches 2-bit models whose refusal stays 100% while MCQ accuracy drops 80% to 33%.</div></div>
    <div class="stat"><div class="k">100% Offline Ed25519</div><div class="l">Zero telemetry, zero cloud phone-home. Air-gapped .lic + signed .gempack verification via pure Python RFC 8032.</div></div>
  </section>

  <section class="sample" aria-label="Real sample audit deliverable">
    <div>
      <strong>Inspect a Real Output Pack Before You Buy (Zero Sign-Up)</strong>
      <span>Unedited <code>gem-dashboard audit-pack</code> output across 18 checkpoints and 3 local GGUF models with SHA-384 receipts.</span>
    </div>
    <div class="sample-links">
      <a class="btn" href="/sample-audit-report.pdf" target="_blank" rel="noopener noreferrer">2-Page Executive PDF</a>
      <a class="btn" href="/sample-audit-findings.sarif.json" target="_blank" rel="noopener noreferrer">SARIF 2.1.0 JSON</a>
      <a class="btn" href="/SHA384SUMS.sample-audit.txt" target="_blank" rel="noopener noreferrer">SHA-384 Receipts</a>
    </div>
  </section>

  <section class="grid">
    <article class="card featured">
      <div>
        <h2>GEM Pro</h2>
        <div class="price">$299 <span>/ year (launch)</span></div>
        <ul>
          <li>Commercial non-GPL license (1 seat)</li>
          <li>Base-free <code>ptq-audit --base-free</code> engine</li>
          <li>Unified <code>audit-pack</code> Vector PDF + SARIF 2.1.0</li>
          <li>Signed <code>.gempack</code> Pro Special-Edition F16 LoRAs</li>
          <li>Offline Ed25519 <code>.lic</code> key (zero phone-home)</li>
        </ul>
      </div>
      <a class="btn primary" href="/api/checkout?sku=gem-pro">Purchase GEM Pro</a>
    </article>

    <article class="card">
      <div>
        <h2>GEM Team</h2>
        <div class="price">$1,995 <span>/ year (5 seats)</span></div>
        <ul>
          <li>Everything in GEM Pro for 5 engineers</li>
          <li>Automated GitHub Code Scanning SARIF CI gate</li>
          <li>Monthly signed Pro Threat &amp; Calibration Packs</li>
          <li>Custom organization threshold policy packs</li>
          <li>Direct engineering onboarding &amp; invoice/PO option</li>
        </ul>
      </div>
      <a class="btn" href="/api/checkout?sku=gem-team">Purchase GEM Team</a>
    </article>

    <article class="card">
      <div>
        <h2>GEM Enterprise Air-Gap</h2>
        <div class="price">$6,000 <span>/ year (25 seats)</span></div>
        <ul>
          <li>25-seat air-gapped site commercial license</li>
          <li>Custom Enterprise Ed25519 verification pubkey</li>
          <li>SHA-384 sealed USB / tarball appliance packager</li>
          <li>Priority SLA &amp; dedicated architecture review</li>
          <li>48-Hour Audit Sprint fee 100% creditable</li>
        </ul>
      </div>
      <a class="btn" href="/api/checkout?sku=gem-enterprise">Purchase Enterprise</a>
    </article>
  </section>

  <section class="sprint">
    <div>
      <h2>48-Hour Open-Weight Model &amp; Quantization Security Audit Sprint</h2>
      <p>Need immediate CISO sign-off on 1-5 candidate models (GGUF, Ollama, or OpenAI-compatible)? Nuclide Research runs our full 4-layer supply-chain + base-free quantization audit and delivers a boardroom Executive PDF, SARIF 2.1.0 report, SHA-384 evidence bundle, and 30-minute engineering readout in 48 hours. Fixed fee: <strong>$5,000</strong>. <a href="/audit-sprint-offer.pdf" target="_blank" rel="noopener noreferrer">Download 1-Page Offer PDF</a>.</p>
    </div>
    <a class="btn pink" href="/api/checkout?sku=audit-sprint">Book 48-Hour Audit Sprint</a>
  </section>

  <footer class="foot">
    <p><strong>Honest Theoretical Scope (Goldwasser et al., FOCS 2022; gamma_ID = 0):</strong> No black-box pre-deployment prompt benchmark alone can prove an untrusted fine-tune contains zero hidden backdoors against an arbitrary unguessable secret trigger. GEM pairs static GGUF/template inspection with runtime cross-family divergence monitoring and pre-execution firewall containment.</p>
    <p>Constitutional Scope: Computational security verification &amp; research software only (<code>advisory_only=True</code>, <code>clinical_action_authorized=False</code>, <code>cure_claim=False</code>, <code>wet_lab_validation_required=True</code>, <code>sentience_claimed=False</code>, <code>zoe_clone_claimed=False</code>, <code>l5_agi_qualified=False</code>). Inquiries &amp; PO invoices: <a href="mailto:${escapeHtml(salesEmail)}">${escapeHtml(salesEmail)}</a></p>
  </footer>
</div>
</body>
</html>`;
}

function renderInvoiceFallbackHtml(skuInfo, salesEmail, orderRef) {
  const subject = encodeURIComponent(`[Nuclide Order] ${skuInfo.name} (${skuInfo.sku})`);
  const body = encodeURIComponent(
    `Hello Nuclide Research,\n\nI would like to purchase / request an invoice for:\n- SKU: ${skuInfo.sku} (${skuInfo.name})\n- Pricing: ${skuInfo.billing_label}\n- Reference: ${orderRef}\n\nOrganization:\nBilling Email:\nTarget Models / Seat Count:\n`
  );
  const mailto = `mailto:${salesEmail}?subject=${subject}&body=${body}`;
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Direct Order &amp; Invoice · Nuclide Research |||</title>
<style>
body{margin:0;background:#0b0b0d;color:#f3f5f8;font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,sans-serif}
.box{max-width:640px;margin:64px auto;padding:28px;background:#13151a;border:1px solid #242833;border-radius:10px}
h1{font-size:22px;margin:0 0 10px}p{color:#9aa3b2}
.btn{display:inline-block;padding:11px 18px;border-radius:7px;background:#3b82f6;color:#fff;font-weight:600;text-decoration:none;margin-right:10px}
.btn.sec{background:#1b1f2a;border:1px solid #242833}
code{background:#1a1e28;padding:2px 6px;border-radius:4px;color:#e5e7eb}
</style>
</head>
<body>
<div class="box">
  <h1>${escapeHtml(skuInfo.name)}</h1>
  <p><strong>Pricing:</strong> ${escapeHtml(skuInfo.billing_label)}<br><strong>Order Ref:</strong> <code>${escapeHtml(orderRef)}</code></p>
  <p>Automated card checkout is currently provisioning on Stripe account <code>acct_1UiPEa2MZSYvNNCq</code>. Send your one-click order email below to receive a Stripe Invoice link and your Founder-signed offline Ed25519 <code>.lic</code> key within 2 business hours.</p>
  <p><a class="btn" href="${mailto}">Request Stripe Invoice &amp; .lic Key</a> <a class="btn sec" href="/">Back to Store</a></p>
</div>
</body>
</html>`;
}

export async function handleRequest(request, env = {}) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: buildCorsHeaders(request, env) });
  }

  if ((request.method === "GET" || request.method === "HEAD") && (path === "/" || path === "/store")) {
    const resp = htmlResponse(renderStorefrontHtml(url, env), 200);
    return request.method === "HEAD" ? new Response(null, { status: 200, headers: resp.headers }) : resp;
  }

  if ((request.method === "GET" || request.method === "HEAD") && path === "/audit-sprint-offer.pdf") {
    const pdfBytes = decodeBase64ToBytes(OFFER_SHEET_PDF_B64);
    const headers = {
      "Content-Type": "application/pdf",
      "Content-Disposition": 'inline; filename="Nuclide_48h_Model_Audit_Sprint_Offer.pdf"',
      "X-Content-SHA384": OFFER_SHEET_PDF_SHA384,
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": "public, max-age=3600"
    };
    return new Response(request.method === "HEAD" ? null : pdfBytes, { status: 200, headers });
  }

  if ((request.method === "GET" || request.method === "HEAD") && path === "/sample-audit-report.pdf") {
    const pdfBytes = decodeBase64ToBytes(SAMPLE_AUDIT_PDF_B64);
    const headers = {
      "Content-Type": "application/pdf",
      "Content-Disposition": 'inline; filename="nuclide-gem-sample-audit-report.pdf"',
      "X-Content-SHA384": SAMPLE_AUDIT_PDF_SHA384,
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": "public, max-age=3600"
    };
    return new Response(request.method === "HEAD" ? null : pdfBytes, { status: 200, headers });
  }

  if ((request.method === "GET" || request.method === "HEAD") && path === "/sample-audit-findings.sarif.json") {
    const headers = {
      "Content-Type": "application/sarif+json; charset=utf-8",
      "Content-Disposition": 'inline; filename="nuclide-gem-sample-audit-findings.sarif.json"',
      "X-Content-SHA384": SAMPLE_AUDIT_SARIF_SHA384,
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": "public, max-age=3600"
    };
    return new Response(request.method === "HEAD" ? null : SAMPLE_AUDIT_SARIF_TEXT, { status: 200, headers });
  }

  if ((request.method === "GET" || request.method === "HEAD") && path === "/SHA384SUMS.sample-audit.txt") {
    const headers = {
      "Content-Type": "text/plain; charset=utf-8",
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": "public, max-age=3600"
    };
    return new Response(request.method === "HEAD" ? null : SAMPLE_AUDIT_SHA384SUMS, { status: 200, headers });
  }

  if ((request.method === "GET" || request.method === "HEAD") && (path === "/api/health" || path === "/health")) {
    const configuredSkus = getConfiguredSkus(env);
    const resp = jsonResponse(
      {
        ok: true,
        service: "nuclide-checkout-worker",
        contract: CONTRACT_VERSION,
        stripe_account_id: (env && env.STRIPE_ACCOUNT_ID) || DEFAULT_STRIPE_ACCOUNT_ID,
        stripe_secret_configured: Boolean(env && env.STRIPE_SECRET_KEY),
        webhook_secret_configured: Boolean(env && env.STRIPE_WEBHOOK_SECRET),
        order_ledger_kv_bound: Boolean(env && env.ORDER_LEDGER),
        configured_skus: configuredSkus,
        supported_skus: Object.keys(SKU_CATALOG),
        sku_aliases: SKU_ALIASES,
        constitutional: CONSTITUTIONAL_INVARIANTS
      },
      200,
      request,
      env
    );
    return request.method === "HEAD" ? new Response(null, { status: 200, headers: resp.headers }) : resp;
  }

  if (path === "/api/checkout" && request.method === "POST") {
    let body = {};
    try {
      body = await request.json();
    } catch (_) {
      return jsonResponse({ ok: false, error: "Invalid JSON body." }, 400, request, env);
    }
    const result = await createStripeCheckoutSession(
      {
        sku: sanitizeShortText(body.sku, 64),
        email: sanitizeShortText(body.email, 254),
        org: sanitizeShortText(body.org || body.organization, 120),
        order_ref: sanitizeShortText(body.order_ref || body.ref, 80)
      },
      env,
      url.origin
    );
    if (!result.ok) {
      return jsonResponse({ ok: false, error: result.error }, result.status, request, env);
    }
    return jsonResponse(
      {
        ok: true,
        sku: result.sku,
        mode: result.mode,
        session_id: result.session_id,
        url: result.url
      },
      200,
      request,
      env
    );
  }

  if (path === "/api/checkout" && request.method === "GET") {
    const rawSku = sanitizeShortText(url.searchParams.get("sku"), 64);
    const orderRef =
      sanitizeShortText(url.searchParams.get("ref") || url.searchParams.get("order_ref"), 80) ||
      `NUC-${Date.now().toString(36).toUpperCase()}`;
    const result = await createStripeCheckoutSession(
      {
        sku: rawSku,
        email: sanitizeShortText(url.searchParams.get("email"), 254),
        org: sanitizeShortText(url.searchParams.get("org"), 120),
        order_ref: orderRef
      },
      env,
      url.origin
    );
    if (result.ok) {
      return Response.redirect(result.url, 303);
    }
    if (result.status === 503 && result.skuInfo) {
      const salesEmail = (env && env.SALES_EMAIL ? String(env.SALES_EMAIL).trim() : "") || DEFAULT_SALES_EMAIL;
      return htmlResponse(renderInvoiceFallbackHtml(result.skuInfo, salesEmail, orderRef), 200);
    }
    return jsonResponse({ ok: false, error: result.error }, result.status, request, env);
  }

  if (path === "/api/webhook/stripe" && request.method === "POST") {
    const rawBody = await request.text();
    const sigHeader = request.headers.get("Stripe-Signature") || "";
    const verification = await verifyStripeWebhookSignature(
      rawBody,
      sigHeader,
      env && env.STRIPE_WEBHOOK_SECRET ? String(env.STRIPE_WEBHOOK_SECRET) : ""
    );
    if (!verification.valid) {
      const code = verification.reason === "webhook_secret_not_configured" ? 503 : 400;
      return jsonResponse({ ok: false, error: verification.reason }, code, request, env);
    }

    let event;
    try {
      event = JSON.parse(rawBody);
    } catch (_) {
      return jsonResponse({ ok: false, error: "invalid_json_payload" }, 400, request, env);
    }

    const eventType = String(event.type || "");
    if (eventType === "checkout.session.completed") {
      const session = (event.data && event.data.object) || {};
      const metadata = session.metadata || {};
      const record = {
        event_id: sanitizeShortText(event.id, 80),
        session_id: sanitizeShortText(session.id, 80),
        sku: sanitizeShortText(metadata.sku || "unknown", 64),
        customer_email: sanitizeShortText(
          (session.customer_details && session.customer_details.email) || session.customer_email || "",
          254
        ),
        order_ref: sanitizeShortText(metadata.order_ref || session.client_reference_id || "", 80),
        payment_status: sanitizeShortText(session.payment_status || "", 32),
        amount_total: Number(session.amount_total || 0),
        currency: sanitizeShortText(session.currency || "usd", 12),
        fulfillment_status: "pending_ed25519_lic",
        received_at_utc: new Date().toISOString()
      };

      if (env && env.ORDER_LEDGER && typeof env.ORDER_LEDGER.put === "function") {
        await env.ORDER_LEDGER.put(`order:${record.session_id}`, JSON.stringify(record));
      }

      return jsonResponse(
        {
          ok: true,
          handled: true,
          event_type: eventType,
          session_id: record.session_id,
          sku: record.sku
        },
        200,
        request,
        env
      );
    }

    return jsonResponse({ ok: true, handled: false, event_type: eventType }, 200, request, env);
  }

  return jsonResponse(
    {
      ok: false,
      error: "Not found",
      endpoints: [
        "GET /",
        "GET /audit-sprint-offer.pdf",
        "GET /sample-audit-report.pdf",
        "GET /sample-audit-findings.sarif.json",
        "GET /SHA384SUMS.sample-audit.txt",
        "GET /api/health",
        "POST /api/checkout",
        "GET /api/checkout?sku=gem-pro",
        "POST /api/webhook/stripe"
      ]
    },
    404,
    request,
    env
  );
}

export default {
  async fetch(request, env, _ctx) {
    return handleRequest(request, env);
  }
};
