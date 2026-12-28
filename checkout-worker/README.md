# nuclide-checkout-worker

Audited, zero-dependency Cloudflare Worker template for **Nuclide Workbench v1.0.0** Stripe Checkout session creation and HMAC-SHA256 webhook verification (`nuclide-store-checkout/v3`, Stripe account `acct_1UiPEa2MZSYvNNCq`).

Use Stripe **Payment Links** first for immediate zero-server checkout. Deploy this Worker only when you want dynamic Checkout session creation and automated webhook fulfillment.

---

## Endpoints

| Route | Method | Description |
| :--- | :---: | :--- |
| `/api/health` | `GET` | Returns service health, Stripe account ID, configured SKU list (never leaks secrets), and constitutional invariants. |
| `/api/checkout` | `POST` | Accepts JSON `{ "sku": "workbench-pro", "email": "...", "org": "...", "order_ref": "..." }` and returns `{ "ok": true, "url": "https://checkout.stripe.com/..." }`. |
| `/api/checkout` | `GET` | Query-parameter variant (`?sku=workbench-pro&email=...&ref=...`) that returns a `303 See Other` redirect to Stripe Hosted Checkout for strict-CSP static embeds. |
| `/api/webhook/stripe` | `POST` | Verifies `Stripe-Signature` (`HMAC-SHA256` via Web Crypto `crypto.subtle`, constant-time hex compare, 300s replay tolerance) and processes `checkout.session.completed`. |

### Supported SKUs

- `workbench-pro`: `Nuclide Workbench Pro (v1.x Individual)` (`$299` one-time, `STRIPE_PRICE_PRO`)
- `workbench-team`: `Nuclide Workbench Team (5 Seats + CI/CD)` (`$1,995/yr` recurring, `STRIPE_PRICE_TEAM`)
- `workbench-enterprise`: `Nuclide Workbench Enterprise (25-Seat Air-Gapped Site)` (`$6,000/yr` recurring, `STRIPE_PRICE_ENTERPRISE`)
- `audit-sprint`: `Air-Gapped AI Audit Sprint (Deposit)` (`$5,000` one-time, `STRIPE_PRICE_SPRINT`)

---

## Local Verification (Zero Secrets Required)

```bash
cd /home/cowboy/research/nuclide-checkout-worker
node --check worker.js
node --test test_worker.mjs
```

---

## Deployment Steps

1. Authenticate Wrangler:
   ```bash
   npx wrangler login
   ```
2. Configure secrets (never store API keys or webhook secrets in `wrangler.toml`):
   ```bash
   npx wrangler secret put STRIPE_SECRET_KEY
   npx wrangler secret put STRIPE_WEBHOOK_SECRET
   npx wrangler secret put STRIPE_PRICE_PRO
   npx wrangler secret put STRIPE_PRICE_TEAM
   npx wrangler secret put STRIPE_PRICE_ENTERPRISE
   npx wrangler secret put STRIPE_PRICE_SPRINT
   ```
3. Deploy:
   ```bash
   npx wrangler deploy
   ```
4. Wire the live Worker URL into `nuclide-research.com`:
   ```bash
   python3 /home/cowboy/research/nuclide-research.com/tools/set_stripe_links.py \
     --worker "https://nuclide-checkout-worker.<your-subdomain>.workers.dev/api/checkout"
   ```

---

## Constitutional & Security Boundary

- Zero secrets hardcoded in repository files.
- Strict CORS allowlist locked to `https://www.nuclide-research.com` and `https://nuclide-research.com`.
- Non-clinical computational scope: `advisory_only=True`, `clinical_action_authorized=False`, `cure_claim=False`, `wet_lab_validation_required=True`, `sentience_claimed=False`, `zoe_clone_claimed=False`, `l5_agi_qualified=False`.
