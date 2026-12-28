# Nuclide Research ||| · GEM Pro Private Commercial Vault (`nuclide-gem-pro`)

**PRIVATE REPOSITORY - COMMERCIAL DISTRIBUTION & FOUNDER FULFILLMENT ONLY.**

This private vault holds Nuclide Research's commercial fulfillment toolchain, Stripe Checkout Worker (`checkout-worker/`), Founder Ed25519 `.lic` issuance scripts (`scripts/issue_customer_license.py`), and signed `.gempack` Pro Special-Edition Model Pack builder (`scripts/build_pro_pack.py`).

> **Security Rule:** NEVER commit Ed25519 private signing keys (`~/.config/nuclide-founder/nuclide_ed25519_signing.key`), Stripe API secrets (`sk_live_*`, `whsec_*`), customer PII, or signed customer `.lic` files into this repository.

---

## 1. Live Commercial Storefront & Stripe Checkout (`checkout-worker/`)

- **Live Cloudflare Worker URL:** `https://nuclide-checkout-worker.nicholas-256.workers.dev/`
- **Stripe Account:** `acct_1UiPEa2MZSYvNNCq`
- **Cloudflare KV Order Ledger:** `ORDER_LEDGER` (`59afe8dc0f5d4954bc6b28b6f5fa26f5`)

### Activate Instant Credit-Card Checkout (2 Minutes - Zero API Keys Required)
Create 4 Stripe Payment Links in your Stripe Dashboard (`acct_1UiPEa2MZSYvNNCq`) and set them via Wrangler secrets:
```bash
cd checkout-worker
npx wrangler secret put STRIPE_PAYMENT_LINK_PRO         # $299/yr GEM Pro
npx wrangler secret put STRIPE_PAYMENT_LINK_TEAM        # $1,995/yr GEM Team (5 seats)
npx wrangler secret put STRIPE_PAYMENT_LINK_ENTERPRISE  # $6,000/yr GEM Enterprise (25 seats)
npx wrangler secret put STRIPE_PAYMENT_LINK_SPRINT      # $3,500-$5,000 48-Hour Audit Sprint
```

### Or Activate Full Dynamic Stripe Checkout + HMAC-SHA256 Webhook Fulfillment
```bash
cd checkout-worker
npx wrangler secret put STRIPE_SECRET_KEY
npx wrangler secret put STRIPE_WEBHOOK_SECRET
npx wrangler secret put STRIPE_PRICE_PRO
npx wrangler secret put STRIPE_PRICE_TEAM
npx wrangler secret put STRIPE_PRICE_ENTERPRISE
npx wrangler secret put STRIPE_PRICE_SPRINT
```

---

## 2. Issue an Offline Ed25519 Commercial `.lic` Key for a Paying Customer

```bash
python3 scripts/issue_customer_license.py \
  --customer "Acme AI Security" \
  --tier pro \
  --days 365 \
  --seats 1 \
  --out ~/.config/nuclide-founder/issued/acme_pro.lic
```

Customer installs completely offline (zero phone-home):
```bash
gem-dashboard license install acme_pro.lic
gem-dashboard license status --json
```

---

## 3. Build & Sign a Private `.gempack` Special-Edition Pro Model Pack

```bash
python3 scripts/build_pro_pack.py \
  --pack-id gem-pro-security-2027-01 \
  --version 2027.01 \
  --title "GEM Pro Special-Edition Security LoRA Pack (2027.01)" \
  --base-model "Qwen/Qwen2.5-0.5B-Instruct" \
  --base-license "Apache-2.0" \
  --model /path/to/private_f16_lora.gguf \
  --out ~/.config/nuclide-founder/pro_packs/gem-pro-security-2027.01.gempack
```

Customer verifies and installs offline (hard-gated behind valid Ed25519 Pro `.lic`):
```bash
gem-dashboard pro-pack install gem-pro-security-2027.01.gempack
gem-dashboard pro-pack list --json
```

---

## Constitutional Scope
Computational security verification and research tooling only (`advisory_only=True`, `clinical_action_authorized=False`, `cure_claim=False`, `wet_lab_validation_required=True`, `sentience_claimed=False`, `zoe_clone_claimed=False`, `l5_agi_qualified=False`).
