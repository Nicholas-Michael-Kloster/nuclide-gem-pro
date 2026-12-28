# Nuclide Research ||| · GEM Pro Private Commercial Vault (`nuclide-gem-pro`)

**PRIVATE REPOSITORY - COMMERCIAL DISTRIBUTION & FOUNDER FULFILLMENT ONLY.**

This private vault holds Nuclide Research's commercial fulfillment toolchain, Stripe Checkout Worker (`checkout-worker/`), Founder Ed25519 `.lic` issuance scripts (`scripts/issue_customer_license.py`), and signed `.gempack` Pro Special-Edition Model Pack builder (`scripts/build_pro_pack.py`).

> **Security Rule:** NEVER commit Ed25519 private signing keys (`~/.config/nuclide-founder/nuclide_ed25519_signing.key`), Stripe API secrets (`sk_live_*`, `whsec_*`), customer PII, or signed customer `.lic` files into this repository.

---

## 1. Live Commercial Storefront & Stripe Checkout (`checkout-worker/`)

- **Live Branded Storefront:** `https://buy.nuclide-research.com/` (backed by `nuclide-checkout-worker`)
- **Live Hard Front-Door Paywall:** `https://www.nuclide-research.com/` (`PAYWALL_FRONTDOOR_MODE="true"`)
- **Stripe Account:** `acct_1UiPEa2MZSYvNNCq`
- **Cloudflare KV Order Ledger:** `ORDER_LEDGER` (`59afe8dc0f5d4954bc6b28b6f5fa26f5`)

### Active Stripe Payment Links (`4/4` Live)
```bash
cd checkout-worker
npx wrangler secret put STRIPE_PAYMENT_LINK_PRO         # $299/yr GEM Pro
npx wrangler secret put STRIPE_PAYMENT_LINK_TEAM        # $1,995/yr GEM Team (5 seats)
npx wrangler secret put STRIPE_PAYMENT_LINK_ENTERPRISE  # $6,000/yr GEM Enterprise (25 seats)
npx wrangler secret put STRIPE_PAYMENT_LINK_SPRINT      # $5,000 48-Hour Audit Sprint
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

## 4. Train Pro Special-Edition F16 Security LoRAs & Sync to Private Google Cloud Drive

Zero proprietary weights are uploaded to Hugging Face (`audit-hf-zero` enforces `total_models_found == 0`). All weights and signed `.gempack` bundles live strictly inside `~/.config/nuclide-founder/model_vault/` (`0700`, outside git) and private Google Workspace Drive (`gdrive:05 - Code, Repos & Backups/Nuclide-Private-Model-Vault`).

```bash
python3 scripts/train_gem_pro_security_models.py --epochs 4 --layers 8 --pack-version 2027.01 --resume
python3 scripts/sync_private_model_vault.py push
python3 scripts/sync_private_model_vault.py audit-hf-zero
```

---

## 5. Build a Compiled Native Cython `.so` Commercial Release Tarball

Packages GEM Pro with all 4 commercial crown-jewel modules (`licensing`, `pro_model_pack`, `client_audit_pack`, `ptq_audit`) compiled to stripped native x86_64 `.so` binaries (zero plaintext `.py` Pro source), bundled with the signed `.gempack` and inner `SHA384SUMS.bundle.txt`:

```bash
python3 scripts/build_compiled_pro_release.py \
  --customer "Acme AI Security" \
  --version v2.8.0 \
  --mode cython \
  --license ~/.config/nuclide-founder/issued/acme_pro.lic \
  --pro-pack ~/.config/nuclide-founder/model_vault/pro_packs/gem-pro-security-2027.01.gempack
```

---

## Constitutional Scope
Computational security verification and research tooling only (`advisory_only=True`, `clinical_action_authorized=False`, `cure_claim=False`, `wet_lab_validation_required=True`, `sentience_claimed=False`, `zoe_clone_claimed=False`, `l5_agi_qualified=False`).
