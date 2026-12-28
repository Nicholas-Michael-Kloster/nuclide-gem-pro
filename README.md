# Nuclide Research ||| · GEM Pro Open-Source Release & Security Model Tooling

**100% FREE & OPEN SOURCE (GNU GPL v3.0) - ALL PREVIOUSLY PAYWALLED GEM PRO FEATURES & `.gempack` SECURITY MODEL TOOLING ARE NOW PUBLIC.**

All commercial paywalls, Stripe Checkout gates, and paid `.lic` locks have been retired. Every previously gated GEM Pro feature in [`LLM-Research-Dashboard`](https://github.com/Nicholas-Michael-Kloster/LLM-Research-Dashboard) (base-free quantization cliff auditing, Executive PDF + SARIF 2.1.0 audit packs, batch fleet vetting, and signed `.gempack` model packs) is now unlocked by default under **GNU GPL v3.0** (`LICENSE`).

> **Key Hygiene Rule:** Private Ed25519 signing keys (`~/.config/nuclide-founder/*.key`), API tokens, and customer PII are never committed into this repository.

---

## 1. Free Direct Downloads & Open-Source Releases

- **Direct Downloads Portal:** [https://www.nuclide-research.com/](https://www.nuclide-research.com/)
- **Redirected Former Storefront:** `https://buy.nuclide-research.com/` now permanently (`301`) redirects to `https://www.nuclide-research.com/` with zero Stripe checkout.
- **Open-Source GEM Repository:** [https://github.com/Nicholas-Michael-Kloster/LLM-Research-Dashboard](https://github.com/Nicholas-Michael-Kloster/LLM-Research-Dashboard)
- **Open-Access Papers Archive:** [https://papers.nuclide-research.com/](https://papers.nuclide-research.com/)
- **Signed `.gempack` Special-Edition Security Models (Apache-2.0 Qwen2.5-0.5B F16 LoRAs):**
  - `gem-pro-security-2027.01.gempack` (Template-Auditor + RedTeam-Attacker + Bicameral-OS F16 LoRAs)
  - `gem-pro-starter-2027.01.gempack` (Bicameral-OS + Nuclide CMO F16 LoRAs)
  - Published free under this repository's GitHub Releases (`v2027.01-open-source`) and directly on `https://www.nuclide-research.com/downloads/`.

## 2. Verify & Install a Signed `.gempack` Offline (Zero License Key Required)

```bash
gem-dashboard pro-pack verify ./gem-pro-security-2027.01.gempack --json
gem-dashboard pro-pack install ./gem-pro-security-2027.01.gempack --json
gem-dashboard pro-pack list --json
```

All `.gempack` archives verify offline via pure-Python RFC 8032 Ed25519 + SHA-384 member hashes with zero commercial license gate and zero phone-home telemetry.

## 3. Repository Contents

- `checkout-worker/` - Cloudflare Worker redirecting legacy `buy.nuclide-research.com/*` links to `https://www.nuclide-research.com/` (`node --test checkout-worker/test_worker.mjs`).
- `scripts/build_pro_pack.py` - Open-source `.gempack` packager and offline Ed25519 manifest signer.
- `scripts/train_gem_pro_security_models.py` - Reproducible F16 LoRA training pipeline for `Qwen/Qwen2.5-0.5B-Instruct` (Apache-2.0 base).
- `scripts/build_compiled_pro_release.py` - Deterministic SHA-384 release bundler.
- `scripts/issue_customer_license.py` - Optional offline Ed25519 attestation `.lic` generator.
- `SHA384SUMS.txt` - Deterministic SHA-384 integrity manifest for tracked source files.

## 4. Constitutional Scope

Computational security verification and open research software only (`advisory_only=True`, `clinical_action_authorized=False`, `cure_claim=False`, `wet_lab_validation_required=True`, `sentience_claimed=False`, `zoe_clone_claimed=False`, `l5_agi_qualified=False`).
