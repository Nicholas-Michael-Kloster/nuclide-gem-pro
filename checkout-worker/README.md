# Nuclide Research ||| · `buy.nuclide-research.com` Open-Source Redirect Worker

All commercial paywalls and Stripe Checkout flows have been retired. Every Nuclide Research tool, GEM Pro feature, `.gempack` security model bundle, and research paper is now 100% free and open source under **GNU GPL v3.0**.

## Live Behavior

- `GET https://buy.nuclide-research.com/sample-audit-report.pdf` -> `301` redirect to `https://www.nuclide-research.com/downloads/sample-audit-report.pdf`
- Any other path on `https://buy.nuclide-research.com/*` -> `301` redirect to `https://www.nuclide-research.com/`

## Test & Deploy

```bash
node --test test_worker.mjs
npx wrangler deploy
```

## Constitutional Scope

Computational research and security tooling only (`advisory_only=True`, `clinical_action_authorized=False`, `cure_claim=False`, `wet_lab_validation_required=True`, `sentience_claimed=False`, `zoe_clone_claimed=False`, `l5_agi_qualified=False`).
