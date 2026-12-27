
## v0.4.2 — Hybrid RAG + Sponsorship Integration (COMPLETE)
- [x] BuyMeACoffee Bronze tier LIVE → https://buymeacoffee.com/0aic
- [x] Official QR code added to repo (assets/bmc_qr.png)
- [x] Sponsors section + badge added to README.md
- [x] Sponsor Mode node added to LangGraph (priority RAG + early-access)
- [ ] Full Hybrid RAG node (faiss + live collectors)
NIST: AU-6, IR-4


## v0.4.2 — Hybrid RAG + Sponsorship Integration (COMPLETE)
- [x] BuyMeACoffee Bronze tier LIVE → https://buymeacoffee.com/0aic
- [x] Official QR code added (`assets/bmc_qr.png`)
- [x] Sponsors + Funding section added to README.md (BuyMeACoffee + Open Collective + GitHub Sponsors)
- [x] Sponsor Mode node added to LangGraph (priority RAG + early-access)
- [ ] Full Hybrid RAG node (faiss + live collectors)
NIST: AU-6, IR-4

## v0.4.2 — Hybrid RAG + Sponsorship Integration (COMPLETE)
- [x] BuyMeACoffee Bronze tier LIVE → https://buymeacoffee.com/0aic
- [x] Official QR code added (`assets/bmc_qr.png`)
- [x] Full Funding section in README.md (BuyMeACoffee + Open Collective + GitHub Sponsors badge)
- [x] Sponsor Mode node added to LangGraph (priority RAG + early-access)
- [ ] Full Hybrid RAG node (faiss + live collectors)
NIST: AU-6, IR-4

## v0.4.2 — Hybrid RAG + Sponsorship Integration (COMPLETE)
- [x] BuyMeACoffee Bronze tier LIVE → https://buymeacoffee.com/0aic
- [x] Official QR code added (`assets/bmc_qr.png`)
- [x] Full Funding section in README.md (BuyMeACoffee + Open Collective + GitHub Sponsors badges)
- [x] Sponsor Mode node added to LangGraph (priority RAG + early-access)
- [ ] Full Hybrid RAG node (faiss + live collectors)
NIST: AU-6, IR-4

## v0.4.13 (May 2026) — Completed

- ✅ Enhanced `rails_cloudflare_recon.py` collector
  - Cloudflare detection + cf-ray
  - Security headers analysis
  - robots.txt + .well-known/security.txt checks
  - Response time measurement
- ✅ Integrated into `exchange_webapp_auditor` mode
- ✅ Full LangGraph flow tested successfully on real targets (app.mona.co)

## Phase 2: Structured adversarial curriculum from PeachFuzz

- [x] Import the PeachFuzz Hancock chat export at `data/fuzz/hancock_fuzz_v1.jsonl`
- [x] Preserve `metadata.weight`, `metadata.severity`, and `metadata.category`
- [x] Add a loader/sampler that mixes pentest, CVE, and fuzz records by ratio
- [x] Document the pipeline in `docs/fuzz-training-pipeline.md`
- [x] Validate curriculum JSONL with `python -m hancock_fuzz_curriculum validate`

Safety: fuzzing stays local-only / owned-target only. Generated payloads are for defensive parser, validation, and model robustness training. No unauthorized target execution.
