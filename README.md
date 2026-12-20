# 🦀 GDPR Google Consent Mode v2, CMP & HTTP Security Headers Scanner (`100% Rust`)

<!-- BAHATECH-MULTI-CHANNEL-START -->
## Enterprise Offline License, Cloud API & AI Agent Endpoint

- **Full Offline Lifetime License (`$0/mo`, zero cloud upload):** [ConsentDoctor v2 — Google Consent Mode v2 Debugger & <4KB Banner — $149](https://omni.bahatechsoftware.com/google-consent-v2-fixer.html)  
  *Need all 14 compliance & cybersecurity suites + Chrome MV3 Extensions?* [Omni All-14 Master Pass — $499](https://omni.bahatechsoftware.com/#bundle)
- **Hosted Cloud API (Pay-Per-Event, zero setup):** [Apify Store — `bahatech/gdpr-consent-mode-v2-security-scanner`](https://apify.com/bahatech/gdpr-consent-mode-v2-security-scanner)
- **AI Agent Pay-Per-Call (`x402` v2 Base Mainnet USDC, PayAI Bazaar indexed):** [`https://bahatech-revenue-engine-5imrbgsjoq-ew.a.run.app`](https://bahatech-revenue-engine-5imrbgsjoq-ew.a.run.app)

### Run as a CI/CD GitHub Action (`$0`)
```yaml
name: Compliance Check
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Bahadirtash/gdpr-consent-mode-v2-security-scanner@v1
        with:
          target_url: "https://example.com"
```

<!-- BAHATECH-MULTI-CHANNEL-END -->

[![Bahadirtash/gdpr-consent-mode-v2-security-scanner MCP server](https://glama.ai/mcp/servers/Bahadirtash/gdpr-consent-mode-v2-security-scanner/badges/score.svg)](https://glama.ai/mcp/servers/Bahadirtash/gdpr-consent-mode-v2-security-scanner)

Deterministic **100% Pure Rust** EU GDPR / ePrivacy **Google Consent Mode v2**, Consent Management Platform (CMP), pre-consent tracker risk, and OWASP HTTP Security Header auditor + **Standby MCP Server (`/mcp`)**.

## Built For Digital Marketing Agencies, DPOs & DevSecOps
Google requires **Consent Mode v2** (`ad_user_data`, `ad_personalization`, `ad_storage`, `analytics_storage`) for EEA Google Ads remarketing and conversion modeling. Agencies use this Actor to audit 1,000+ prospect or client domains in minutes and generate high-converting compliance pitch reports.

## What Gets Audited Per URL
- **Google Consent Mode v2 Signals:** Detects `gtag('consent', 'default', ...)` and all 4 mandatory v2 parameters (`ad_user_data`, `ad_personalization`, `ad_storage`, `analytics_storage`).
- **CMP Vendor Fingerprinting:** Identifies Cookiebot, OneTrust, Usercentrics, Didomi, CookieYes, Iubenda, Osano, Complianz, Quantcast, and TrustArc.
- **Pre-Consent Tracker Audit:** Flags raw `GA4 / GTM`, `Meta Pixel`, `TikTok Pixel`, `Hotjar`, and `Clarity` scripts loaded without a CMP gate.
- **6 OWASP HTTP Security Headers:** Checks `Strict-Transport-Security (HSTS)`, `Content-Security-Policy (CSP)`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, and `Permissions-Policy`.

## Example Input JSON
```json
{
  "urls": [
    "https://omni.bahatechsoftware.com",
    "https://apify.com"
  ]
}
```

## Enterprise EU CRA & Cybersecurity Suite
Explore full offline EU Cyber Resilience Act SBOM & DLP engines at **[omni.bahatechsoftware.com](https://omni.bahatechsoftware.com/)**.

---

## Inspect & Test Online (Glama MCP Directory)

Inspect exported MCP tool schemas on [Glama MCP Servers](https://glama.ai/mcp/servers/Bahadirtash/gdpr-consent-mode-v2-security-scanner) or test JSON-RPC calls with [MCP Inspector](https://glama.ai/mcp/inspector).

<!-- BAHATECH-ECOSYSTEM-START -->

## Official Packages, Extensions & Pro License

- **crates.io (100% Pure Rust CLI):** `cargo install gdpr-consent-mode-v2-security-scanner` — [https://crates.io/crates/gdpr-consent-mode-v2-security-scanner](https://crates.io/crates/gdpr-consent-mode-v2-security-scanner)
- **Glama.ai MCP Directory:** [https://glama.ai/mcp/servers/@Bahadirtash/gdpr-consent-mode-v2-security-scanner](https://glama.ai/mcp/servers/@Bahadirtash/gdpr-consent-mode-v2-security-scanner)
- **Mozilla Firefox Add-on:** [https://addons.mozilla.org/en-US/firefox/addon/consent-mode-v2-extension/](https://addons.mozilla.org/en-US/firefox/addon/consent-mode-v2-extension/)
- **Open VSX (Cursor / Windsurf / VSCodium, Verified):** [https://open-vsx.org/extension/bahatech/consentdoctor-gdpr-v2](https://open-vsx.org/extension/bahatech/consentdoctor-gdpr-v2)
- **24/7 x402 v2 / MonetizedMCP Endpoint (Base USDC):** `https://bahatech-revenue-engine-5imrbgsjoq-ew.a.run.app/mcp`
- **Interactive Compliance Guide:** [https://omni.bahatechsoftware.com/guides/google-consent-mode-v2-gdpr-audit-guide.html](https://omni.bahatechsoftware.com/guides/google-consent-mode-v2-gdpr-audit-guide.html)
- **Instant Pro / Master Pass License (Polar.sh — Card / Apple Pay / Google Pay):** [Buy via Polar.sh](https://buy.polar.sh/polar_cl_c31oqV7mkGvLVGdrNDGdKRzjI3rPf2FE3MHw14KlAVG) • [All 15 Suites Storefront](https://omni.bahatechsoftware.com)

<!-- BAHATECH-ECOSYSTEM-END -->
