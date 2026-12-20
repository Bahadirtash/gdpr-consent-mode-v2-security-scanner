# 🦀 GDPR Google Consent Mode v2, CMP & HTTP Security Headers Scanner (`100% Rust`)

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
