mod guard;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const EVENT_NAME: &str = "gdpr_security_scanned";

fn sha256_hex(b: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b);
    h.finalize().iter().map(|x| format!("{:02x}", x)).collect()
}

pub fn analyze_consent_and_headers(url: &str, raw_resp: &str) -> Value {
    let low = raw_resp.to_ascii_lowercase();
    let has_hsts = low.contains("strict-transport-security:");
    let has_csp = low.contains("content-security-policy:");
    let has_xfo = low.contains("x-frame-options:");
    let has_xcto = low.contains("x-content-type-options:");
    let has_ref_pol = low.contains("referrer-policy:");
    let has_perm_pol = low.contains("permissions-policy:");

    let has_consent_default = low.contains("gtag('consent'") || low.contains("gtag(\"consent\"") || low.contains("\"consent\",\"default\"");
    let has_v2_signals = low.contains("ad_user_data") && low.contains("ad_personalization");
    let has_ga4_or_gtm = low.contains("googletagmanager.com") || low.contains("google-analytics.com");

    let cmp_vendors: &[(&str, &str)] = &[
        ("Cookiebot", "cookiebot.com"),
        ("OneTrust", "onetrust.com"),
        ("Usercentrics", "usercentrics.eu"),
        ("Complianz", "complianz"),
        ("CookieYes", "cookieyes.com"),
        ("Didomi", "didomi.io"),
        ("Iubenda", "iubenda.com"),
        ("Osano", "osano.com"),
    ];
    let detected_cmp = cmp_vendors
        .iter()
        .find(|(_, sig)| low.contains(sig))
        .map(|(name, _)| *name)
        .unwrap_or("None / Custom");

    let mut score = 40u32;
    if has_hsts { score += 12; }
    if has_csp { score += 12; }
    if has_xfo || has_csp { score += 6; }
    if has_xcto { score += 6; }
    if has_ref_pol { score += 4; }
    if !has_ga4_or_gtm || (has_consent_default && has_v2_signals) {
        score += 20;
    } else if detected_cmp != "None / Custom" {
        score += 10;
    }

    let gcm_v2_status = if has_consent_default && has_v2_signals {
        "CONSENT_MODE_V2_VERIFIED"
    } else if has_ga4_or_gtm {
        "AT_RISK_GA4_ADS_WITHOUT_V2_SIGNALS"
    } else {
        "NO_GOOGLE_ADS_TRACKERS_DETECTED"
    };

    json!({
        "url": url,
        "securityAndPrivacyScore": if raw_resp.is_empty() { 0 } else { score.min(100) },
        "consentModeV2Status": gcm_v2_status,
        "detectedCmpVendor": detected_cmp,
        "hasAdUserDataSignal": low.contains("ad_user_data"),
        "hasAdPersonalizationSignal": low.contains("ad_personalization"),
        "hasHsts": has_hsts,
        "hasCsp": has_csp,
        "hasXFrameOptions": has_xfo,
        "hasXContentTypeOptions": has_xcto,
        "hasReferrerPolicy": has_ref_pol,
        "hasPermissionsPolicy": has_perm_pol
    })
}

pub fn scan_live_site(raw: &str) -> Value {
    let t = raw.trim();
    let url = if t.starts_with("http://") || t.starts_with("https://") {
        t.to_string()
    } else {
        format!("https://{t}")
    };
    let resp = guard::safe_curl(&url, "Mozilla/5.0 (compatible; BahaTechConsentDoctor/1.0)", 10, false, true);
    analyze_consent_and_headers(&url, &resp)
}

fn charge_apify_events(count: usize) {
    if count == 0 { return; }
    let (Ok(token), Ok(run_id)) = (std::env::var("APIFY_TOKEN"), std::env::var("APIFY_ACTOR_RUN_ID")) else { return; };
    let ns = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let idem = &sha256_hex(format!("{run_id}:{ns}").as_bytes())[..32];
    let body = json!({ "eventName": EVENT_NAME, "count": count }).to_string();
    let cfg = format!(
        "header = \"Authorization: Bearer {}\"\nheader = \"idempotency-key: {idem}\"\nheader = \"Content-Type: application/json\"\n",
        token.replace('"', "")
    );
    let url = format!("https://api.apify.com/v2/actor-runs/{run_id}/charge");
    if let Ok(mut c) = Command::new("/usr/bin/curl")
        .args(["-sS", "--max-time", "8", "-X", "POST", "-K", "-", "-d", &body, &url])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
    {
        if let Some(mut s) = c.stdin.take() { let _ = s.write_all(cfg.as_bytes()); }
        let _ = c.wait();
    }
}

fn run_batch_actor() -> bool {
    let origin = std::env::var("APIFY_META_ORIGIN").unwrap_or_default();
    if origin.eq_ignore_ascii_case("STANDBY") { return false; }
    let (Ok(ds_id), Ok(kvs_id), Ok(token)) = (
        std::env::var("APIFY_DEFAULT_DATASET_ID"),
        std::env::var("APIFY_DEFAULT_KEY_VALUE_STORE_ID"),
        std::env::var("APIFY_TOKEN"),
    ) else { return false; };

    let auth = format!("header = \"Authorization: Bearer {}\"\n", token.replace('"', ""));
    let in_url = format!("https://api.apify.com/v2/key-value-stores/{kvs_id}/records/INPUT");
    let mut input_val = Value::Null;
    if let Ok(mut c) = Command::new("/usr/bin/curl")
        .args(["-sS", "--max-time", "8", "-K", "-", &in_url])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
    {
        if let Some(mut s) = c.stdin.take() { let _ = s.write_all(auth.as_bytes()); }
        if let Ok(o) = c.wait_with_output() { input_val = serde_json::from_slice(&o.stdout).unwrap_or(Value::Null); }
    }

    let mut urls: Vec<String> = input_val
        .get("urls")
        .and_then(|a| a.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).filter(|s| !s.trim().is_empty()).collect())
        .unwrap_or_default();
    if urls.is_empty() {
        urls.push("https://omni.bahatechsoftware.com".into());
    }

    let rows: Vec<Value> = urls.iter().take(100).map(|u| scan_live_site(u)).collect();
    let payload = serde_json::to_string(&rows).unwrap_or_else(|_| "[]".into());
    let ds_url = format!("https://api.apify.com/v2/datasets/{ds_id}/items");
    if let Ok(mut c) = Command::new("/usr/bin/curl")
        .args(["-sS", "--max-time", "15", "-X", "POST", "-K", "-", "-H", "Content-Type: application/json", "-d", &payload, &ds_url])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
    {
        if let Some(mut s) = c.stdin.take() { let _ = s.write_all(auth.as_bytes()); }
        let _ = c.wait();
    }
    charge_apify_events(rows.len());
    true
}

fn handle_http(mut stream: TcpStream) {
    let mut reader = BufReader::new(&stream);
    let mut first = String::new();
    if reader.read_line(&mut first).unwrap_or(0) == 0 { return; }
    let mut parts = first.trim().split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");
    let mut content_len = 0usize;
    let mut gw_secret = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" { break; }
        if line.to_ascii_lowercase().starts_with("x-mcpize-proxy-secret:") { gw_secret = line.splitn(2, ':').nth(1).unwrap_or("").trim().to_string(); }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") { content_len = v.trim().parse().unwrap_or(0); }
        }
    }
    let mut body = vec![0u8; content_len.min(1024 * 1024)];
    if content_len > 0 { let _ = reader.read_exact(&mut body); }

    let send = |st: &mut TcpStream, code: u16, txt: &str| {
        let r = format!("HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{txt}", txt.len());
        let _ = st.write_all(r.as_bytes());
    };

    if method == "GET" {
        send(&mut stream, 200, r#"{"service":"gdpr-consent-mode-v2-security-scanner","status":"ready","engine":"100% Rust"}"#);
        return;
    }
    if method == "POST" && path.starts_with("/mcp") && !guard::gateway_allows(&gw_secret) {
        send(&mut stream, 401, r#"{"error":"unauthorized gateway"}"#);
        return;
    }
    if method == "POST" && path.starts_with("/mcp") {
        let rpc: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        let m = rpc.get("method").and_then(|s| s.as_str()).unwrap_or("");
        let id = rpc.get("id").cloned().unwrap_or(Value::Null);
        let resp = match m {
            "initialize" => json!({"jsonrpc":"2.0","id":id,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"gdpr-consent-mode-v2-security-scanner","version":"1.0.0"}}}),
            "tools/list" => json!({"jsonrpc":"2.0","id":id,"result":{"tools":[{"name":"scan_consent_and_security_headers","description":"Audit a website for Google Consent Mode v2 signals, CMP banner vendor, and OWASP HTTP security headers.","inputSchema":{"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}}]}}),
            "tools/call" => {
                let u = rpc.pointer("/params/arguments/url").and_then(|s| s.as_str()).unwrap_or("https://omni.bahatechsoftware.com");
                let res = scan_live_site(u);
                charge_apify_events(1);
                json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"text","text":serde_json::to_string_pretty(&res).unwrap_or_default()}]}})
            }
            _ => json!({"jsonrpc":"2.0","id":id,"result":{}}),
        };
        send(&mut stream, 200, &resp.to_string());
        return;
    }
    send(&mut stream, 404, r#"{"error":"Not found"}"#);
}

fn main() {
    if run_batch_actor() { return; }
    let port = std::env::var("ACTOR_STANDBY_PORT").or_else(|_| std::env::var("PORT")).ok().and_then(|s| s.parse::<u16>().ok()).unwrap_or(8080);
    let listener = TcpListener::bind(format!("0.0.0.0:{port}")).expect("bind");
    for s in listener.incoming().flatten() { std::thread::spawn(|| handle_http(s)); }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_consent_v2_and_hsts() {
        let raw = "HTTP/2 200\r\nStrict-Transport-Security: max-age=31536000\r\n\r\n<script>gtag('consent','default',{ad_user_data:'denied',ad_personalization:'denied'});</script>";
        let res = analyze_consent_and_headers("https://shop.eu", raw);
        assert_eq!(res["consentModeV2Status"], "CONSENT_MODE_V2_VERIFIED");
        assert_eq!(res["hasHsts"], true);
    }
}
