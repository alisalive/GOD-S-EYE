//! JavaScript bundle analysis (v3): endpoint discovery, hardcoded-secret
//! detection (values are masked before they reach any report) and source-map
//! exposure.
//!
//! Everything is fetched from the in-scope target through the scope-guarded
//! `HttpClient`.

use regex::Regex;
use serde_json::{json, Value};
use std::sync::OnceLock;

use crate::core::{EngagementState, Finding, Severity};
use crate::http::{HttpClient, HttpRequest};
use crate::util::trunc_chars;

const MAX_SCRIPTS: usize = 10;
const MAX_SCRIPT_BYTES: usize = 512 * 1024;
const MAX_ENDPOINTS: usize = 200;

fn script_src_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)<script[^>]*\bsrc\s*=\s*["']([^"']+)["']"#).unwrap()
    })
}

fn rel_endpoint_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"["'`](/[A-Za-z0-9_\-./?=&%:{}]{2,120})["'`]"#).unwrap())
}

fn abs_url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"https?://[A-Za-z0-9._\-]+(?::\d+)?(?:/[A-Za-z0-9_\-./?=&%:{}]*)?"#).unwrap()
    })
}

struct SecretPattern {
    kind: &'static str,
    regex: &'static str,
    severity: Severity,
    cvss: f64,
}

const SECRET_PATTERNS_RAW: [(&str, &str, u8, f64); 9] = [
    ("AWS access key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", 0, 9.1),
    ("Google API key", r"\bAIza[0-9A-Za-z_\-]{30,}\b", 1, 8.1),
    ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{20,}\b", 1, 8.1),
    ("GitHub fine-grained PAT", r"\bgithub_pat_[A-Za-z0-9_]{20,}\b", 1, 8.1),
    ("Slack token", r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b", 1, 8.1),
    ("Stripe live secret key", r"\bsk_live_[0-9a-zA-Z]{20,}\b", 0, 9.1),
    ("Private key", r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", 0, 9.1),
    ("JWT", r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b", 2, 5.3),
    (
        "Hardcoded credential-like string",
        r#"(?i)(?:api[_-]?key|apikey|secret|token|password|passwd|pwd)["']?\s*[:=]\s*["']([A-Za-z0-9_\-./+=]{16,})["']"#,
        1,
        8.1,
    ),
];

fn secret_patterns() -> Vec<SecretPattern> {
    SECRET_PATTERNS_RAW
        .iter()
        .map(|(kind, rx, sev, cvss)| SecretPattern {
            kind,
            regex: rx,
            severity: match sev {
                0 => Severity::Critical,
                1 => Severity::High,
                2 => Severity::Medium,
                _ => Severity::Medium,
            },
            cvss: *cvss,
        })
        .collect()
}

/// Mask a secret for display: first 4 + "…" + last 4 (never the full value).
pub fn mask_secret(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 8 {
        return "…".to_string();
    }
    let first: String = chars[..4].iter().collect();
    let last: String = chars[chars.len() - 4..].iter().collect();
    format!("{first}…{last}")
}

fn looks_placeholder(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    const PLACEHOLDERS: [&str; 9] = [
        "example", "your_", "your-", "xxxx", "changeme", "placeholder", "insert", "todo",
        "dummy",
    ];
    if PLACEHOLDERS.iter().any(|p| lower.contains(p)) {
        return true;
    }
    // Repeated single character (e.g. "aaaaaaaaaaaaaaaa")
    lower.chars().all(|c| c == lower.chars().next().unwrap_or('\0'))
}

/// Extract same-host script URLs referenced by an HTML document.
pub fn extract_script_urls(base_url: &str, html: &str) -> Vec<String> {
    let base = match url::Url::parse(base_url) {
        Ok(u) => u,
        Err(_) => return Vec::new(),
    };
    let base_host = base.host_str().unwrap_or("").to_ascii_lowercase();
    let mut out: Vec<String> = Vec::new();
    for cap in script_src_re().captures_iter(html) {
        let src = cap[1].trim();
        if src.is_empty() || src.starts_with("data:") || src.starts_with("javascript:") {
            continue;
        }
        let Ok(joined) = base.join(src) else {
            continue;
        };
        if joined.scheme() != "http" && joined.scheme() != "https" {
            continue;
        }
        if joined.host_str().unwrap_or("").to_ascii_lowercase() != base_host {
            continue; // same-host only
        }
        let s = joined.to_string();
        if !out.contains(&s) {
            out.push(s);
        }
        if out.len() >= MAX_SCRIPTS {
            break;
        }
    }
    out
}

fn is_static_asset(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let clean = lower.split('?').next().unwrap_or("");
    const EXTS: [&str; 14] = [
        ".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".woff", ".woff2", ".ttf", ".ico",
        ".eot", ".bmp", ".mp4", ".webp",
    ];
    EXTS.iter().any(|e| clean.ends_with(e))
}

/// Extract candidate endpoints (relative paths + absolute URLs) from JS source.
pub fn extract_endpoints(base_url: &str, js: &str) -> Vec<String> {
    let base_host = url::Url::parse(base_url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
        .unwrap_or_default();
    let mut out: Vec<String> = Vec::new();
    let mut push = |value: String| {
        if out.len() < MAX_ENDPOINTS && !out.contains(&value) {
            out.push(value);
        }
    };
    for cap in rel_endpoint_re().captures_iter(js) {
        let path = cap[1].to_string();
        if path.starts_with("//") || is_static_asset(&path) {
            continue;
        }
        push(path);
    }
    for m in abs_url_re().find_iter(js) {
        let url = m.as_str().trim_end_matches(['.', ',', ';']).to_string();
        let host = url::Url::parse(&url)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
            .unwrap_or_default();
        // Same-host absolute URLs only: third-party CDN/library URLs are noise.
        if host == base_host && !is_static_asset(&url) {
            push(url);
        }
    }
    out
}

/// A secret found in a script; the raw value is kept only for masking.
#[derive(Clone, Debug)]
pub struct FoundSecret {
    pub kind: String,
    pub masked: String,
    pub raw: String,
    pub file: String,
    pub severity: Severity,
    pub cvss: f64,
}

/// Scan one JS text for secrets (masked output; raw kept only in-process).
pub fn scan_secrets(js: &str, file: &str) -> Vec<FoundSecret> {
    let mut out: Vec<FoundSecret> = Vec::new();
    for pat in secret_patterns() {
        let Ok(re) = Regex::new(pat.regex) else {
            continue;
        };
        for cap in re.captures_iter(js) {
            let raw = if cap.len() > 1 && cap.get(1).is_some() {
                cap[1].to_string()
            } else {
                cap[0].to_string()
            };
            if raw.len() < 8 {
                continue;
            }
            // Only the generic credential-like pattern needs placeholder
            // filtering: structured key formats (AKIA…, sk_live_…, PEM) are
            // specific enough that an "EXAMPLE" suffix is still a key material
            // indicator.
            if pat.kind == "Hardcoded credential-like string" && looks_placeholder(&raw) {
                continue;
            }
            if out.iter().any(|s| s.raw == raw) {
                continue;
            }
            out.push(FoundSecret {
                kind: pat.kind.to_string(),
                masked: mask_secret(&raw),
                raw,
                file: file.to_string(),
                severity: pat.severity,
                cvss: pat.cvss,
            });
            if out.len() >= 50 {
                return out;
            }
        }
    }
    out
}

pub struct JsAnalysis {
    pub scripts_fetched: usize,
    pub endpoints: Vec<String>,
    pub secrets: Vec<FoundSecret>,
    pub findings: Vec<Finding>,
}

/// Fetch the page and its same-host scripts and analyze them.
pub async fn analyze_js(client: &HttpClient, base_url: &str) -> JsAnalysis {
    let mut findings: Vec<Finding> = Vec::new();
    let mut endpoints: Vec<String> = Vec::new();
    let mut secrets: Vec<FoundSecret> = Vec::new();
    let mut scripts_fetched = 0usize;

    let page = client
        .send(HttpRequest::get(base_url).timeout_secs(5.0).follow(true))
        .await;
    if page.error.is_some() {
        return JsAnalysis {
            scripts_fetched,
            endpoints,
            secrets,
            findings,
        };
    }
    let html = page.text();
    let page_url = if page.final_url.is_empty() {
        base_url.to_string()
    } else {
        page.final_url.clone()
    };
    let script_urls = extract_script_urls(&page_url, &html);

    for script_url in &script_urls {
        let resp = client
            .send(
                HttpRequest::get(script_url)
                    .timeout_secs(5.0)
                    .follow(true)
                    .max_body(MAX_SCRIPT_BYTES),
            )
            .await;
        if resp.error.is_some() || resp.status != 200 {
            continue;
        }
        scripts_fetched += 1;
        let js = resp.text();
        let script_final = if resp.final_url.is_empty() {
            script_url.clone()
        } else {
            resp.final_url.clone()
        };
        for ep in extract_endpoints(&script_final, &js) {
            if endpoints.len() < MAX_ENDPOINTS && !endpoints.contains(&ep) {
                endpoints.push(ep);
            }
        }
        for s in scan_secrets(&js, script_url) {
            if !secrets.iter().any(|x| x.raw == s.raw) {
                secrets.push(s);
            }
        }
        // Source map exposure check.
        let map_url = format!("{script_url}.map");
        let map = client
            .send(
                HttpRequest::get(&map_url)
                    .timeout_secs(3.0)
                    .follow(true)
                    .max_body(256 * 1024),
            )
            .await;
        if map.error.is_none() && map.status == 200 {
            let body = map.text();
            if body.contains("\"mappings\"") || body.contains("\"sources\"") {
                findings.push(
                    Finding::new(
                        format!("Source map exposed: {}", trunc_chars(script_url, 80)),
                        Severity::Low,
                        format!(
                            "A JavaScript source map is publicly downloadable at {map_url}. It can reveal original source code, comments and internal endpoints."
                        ),
                    )
                    .evidence(format!("HTTP 200 from {map_url} (contains source map JSON)"))
                    .mitre("Discovery", "T1083 - File and Directory Discovery")
                    .remediation("Disable source map generation for production builds or restrict .map files to internal users.")
                    .cvss(3.7)
                    .confidence("confirmed")
                    .verify(format!("curl -sI '{map_url}'"))
                    .phase("web"),
                );
            }
        }
    }

    for s in &secrets {
        findings.push(
            Finding::new(
                format!("Secret exposed in JavaScript: {} ({})", s.kind, s.masked),
                s.severity,
                format!(
                    "A {} was found hardcoded in a JavaScript bundle served to clients ({}). Value (masked): {}.",
                    s.kind, s.file, s.masked
                ),
            )
            .evidence(format!("File: {} | Match: {}", s.file, s.masked))
            .mitre("Credential Access", "T1552.001 - Credentials In Files")
            .remediation("Remove the secret from client-side code, rotate/revoke it immediately, and move the call to a server-side proxy.")
            .cvss(s.cvss)
            .confidence("confirmed")
            .verify(format!(
                "curl -s '{}' | grep -o '{}' | head -1",
                s.file.replace('\'', "%27"),
                s.raw.chars().take(6).collect::<String>()
            ))
            .phase("web"),
        );
    }

    if !endpoints.is_empty() {
        let sample: Vec<String> = endpoints.iter().take(40).cloned().collect();
        findings.push(
            Finding::new(
                format!("JavaScript analysis: {} endpoint(s) discovered", endpoints.len()),
                Severity::Info,
                format!(
                    "{} endpoint(s) were extracted from {} JavaScript bundle(s) served by the application. Review them for undocumented/admin APIs.",
                    endpoints.len(),
                    scripts_fetched
                ),
            )
            .evidence(format!(
                "Endpoints (sample): {}",
                trunc_chars(&sample.join(", "), 1200)
            ))
            .mitre("Discovery", "T1083 - File and Directory Discovery")
            .remediation("Remove debug/admin references from production bundles and require authorization on every API route.")
            .confidence("confirmed")
            .phase("web"),
        );
    }

    JsAnalysis {
        scripts_fetched,
        endpoints,
        secrets,
        findings,
    }
}

/// Run JS analysis for every web service in `state`, store results in
/// `state.js_data` and append findings. Returns the number of JS files analyzed.
pub async fn run_js_analysis(state: &mut EngagementState, client: &HttpClient) -> usize {
    let mut urls: Vec<String> = Vec::new();
    for (_, w) in &state.recon_data.web {
        if !w.url.is_empty() && !urls.contains(&w.url) {
            urls.push(w.url.clone());
        }
    }
    let mut all_endpoints: Vec<String> = Vec::new();
    let mut secret_count = 0usize;
    let mut findings_count = 0usize;
    let mut scripts_total = 0usize;
    let mut secret_summaries: Vec<Value> = Vec::new();

    for url in &urls {
        let analysis = analyze_js(client, url).await;
        scripts_total += analysis.scripts_fetched;
        for ep in &analysis.endpoints {
            if !all_endpoints.contains(ep) && all_endpoints.len() < MAX_ENDPOINTS {
                all_endpoints.push(ep.clone());
            }
        }
        for s in &analysis.secrets {
            secret_count += 1;
            secret_summaries.push(json!({"kind": s.kind, "masked": s.masked, "file": s.file}));
        }
        for f in analysis.findings {
            findings_count += 1;
            if !state.findings.iter().any(|x| x.title == f.title) {
                state.add_finding(f);
            }
        }
    }

    state.js_data = json!({
        "scripts_analyzed": scripts_total,
        "endpoints": all_endpoints,
        "secrets_found": secret_count,
        "secrets": secret_summaries,
        "findings_added": findings_count,
    });
    if scripts_total > 0 {
        state.add_note(format!(
            "JS analysis: {} script(s), {} endpoint(s), {} secret(s)",
            scripts_total,
            all_endpoints.len(),
            secret_count
        ));
    }
    scripts_total
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{HttpResponse, MockTransport};

    #[test]
    fn extracts_same_host_script_urls() {
        let html = r#"<html><script src="/app.js"></script>
            <script src="https://example.com/vendor/lib.js"></script>
            <script src="https://cdn.other.com/analytics.js"></script>
            <script src="data:text/javascript,alert(1)"></script></html>"#;
        let urls = extract_script_urls("https://example.com/page", html);
        assert_eq!(
            urls,
            vec![
                "https://example.com/app.js".to_string(),
                "https://example.com/vendor/lib.js".to_string()
            ]
        );
    }

    #[test]
    fn extracts_endpoints_and_filters_static_assets() {
        let js = r#"
            const a = fetch("/api/v1/users");
            const b = "https://example.com/api/admin/stats";
            const c = "/static/logo.png";
            const d = "https://cdn.evil.com/x.js";
            const e = `https://example.com/healthz`;
        "#;
        let eps = extract_endpoints("https://example.com/", js);
        assert!(eps.contains(&"/api/v1/users".to_string()));
        assert!(eps.contains(&"https://example.com/api/admin/stats".to_string()));
        assert!(eps.contains(&"https://example.com/healthz".to_string()));
        assert!(!eps.iter().any(|e| e.contains("logo.png")));
        // external URL without path is ignored
        assert!(!eps.iter().any(|e| e == "https://cdn.evil.com/x.js"));
    }

    #[test]
    fn masks_secrets_and_ignores_placeholders() {
        assert_eq!(mask_secret("AKIAIOSFODNN7EXAMPLE"), "AKIA…MPLE");
        assert_eq!(mask_secret("short"), "…");
        // Fake Stripe-shaped value built at runtime: a literal "sk_live_" + 20 chars
        // in the source trips GitHub push protection (Stripe API key detector).
        let fake_stripe = ["sk_live_", "51Habcdefghijklmnopqrstuv"].concat();
        let js = r#"
            var cfg = { apiKey: "abcdefghijklmnopqrstuvwx", aws: "AKIAIOSFODNN7EXAMPLE" };
            var placeholder = { apiKey: "your_api_key_here_12345" };
            var stripe = "STRIPE_KEY_HERE";
        "#
        .replace("STRIPE_KEY_HERE", &fake_stripe);
        let secrets = scan_secrets(&js, "https://example.com/app.js");
        let kinds: Vec<&str> = secrets.iter().map(|s| s.kind.as_str()).collect();
        assert!(kinds.contains(&"AWS access key"));
        assert!(kinds.contains(&"Hardcoded credential-like string"));
        assert!(kinds.contains(&"Stripe live secret key"));
        // placeholder filtered
        assert!(!secrets.iter().any(|s| s.raw.contains("your_api")));
        // raw values never appear inside masked strings
        for s in &secrets {
            assert!(!s.masked.contains(&s.raw));
            assert!(s.masked.contains('…'));
        }
        let aws = secrets.iter().find(|s| s.kind == "AWS access key").unwrap();
        assert_eq!(aws.severity, Severity::Critical);
        assert_ne!(aws.severity, Severity::Info);
    }

    #[tokio::test]
    async fn analyze_js_finds_secret_endpoint_and_sourcemap() {
        let t = MockTransport::responder(|req| {
            let u = req.url.as_str();
            if u == "https://example.com/" {
                Some(HttpResponse::status_body(200, r#"<script src="/app.js"></script>"#))
            } else if u == "https://example.com/app.js" {
                Some(HttpResponse::status_body(
                    200,
                    r#"fetch("/api/v1/users"); const k = "AKIAIOSFODNN7EXAMPLE";"#,
                ))
            } else if u == "https://example.com/app.js.map" {
                Some(HttpResponse::status_body(200, r#"{"version":3,"mappings":"AAAA","sources":["app.ts"]}"#))
            } else {
                Some(HttpResponse::status_body(404, "nope"))
            }
        });
        let client = HttpClient::with_transport(t);
        let res = analyze_js(&client, "https://example.com/").await;
        assert_eq!(res.scripts_fetched, 1);
        assert_eq!(res.endpoints, vec!["/api/v1/users".to_string()]);
        assert_eq!(res.secrets.len(), 1);
        assert_eq!(res.secrets[0].kind, "AWS access key");
        let titles: Vec<String> = res.findings.iter().map(|f| f.title.clone()).collect();
        assert!(titles.iter().any(|t| t.contains("Secret exposed in JavaScript: AWS access key")));
        assert!(titles.iter().any(|t| t.contains("Source map exposed")));
        assert!(titles.iter().any(|t| t.contains("endpoint(s) discovered")));
        // The raw key must not appear in any finding text.
        let blob = format!("{:?}", res.findings.iter().map(|f| f.to_dict()).collect::<Vec<_>>());
        assert!(!blob.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(blob.contains("AKIA…MPLE"));
        let secret_f = res.findings.iter().find(|f| f.title.contains("Secret exposed")).unwrap();
        assert_eq!(secret_f.confidence, "confirmed");
        assert!(secret_f.verify.contains("curl"));
    }
}
