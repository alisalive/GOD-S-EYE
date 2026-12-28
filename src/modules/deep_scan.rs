//! Native deep-scan layer — the Rust equivalent of the external GOD'S EYE v1
//! package the Python `gods_eye_bridge.py` imports (fingerprint + WAF + CVE +
//! vuln checks + crawl). Self-contained: no Python dependency.

use std::collections::VecDeque;
use std::sync::OnceLock;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::core::{CveEntry, DeepTech, VulnEntry, WafResult};
use crate::http::{HttpClient, HttpRequest, HttpResponse};
use crate::modules::cve;
use crate::modules::fingerprint as fp;
use crate::net;
use crate::util::{re_search, re_search_ci, rx, trunc_chars};

#[derive(Clone, Debug, Default)]
pub struct DeepScanResult {
    pub url: String,
    pub technologies: Vec<DeepTech>,
    pub waf: Vec<WafResult>,
    pub cves: Vec<CveEntry>,
    pub vulns: Vec<VulnEntry>,
    pub crawl_urls: Vec<String>,
    pub title: Option<String>,
    pub server: Option<String>,
    pub error: Option<String>,
}

// ── WAF signatures (embedded, extracted from gods_eye/waf.py) ────────────────

const WAF_SIGNATURES_JSON: &str = include_str!("../../data/waf_signatures.json");

fn waf_signatures() -> &'static serde_json::Map<String, Value> {
    static SIGS: OnceLock<serde_json::Map<String, Value>> = OnceLock::new();
    SIGS.get_or_init(|| {
        serde_json::from_str::<Value>(WAF_SIGNATURES_JSON)
            .ok()
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default()
    })
}

fn detect_waf(resp: &HttpResponse) -> Vec<WafResult> {
    let body = resp.text();
    let cookies_header = resp.set_cookies.join(", ").to_lowercase();
    let mut results: Vec<WafResult> = Vec::new();

    for (waf_name, sigs) in waf_signatures() {
        let mut confidence: i32 = 0;
        let mut evidence: Vec<String> = Vec::new();

        // Header checks
        if let Some(headers) = sigs.get("headers").and_then(|v| v.as_object()) {
            for (header_name, pattern) in headers {
                let pat = pattern.as_str().unwrap_or("");
                let header_val = resp.header(header_name).unwrap_or("");
                if !header_val.is_empty() && re_search_ci(pat, header_val) {
                    let ev = format!(
                        "Header [{header_name}: {}]",
                        trunc_chars(header_val, 80)
                    );
                    if !evidence.contains(&ev) {
                        evidence.push(ev);
                    }
                    confidence = (confidence + 35).min(100);
                }
            }
        }

        // Cookie checks
        if let Some(cookies) = sigs.get("cookies").and_then(|v| v.as_array()) {
            for c in cookies {
                let cookie_name = c.as_str().unwrap_or("");
                if !cookie_name.is_empty() && cookies_header.contains(&cookie_name.to_lowercase()) {
                    let ev = format!("Cookie [{cookie_name}]");
                    if !evidence.contains(&ev) {
                        evidence.push(ev);
                    }
                    confidence = (confidence + 30).min(100);
                }
            }
        }

        // Body pattern checks
        if let Some(patterns) = sigs.get("body").and_then(|v| v.as_array()) {
            for p in patterns {
                let pattern = p.as_str().unwrap_or("");
                if !pattern.is_empty() && re_search_ci(pattern, &body) {
                    let ev = format!("Body pattern [{}]", trunc_chars(pattern, 60));
                    if !evidence.contains(&ev) {
                        evidence.push(ev);
                    }
                    confidence = (confidence + 20).min(100);
                }
            }
        }

        if confidence > 0 {
            results.push(WafResult {
                name: waf_name.clone(),
                confidence,
                evidence,
            });
        }
    }

    // Stable sort by confidence descending
    results.sort_by_key(|w| std::cmp::Reverse(w.confidence));
    results
}

// ── Technology detection ─────────────────────────────────────────────────────

fn confidence_num(c: &str) -> i32 {
    match c {
        "high" => 95,
        "medium" => 75,
        "low" => 60,
        _ => 50,
    }
}

fn detect_technologies(resp: &HttpResponse) -> Vec<DeepTech> {
    let headers = &resp.headers;
    let body = resp.text();
    let cookies = fp::cookies_from_set_cookie(&resp.set_cookies);

    let mut detected: Vec<DeepTech> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    let mut push = |t: crate::core::TechEntry| {
        if !seen.contains(&t.name) {
            seen.push(t.name.clone());
            detected.push(DeepTech {
                name: t.name,
                category: t.category,
                version: if t.version.is_empty() { None } else { Some(t.version) },
                confidence: confidence_num(t.confidence.as_str()),
            });
        }
    };

    for t in fp::detect_server(headers) {
        push(t);
    }
    for t in fp::detect_language(headers) {
        push(t);
    }
    for t in fp::detect_cdn(headers) {
        push(t);
    }
    for t in fp::detect_cms_from_headers(headers) {
        push(t);
    }
    for t in fp::detect_cms_from_body(&body) {
        push(t);
    }
    for t in fp::detect_frameworks(headers, &body, &cookies) {
        push(t);
    }
    for t in fp::detect_frontend(&body) {
        push(t);
    }
    for t in fp::detect_analytics(&body) {
        push(t);
    }
    for t in fp::detect_security_tools(&body) {
        push(t);
    }
    for t in fp::detect_ecommerce_tools(&body) {
        push(t);
    }
    detected
}

// ── Vulnerability checks (v1-compatible names / severities) ──────────────────

/// Known-vulnerable version thresholds from gods_eye/vuln.py OUTDATED_VERSIONS.
const OUTDATED_VERSIONS: [(&str, &[u64], &str); 17] = [
    ("WordPress", &[6, 4], "HIGH"),
    ("jQuery", &[3, 0, 0], "HIGH"),
    ("PHP", &[8, 0], "HIGH"),
    ("Apache", &[2, 4, 50], "HIGH"),
    ("Nginx", &[1, 18, 0], "MEDIUM"),
    ("Django", &[4, 0], "HIGH"),
    ("Laravel", &[10, 0], "MEDIUM"),
    ("Drupal", &[9, 5], "HIGH"),
    ("Joomla", &[4, 3], "HIGH"),
    ("Magento", &[2, 4], "HIGH"),
    ("Bootstrap", &[5, 0], "LOW"),
    ("ASP.NET", &[4, 8], "MEDIUM"),
    ("IIS", &[10, 0], "MEDIUM"),
    ("React", &[18, 0], "LOW"),
    ("Vue.js", &[3, 0], "LOW"),
    ("Angular", &[15, 0], "LOW"),
    ("Node.js", &[18, 0], "MEDIUM"),
];

const OPEN_REDIRECT_PARAMS: [&str; 10] = [
    "url", "redirect", "next", "return", "goto", "dest", "destination", "redir", "link", "to",
];

const STACK_TRACE_PATTERNS: [(&str, &str); 11] = [
    (r"Traceback \(most recent call last\)", "Python stack trace"),
    (r"at .+\(.*\.java:\d+\)", "Java stack trace"),
    (r"System\.NullReferenceException", ".NET exception"),
    (r"Fatal error:.*in .* on line \d+", "PHP fatal error"),
    (r"Warning:.*in .* on line \d+", "PHP warning"),
    (r"Notice:.*in .* on line \d+", "PHP notice"),
    (r"ActiveRecord::", "Rails ActiveRecord error"),
    (r"ActionView::Template::Error", "Rails template error"),
    (r"<b>Parse error</b>", "PHP parse error"),
    (r"NullPointerException", "Java NPE"),
    (r"Unhandled exception\.", ".NET unhandled exception"),
];

const COMMENT_KEYWORDS: [(&str, &str); 6] = [
    (r"\bpassword\b", "Password in HTML comment"),
    (r"\bTODO\b", "TODO comment in HTML"),
    (r"\bDEBUG\b", "Debug comment in HTML"),
    (r"\bsecret\b", "Secret in HTML comment"),
    (r"\bapi[_\s]?key\b", "API key in HTML comment"),
    (r"\btoken\b", "Token in HTML comment"),
];

fn vuln(name: &str, severity: &str, url: &str, evidence: String, recommendation: &str, category: &str) -> VulnEntry {
    VulnEntry {
        name: name.to_string(),
        severity: severity.to_string(),
        url: url.to_string(),
        evidence,
        recommendation: recommendation.to_string(),
        category: category.to_string(),
    }
}

fn headers_lower(resp: &HttpResponse) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (k, v) in &resp.headers {
        let lk = k.to_lowercase();
        if let Some(slot) = out.iter_mut().find(|(ek, _)| *ek == lk) {
            slot.1 = v.clone();
        } else {
            out.push((lk, v.clone()));
        }
    }
    out
}

fn hget_lower(map: &[(String, String)], key: &str) -> String {
    map.iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.clone())
        .unwrap_or_default()
}

fn passive_vulns(url: &str, resp: &HttpResponse, technologies: &[DeepTech]) -> Vec<VulnEntry> {
    let mut findings: Vec<VulnEntry> = Vec::new();
    let hl = headers_lower(resp);
    let body = resp.text();

    // ── Security headers ────────────────────────────────────────────────────
    let header_checks: [(&str, &str, &str, &str, &str); 6] = [
        (
            "Content-Security-Policy",
            "content-security-policy",
            "HIGH",
            "CSP header missing",
            "Add a Content-Security-Policy header to prevent XSS attacks.",
        ),
        (
            "Strict-Transport-Security",
            "strict-transport-security",
            "HIGH",
            "HSTS header missing",
            "Add Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
        ),
        (
            "X-Frame-Options",
            "x-frame-options",
            "MEDIUM",
            "X-Frame-Options missing",
            "Add X-Frame-Options: DENY or SAMEORIGIN to prevent clickjacking.",
        ),
        (
            "X-Content-Type-Options",
            "x-content-type-options",
            "MEDIUM",
            "X-Content-Type-Options missing",
            "Add X-Content-Type-Options: nosniff to prevent MIME sniffing.",
        ),
        (
            "Permissions-Policy",
            "permissions-policy",
            "LOW",
            "Permissions-Policy missing",
            "Add Permissions-Policy header to restrict browser features.",
        ),
        (
            "Referrer-Policy",
            "referrer-policy",
            "LOW",
            "Referrer-Policy missing",
            "Add Referrer-Policy: strict-origin-when-cross-origin.",
        ),
    ];
    for (display_name, header_key, severity, name, recommendation) in header_checks {
        if hget_lower(&hl, header_key).is_empty() {
            findings.push(vuln(
                name,
                severity,
                url,
                format!("Response does not include '{display_name}' header"),
                recommendation,
                "Security Headers",
            ));
        }
    }

    // ── Clickjacking ────────────────────────────────────────────────────────
    let xfo = hget_lower(&hl, "x-frame-options");
    let csp = hget_lower(&hl, "content-security-policy");
    let has_xfo = !xfo.is_empty();
    let has_csp_frame = re_search_ci(r"frame-ancestors", &csp);
    if !has_xfo && !has_csp_frame {
        findings.push(vuln(
            "Clickjacking protection missing",
            "MEDIUM",
            url,
            "Neither X-Frame-Options nor CSP frame-ancestors directive is set".into(),
            "Add X-Frame-Options: DENY or CSP frame-ancestors 'none' to prevent clickjacking.",
            "Clickjacking",
        ));
    }

    // ── Information disclosure ──────────────────────────────────────────────
    let server = hget_lower(&hl, "server");
    if !server.is_empty() && re_search(r"[\d.]+", &server) {
        findings.push(vuln(
            "Server version disclosed",
            "LOW",
            url,
            format!("Server: {server}"),
            "Configure your web server to not reveal version information.",
            "Information Disclosure",
        ));
    }
    let xpb = hget_lower(&hl, "x-powered-by");
    if !xpb.is_empty() {
        findings.push(vuln(
            "X-Powered-By header exposed",
            "LOW",
            url,
            format!("X-Powered-By: {xpb}"),
            "Remove the X-Powered-By header to reduce fingerprinting surface.",
            "Information Disclosure",
        ));
    }
    for (pattern, desc) in STACK_TRACE_PATTERNS {
        if re_search(pattern, &body) {
            findings.push(vuln(
                "Stack trace / error disclosure",
                "MEDIUM",
                url,
                format!("{desc} detected in response body"),
                "Disable detailed error messages in production. Use custom error pages.",
                "Information Disclosure",
            ));
            break;
        }
    }
    // Sensitive HTML comments
    if let Some(re) = rx(r"(?s)<!--(.*?)-->", false) {
        for caps in re.captures_iter(&body) {
            if let Some(comment) = caps.get(1) {
                let stripped = comment.as_str().trim();
                if stripped.chars().count() < 20 {
                    continue;
                }
                if !stripped.contains('=') && !stripped.contains(':') {
                    continue;
                }
                for (kw_pattern, desc) in COMMENT_KEYWORDS {
                    if re_search_ci(kw_pattern, stripped) {
                        let snippet = trunc_chars(stripped, 100).replace('\n', " ");
                        findings.push(vuln(
                            &format!("Sensitive data in HTML comment: {desc}"),
                            "MEDIUM",
                            url,
                            format!("Comment contains: {snippet}"),
                            "Remove sensitive information from HTML comments before deploying.",
                            "Information Disclosure",
                        ));
                        break;
                    }
                }
            }
        }
    }

    // ── Cookie security ─────────────────────────────────────────────────────
    for cookie_line in &resp.set_cookies {
        let cookie_line = cookie_line.trim();
        if cookie_line.is_empty() {
            continue;
        }
        let cookie_name = match rx(r"^([^=]+)=", false).and_then(|re| re.captures(cookie_line).map(|c| c[1].to_string())) {
            Some(n) => n.trim().to_string(),
            None => "unknown".to_string(),
        };
        let flags = cookie_line.to_lowercase();
        if !flags.contains("secure") {
            findings.push(vuln(
                "Cookie missing Secure flag",
                "MEDIUM",
                url,
                format!("Cookie '{cookie_name}' lacks Secure flag"),
                "Set the Secure flag on all cookies to prevent transmission over HTTP.",
                "Cookie Security",
            ));
        }
        if !flags.contains("httponly") {
            findings.push(vuln(
                "Cookie missing HttpOnly flag",
                "MEDIUM",
                url,
                format!("Cookie '{cookie_name}' lacks HttpOnly flag"),
                "Set HttpOnly flag to prevent JavaScript access to sensitive cookies.",
                "Cookie Security",
            ));
        }
        if !flags.contains("samesite") {
            findings.push(vuln(
                "Cookie missing SameSite attribute",
                "LOW",
                url,
                format!("Cookie '{cookie_name}' lacks SameSite attribute"),
                "Set SameSite=Strict or SameSite=Lax to mitigate CSRF attacks.",
                "Cookie Security",
            ));
        }
    }

    // ── Outdated software ───────────────────────────────────────────────────
    for tech in technologies {
        let Some(version) = tech.version.as_deref() else {
            continue;
        };
        if version.is_empty() {
            continue;
        }
        let Some((_, min_safe, severity)) = OUTDATED_VERSIONS.iter().find(|(n, _, _)| *n == tech.name) else {
            continue;
        };
        let n = min_safe.len();
        let mut detected: Vec<u64> = Vec::new();
        let mut bad = false;
        for part in version.split('.').take(n) {
            match part.parse::<u64>() {
                Ok(v) => detected.push(v),
                Err(_) => {
                    bad = true;
                    break;
                }
            }
        }
        if bad {
            continue;
        }
        while detected.len() < n {
            detected.push(0);
        }
        if detected.as_slice() < *min_safe {
            let min_str = min_safe
                .iter()
                .map(|x| x.to_string())
                .collect::<Vec<_>>()
                .join(".");
            findings.push(vuln(
                &format!("Outdated software: {} {}", tech.name, version),
                severity,
                url,
                format!(
                    "Detected {} {}, minimum safe version is {min_str}",
                    tech.name, version
                ),
                &format!("Upgrade {} to version {min_str} or later.", tech.name),
                "Outdated Software",
            ));
        }
    }

    findings
}

/// Active checks: HTTPS-not-used, SSL certificate, open redirect, CORS.
async fn active_vulns(
    client: &HttpClient,
    url: &str,
    parsed: &url::Url,
    ssl_check: Option<net::SslCheck>,
    origin_resp: Option<HttpResponse>,
) -> Vec<VulnEntry> {
    let mut findings: Vec<VulnEntry> = Vec::new();

    // ── SSL / HTTPS ─────────────────────────────────────────────────────────
    match ssl_check {
        None => {
            findings.push(vuln(
                "HTTPS not used",
                "HIGH",
                url,
                "Target URL uses HTTP (not HTTPS)".into(),
                "Enforce HTTPS across the entire application.",
                "SSL/TLS",
            ));
        }
        Some(chk) => {
            if let Some(err) = &chk.error {
                if chk.self_signed || err.to_lowercase().contains("self-signed") || err.to_lowercase().contains("self signed") {
                    findings.push(vuln(
                        "Self-signed SSL certificate",
                        "HIGH",
                        url,
                        format!("SSL error: {err}"),
                        "Replace self-signed certificate with one from a trusted CA.",
                        "SSL/TLS",
                    ));
                } else {
                    findings.push(vuln(
                        "SSL certificate issue",
                        "MEDIUM",
                        url,
                        format!("SSL verification failed: {err}"),
                        "Ensure SSL certificate is valid and properly configured.",
                        "SSL/TLS",
                    ));
                }
            } else if chk.self_signed {
                findings.push(vuln(
                    "Self-signed SSL certificate",
                    "HIGH",
                    url,
                    "SSL error: self-signed certificate".into(),
                    "Replace self-signed certificate with one from a trusted CA.",
                    "SSL/TLS",
                ));
            } else if let Some(days_left) = chk.days_left {
                if days_left < 0 {
                    findings.push(vuln(
                        "SSL certificate expired",
                        "CRITICAL",
                        url,
                        format!(
                            "Certificate expired on {} ({} days ago)",
                            chk.not_after,
                            days_left.abs()
                        ),
                        "Renew the SSL certificate immediately.",
                        "SSL/TLS",
                    ));
                } else if days_left < 30 {
                    findings.push(vuln(
                        "SSL certificate expiring soon",
                        "HIGH",
                        url,
                        format!(
                            "Certificate expires on {} ({days_left} days remaining)",
                            chk.not_after
                        ),
                        "Renew the SSL certificate before it expires.",
                        "SSL/TLS",
                    ));
                } else if days_left < 90 {
                    findings.push(vuln(
                        "SSL certificate expiring within 90 days",
                        "LOW",
                        url,
                        format!(
                            "Certificate expires on {} ({days_left} days remaining)",
                            chk.not_after
                        ),
                        "Plan SSL certificate renewal.",
                        "SSL/TLS",
                    ));
                }
            }
        }
    }

    // ── CORS ────────────────────────────────────────────────────────────────
    if let Some(resp) = origin_resp {
        if resp.error.is_none() {
            let acao = resp.header("access-control-allow-origin").unwrap_or("").to_string();
            let acac = resp
                .header("access-control-allow-credentials")
                .unwrap_or("")
                .to_string();
            let test_origin = "https://evil.com";
            if acao == "*" {
                findings.push(vuln(
                    "CORS wildcard origin",
                    "MEDIUM",
                    url,
                    "Access-Control-Allow-Origin: * (wildcard allows any origin)".into(),
                    "Restrict CORS to specific trusted origins instead of using wildcard.",
                    "CORS",
                ));
            } else if acao == test_origin {
                if acac.to_lowercase() == "true" {
                    findings.push(vuln(
                        "CORS arbitrary origin reflected with credentials",
                        "HIGH",
                        url,
                        format!("ACAO reflects arbitrary origin '{test_origin}' with ACAC: true"),
                        "Do not reflect arbitrary origins. Maintain an allowlist of trusted origins.",
                        "CORS",
                    ));
                } else {
                    findings.push(vuln(
                        "CORS arbitrary origin reflected",
                        "MEDIUM",
                        url,
                        format!("ACAO reflects arbitrary origin '{test_origin}'"),
                        "Maintain a strict allowlist of trusted origins.",
                        "CORS",
                    ));
                }
            }
        }
    }

    // ── Open redirect ───────────────────────────────────────────────────────
    let base = format!(
        "{}://{}{}",
        parsed.scheme(),
        parsed.authority(),
        parsed.path()
    );
    for param in OPEN_REDIRECT_PARAMS {
        let test_url = format!("{base}?{param}=https://evil.com");
        let resp = client
            .send(HttpRequest::get(&test_url).follow(false).timeout_secs(5.0))
            .await;
        if resp.error.is_some() {
            continue;
        }
        if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
            let location = resp.header("location").unwrap_or("").to_string();
            if location.contains("https://evil.com") || location.contains("evil.com") {
                findings.push(vuln(
                    "Open redirect",
                    "MEDIUM",
                    &test_url,
                    format!("Redirect to '{location}' via parameter '{param}'"),
                    "Validate and whitelist redirect destinations. Never redirect to arbitrary URLs.",
                    "Open Redirect",
                ));
                break; // One finding per host is enough
            }
        }
    }

    findings
}

// ── Light crawler (depth 2, max 50 URLs, same-domain HTML links) ─────────────

const SKIP_EXTS: [&str; 25] = [
    ".jpg", ".jpeg", ".png", ".gif", ".svg", ".ico", ".webp", ".pdf", ".zip", ".tar", ".gz",
    ".rar", ".exe", ".dmg", ".mp3", ".mp4", ".avi", ".mov", ".woff", ".woff2", ".ttf", ".eot",
    ".css", ".scss", ".less",
];

fn base_netloc(host: &str) -> String {
    host.to_lowercase().trim_start_matches("www.").to_string()
}

fn same_domain(u: &url::Url, base: &str) -> bool {
    match u.host_str() {
        Some(h) => {
            let host = h.to_lowercase().trim_start_matches("www.").to_string();
            host == base || host.ends_with(&format!(".{base}"))
        }
        None => false,
    }
}

fn is_crawlable(u: &url::Url) -> bool {
    if u.scheme() != "http" && u.scheme() != "https" {
        return false;
    }
    let path = u.path().to_lowercase();
    if let Some(idx) = path.rfind('.') {
        let ext = format!(".{}", &path[idx + 1..]);
        if SKIP_EXTS.contains(&ext.as_str()) {
            return false;
        }
    }
    true
}

fn normalise(u: &url::Url) -> String {
    let mut c = u.clone();
    c.set_fragment(None);
    let path = c.path().trim_end_matches('/').to_string();
    c.set_path(if path.is_empty() { "/" } else { &path });
    c.to_string()
}

fn extract_links(html: &str, page_url: &url::Url, base: &str) -> Vec<String> {
    let patterns = [
        r#"(?is)<a\b[^>]*?\bhref\s*=\s*["']([^"']+)["']"#,
        r#"(?is)<form\b[^>]*?\baction\s*=\s*["']([^"']+)["']"#,
        r#"(?is)<script\b[^>]*?\bsrc\s*=\s*["']([^"']+)["']"#,
        r#"(?is)<link\b[^>]*?\bhref\s*=\s*["']([^"']+)["']"#,
    ];
    let mut links: Vec<String> = Vec::new();
    for pat in patterns {
        let Some(re) = rx(pat, false) else { continue };
        for caps in re.captures_iter(html) {
            let raw = caps.get(1).map(|m| m.as_str().trim()).unwrap_or("");
            if raw.is_empty()
                || raw.starts_with('#')
                || raw.starts_with("mailto:")
                || raw.starts_with("javascript:")
                || raw.starts_with("data:")
            {
                continue;
            }
            if let Ok(full) = page_url.join(raw) {
                if same_domain(&full, base) && is_crawlable(&full) {
                    links.push(normalise(&full));
                }
            }
        }
    }
    links
}

async fn crawl(
    client: &HttpClient,
    start: &url::Url,
    start_resp: &HttpResponse,
) -> Vec<String> {
    let base = base_netloc(start.host_str().unwrap_or(""));
    let depth_limit = 2usize;
    let max_urls = 50usize;
    let mut seen: Vec<String> = Vec::new();
    let mut results: Vec<String> = Vec::new();
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();

    let norm_start = normalise(start);
    seen.push(norm_start.clone());
    queue.push_back((norm_start.clone(), 0));

    while let Some((url, cur_depth)) = queue.pop_front() {
        if results.len() >= max_urls {
            break;
        }
        results.push(url.clone());
        if cur_depth >= depth_limit {
            continue;
        }
        let (html, content_type): (String, String) = if cur_depth == 0 && url == norm_start {
            (
                start_resp.text(),
                start_resp.header_or_empty("content-type").to_lowercase(),
            )
        } else {
            let resp = client
                .send(
                    HttpRequest::get(&url)
                        .follow(true)
                        .timeout_secs(10.0)
                        .user_agent(random_ua()),
                )
                .await;
            if resp.error.is_some() {
                continue;
            }
            (
                resp.text(),
                resp.header_or_empty("content-type").to_lowercase(),
            )
        };
        if html.is_empty() {
            continue;
        }
        if !content_type.contains("html") && !content_type.contains("xml") {
            continue;
        }
        let Ok(page_url) = url::Url::parse(&url) else { continue };
        for child in extract_links(&html, &page_url, &base) {
            if !seen.contains(&child) && results.len() + queue.len() < max_urls * 2 {
                seen.push(child.clone());
                queue.push_back((child, cur_depth + 1));
            }
        }
    }
    results
}

// ── Sensitive-file / directory-listing / robots checks (v1 compatible) ───────

const SENSITIVE_FILES: [(&str, &str, &str); 30] = [
    ("/.env", "HIGH", "Environment file with credentials"),
    ("/.git/HEAD", "HIGH", "Git repository exposed"),
    ("/.git/config", "HIGH", "Git config exposed"),
    ("/backup.zip", "HIGH", "Backup archive exposed"),
    ("/backup.tar.gz", "HIGH", "Backup archive exposed"),
    ("/phpinfo.php", "MEDIUM", "PHP info page exposed"),
    ("/wp-config.php", "CRITICAL", "WordPress config exposed"),
    ("/wp-config.php.bak", "CRITICAL", "WordPress config backup exposed"),
    ("/config.php", "HIGH", "Config file exposed"),
    ("/database.yml", "HIGH", "Database credentials exposed"),
    ("/.DS_Store", "LOW", "macOS metadata file exposed"),
    ("/web.config", "MEDIUM", "IIS config exposed"),
    ("/server-status", "MEDIUM", "Apache server-status exposed"),
    ("/adminer.php", "HIGH", "Database admin tool exposed"),
    ("/phpmyadmin/", "HIGH", "phpMyAdmin exposed"),
    ("/robots.txt", "INFO", "Robots.txt (check Disallow entries)"),
    ("/sitemap.xml", "INFO", "Sitemap exposed"),
    ("/.htaccess", "MEDIUM", ".htaccess exposed"),
    ("/.htpasswd", "CRITICAL", ".htpasswd credentials exposed"),
    ("/crossdomain.xml", "LOW", "Flash crossdomain policy"),
    ("/clientaccesspolicy.xml", "LOW", "Silverlight access policy"),
    ("/debug.log", "MEDIUM", "Debug log exposed"),
    ("/error.log", "MEDIUM", "Error log exposed"),
    ("/access.log", "MEDIUM", "Access log exposed"),
    ("/composer.json", "LOW", "Composer manifest exposed"),
    ("/package.json", "LOW", "NPM manifest exposed"),
    ("/Dockerfile", "MEDIUM", "Dockerfile exposed"),
    ("/docker-compose.yml", "MEDIUM", "Docker compose file exposed"),
    ("/.travis.yml", "LOW", "CI config exposed"),
    ("/Makefile", "LOW", "Makefile exposed"),
];

const DIRECTORY_LISTING_PATHS: [&str; 10] = [
    "/uploads/", "/images/", "/backup/", "/admin/", "/logs/", "/files/", "/assets/", "/static/",
    "/media/", "/tmp/",
];

/// Content-validate a candidate sensitive file (0=unverified, 2=likely, 3=confirmed).
fn validate_sensitive_file(resp: &HttpResponse, path: &str) -> (i32, &'static str) {
    let body_bytes = &resp.body[..resp.body.len().min(512)];
    let text = resp.text();
    let lower = text.to_lowercase();

    // Generic soft-404 bail-out (HTML error page)
    let fp_hits = [
        "404",
        "not found",
        "page not found",
        "doesn't exist",
        "does not exist",
        "no page",
        "sorry",
    ]
    .iter()
    .filter(|w| lower.contains(*w))
    .count();
    if fp_hits >= 3 {
        return (1, "UNVERIFIED");
    }

    let ext = path.to_lowercase();

    if ext.ends_with(".zip") {
        if body_bytes.starts_with(b"PK\x03\x04")
            || body_bytes.starts_with(b"PK\x05\x06")
            || body_bytes.starts_with(b"PK\x07\x08")
        {
            return (3, "CONFIRMED");
        }
        return (1, "UNVERIFIED");
    }
    if ext.ends_with(".tar.gz") || ext.ends_with(".tgz") {
        if body_bytes.starts_with(b"\x1f\x8b") {
            return (3, "CONFIRMED");
        }
        return (1, "UNVERIFIED");
    }
    if ext == "/.env" {
        if re_search(r"[A-Z_]+=", &text) {
            if re_search(
                r"(DB_HOST|DB_NAME|SECRET_KEY|APP_KEY|DATABASE_URL|REDIS_URL|AWS_|API_KEY|PASSWORD)",
                &text,
            ) {
                return (3, "CONFIRMED");
            }
            return (2, "LIKELY");
        }
        return (1, "UNVERIFIED");
    }
    if ext == "/.git/head" {
        return if text.trim_start().starts_with("ref:") {
            (3, "CONFIRMED")
        } else {
            (1, "UNVERIFIED")
        };
    }
    if ext == "/.git/config" {
        if text.contains("[core]") || text.contains("[remote") {
            return (3, "CONFIRMED");
        }
        return (1, "UNVERIFIED");
    }
    if ext.contains("wp-config.php") {
        if text.contains("DB_NAME") || (text.contains("define(") && text.contains("DB_")) {
            return (3, "CONFIRMED");
        }
        if text.contains("<?php") {
            return (2, "LIKELY");
        }
        return (1, "UNVERIFIED");
    }
    if ext == "/database.yml" {
        if re_search(r"(adapter:|database:|username:|password:)", &text) {
            return (3, "CONFIRMED");
        }
        return (1, "UNVERIFIED");
    }
    if ext.contains("phpinfo") {
        if text.contains("PHP Version") || text.contains("phpinfo()") {
            return (3, "CONFIRMED");
        }
        return (1, "UNVERIFIED");
    }
    if ext.contains("phpmyadmin") {
        if text.contains("phpMyAdmin") || lower.contains("pma_") {
            return (3, "CONFIRMED");
        }
        return (1, "UNVERIFIED");
    }
    if ext.contains("adminer") {
        if lower.contains("adminer") || text.contains("Adminer") {
            return (3, "CONFIRMED");
        }
        return (1, "UNVERIFIED");
    }
    if ext.ends_with(".log") {
        if re_search(
            r"(\[\d{4}[-/]|\d{2}/\w{3}/\d{4}|ERROR|WARNING|NOTICE|Exception|Traceback)",
            &text,
        ) {
            return (3, "CONFIRMED");
        }
        if lower.contains("not found") || lower.contains("404") {
            return (1, "UNVERIFIED");
        }
        return (2, "LIKELY");
    }
    if ext == "/dockerfile" {
        if re_search(r"(?m)^FROM\s+\w+", &text) {
            return (3, "CONFIRMED");
        }
        return (1, "UNVERIFIED");
    }
    if ext == "/docker-compose.yml" {
        if re_search(r"(services:|version:|image:)", &text) {
            return (3, "CONFIRMED");
        }
        return (1, "UNVERIFIED");
    }
    if ext == "/composer.json" || ext == "/package.json" {
        if re_search(r#""(require|dependencies|name|scripts)""#, &text) {
            return (3, "CONFIRMED");
        }
        if serde_json::from_str::<Value>(&text).is_ok() {
            return (2, "LIKELY");
        }
        return (1, "UNVERIFIED");
    }
    if ext == "/web.config" {
        if re_search(r"(<configuration|<system\.web|<connectionStrings)", &text) {
            return (3, "CONFIRMED");
        }
        return (1, "UNVERIFIED");
    }
    if ext == "/server-status" {
        if re_search(
            r"(Apache Server Status|requests currently being processed|Server Version)",
            &text,
        ) {
            return (3, "CONFIRMED");
        }
        return (1, "UNVERIFIED");
    }
    if ext == "/.htpasswd" {
        if re_search(r"(?m)^\w+:\$", &text) {
            return (3, "CONFIRMED");
        }
        return (1, "UNVERIFIED");
    }
    if ext == "/.htaccess" {
        if re_search_ci(
            r"(RewriteRule|RewriteEngine|AuthType|Deny from|Allow from)",
            &text,
        ) {
            return (3, "CONFIRMED");
        }
        return (1, "UNVERIFIED");
    }
    // Generic: if body looks like an HTML error page, skip
    if re_search_ci(
        r"(?s)<html[^>]*>.*<title>",
        &trunc_chars(&text, 500),
    ) {
        return (1, "UNVERIFIED");
    }
    (2, "LIKELY")
}

/// Probe the v1 SENSITIVE_FILES list with soft-404 filtering + content validation.
async fn sensitive_files_checks(
    client: &HttpClient,
    url: &str,
    home_hash: &[u8; 32],
    home_size: usize,
) -> Vec<VulnEntry> {
    let mut findings: Vec<VulnEntry> = Vec::new();
    let base = url.trim_end_matches('/').to_string();

    let mut set = tokio::task::JoinSet::new();
    for (idx, (path, _sev, _desc)) in SENSITIVE_FILES.iter().enumerate() {
        let c = client.clone();
        let full = format!("{base}{path}");
        let path = path.to_string();
        set.spawn(async move {
            let t0 = std::time::Instant::now();
            let resp = c
                .send(
                    HttpRequest::get(&full)
                        .follow(true)
                        .timeout_secs(10.0)
                        .user_agent(random_ua()),
                )
                .await;
            if std::env::var("GODSEYE_TIMING").is_ok() && t0.elapsed().as_secs_f64() > 0.3 {
                eprintln!("[timing]       slow sf {full}: {:.2}s status={}", t0.elapsed().as_secs_f64(), resp.status);
            }
            (idx, path, full, resp)
        });
    }
    let mut results: Vec<(usize, String, String, HttpResponse)> = Vec::new();
    while let Some(r) = set.join_next().await {
        if let Ok(v) = r {
            results.push(v);
        }
    }
    results.sort_by_key(|(i, _, _, _)| *i);

    for (idx, path, full_url, resp) in results {
        let (_, severity, desc) = SENSITIVE_FILES[idx];
        if resp.error.is_some() {
            continue;
        }
        if !matches!(resp.status, 200 | 301 | 302) {
            continue;
        }
        if resp.body.is_empty() || resp.body.len() < 50 {
            continue;
        }
        let mut hasher = Sha256::new();
        hasher.update(&resp.body);
        let digest = hasher.finalize();
        if home_size > 0 && digest.as_slice() == home_hash {
            continue;
        }
        if home_size > 0 && resp.body.len() == home_size {
            continue;
        }
        if path == "/robots.txt" || path == "/sitemap.xml" {
            findings.push(vuln(
                &format!("Sensitive file accessible: {path}"),
                "INFO",
                &full_url,
                format!("Accessible ({}), {} bytes", resp.status, resp.body.len()),
                "Review file contents for sensitive information.",
                "Sensitive Files",
            ));
            if path == "/robots.txt" {
                // Parse Disallow entries and probe them (up to 10)
                let text = resp.text();
                let re = rx(r"(?mi)^Disallow:\s*(.+)$", false);
                let mut interesting: Vec<String> = Vec::new();
                if let Some(re) = re {
                    for caps in re.captures_iter(&text) {
                        let p = caps.get(1).map(|m| m.as_str().trim().to_string()).unwrap_or_default();
                        if p.chars().count() > 1 && p != "/" && interesting.len() < 10 {
                            interesting.push(p);
                        }
                    }
                }
                for p in interesting {
                    let target = format!("{}{}", base, p);
                    let r = client
                        .send(
                            HttpRequest::get(&target)
                                .follow(true)
                                .timeout_secs(10.0)
                                .user_agent(random_ua()),
                        )
                        .await;
                    if r.error.is_none() && r.status == 200 && r.body.len() > 100 {
                        findings.push(vuln(
                            "Disallowed path accessible",
                            "LOW",
                            &target,
                            format!("robots.txt Disallow: {p} — accessible with HTTP 200"),
                            "Verify this path should not be publicly accessible.",
                            "Sensitive Files",
                        ));
                    }
                }
            }
        } else {
            let (confidence, conf_label) = validate_sensitive_file(&resp, &path);
            if confidence >= 2 {
                findings.push(vuln(
                    &format!("Sensitive file exposed: {path}"),
                    severity,
                    &full_url,
                    format!(
                        "HTTP {}, {} bytes [{conf_label}] — {desc}",
                        resp.status,
                        resp.body.len()
                    ),
                    &format!("Remove or restrict access to {path}."),
                    "Sensitive Files",
                ));
            }
        }
    }
    findings
}

/// Probe common directories for enabled directory listing.
async fn directory_listing_checks(client: &HttpClient, url: &str) -> Vec<VulnEntry> {
    const PATTERNS: [&str; 5] = [
        r"Index of /",
        r"(?i)<title>Index of",
        r#"<a href="\?C="#,
        r"Directory listing for",
        r"Parent Directory</a>",
    ];
    let mut findings: Vec<VulnEntry> = Vec::new();
    let base = url.trim_end_matches('/').to_string();
    let mut set = tokio::task::JoinSet::new();
    for (idx, path) in DIRECTORY_LISTING_PATHS.iter().enumerate() {
        let c = client.clone();
        let full = format!("{base}{path}");
        let path = path.to_string();
        set.spawn(async move {
            let resp = c
                .send(
                    HttpRequest::get(&full)
                        .follow(true)
                        .timeout_secs(10.0)
                        .user_agent(random_ua()),
                )
                .await;
            (idx, path, full, resp)
        });
    }
    let mut results: Vec<(usize, String, String, HttpResponse)> = Vec::new();
    while let Some(r) = set.join_next().await {
        if let Ok(v) = r {
            results.push(v);
        }
    }
    results.sort_by_key(|(i, _, _, _)| *i);
    for (_, path, full, resp) in results {
        if resp.error.is_some() || resp.status != 200 {
            continue;
        }
        let text = resp.text();
        if text.is_empty() {
            continue;
        }
        for pat in PATTERNS {
            let pat_clean = pat.replace("(?i)", "");
            // Python applies re.IGNORECASE to every pattern
            if re_search_ci(&pat_clean, &text) {
                findings.push(vuln(
                    "Directory listing enabled",
                    "MEDIUM",
                    &full,
                    format!("Directory listing detected at {path}"),
                    "Disable directory listing in your web server configuration.",
                    "Misconfiguration",
                ));
                break;
            }
        }
    }
    findings
}

// ── Main entry point ─────────────────────────────────────────────────────────

fn random_ua() -> &'static str {
    use rand::seq::SliceRandom;
    crate::http::STEALTH_USER_AGENTS
        .choose(&mut rand::thread_rng())
        .copied()
        .unwrap_or(crate::http::DEFAULT_UA)
}

fn extract_title(html: &str) -> Option<String> {
    let re = rx(r"(?is)<title[^>]*>(.*?)</title>", false)?;
    let caps = re.captures(html)?;
    let raw = caps.get(1)?.as_str();
    let ws = rx(r"\s+", false)?;
    let collapsed = ws.replace_all(raw, " ");
    let trimmed = collapsed.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trunc_chars(trimmed, 200))
}

/// Full native deep scan of `url`.
pub async fn run_deep_scan(client: &HttpClient, url: &str) -> DeepScanResult {
    let mut result = DeepScanResult {
        url: url.to_string(),
        ..Default::default()
    };
    let parsed = match url::Url::parse(url) {
        Ok(u) if u.scheme() == "http" || u.scheme() == "https" => u,
        _ => {
            result.error = Some(format!("GOD'S EYE scan error: invalid URL '{url}'"));
            return result;
        }
    };

    let dbg = std::env::var("GODSEYE_TIMING").is_ok();
    let t0 = std::time::Instant::now();
    // ── Main page fetch ──────────────────────────────────────────────────────
    let resp = client
        .send(
            HttpRequest::get(url)
                .follow(true)
                .timeout_secs(10.0)
                .user_agent(random_ua()),
        )
        .await;
    if resp.error.is_some() || resp.status == 0 {
        // Unreachable target: v1 returns an empty result without error.
        return result;
    }

    if dbg { eprintln!("[timing]     deep.fetch({url}): {:.2}s", t0.elapsed().as_secs_f64()); }
    let t0 = std::time::Instant::now();
    let body = resp.text();
    result.title = extract_title(&body);
    result.server = resp.header("server").map(|s| s.to_string());
    result.technologies = detect_technologies(&resp);
    result.cves = cve::lookup_all(
        &result
            .technologies
            .iter()
            .map(|t| (t.name.clone(), t.version.clone()))
            .collect::<Vec<_>>(),
    );
    result.waf = detect_waf(&resp);

    if dbg { eprintln!("[timing]     deep.detect: {:.2}s", t0.elapsed().as_secs_f64()); }
    let t0 = std::time::Instant::now();
    // ── Vuln checks ──────────────────────────────────────────────────────────
    let mut vulns = passive_vulns(url, &resp, &result.technologies);

    // SSL probe (blocking) + CORS probe (async) in parallel
    let ssl_fut = {
        let scheme = parsed.scheme().to_string();
        let host = parsed.host_str().unwrap_or("").to_string();
        let port = parsed.port_or_known_default().unwrap_or(if scheme == "https" { 443 } else { 80 });
        async move {
            if scheme != "https" {
                None
            } else {
                tokio::task::spawn_blocking(move || {
                    net::check_ssl(&host, port, std::time::Duration::from_secs(10))
                })
                .await
                .ok()
            }
        }
    };
    let cors_fut = {
        let c = client.clone();
        let u = url.to_string();
        async move {
            c.send(
                HttpRequest::get(&u)
                    .follow(true)
                    .timeout_secs(5.0)
                    .header("Origin", "https://evil.com")
                    .user_agent(random_ua()),
            )
            .await
        }
    };
    let (ssl_check, origin_resp) = tokio::join!(ssl_fut, cors_fut);
    vulns.extend(active_vulns(client, url, &parsed, ssl_check, Some(origin_resp)).await);

    if dbg { eprintln!("[timing]     deep.active: {:.2}s", t0.elapsed().as_secs_f64()); }
    let t0 = std::time::Instant::now();
    // ── Sensitive files + directory listing ──────────────────────────────────
    let home_size = resp.body.len();
    let mut home_hasher = Sha256::new();
    home_hasher.update(&resp.body);
    let home_digest: [u8; 32] = home_hasher.finalize().into();
    let (sf, dl) = tokio::join!(
        sensitive_files_checks(client, url, &home_digest, home_size),
        directory_listing_checks(client, url)
    );
    vulns.extend(sf);
    vulns.extend(dl);

    if dbg { eprintln!("[timing]     deep.sensitive+dirlist: {:.2}s", t0.elapsed().as_secs_f64()); }
    let t0 = std::time::Instant::now();
    // Stable sort by severity (CRITICAL, HIGH, MEDIUM, LOW, INFO)
    let rank = |s: &str| match s.to_uppercase().as_str() {
        "CRITICAL" => 0,
        "HIGH" => 1,
        "MEDIUM" => 2,
        "LOW" => 3,
        _ => 4,
    };
    vulns.sort_by_key(|v| rank(&v.severity));
    result.vulns = vulns;

    // ── Crawl for URL discovery ──────────────────────────────────────────────
    result.crawl_urls = crawl(client, &parsed, &resp).await;
    if dbg { eprintln!("[timing]     deep.crawl: {:.2}s ({} urls)", t0.elapsed().as_secs_f64(), result.crawl_urls.len()); }

    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::MockTransport;
    use std::sync::Arc;

    fn client(t: Arc<MockTransport>) -> HttpClient {
        HttpClient::with_transport(t)
    }

    #[test]
    fn test_extract_title_collapses_whitespace() {
        let html = "<html><head><title>  My   Site\n - Home </title></head></html>";
        assert_eq!(extract_title(html).as_deref(), Some("My Site - Home"));
        assert_eq!(extract_title("<html>no title</html>"), None);
    }

    #[test]
    fn test_detect_waf_cloudflare_headers() {
        let resp = HttpResponse::new(
            200,
            vec![
                ("CF-Ray".into(), "abc-LHR".into()),
                ("Server".into(), "cloudflare".into()),
            ],
            b"<html></html>".to_vec(),
        );
        let waf = detect_waf(&resp);
        assert_eq!(waf[0].name, "Cloudflare");
        assert!(waf[0].confidence >= 70);
        assert!(!waf[0].evidence.is_empty());
    }

    #[test]
    fn test_passive_vulns_naming() {
        let resp = HttpResponse::new(
            200,
            vec![
                ("Server".into(), "Apache/2.4.54".into()),
                ("X-Powered-By".into(), "PHP/8.2.0".into()),
                ("Set-Cookie".into(), "PHPSESSID=abc; Path=/".into()),
            ],
            b"<html><body>hello</body></html>".to_vec(),
        );
        let techs = vec![DeepTech {
            name: "Apache".into(),
            category: "Server".into(),
            version: Some("2.4.54".into()),
            confidence: 95,
        }];
        let vulns = passive_vulns("http://x", &resp, &techs);
        let names: Vec<&str> = vulns.iter().map(|v| v.name.as_str()).collect();
        assert!(names.contains(&"CSP header missing"));
        assert!(names.contains(&"HSTS header missing"));
        assert!(names.contains(&"X-Frame-Options missing"));
        assert!(names.contains(&"X-Content-Type-Options missing"));
        assert!(names.contains(&"Clickjacking protection missing"));
        assert!(names.contains(&"Server version disclosed"));
        assert!(names.contains(&"X-Powered-By header exposed"));
        assert!(names.contains(&"Cookie missing HttpOnly flag"));
        assert!(names.contains(&"Cookie missing Secure flag"));
        assert!(names.contains(&"Cookie missing SameSite attribute"));
        // Apache 2.4.54 >= 2.4.50 → not outdated
        assert!(!names.iter().any(|n| n.starts_with("Outdated software: Apache")));
    }

    #[test]
    fn test_outdated_software_jquery() {
        let resp = HttpResponse::status_body(200, "<html></html>");
        let techs = vec![DeepTech {
            name: "jQuery".into(),
            category: "Library".into(),
            version: Some("2.2.4".into()),
            confidence: 95,
        }];
        let vulns = passive_vulns("http://x", &resp, &techs);
        assert!(vulns
            .iter()
            .any(|v| v.name == "Outdated software: jQuery 2.2.4" && v.severity == "HIGH"));
    }

    #[tokio::test]
    async fn test_deep_scan_simple_site() {
        let t = MockTransport::responder(|req| {
            let u = req.url.as_str();
            if u.contains("?") {
                // open-redirect probes + query
                return Some(HttpResponse::status_body(200, "ok"));
            }
            if u.ends_with("/robots.txt") {
                return Some(HttpResponse::status_body(404, "not found"));
            }
            Some(
                HttpResponse::new(
                    200,
                    vec![
                        ("Server".into(), "Apache/2.4.54".into()),
                        ("X-Powered-By".into(), "PHP/8.2.1".into()),
                        ("Content-Type".into(), "text/html".into()),
                    ],
                    b"<html><head><title>Test Site</title></head><body><a href=\"/about\">About</a><a href=\"/login\">Login</a></body></html>".to_vec(),
                )
                .with_url(u),
            )
        });
        let res = run_deep_scan(&client(t.clone()), "http://example.test/").await;
        assert_eq!(res.title.as_deref(), Some("Test Site"));
        assert_eq!(res.server.as_deref(), Some("Apache/2.4.54"));
        assert!(res.technologies.iter().any(|t| t.name == "Apache"));
        assert!(res.technologies.iter().any(|t| t.name == "PHP"));
        assert!(res.vulns.iter().any(|v| v.name == "HTTPS not used"));
        assert!(res.vulns.iter().any(|v| v.name == "CSP header missing"));
        assert!(res.crawl_urls.iter().any(|u| u.contains("/about")));
        assert!(res.crawl_urls.iter().any(|u| u.contains("/login")));
        assert!(res.error.is_none());
    }

    #[tokio::test]
    async fn test_deep_scan_unreachable_returns_empty() {
        let t = MockTransport::sequence(vec![HttpResponse::error("refused")]);
        let res = run_deep_scan(&client(t), "http://127.0.0.1:1").await;
        assert!(res.technologies.is_empty());
        assert!(res.error.is_none());
    }

    #[test]
    fn test_normalise_and_crawlable() {
        let u = url::Url::parse("http://Example.com/a/b/?x=1#frag").unwrap();
        let n = normalise(&u);
        assert!(!n.contains('#'));
        assert!(n.ends_with("/a/b?x=1"));
        assert!(!is_crawlable(&url::Url::parse("http://x/y.png").unwrap()));
        assert!(is_crawlable(&url::Url::parse("http://x/y.html").unwrap()));
        assert!(same_domain(&url::Url::parse("http://www.x.com/").unwrap(), "x.com"));
        assert!(same_domain(&url::Url::parse("http://sub.x.com/").unwrap(), "x.com"));
        assert!(!same_domain(&url::Url::parse("http://evilx.com/").unwrap(), "x.com"));
    }
}
