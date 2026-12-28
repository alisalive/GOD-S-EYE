//! Web / WAF Module — port of modules/web.py.
//!
//! Security headers, email harvesting, cookie analysis, endpoint enumeration,
//! differential SQLi probing and reflected-XSS checks.

use std::sync::Arc;
use std::time::Duration;

use crate::core::{
    CookieFinding, EndpointResult, EngagementState, Finding, MissingHeader, PortWebData,
    SecurityHeadersResult, Severity, SqliFinding, WebServiceInfo,
};
use crate::http::{HttpClient, HttpRequest};
use crate::modules::probes::{self, CheckSet};
use crate::util::{decode_utf8_ignore, re_search, re_search_ci, rx, trunc_chars};

// ── Email harvesting ─────────────────────────────────────────────────────────

const EMAIL_RE: &str = r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,6}\b";

const IMAGE_EXTENSIONS: [&str; 9] = [
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp", ".tiff",
];

const EMAIL_LOCAL_BLACKLIST: [&str; 8] = [
    "noreply", "no-reply", "donotreply", "test", "support", "webmaster", "postmaster", "bounce",
];

const EMAIL_DOMAIN_BLACKLIST: [&str; 8] = [
    "example.com", "test.com", "domain.com", "yourdomain.com", "email.com", "sentry.io", "w3.org",
    "schema.org",
];

fn accept_email(addr: &str) -> bool {
    let addr = addr.trim().to_lowercase();
    if !re_search(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,6}$", &addr) {
        return false;
    }
    if addr.contains("@2x") {
        return false;
    }
    if addr.contains('/') {
        return false;
    }
    let (local, domain) = match addr.split_once('@') {
        Some((l, d)) => (l, d),
        None => return false,
    };
    if IMAGE_EXTENSIONS.iter().any(|ext| domain.ends_with(ext)) {
        return false;
    }
    if EMAIL_DOMAIN_BLACKLIST.contains(&domain) {
        return false;
    }
    if EMAIL_LOCAL_BLACKLIST.iter().any(|bl| local.contains(bl)) {
        return false;
    }
    true
}

/// Extract valid, non-placeholder email addresses from HTML / plain text.
pub fn extract_emails(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut found: Vec<String> = Vec::new();

    // 1. Plain regex scan
    if let Some(re) = rx(EMAIL_RE, false) {
        for m in re.find_iter(text) {
            let addr = m.as_str().to_lowercase();
            if accept_email(&addr) && !found.contains(&addr) {
                found.push(addr);
            }
        }
    }

    // 2. mailto: links (strip query-string parameters after ?)
    if let Some(re) = rx(r#"mailto:([^"'<>\s#]+)"#, true) {
        for caps in re.captures_iter(text) {
            if let Some(m) = caps.get(1) {
                let raw = m.as_str().split('?').next().unwrap_or("");
                if accept_email(raw) {
                    let low = raw.to_lowercase();
                    if !found.contains(&low) {
                        found.push(low);
                    }
                }
            }
        }
    }

    // 3. Meta content tags that look like email addresses
    if let Some(re) = rx(r#"<meta[^>]+content=["']([^"']+)["']"#, true) {
        for caps in re.captures_iter(text) {
            if let Some(m) = caps.get(1) {
                let val = m.as_str();
                if val.contains('@') && accept_email(val) {
                    let low = val.to_lowercase();
                    if !found.contains(&low) {
                        found.push(low);
                    }
                }
            }
        }
    }

    found.sort();
    found
}

// ── Cookie security analysis ─────────────────────────────────────────────────

const SESSION_COOKIE_TECH: [(&str, &str); 8] = [
    ("phpsessid", "PHP"),
    ("jsessionid", "Java/JSP"),
    ("laravel_session", "Laravel"),
    ("connect.sid", "Node.js"),
    ("sessionid", "Django"),
    ("aspsessionid", "ASP.NET"),
    ("asp.net_sessionid", "ASP.NET"),
    ("_session_id", "Ruby on Rails"),
];

const SESSION_COOKIE_KEYWORDS: [&str; 12] = [
    "phpsessid", "jsessionid", "laravel_session", "connect.sid", "sessionid", "aspsessionid",
    "asp.net_sessionid", "_session_id", "sess", "session", "auth", "token",
];

const HIGH_SENSITIVITY_COOKIE_KEYWORDS: [&str; 6] =
    ["token", "jwt", "auth", "bearer", "api_key", "apikey"];

const ONE_YEAR_SECS: i64 = 365 * 24 * 3600;

/// Parse a list of raw Set-Cookie header values.
/// Returns (tech_names, security_findings).
pub fn analyze_set_cookie_headers(set_cookie_list: &[String]) -> (Vec<String>, Vec<CookieFinding>) {
    let mut tech_names: Vec<String> = Vec::new();
    let mut findings: Vec<CookieFinding> = Vec::new();

    for hval in set_cookie_list {
        if hval.is_empty() {
            continue;
        }
        let parts: Vec<String> = hval.split(';').map(|p| p.trim().to_string()).collect();
        if parts.is_empty() {
            continue;
        }
        let name_part = &parts[0];
        let cookie_name = match name_part.split_once('=') {
            Some((n, _)) => n.trim().to_string(),
            None => name_part.trim().to_string(),
        };
        let cname_lower = cookie_name.to_lowercase();

        // Tech detection from well-known session cookie names
        for (ck, tech) in SESSION_COOKIE_TECH {
            if cname_lower == ck {
                tech_names.push(tech.to_string());
            }
        }

        // Security flag analysis — only for session/auth cookies
        let is_session = SESSION_COOKIE_KEYWORDS
            .iter()
            .any(|kw| cname_lower.contains(kw));
        if !is_session {
            continue;
        }

        let flags: Vec<String> = parts[1..]
            .iter()
            .map(|p| p.trim().to_lowercase())
            .collect();
        let has_httponly = flags.iter().any(|f| f.contains("httponly"));
        let mut has_secure = flags
            .iter()
            .any(|f| f == "secure" || f.starts_with("secure;") || f.starts_with("secure "));
        has_secure = has_secure || flags.iter().any(|f| f == "secure");
        let samesite = flags.iter().find(|f| f.contains("samesite"));

        let evidence_snip = if hval.chars().count() > 150 {
            format!("{}…", trunc_chars(hval, 150))
        } else {
            hval.clone()
        };

        let is_high_sensitivity = HIGH_SENSITIVITY_COOKIE_KEYWORDS
            .iter()
            .any(|kw| cname_lower.contains(kw));

        if !has_httponly {
            let sev = if is_high_sensitivity { "high" } else { "medium" };
            findings.push(CookieFinding {
                title: format!("Session cookie missing HttpOnly flag: {cookie_name}"),
                severity: sev.to_string(),
                description: format!(
                    "The '{cookie_name}' cookie does not carry the HttpOnly flag. \
JavaScript running in the page can read it, enabling session hijacking via XSS."
                ),
                evidence: format!("Set-Cookie: {evidence_snip}"),
                remediation: format!(
                    "Set the HttpOnly attribute: Set-Cookie: {cookie_name}=...; HttpOnly; Secure; SameSite=Lax"
                ),
            });
        }

        if !has_secure {
            findings.push(CookieFinding {
                title: format!("Session cookie missing Secure flag: {cookie_name}"),
                severity: "medium".to_string(),
                description: format!(
                    "The '{cookie_name}' cookie does not carry the Secure flag. \
It may be transmitted over plain HTTP, exposing it to network eavesdropping."
                ),
                evidence: format!("Set-Cookie: {evidence_snip}"),
                remediation: format!(
                    "Add the Secure flag: Set-Cookie: {cookie_name}=...; HttpOnly; Secure; SameSite=Lax"
                ),
            });
        }

        if samesite.is_none() {
            findings.push(CookieFinding {
                title: format!("Session cookie missing SameSite attribute: {cookie_name}"),
                severity: "low".to_string(),
                description: format!(
                    "The '{cookie_name}' cookie has no SameSite attribute. \
Browsers may send it with cross-site requests, widening the CSRF attack surface."
                ),
                evidence: format!("Set-Cookie: {evidence_snip}"),
                remediation: format!(
                    "Add SameSite=Lax (or Strict): Set-Cookie: {cookie_name}=...; HttpOnly; Secure; SameSite=Lax"
                ),
            });
        }

        // Long expiry check
        if let Some(re) = rx(r"max-age=(\d+)", true) {
            if let Some(caps) = re.captures(hval) {
                if let Some(m) = caps.get(1) {
                    if let Ok(max_age_secs) = m.as_str().parse::<i64>() {
                        if max_age_secs > ONE_YEAR_SECS {
                            let years = max_age_secs / ONE_YEAR_SECS;
                            findings.push(CookieFinding {
                                title: format!("Session cookie has very long expiry: {cookie_name}"),
                                severity: "low".to_string(),
                                description: format!(
                                    "The '{cookie_name}' cookie has Max-Age={max_age_secs}s \
(>{years} year(s)). Long-lived session cookies increase the window for session theft \
and token replay attacks."
                                ),
                                evidence: format!("Set-Cookie: {evidence_snip}"),
                                remediation: "Reduce session cookie lifetime. Implement server-side session expiry and short Max-Age values.".to_string(),
                            });
                        }
                    }
                }
            }
        }
    }

    (tech_names, findings)
}

// ── Constants: endpoints, headers ────────────────────────────────────────────

pub const SENSITIVE_ENDPOINTS: [&str; 20] = [
    "/.env",
    "/.git/HEAD",
    "/config.php",
    "/wp-config.php",
    "/.htpasswd",
    "/.DS_Store",
    "/backup.zip",
    "/phpinfo.php",
    "/debug",
    "/console",
    "/adminer.php",
    "/phpmyadmin/",
    "/admin/",
    "/login",
    "/api/",
    "/graphql",
    "/swagger.json",
    "/sitemap.xml",
    "/robots.txt",
    "/.well-known/security.txt",
];

pub struct EndpointConfirmation {
    pub path: &'static str,
    pub keywords: &'static [&'static str],
    pub severity: Severity,
    pub title: &'static str,
}

pub const ENDPOINT_CONFIRMATIONS: [EndpointConfirmation; 8] = [
    EndpointConfirmation {
        path: "/.env",
        keywords: &["DB_PASSWORD", "API_KEY", "SECRET", "APP_KEY", "DATABASE_URL", "MAIL_PASSWORD"],
        severity: Severity::Critical,
        title: "Environment file exposed: secrets in .env",
    },
    EndpointConfirmation {
        path: "/.git/HEAD",
        keywords: &["ref:"],
        severity: Severity::Critical,
        title: "Git repository exposed: .git/HEAD accessible",
    },
    EndpointConfirmation {
        path: "/phpinfo.php",
        keywords: &["PHP Version", "phpinfo"],
        severity: Severity::High,
        title: "PHP info page exposed",
    },
    EndpointConfirmation {
        path: "/adminer.php",
        keywords: &["Adminer", "adminer", "database"],
        severity: Severity::Critical,
        title: "Database admin panel exposed: Adminer",
    },
    EndpointConfirmation {
        path: "/debug",
        keywords: &["Traceback", "Exception", "stack trace", "StackTrace", "SyntaxError"],
        severity: Severity::High,
        title: "Debug endpoint exposes application errors",
    },
    EndpointConfirmation {
        path: "/swagger.json",
        keywords: &["swagger", "openapi", "paths"],
        severity: Severity::Medium,
        title: "API documentation exposed: swagger.json",
    },
    EndpointConfirmation {
        path: "/graphql",
        keywords: &["__schema", "query", "mutation"],
        severity: Severity::Medium,
        title: "GraphQL introspection enabled",
    },
    EndpointConfirmation {
        path: "/api/",
        keywords: &["{", "\"data\"", "\"result\"", "\"items\""],
        severity: Severity::Medium,
        title: "Unauthenticated API endpoint accessible",
    },
];

pub const INFO_PATHS: [&str; 5] = [
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/security.txt",
    "/crossdomain.xml",
    "/clientaccesspolicy.xml",
];

pub const ADMIN_PATH_PREFIXES: [&str; 9] = [
    "/phpmyadmin",
    "/adminer",
    "/admin",
    "/administrator",
    "/wp-admin",
    "/console",
    "/h2-console",
    "/dashboard",
    "/debug",
];

pub const NON_HTML_EXTENSIONS: [&str; 15] = [
    ".zip", ".sql", ".bak", ".tar", ".gz", ".env", ".config", ".yml", ".yaml", ".json", ".xml",
    ".log", ".key", ".pem", ".DS_Store",
];

pub const CRITICAL_KEYWORDS: [&str; 6] =
    [".env", ".git", "backup", "dump.sql", ".DS_Store", "wp-config"];

pub const ADMIN_KEYWORDS: [(&str, &[&str]); 12] = [
    ("/phpmyadmin", &["phpmyadmin", "mysql", "pma"]),
    ("/adminer", &["adminer", "mysql", "database"]),
    ("/console", &["console", "rails", "groovy", "shell"]),
    ("/h2-console", &["h2", "H2", "java", "H2 Console"]),
    ("/wp-admin", &["wordpress", "wp-login", "WordPress"]),
    ("/graphql", &["graphql", "__schema", "query"]),
    ("/swagger", &["swagger", "openapi", "Swagger UI"]),
    ("/openapi", &["openapi", "swagger", "paths"]),
    ("/debug", &["debug", "exception", "traceback", "stack"]),
    ("/server-status", &["apache", "server status", "requests/sec"]),
    ("/phpinfo", &["phpinfo", "PHP Version", "Configuration"]),
    ("/info.php", &["phpinfo", "PHP Version"]),
];

pub const SECURITY_HEADERS: [(&str, &str); 7] = [
    ("X-Frame-Options", "Clickjacking protection"),
    ("Content-Security-Policy", "XSS/injection policy"),
    ("X-XSS-Protection", "Browser XSS filter"),
    ("X-Content-Type-Options", "MIME sniffing protection"),
    ("Strict-Transport-Security", "HTTPS enforcement"),
    ("Referrer-Policy", "Referrer info control"),
    ("Permissions-Policy", "Feature policy"),
];

pub fn security_header_severity(header: &str) -> &'static str {
    match header {
        "Content-Security-Policy" => "high",
        "Strict-Transport-Security" => "high",
        "X-Content-Type-Options" => "medium",
        "X-Frame-Options" => "medium",
        "X-XSS-Protection" => "low",
        "Referrer-Policy" => "low",
        "Permissions-Policy" => "low",
        _ => "low",
    }
}

pub fn security_header_remediation(header: &str) -> String {
    match header {
        "Content-Security-Policy" => "Add a Content-Security-Policy header to restrict resource loading. Example: Content-Security-Policy: default-src 'self'".to_string(),
        "Strict-Transport-Security" => "Add Strict-Transport-Security: max-age=31536000; includeSubDomains; preload to enforce HTTPS on all connections.".to_string(),
        "X-Content-Type-Options" => "Add X-Content-Type-Options: nosniff to prevent MIME-type sniffing attacks.".to_string(),
        "X-Frame-Options" => "Add X-Frame-Options: DENY (or SAMEORIGIN) to prevent clickjacking. Alternatively use CSP frame-ancestors directive.".to_string(),
        "X-XSS-Protection" => "Add X-XSS-Protection: 1; mode=block for legacy browser XSS filter support.".to_string(),
        "Referrer-Policy" => "Add Referrer-Policy: strict-origin-when-cross-origin to control referrer information leakage.".to_string(),
        "Permissions-Policy" => "Add Permissions-Policy header to restrict access to browser features like camera, microphone, and geolocation.".to_string(),
        other => format!("Add {other} header."),
    }
}

const EMAIL_HARVEST_PATHS: [&str; 2] = ["/", "/contact"];

const SQLI_ERROR_PATTERNS: [&str; 23] = [
    r"sql syntax.*mysql",
    r"warning.*mysql_",
    r"mysqlexception",
    r"valid mysql result",
    r"check the manual that corresponds",
    r"ora-\d{5}",
    r"oracle.*error",
    r"pls-\d{5}",
    r"unclosed quotation mark",
    r"quoted string not properly",
    r"microsoft ole db provider for odbc",
    r"adodb\.field error",
    r"sqlserver jdbc driver",
    r"postgresql.*error",
    r"psycopg2",
    r"sqlite.*error",
    r"syntax error.*sql",
    r"mysql_fetch",
    r"sql syntax",
    r"syntax error near",
    r"pg_query",
    r"warning: mysql",
    r"sqlite3\.operationalerror",
];

const CDN_WAF_NAMES: [&str; 10] = [
    "cloudflare", "vercel", "akamai", "fastly", "cloudfront", "cdn", "netlify", "imperva",
    "incapsula", "sucuri",
];

const SQLI_TEST_PARAMS: [&str; 3] = ["id", "search", "q"];

const CSRF_PATTERNS: [&str; 2] = [
    r#"<input[^>]+name=["'](_token|csrf_token|csrfmiddlewaretoken|__RequestVerificationToken|authenticity_token|_csrf|csrf|token)["']"#,
    r#"<meta[^>]+name=["']csrf-token["']"#,
];

pub(crate) fn waf_blocks_probes(waf: &str) -> bool {
    let lower = waf.to_lowercase();
    CDN_WAF_NAMES.iter().any(|w| lower.contains(w))
}

// ── Network-touching helpers ─────────────────────────────────────────────────

/// Quick HTTP connectivity check — True when any HTTP status < 600 is received.
pub async fn is_port_responsive(client: &HttpClient, url: &str, timeout_secs: f64) -> bool {
    let resp = client.get_opts(url, timeout_secs, false).await;
    resp.error.is_none() && resp.status < 600
}

async fn harvest_emails_from_pages(client: &HttpClient, base_url: &str) -> Vec<String> {
    let mut all: Vec<String> = Vec::new();
    let mut futs = Vec::new();
    for path in EMAIL_HARVEST_PATHS {
        let url = format!("{}{}", base_url.trim_end_matches('/'), path);
        let c = client.clone();
        futs.push(async move {
            let resp = c.send(HttpRequest::get(&url).timeout_secs(2.0).follow(true)).await;
            if resp.error.is_some() {
                return Vec::new();
            }
            extract_emails(&resp.text())
        });
    }
    // Run the two page fetches concurrently.
    let (a, b) = tokio::join!(futs.remove(0), futs.remove(0));
    for list in [a, b] {
        for e in list {
            if !all.contains(&e) {
                all.push(e);
            }
        }
    }
    all.sort();
    all
}

/// Probe a single path. Returns actual body byte count, not Content-Length header.
pub async fn check_endpoint(client: &HttpClient, base_url: &str, path: &str) -> EndpointResult {
    let url = format!("{}{}", base_url.trim_end_matches('/'), path);
    let resp = client
        .send(
            HttpRequest::get(&url)
                .follow(false)
                .timeout_secs(3.0)
                .max_body(512 * 1024),
        )
        .await;
    if resp.error.is_some() {
        return EndpointResult {
            url,
            status: 0,
            size: None,
            content_type: String::new(),
            content_length: 0,
            body_text: String::new(),
            interesting: false,
        };
    }
    let ct = resp.header_or_empty("content-type").to_lowercase();
    let body_len = resp.body.len();
    let head = &resp.body[..body_len.min(8192)];
    let body_text = decode_utf8_ignore(head);
    let status = resp.status;
    let size = resp
        .header("content-length")
        .map(|s| s.to_string())
        .unwrap_or_else(|| "?".to_string());
    EndpointResult {
        url,
        status,
        size: Some(size),
        content_type: ct,
        content_length: body_len,
        body_text,
        interesting: matches!(status, 200 | 301 | 302 | 403 | 401),
    }
}

/// Fetch a guaranteed-nonexistent path to establish a soft-404 baseline.
pub async fn get_baseline_body_size(client: &HttpClient, base_url: &str) -> i64 {
    let canary_url = format!("{}/this-path-does-not-exist-12345-godseye", base_url.trim_end_matches('/'));
    let resp = client
        .send(
            HttpRequest::get(&canary_url)
                .follow(false)
                .timeout_secs(4.0)
                .max_body(512 * 1024),
        )
        .await;
    if resp.error.is_some() {
        return -1;
    }
    resp.body.len() as i64
}

/// Fetch the homepage (GET /) to establish a content baseline.
pub async fn get_homepage_body_size(client: &HttpClient, base_url: &str) -> i64 {
    let homepage_url = format!("{}/", base_url.trim_end_matches('/'));
    let resp = client
        .send(
            HttpRequest::get(&homepage_url)
                .follow(true)
                .timeout_secs(4.0)
                .max_body(512 * 1024),
        )
        .await;
    if resp.error.is_some() {
        return -1;
    }
    resp.body.len() as i64
}

/// Check security headers.
pub async fn check_security_headers(client: &HttpClient, url: &str) -> SecurityHeadersResult {
    let resp = client
        .send(HttpRequest::get(url).timeout_secs(4.0).follow(true))
        .await;
    if let Some(err) = &resp.error {
        return SecurityHeadersResult {
            error: Some(err.clone()),
            ..Default::default()
        };
    }
    let raw_headers = resp.to_header_pairs_lower_last_wins();
    let mut missing = Vec::new();
    let mut present = Vec::new();
    for (h, desc) in SECURITY_HEADERS {
        let hl = h.to_lowercase();
        if raw_headers.iter().any(|(k, _)| *k == hl) {
            present.push(h.to_string());
        } else {
            missing.push(MissingHeader {
                header: h.to_string(),
                description: desc.to_string(),
                severity: security_header_severity(h).to_string(),
            });
        }
    }
    SecurityHeadersResult {
        error: None,
        missing,
        present,
        headers: raw_headers,
    }
}

/// Return True if the base page contains a CSRF token field.
pub async fn page_has_csrf(client: &HttpClient, url: &str) -> bool {
    let resp = client
        .send(HttpRequest::get(url).timeout_secs(4.0).follow(true))
        .await;
    if resp.error.is_some() {
        return false;
    }
    if resp.status != 200 && resp.status != 302 {
        return false;
    }
    let body = resp.text();
    CSRF_PATTERNS.iter().any(|pat| re_search_ci(pat, &body))
}

/// Differential SQL injection probe. Skips CDN/WAF sites and CSRF-protected pages.
pub async fn check_sqli(client: &HttpClient, url: &str, waf: &str) -> Vec<SqliFinding> {
    check_sqli_opts(client, url, waf, true).await
}

/// `check_sqli` with the CSRF pre-check toggleable (tests mirror the Python
/// patch of `_page_has_csrf`).
pub async fn check_sqli_opts(
    client: &HttpClient,
    url: &str,
    waf: &str,
    csrf_check: bool,
) -> Vec<SqliFinding> {
    let mut findings: Vec<SqliFinding> = Vec::new();

    // Guard 1: never probe through CDN / WAF
    if waf_blocks_probes(waf) {
        return findings;
    }

    // Guard 2: skip when CSRF tokens are required
    if csrf_check && page_has_csrf(client, url).await {
        return findings;
    }

    for param in SQLI_TEST_PARAMS {
        // Step 1: fetch normal baseline
        let baseline_url = format!("{url}?{param}=1");
        let base_resp = client
            .send(HttpRequest::get(&baseline_url).timeout_secs(3.0).follow(true))
            .await;
        if base_resp.error.is_some() {
            continue;
        }
        if matches!(base_resp.status, 400 | 403 | 405) {
            continue;
        }
        let baseline_status = base_resp.status;
        let baseline_body = base_resp.text();
        let baseline_size = baseline_body.chars().count();

        // Step 2: inject unbalanced quote
        let probe_url = format!("{url}?{param}=1'");
        let probe_resp = client
            .send(HttpRequest::get(&probe_url).timeout_secs(3.0).follow(true))
            .await;
        if probe_resp.error.is_some() {
            continue;
        }
        if matches!(probe_resp.status, 400 | 403 | 405) {
            continue;
        }
        let probe_status = probe_resp.status;
        let probe_body = probe_resp.text();
        let probe_size = probe_body.chars().count();

        // Differential check
        let status_changed = probe_status != baseline_status;
        let size_changed = (probe_size as i64 - baseline_size as i64).abs() > 500;
        if !(status_changed || size_changed) {
            continue;
        }

        // SQL error keyword confirmation
        for pattern in SQLI_ERROR_PATTERNS {
            if re_search_ci(pattern, &probe_body) {
                findings.push(SqliFinding {
                    url: probe_url.clone(),
                    param: param.to_string(),
                    payload: "'".to_string(),
                    error_pattern: pattern.to_string(),
                });
                break;
            }
        }

        if !findings.is_empty() {
            break; // one confirmed finding is enough
        }
    }

    findings
}

#[derive(Clone, Debug, Default)]
pub struct XssFinding {
    pub url: String,
    pub param: String,
    pub payload: String,
}

/// Basic reflected XSS check on 2 common query parameters.
pub async fn check_xss_reflection(client: &HttpClient, url: &str, waf: &str) -> Vec<XssFinding> {
    let mut findings: Vec<XssFinding> = Vec::new();

    if waf_blocks_probes(waf) {
        return findings;
    }

    let payload = "<script>xss</script>";
    let encoded = crate::util::url_quote(payload);

    for param in ["q", "search"] {
        let probe_url = format!("{url}?{param}={encoded}");
        let resp = client
            .send(HttpRequest::get(&probe_url).timeout_secs(3.0).follow(true))
            .await;
        if resp.error.is_none() && resp.status == 200 {
            let body = resp.text();
            if body.to_lowercase().contains(&payload.to_lowercase()) {
                findings.push(XssFinding {
                    url: probe_url,
                    param: param.to_string(),
                    payload: payload.to_string(),
                });
                break;
            }
        }
    }

    findings
}


// ── v3: verified SQLi + extended XSS reflection ───────────────────────────────

/// Parameters probed by the deep SQLi check.
pub const SQLI_DEEP_PARAMS: [&str; 6] = ["id", "search", "q", "page", "name", "user"];

/// Differential SQLi check with a control request.
///
/// Error-based: the unbalanced-quote response must contain a SQL error pattern
/// that neither the baseline (`param=1`) nor the control (`param=1<benign>`)
/// contains. Boolean-based fallback: `' AND '1'='1` vs `' AND '1'='2` length
/// differential (reported as suspected via the `boolean differential` pattern).
pub async fn check_sqli_deep(client: &HttpClient, url: &str, waf: &str) -> Vec<SqliFinding> {
    let mut findings: Vec<SqliFinding> = Vec::new();
    if waf_blocks_probes(waf) {
        return findings;
    }
    if page_has_csrf(client, url).await {
        return findings;
    }
    for param in SQLI_DEEP_PARAMS {
        let baseline = client
            .send(HttpRequest::get(format!("{url}?{param}=1")).timeout_secs(3.0).follow(true))
            .await;
        if baseline.error.is_some() || matches!(baseline.status, 400 | 403 | 405) {
            continue;
        }
        let baseline_body = baseline.text();
        let baseline_len = baseline_body.chars().count();

        // 1) Error-based with control verification
        let probe_url = format!("{url}?{param}=1'");
        let probe = client
            .send(HttpRequest::get(&probe_url).timeout_secs(3.0).follow(true))
            .await;
        if probe.error.is_none() && !matches!(probe.status, 400 | 403 | 405) {
            let probe_body = probe.text();
            let probe_len = probe_body.chars().count();
            let differential = probe.status != baseline.status
                || (probe_len as i64 - baseline_len as i64).abs() > 500;
            if differential {
                if let Some(pattern) = SQLI_ERROR_PATTERNS
                    .iter()
                    .find(|p| re_search_ci(p, &probe_body) && !re_search_ci(p, &baseline_body))
                {
                    let control_url = format!("{url}?{param}=1godseye");
                    let control = client
                        .send(HttpRequest::get(&control_url).timeout_secs(3.0).follow(true))
                        .await;
                    let control_clean = match (&control.error, control.status) {
                        (Some(_), _) => false,
                        (None, 400 | 403 | 405) => false,
                        (None, _) => !re_search_ci(pattern, &control.text()),
                    };
                    if control_clean {
                        findings.push(SqliFinding {
                            url: probe_url.clone(),
                            param: param.to_string(),
                            payload: "'".to_string(),
                            error_pattern: pattern.to_string(),
                        });
                        break;
                    }
                }
            }
        }

        // 2) Boolean-based differential (suspected)
        let true_url = format!("{url}?{param}=1%27%20AND%20%271%27%3D%271");
        let false_url = format!("{url}?{param}=1%27%20AND%20%271%27%3D%272");
        let t = client
            .send(HttpRequest::get(&true_url).timeout_secs(3.0).follow(true))
            .await;
        let f = client
            .send(HttpRequest::get(&false_url).timeout_secs(3.0).follow(true))
            .await;
        if t.error.is_none() && f.error.is_none() && t.status == 200 && f.status == 200 {
            let t_body = t.text();
            let f_body = f.text();
            let t_len = t_body.chars().count();
            let f_len = f_body.chars().count();
            let diff = (t_len as i64 - f_len as i64).abs();
            let threshold = 50i64.max((baseline_len as i64) / 20);
            let has_error = SQLI_ERROR_PATTERNS
                .iter()
                .any(|p| re_search_ci(p, &t_body) || re_search_ci(p, &f_body));
            if !has_error
                && diff > threshold
                && (t_len as i64 - baseline_len as i64).abs() < diff
            {
                findings.push(SqliFinding {
                    url: true_url.clone(),
                    param: param.to_string(),
                    payload: "' AND '1'='1 / '1'='2".to_string(),
                    error_pattern: format!(
                        "boolean differential (true={t_len}B, false={f_len}B, baseline={baseline_len}B)"
                    ),
                });
                break;
            }
        }
    }
    findings
}

/// Extended reflected-XSS check: more parameters and two payload contexts.
pub async fn check_xss_extended(client: &HttpClient, url: &str, waf: &str) -> Vec<XssFinding> {
    let mut findings: Vec<XssFinding> = Vec::new();
    if waf_blocks_probes(waf) {
        return findings;
    }
    const PARAMS: [&str; 8] = ["q", "search", "name", "id", "page", "msg", "lang", "redirect"];
    const PAYLOADS: [&str; 2] = ["<script>xss</script>", "\"><svg/onload=alert(1)>"];
    'outer: for payload in PAYLOADS {
        let encoded = crate::util::url_quote(payload);
        for param in PARAMS {
            let probe_url = format!("{url}?{param}={encoded}");
            let resp = client
                .send(HttpRequest::get(&probe_url).timeout_secs(3.0).follow(true))
                .await;
            if resp.error.is_none() && resp.status == 200 {
                let body = resp.text();
                if body.to_lowercase().contains(&payload.to_lowercase()) {
                    findings.push(XssFinding {
                        url: probe_url,
                        param: param.to_string(),
                        payload: payload.to_string(),
                    });
                    break 'outer;
                }
            }
        }
    }
    findings
}

// ── run_web_analysis ─────────────────────────────────────────────────────────

fn hdr_get_lower(map: &[(String, String)], key: &str) -> String {
    map.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.clone())
        .unwrap_or_default()
}

#[derive(Default)]
struct PortOutcome {
    port: String,
    port_data: PortWebData,
    findings: Vec<Finding>,
    emails: Vec<String>,
}

async fn analyze_port(
    port: &str,
    winfo: &WebServiceInfo,
    target: &str,
    client: &HttpClient,
    existing_titles: &[String],
    checks: &CheckSet,
) -> PortOutcome {
    let base_url = winfo.url.clone();

    let mut port_data = PortWebData {
        base_url: base_url.clone(),
        technologies: winfo.technologies.clone(),
        waf: winfo.waf.clone(),
        ..Default::default()
    };
    let mut findings: Vec<Finding> = Vec::new();
    let mut seen_titles: Vec<String> = existing_titles.to_vec();

    macro_rules! add {
        ($f:expr) => {{
            let f: Finding = $f;
            if !seen_titles.contains(&f.title) {
                seen_titles.push(f.title.clone());
                findings.push(f);
            }
        }};
    }

    if checks.headers {
    // ── PART 1: Security headers — individual findings per header ────────────
    let sec_hdr_result = check_security_headers(client, &base_url).await;
    port_data.security_headers = sec_hdr_result.clone();
    let raw_hdrs = &sec_hdr_result.headers;

    for mh in &sec_hdr_result.missing {
        let hname = &mh.header;
        let hsev = Severity::from_str_or_info(&mh.severity);
        let hrem = security_header_remediation(hname);
        add!(Finding::new(
            format!("Missing security header: {hname}"),
            hsev,
            format!("{hname} is absent on {base_url}. Purpose: {}.", mh.description)
        )
        .evidence(format!("Header not present in HTTP response from {base_url}"))
        .mitre("Initial Access", "T1190 - Exploit Public-Facing Application")
        .remediation(hrem)
        .phase("web"));
    }

    // ── PART 3: Clickjacking detection ───────────────────────────────────────
    let csp_value = hdr_get_lower(raw_hdrs, "content-security-policy");
    let x_frame = hdr_get_lower(raw_hdrs, "x-frame-options");
    if x_frame.is_empty() && !csp_value.to_lowercase().contains("frame-ancestors") {
        add!(Finding::new(
            "Clickjacking protection missing",
            Severity::Medium,
            "Neither X-Frame-Options nor CSP frame-ancestors directive is set. The page can be embedded in iframes on attacker-controlled sites, enabling clickjacking attacks."
        )
        .evidence(format!(
            "Neither X-Frame-Options nor CSP frame-ancestors directive found in response headers from {base_url}"
        ))
        .mitre("Defense Evasion", "T1185 - Browser Session Hijacking")
        .remediation("Add 'X-Frame-Options: DENY' or 'Content-Security-Policy: frame-ancestors 'none'' to all HTTP responses.")
        .phase("web"));
    }

    // ── PART 6: Information disclosure in headers ────────────────────────────

    // Server version disclosure
    let server_hdr = hdr_get_lower(raw_hdrs, "server");
    if !server_hdr.is_empty() && re_search(r"\w+/\d+[\d.]+", &server_hdr) {
        add!(Finding::new(
            format!("Server version disclosed: {}", trunc_chars(&server_hdr, 80)),
            Severity::Low,
            format!(
                "The Server header reveals product version information: '{server_hdr}'. Attackers can use this to target known CVEs for that specific version."
            )
        )
        .evidence(format!("Server: {server_hdr}"))
        .mitre("Discovery", "T1082 - System Information Discovery")
        .remediation("Configure the web server to omit or genericise the Server header (e.g. 'server_tokens off' in Nginx).")
        .phase("web"));
    }

    // X-Powered-By
    let xpb = hdr_get_lower(raw_hdrs, "x-powered-by");
    if !xpb.is_empty() {
        add!(Finding::new(
            format!("Technology stack exposed via X-Powered-By: {}", trunc_chars(&xpb, 80)),
            Severity::Low,
            format!(
                "The X-Powered-By header discloses the server-side technology: '{xpb}'. This aids attacker fingerprinting."
            )
        )
        .evidence(format!("X-Powered-By: {xpb}"))
        .mitre("Discovery", "T1082 - System Information Discovery")
        .remediation("Remove the X-Powered-By header. In PHP: 'expose_php = Off'. In Express: 'app.disable(\"x-powered-by\")'.")
        .phase("web"));
    }

    // X-Generator
    let xgen = hdr_get_lower(raw_hdrs, "x-generator");
    if !xgen.is_empty() {
        add!(Finding::new(
            format!("CMS generator exposed via X-Generator: {}", trunc_chars(&xgen, 80)),
            Severity::Info,
            format!("The X-Generator header reveals the CMS or framework: '{xgen}'.")
        )
        .evidence(format!("X-Generator: {xgen}"))
        .mitre("Discovery", "T1082 - System Information Discovery")
        .remediation("Remove the X-Generator response header.")
        .phase("web"));
    }

    // X-AspNet-Version
    let aspnet = hdr_get_lower(raw_hdrs, "x-aspnet-version");
    if !aspnet.is_empty() {
        add!(Finding::new(
            format!("ASP.NET version disclosed: {}", trunc_chars(&aspnet, 80)),
            Severity::Low,
            format!("The X-AspNet-Version header reveals the .NET version: '{aspnet}'.")
        )
        .evidence(format!("X-AspNet-Version: {aspnet}"))
        .mitre("Discovery", "T1082 - System Information Discovery")
        .remediation("Add <httpRuntime enableVersionHeader='false' /> to Web.config to suppress this header.")
        .phase("web"));
    }

    // Via (proxy/CDN infrastructure exposure)
    let via = hdr_get_lower(raw_hdrs, "via");
    if !via.is_empty() {
        add!(Finding::new(
            "Proxy/CDN infrastructure exposed via Via header",
            Severity::Info,
            format!("The Via header discloses proxy or CDN infrastructure: '{via}'.")
        )
        .evidence(format!("Via: {via}"))
        .mitre("Discovery", "T1590 - Gather Victim Network Information")
        .remediation("Configure your load balancer or CDN to strip the Via header before forwarding responses.")
        .phase("web"));
    }

    // X-Backend-Server (may reveal internal IPs)
    let xbs = hdr_get_lower(raw_hdrs, "x-backend-server");
    if !xbs.is_empty() {
        add!(Finding::new(
            format!("Backend server exposed: {}", trunc_chars(&xbs, 80)),
            Severity::Medium,
            format!(
                "The X-Backend-Server header reveals an internal server address: '{xbs}'. This may expose internal network topology."
            )
        )
        .evidence(format!("X-Backend-Server: {xbs}"))
        .mitre("Discovery", "T1590 - Gather Victim Network Information")
        .remediation("Remove the X-Backend-Server header from responses. Configure your reverse proxy to not pass this header.")
        .phase("web"));
    }
    }

    // ── Cookie security + tech fingerprint (4 s) ──────────────────────────────
    if checks.cookies {
        let resp = client
            .send(HttpRequest::get(&base_url).follow(true).timeout_secs(4.0))
            .await;
        if resp.error.is_none() {
            let set_cookies = resp.set_cookies.clone();
            let (cookie_techs, cookie_sec) = analyze_set_cookie_headers(&set_cookies);
            let mut dedup_techs: Vec<String> = Vec::new();
            for tn in cookie_techs {
                if !dedup_techs.contains(&tn) {
                    dedup_techs.push(tn);
                }
            }
            for tn in dedup_techs {
                add!(Finding::new(
                    format!("Technology fingerprint from cookie: {tn}"),
                    Severity::Info,
                    format!(
                        "Server-side technology detected from session cookie name: {tn}. Consider using generic cookie names to reduce information disclosure."
                    )
                )
                .evidence(format!("Session cookie name pattern on {base_url}"))
                .mitre("Discovery", "T1082 - System Information Discovery")
                .remediation("Use opaque, technology-neutral cookie names.")
                .phase("web"));
            }
            for cf in cookie_sec {
                add!(Finding::new(cf.title, Severity::from_str_or_info(&cf.severity), cf.description)
                    .evidence(cf.evidence)
                    .mitre("Credential Access", "T1539 - Steal Web Session Cookie")
                    .remediation(cf.remediation)
                    .phase("web"));
            }
        }
    }

    // Email harvesting — 2 pages, concurrent, 2 s each
    let port_emails = harvest_emails_from_pages(client, &base_url).await;

    // ── Baselines (4 s each) ──────────────────────────────────────────────────
    let (baseline_size, homepage_size) = if checks.endpoints {
        (
            get_baseline_body_size(client, &base_url).await,
            get_homepage_body_size(client, &base_url).await,
        )
    } else {
        (-1, -1)
    };

    // ── PART 4: Endpoint enumeration with body-confirmed checks ──────────────
    let ep_results: Vec<Option<EndpointResult>> = if !checks.endpoints {
        Vec::new()
    } else {
        let sem = Arc::new(tokio::sync::Semaphore::new(15));
        let mut set = tokio::task::JoinSet::new();
        for (idx, ep) in SENSITIVE_ENDPOINTS.iter().enumerate() {
            let client = client.clone();
            let base = base_url.clone();
            let sem = sem.clone();
            let ep = ep.to_string();
            set.spawn(async move {
                let _permit = sem.acquire_owned().await.ok();
                (idx, check_endpoint(&client, &base, &ep).await)
            });
        }
        let mut collected: Vec<Option<EndpointResult>> = vec![None; SENSITIVE_ENDPOINTS.len()];
        while let Some(res) = set.join_next().await {
            if let Ok((idx, r)) = res {
                collected[idx] = Some(r);
            }
        }
        collected
    };
    let found_endpoints: Vec<EndpointResult> = ep_results
        .into_iter()
        .flatten()
        .filter(|r| r.interesting && r.status != 404)
        .collect();
    port_data.endpoints = found_endpoints.clone();

    for ep in &found_endpoints {
        if ep.status != 200 {
            continue;
        }
        let replaced = ep.url.replace(&base_url, "");
        let path = if replaced.is_empty() { "/".to_string() } else { replaced };
        let ct = ep.content_type.clone();
        let body_len = ep.content_length;
        let body_text = ep.body_text.clone();
        let is_html = ct.contains("text/html");
        let path_lower = path.to_lowercase();
        let has_bin_ext = NON_HTML_EXTENSIONS
            .iter()
            .any(|ext| path_lower.ends_with(&ext.to_lowercase()));
        let mut bn = String::new();
        if baseline_size >= 0 {
            bn.push_str(&format!(" | canary: {baseline_size}B"));
        }
        if homepage_size >= 0 {
            bn.push_str(&format!(" | homepage: {homepage_size}B"));
        }
        let evidence = format!(
            "HTTP {} | Content-Type: {} | Body: {body_len} bytes{bn}",
            ep.status,
            if ct.is_empty() { "unknown" } else { ct.as_str() }
        );

        // ── Body-keyword confirmed findings (ENDPOINT_CONFIRMATIONS) ─────────
        let mut matched_confirmation = false;
        let body_text_lower = body_text.to_lowercase();
        for conf in &ENDPOINT_CONFIRMATIONS {
            if (path == conf.path || path.starts_with(conf.path))
                && conf
                    .keywords
                    .iter()
                    .any(|kw| body_text_lower.contains(&kw.to_lowercase()))
                {
                    add!(Finding::new(
                        conf.title,
                        conf.severity,
                        format!(
                            "Sensitive path {path} is accessible at {} and response body confirms real exposure (keyword match).",
                            ep.url
                        )
                    )
                    .evidence(format!("{evidence} | Confirmed by keyword match in response body"))
                    .mitre("Discovery", "T1083 - File and Directory Discovery")
                    .remediation(format!("Remove or restrict access to {path}. Apply server-level deny rules."))
                    .phase("web"));
                    matched_confirmation = true;
                    break;
                }
        }
        if matched_confirmation {
            continue;
        }

        if is_html && has_bin_ext {
            continue;
        }

        if INFO_PATHS.contains(&path.as_str()) {
            add!(Finding::new(
                format!("Informational endpoint: {path}"),
                Severity::Info,
                format!("Standard public path accessible: {}", ep.url)
            )
            .evidence(evidence.clone())
            .mitre("Discovery", "T1083 - File and Directory Discovery")
            .remediation("Ensure no sensitive data is disclosed in this file.")
            .phase("web"));
            continue;
        }

        if ADMIN_PATH_PREFIXES.iter().any(|p| path.starts_with(p)) {
            if is_html {
                if baseline_size >= 0 && ((body_len as i64 - baseline_size).abs() < 1000) {
                    continue;
                }
                if homepage_size >= 0 && ((body_len as i64 - homepage_size).abs() < 5000) {
                    continue;
                }
            }
            let mut kw_match = true;
            for (kw_prefix, kw_list) in ADMIN_KEYWORDS {
                if path.starts_with(kw_prefix) {
                    if body_len < 500
                        || !kw_list.iter().any(|kw| body_text_lower.contains(&kw.to_lowercase()))
                    {
                        kw_match = false;
                    }
                    break;
                }
            }
            if !kw_match {
                continue;
            }
            let sev = if is_html { Severity::Medium } else { Severity::High };
            let kind = if is_html {
                "distinct HTML (likely a real login page)"
            } else {
                "non-HTML content (possible direct access)"
            };
            add!(Finding::new(
                format!("Admin panel accessible: {path}"),
                sev,
                format!("Admin panel returning {kind}: {}", ep.url)
            )
            .evidence(evidence.clone())
            .mitre("Discovery", "T1083 - File and Directory Discovery")
            .remediation("Restrict admin paths via IP allowlist or strong authentication.")
            .phase("web"));
            continue;
        }

        if is_html && !(has_bin_ext && body_len > 5000) {
            continue;
        }
        if homepage_size >= 0 && ((body_len as i64 - homepage_size).abs() < 1000) {
            continue;
        }

        let sev = if CRITICAL_KEYWORDS.iter().any(|kw| path.contains(kw)) {
            Severity::Critical
        } else {
            Severity::High
        };
        add!(Finding::new(
            format!("Sensitive endpoint exposed: {path}"),
            sev,
            format!("Sensitive path is publicly accessible: {}", ep.url)
        )
        .evidence(evidence.clone())
        .mitre("Discovery", "T1083 - File and Directory Discovery")
        .remediation("Restrict access or remove sensitive files from the web root. Apply server-level deny rules.")
        .phase("web"));
    }

    // ── SQLi probe (verified differential; skips CDN/WAF automatically) ───────
    let waf = winfo.waf.clone().unwrap_or_else(|| "Generic".to_string());
    if checks.sqli {
        port_data.sqli_findings = check_sqli_deep(client, &base_url, &waf).await;
        for sqli in &port_data.sqli_findings {
            let boolean_based = sqli.error_pattern.starts_with("boolean differential");
            let (title, confidence) = if boolean_based {
                (
                    format!("Suspected blind SQL injection (boolean differential): {} parameter", sqli.param),
                    "suspected",
                )
            } else {
                (
                    format!("SQL injection (error-based, verified): {} parameter", sqli.param),
                    "confirmed",
                )
            };
            let verify = if boolean_based {
                format!(
                    "curl -s '{base}?{param}=1%27%20AND%20%271%27%3D%271' | wc -c ; curl -s '{base}?{param}=1%27%20AND%20%271%27%3D%272' | wc -c  # expect different body sizes",
                    base = base_url,
                    param = sqli.param
                )
            } else {
                format!("curl -s '{}' | grep -i 'sql'", sqli.url.replace('\'', "%27"))
            };
            add!(Finding::new(
                title,
                Severity::Critical,
                if boolean_based {
                    format!("Boolean differential consistent with SQL injection at {}", sqli.url)
                } else {
                    format!(
                        "SQL error triggered at {} and not by the baseline or the benign control request",
                        sqli.url
                    )
                }
            )
            .evidence(format!(
                "Payload: {} | Pattern: {}",
                sqli.payload, sqli.error_pattern
            ))
            .mitre("Initial Access", "T1190 - Exploit Public-Facing Application")
            .remediation("Use parameterized queries / prepared statements; never concatenate input into SQL.")
            .cvss(if boolean_based { 8.1 } else { 9.8 })
            .confidence(confidence)
            .verify(verify)
            .phase("web"));
        }
    }

    // ── PART 7: XSS reflection check (all web ports) ──────────────────────────
    if checks.xss {
        let xss_results = check_xss_extended(client, &base_url, &waf).await;
        for xss in xss_results {
            add!(Finding::new(
                format!("Reflected XSS: {} parameter", xss.param),
                Severity::High,
                format!(
                    "User input in the '{}' query parameter is reflected in the response body without HTML encoding. An attacker can inject arbitrary scripts.",
                    xss.param
                )
            )
            .evidence(format!(
                "Payload '{}' reflected unescaped at {}",
                xss.payload, xss.url
            ))
            .mitre("Initial Access", "T1059.007 - JavaScript")
            .remediation("HTML-encode all user-controlled input before rendering. Use a Content-Security-Policy to block inline scripts.")
            .cvss(6.1)
            .confidence("confirmed")
            .verify(format!("curl -s '{}'", xss.url.replace('\'', "%27")))
            .phase("web"));
        }
    }

    // ── v3: LFI, SSTI, command injection, open redirect, SSRF ────────────────
    if checks.lfi || checks.ssti || checks.cmdi || checks.open_redirect || checks.ssrf {
        let extra_urls: Vec<String> = winfo
            .crawl_urls
            .iter()
            .filter(|u| u.contains('?'))
            .cloned()
            .collect();
        let probe_findings =
            probes::run_param_checks(client, &base_url, &waf, checks, &extra_urls).await;
        for f in probe_findings {
            add!(f);
        }
    }

    let _ = target; // reserved for future per-target logic

    PortOutcome {
        port: port.to_string(),
        port_data,
        findings,
        emails: port_emails,
    }
}

/// Run the web analysis across all responsive web ports. Sets `state.web_data`,
/// appends findings/notes/emails and returns the web_data map.
pub async fn run_web_analysis(
    state: &mut EngagementState,
    client: &HttpClient,
) -> Vec<(String, PortWebData)> {
    run_web_analysis_with_checks(state, client, &CheckSet::default()).await
}

/// Run the web analysis with explicit per-check toggles (`--checks` / `--skip-checks`).
pub async fn run_web_analysis_with_checks(
    state: &mut EngagementState,
    client: &HttpClient,
    checks: &CheckSet,
) -> Vec<(String, PortWebData)> {
    let web_results: Vec<(u16, WebServiceInfo)> = state.recon_data.web.clone();
    if web_results.is_empty() {
        state.add_note("No web services found, skipping web module");
        return Vec::new();
    }

    // ── Step 0: filter to only responsive ports ───────────────────────────────
    // Ports 80/443 always use an 8s timeout and are NEVER dropped.
    let mut resp_results: Vec<(u16, bool)> = Vec::new();
    {
        let mut set = tokio::task::JoinSet::new();
        for (port, winfo) in &web_results {
            let c = client.clone();
            let url = winfo.url.clone();
            let p = *port;
            let t = if p == 80 || p == 443 { 8.0 } else { 3.0 };
            set.spawn(async move { (p, is_port_responsive(&c, &url, t).await) });
        }
        while let Some(res) = set.join_next().await {
            if let Ok(r) = res {
                resp_results.push(r);
            }
        }
    }
    let responsive: Vec<(u16, WebServiceInfo)> = web_results
        .iter()
        .filter(|(port, _)| {
            let ok = resp_results
                .iter()
                .find(|(p, _)| p == port)
                .map(|(_, ok)| *ok)
                .unwrap_or(false);
            ok || *port == 80 || *port == 443
        })
        .cloned()
        .collect();

    if responsive.is_empty() {
        state.add_note("No responsive web ports found");
        return Vec::new();
    }

    // Snapshot existing titles for _add dedupe inside the per-port tasks.
    let existing_titles: Vec<String> = state.findings.iter().map(|f| f.title.clone()).collect();
    let target = state.target.clone();

    // ── All ports concurrently, each with a hard 45 s ceiling ────────────────
    let mut outcomes: Vec<PortOutcome> = Vec::new();
    {
        let mut set = tokio::task::JoinSet::new();
        for (port, winfo) in &responsive {
            let c = client.clone();
            let t = target.clone();
            let titles = existing_titles.clone();
            let p = port.to_string();
            let w = winfo.clone();
            let chk = checks.clone();
            set.spawn(async move {
                let fut = analyze_port(&p, &w, &t, &c, &titles, &chk);
                tokio::time::timeout(Duration::from_secs(45), fut).await.ok()
            });
        }
        // Global 90 s ceiling — keep partial results.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(90);
        loop {
            match tokio::time::timeout_at(deadline, set.join_next()).await {
                Ok(Some(Ok(Some(o)))) => outcomes.push(o),
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(_) => {
                    set.abort_all();
                    break;
                }
            }
        }
    }

    // Merge outcomes deterministically (ascending port order).
    outcomes.sort_by_key(|o| o.port.parse::<u16>().unwrap_or(0));

    let mut web_data: Vec<(String, PortWebData)> = Vec::new();
    for o in outcomes {
        web_data.push((o.port, o.port_data));
        for f in o.findings {
            if !state.findings.iter().any(|x| x.title == f.title) {
                state.add_finding(f);
            }
        }
        if !o.emails.is_empty() {
            let mut emails = state.recon_data.emails.clone();
            for e in o.emails {
                if !emails.contains(&e) {
                    emails.push(e);
                }
            }
            emails.sort();
            state.recon_data.emails = emails;
        }
    }

    state.web_data = web_data.clone();
    state.add_note(format!("Web analysis complete on {} ports", web_data.len()));
    web_data
}

/// Re-export so tests can build a mock `HttpClient` easily.
pub fn mock_client(t: Arc<crate::http::MockTransport>) -> HttpClient {
    HttpClient::with_transport(t)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::PortInfo;
    use crate::http::{HttpResponse, MockTransport};

    // ── extract_emails ──
    #[test]
    fn test_basic_email() {
        assert!(extract_emails("contact admin@example.org for help").contains(&"admin@example.org".to_string()));
    }
    #[test]
    fn test_multiple_emails() {
        let r = extract_emails("reach us at info@company.com or sales@company.com");
        assert!(r.contains(&"info@company.com".to_string()));
        assert!(r.contains(&"sales@company.com".to_string()));
    }
    #[test]
    fn test_mailto_link() {
        let r = extract_emails(r#"<a href="mailto:contact@firm.io">Email us</a>"#);
        assert!(r.contains(&"contact@firm.io".to_string()));
    }
    #[test]
    fn test_mailto_with_query_string() {
        let r = extract_emails(r#"<a href="mailto:hr@company.net?subject=Job">Apply</a>"#);
        assert!(r.contains(&"hr@company.net".to_string()));
    }
    #[test]
    fn test_filters_example_com() {
        assert!(!extract_emails("user@example.com is a placeholder").contains(&"user@example.com".to_string()));
    }
    #[test]
    fn test_filters_test_domain() {
        assert!(!extract_emails("ping test@test.com").iter().any(|e| e.contains("test.com")));
    }
    #[test]
    fn test_filters_noreply() {
        assert!(!extract_emails("sent from noreply@company.com").iter().any(|e| e.contains("noreply")));
    }
    #[test]
    fn test_filters_no_reply_hyphen() {
        assert!(!extract_emails("no-reply@company.com").iter().any(|e| e.contains("no-reply")));
    }
    #[test]
    fn test_extract_emails_empty() {
        assert!(extract_emails("").is_empty());
    }
    #[test]
    fn test_no_emails() {
        assert!(extract_emails("just regular text here").is_empty());
    }
    #[test]
    fn test_returns_sorted_list() {
        let r = extract_emails("z@z.com a@a.com m@m.com");
        let mut s = r.clone();
        s.sort();
        assert_eq!(r, s);
    }
    #[test]
    fn test_deduplication() {
        let r = extract_emails("info@co.com and info@co.com again");
        assert_eq!(r.iter().filter(|e| *e == "info@co.com").count(), 1);
    }
    #[test]
    fn test_case_normalised_to_lowercase() {
        assert!(extract_emails("Info@Company.COM").contains(&"info@company.com".to_string()));
    }
    #[test]
    fn test_at2x_retina_image_not_an_email() {
        let html = r#"<img src="threads_about@2x-something.png" alt="icon">"#;
        assert!(!extract_emails(html).iter().any(|e| e.contains("@2x")));
    }
    #[test]
    fn test_at2x_pattern_variant() {
        assert!(extract_emails("background-image: url('icon@2x.png')").is_empty());
    }
    #[test]
    fn test_image_extension_domain_rejected() {
        for ext in [".png", ".jpg", ".gif", ".svg", ".webp"] {
            assert!(extract_emails(&format!("user@image{ext}")).is_empty());
        }
    }
    #[test]
    fn test_real_email_still_accepted() {
        assert!(extract_emails("contact info@security-team.io for help").contains(&"info@security-team.io".to_string()));
    }
    #[test]
    fn test_url_path_not_matched() {
        assert!(extract_emails("https://cdn.example.com/assets/logo@2x/icon.png").is_empty());
    }

    // ── analyze_set_cookie_headers ──
    fn sc(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }
    #[test]
    fn test_detects_php_from_phpsessid() {
        let (techs, _) = analyze_set_cookie_headers(&sc(&["PHPSESSID=abc123; Path=/; HttpOnly; Secure; SameSite=Lax"]));
        assert!(techs.contains(&"PHP".to_string()));
    }
    #[test]
    fn test_detects_django_from_sessionid() {
        let (techs, _) = analyze_set_cookie_headers(&sc(&["sessionid=xyz; Path=/; HttpOnly; Secure; SameSite=Lax"]));
        assert!(techs.contains(&"Django".to_string()));
    }
    #[test]
    fn test_detects_laravel_from_cookie_name() {
        let (techs, _) = analyze_set_cookie_headers(&sc(&["laravel_session=abc; Path=/; HttpOnly; Secure; SameSite=Lax"]));
        assert!(techs.contains(&"Laravel".to_string()));
    }
    #[test]
    fn test_detects_node_from_connect_sid() {
        let (techs, _) = analyze_set_cookie_headers(&sc(&["connect.sid=s%3Aabc; Path=/; HttpOnly; Secure; SameSite=Lax"]));
        assert!(techs.contains(&"Node.js".to_string()));
    }
    #[test]
    fn test_detects_java_from_jsessionid() {
        let (techs, _) = analyze_set_cookie_headers(&sc(&["JSESSIONID=ABCD1234; Path=/; HttpOnly; Secure; SameSite=Lax"]));
        assert!(techs.contains(&"Java/JSP".to_string()));
    }
    #[test]
    fn test_missing_httponly_flag() {
        let (_, findings) = analyze_set_cookie_headers(&sc(&["sessionid=abc; Path=/; Secure; SameSite=Lax"]));
        assert!(findings.iter().any(|f| f.title.contains("HttpOnly")));
    }
    #[test]
    fn test_missing_secure_flag() {
        let (_, findings) = analyze_set_cookie_headers(&sc(&["sessionid=abc; Path=/; HttpOnly; SameSite=Lax"]));
        assert!(findings.iter().any(|f| f.title.contains("Secure")));
    }
    #[test]
    fn test_missing_samesite() {
        let (_, findings) = analyze_set_cookie_headers(&sc(&["sessionid=abc; Path=/; HttpOnly; Secure"]));
        assert!(findings.iter().any(|f| f.title.contains("SameSite")));
    }
    #[test]
    fn test_all_flags_present_no_security_issues() {
        let (_, findings) = analyze_set_cookie_headers(&sc(&["PHPSESSID=abc; Path=/; HttpOnly; Secure; SameSite=Strict"]));
        assert!(findings.is_empty());
    }
    #[test]
    fn test_non_session_cookie_not_flagged() {
        let (_, findings) = analyze_set_cookie_headers(&sc(&["_ga=GA1.2.abc; Path=/; Expires=Wed, 01 Jan 2025 00:00:00 GMT"]));
        assert!(findings.is_empty());
    }
    #[test]
    fn test_cookies_empty_list() {
        let (techs, findings) = analyze_set_cookie_headers(&[]);
        assert!(techs.is_empty() && findings.is_empty());
    }
    #[test]
    fn test_finding_severity_httponly() {
        let (_, findings) = analyze_set_cookie_headers(&sc(&["sessionid=abc; Path=/; Secure; SameSite=Lax"]));
        let f = findings.iter().find(|f| f.title.contains("HttpOnly")).unwrap();
        assert_eq!(f.severity, "medium");
    }
    #[test]
    fn test_finding_severity_samesite() {
        let (_, findings) = analyze_set_cookie_headers(&sc(&["sessionid=abc; Path=/; HttpOnly; Secure"]));
        let f = findings.iter().find(|f| f.title.contains("SameSite")).unwrap();
        assert_eq!(f.severity, "low");
    }
    #[test]
    fn test_finding_has_required_keys() {
        let (_, findings) = analyze_set_cookie_headers(&sc(&["PHPSESSID=abc; Path=/"]));
        assert!(!findings.is_empty());
        for f in findings {
            assert!(!f.title.is_empty() && !f.severity.is_empty() && !f.description.is_empty());
            assert!(!f.evidence.is_empty() && !f.remediation.is_empty());
        }
    }
    #[test]
    fn test_jwt_cookie_without_httponly_is_high() {
        let (_, findings) = analyze_set_cookie_headers(&sc(&["jwt_token=abc; Path=/; Secure; SameSite=Lax"]));
        let f = findings.iter().find(|f| f.title.contains("HttpOnly")).unwrap();
        assert_eq!(f.severity, "high");
    }
    #[test]
    fn test_auth_cookie_without_httponly_is_high() {
        let (_, findings) = analyze_set_cookie_headers(&sc(&["auth_token=xyz; Path=/; Secure; SameSite=Lax"]));
        let f = findings.iter().find(|f| f.title.contains("HttpOnly")).unwrap();
        assert_eq!(f.severity, "high");
    }
    #[test]
    fn test_regular_session_cookie_without_httponly_is_medium() {
        let (_, findings) = analyze_set_cookie_headers(&sc(&["sessionid=abc; Path=/; Secure; SameSite=Lax"]));
        let f = findings.iter().find(|f| f.title.contains("HttpOnly")).unwrap();
        assert_eq!(f.severity, "medium");
    }
    #[test]
    fn test_long_expiry_flagged() {
        let one_year_plus = 365 * 24 * 3600 + 1;
        let (_, findings) = analyze_set_cookie_headers(&sc(&[&format!(
            "sessionid=abc; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={one_year_plus}"
        )]));
        let f = findings.iter().find(|f| f.title.to_lowercase().contains("expiry")).unwrap();
        assert_eq!(f.severity, "low");
    }
    #[test]
    fn test_short_expiry_not_flagged() {
        let one_year = 365 * 24 * 3600;
        let (_, findings) = analyze_set_cookie_headers(&sc(&[&format!(
            "sessionid=abc; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={one_year}"
        )]));
        assert!(!findings.iter().any(|f| f.title.to_lowercase().contains("expiry")));
    }

    // ── _is_port_responsive ──
    #[tokio::test]
    async fn test_is_port_responsive_true_on_200() {
        let t = MockTransport::sequence(vec![HttpResponse::status_body(200, "ok")]);
        assert!(is_port_responsive(&mock_client(t), "http://example.com", 3.0).await);
    }
    #[tokio::test]
    async fn test_is_port_responsive_false_on_connection_error() {
        let t = MockTransport::sequence(vec![HttpResponse::error("connection refused")]);
        assert!(!is_port_responsive(&mock_client(t), "http://192.0.2.1:8080", 3.0).await);
    }
    #[tokio::test]
    async fn test_is_port_responsive_true_on_403() {
        let t = MockTransport::sequence(vec![HttpResponse::status_body(403, "no")]);
        assert!(is_port_responsive(&mock_client(t), "http://example.com:8443", 3.0).await);
    }

    // ── check_security_headers ──
    #[tokio::test]
    async fn test_check_security_headers_all_missing() {
        let t = MockTransport::sequence(vec![HttpResponse::status_body(200, "x")]);
        let result = check_security_headers(&mock_client(t), "http://example.com").await;
        assert_eq!(result.missing.len(), SECURITY_HEADERS.len());
    }
    #[tokio::test]
    async fn test_check_security_headers_some_present() {
        let resp = HttpResponse::new(
            200,
            vec![
                ("x-frame-options".into(), "DENY".into()),
                ("x-content-type-options".into(), "nosniff".into()),
                ("strict-transport-security".into(), "max-age=31536000".into()),
            ],
            b"ok".to_vec(),
        );
        let t = MockTransport::sequence(vec![resp]);
        let result = check_security_headers(&mock_client(t), "http://example.com").await;
        let missing_names: Vec<String> = result.missing.iter().map(|h| h.header.clone()).collect();
        assert!(!missing_names.contains(&"X-Frame-Options".to_string()));
        assert!(!missing_names.contains(&"Strict-Transport-Security".to_string()));
    }
    #[tokio::test]
    async fn test_check_security_headers_include_severity() {
        let t = MockTransport::sequence(vec![HttpResponse::status_body(200, "x")]);
        let result = check_security_headers(&mock_client(t), "http://example.com").await;
        for mh in &result.missing {
            assert!(["high", "medium", "low", "info"].contains(&mh.severity.as_str()));
        }
    }
    #[tokio::test]
    async fn test_check_security_headers_includes_raw_headers() {
        let resp = HttpResponse::new(200, vec![("Server".into(), "nginx/1.18.0".into())], b"".to_vec());
        let t = MockTransport::sequence(vec![resp]);
        let result = check_security_headers(&mock_client(t), "http://example.com").await;
        assert!(result.headers.iter().any(|(k, v)| k == "server" && v == "nginx/1.18.0"));
    }
    #[tokio::test]
    async fn test_csp_missing_is_high() {
        let t = MockTransport::sequence(vec![HttpResponse::status_body(200, "x")]);
        let result = check_security_headers(&mock_client(t), "http://example.com").await;
        let csp = result.missing.iter().find(|h| h.header == "Content-Security-Policy").unwrap();
        assert_eq!(csp.severity, "high");
    }

    #[test]
    fn test_header_severity_table() {
        assert_eq!(security_header_severity("Content-Security-Policy"), "high");
        assert_eq!(security_header_severity("Strict-Transport-Security"), "high");
        assert_eq!(security_header_severity("X-Content-Type-Options"), "medium");
        assert_eq!(security_header_severity("X-Frame-Options"), "medium");
        assert_eq!(security_header_severity("Permissions-Policy"), "low");
        assert_eq!(security_header_severity("Referrer-Policy"), "low");
        assert_eq!(security_header_severity("X-XSS-Protection"), "low");
        for (h, _) in SECURITY_HEADERS {
            assert!(!security_header_severity(h).is_empty());
        }
    }

    // ── check_sqli ──
    #[tokio::test]
    async fn test_sqli_no_finding_behind_cloudflare() {
        let t = MockTransport::sequence(vec![]);
        let c = mock_client(t.clone());
        assert!(check_sqli_opts(&c, "http://example.com", "Cloudflare", false).await.is_empty());
        assert_eq!(t.call_count(), 0);
    }
    #[tokio::test]
    async fn test_sqli_no_finding_behind_vercel() {
        let t = MockTransport::sequence(vec![]);
        let c = mock_client(t.clone());
        assert!(check_sqli_opts(&c, "http://example.com", "Vercel", false).await.is_empty());
        assert_eq!(t.call_count(), 0);
    }
    #[tokio::test]
    async fn test_sqli_no_differential() {
        let body = "You have an error in your SQL syntax";
        let t = MockTransport::sequence(vec![
            HttpResponse::status_body(200, body),
            HttpResponse::status_body(200, body),
        ]);
        let r = check_sqli_opts(&mock_client(t), "http://example.com", "", false).await;
        assert!(r.is_empty());
    }
    #[tokio::test]
    async fn test_sqli_finding_status_changes_and_error() {
        let t = MockTransport::sequence(vec![
            HttpResponse::status_body(200, "Welcome to the site"),
            HttpResponse::status_body(500, "You have an error in your SQL syntax near '1''"),
        ]);
        let r = check_sqli_opts(&mock_client(t), "http://example.com", "", false).await;
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].param, "id");
        assert_eq!(r[0].payload, "'");
    }
    #[tokio::test]
    async fn test_sqli_finding_size_changes_and_error() {
        let normal = "x".repeat(1000);
        let error = format!("ORA-00907: missing right parenthesis{}", "x".repeat(2000));
        let t = MockTransport::sequence(vec![
            HttpResponse::status_body(200, &normal),
            HttpResponse::status_body(200, &error),
        ]);
        let r = check_sqli_opts(&mock_client(t), "http://example.com", "", false).await;
        assert_eq!(r.len(), 1);
        assert!(r[0].error_pattern.to_lowercase().contains("ora-"));
    }
    #[tokio::test]
    async fn test_sqli_no_finding_size_change_no_error() {
        let t = MockTransport::sequence(vec![
            HttpResponse::status_body(200, &"x".repeat(1000)),
            HttpResponse::status_body(200, &"y".repeat(5000)),
        ]);
        let r = check_sqli_opts(&mock_client(t), "http://example.com", "", false).await;
        assert!(r.is_empty());
    }
    #[tokio::test]
    async fn test_sqli_skipped_when_csrf_present() {
        // csrf check request returns a page with a csrf token
        let t = MockTransport::sequence(vec![HttpResponse::status_body(
            200,
            r#"<input type="hidden" name="csrf_token" value="abc">"#,
        )]);
        let c = mock_client(t.clone());
        let r = check_sqli(&c, "http://example.com", "").await;
        assert!(r.is_empty());
        assert_eq!(t.call_count(), 1); // only the csrf check
    }
    #[tokio::test]
    async fn test_sqli_finds_on_search_param_when_id_clean() {
        let normal = "Welcome";
        let error = "You have an error in your SQL syntax near '1''";
        let t = MockTransport::sequence(vec![
            HttpResponse::status_body(200, normal),
            HttpResponse::status_body(200, normal),
            HttpResponse::status_body(200, normal),
            HttpResponse::status_body(500, error),
        ]);
        let r = check_sqli_opts(&mock_client(t), "http://example.com", "", false).await;
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].param, "search");
    }
    #[tokio::test]
    async fn test_sqli_stops_after_first_finding() {
        let t = MockTransport::sequence(vec![
            HttpResponse::status_body(200, "ok"),
            HttpResponse::status_body(500, "Warning: mysql_fetch_array() expects parameter 1"),
        ]);
        let t = t;
        let r = check_sqli_opts(&mock_client(t.clone()), "http://example.com", "", false).await;
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].param, "id");
        assert_eq!(t.call_count(), 2);
    }

    // ── check_xss_reflection ──
    #[tokio::test]
    async fn test_xss_no_finding_when_waf_detected() {
        let t = MockTransport::sequence(vec![]);
        let r = check_xss_reflection(&mock_client(t.clone()), "http://example.com", "Cloudflare").await;
        assert!(r.is_empty());
        assert_eq!(t.call_count(), 0);
    }
    #[tokio::test]
    async fn test_xss_finding_when_payload_reflected_unescaped() {
        let t = MockTransport::sequence(vec![HttpResponse::status_body(200, "Results for: <script>xss</script>")]);
        let r = check_xss_reflection(&mock_client(t), "http://example.com", "").await;
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].param, "q");
        assert!(r[0].payload.contains("<script>xss</script>"));
    }
    #[tokio::test]
    async fn test_xss_no_finding_when_payload_escaped() {
        let body = "Results for: &lt;script&gt;xss&lt;/script&gt;";
        let t = MockTransport::sequence(vec![
            HttpResponse::status_body(200, body),
            HttpResponse::status_body(200, body),
        ]);
        assert!(check_xss_reflection(&mock_client(t), "http://example.com", "").await.is_empty());
    }
    #[tokio::test]
    async fn test_xss_no_finding_on_non_200() {
        let t = MockTransport::sequence(vec![
            HttpResponse::status_body(302, ""),
            HttpResponse::status_body(302, ""),
        ]);
        assert!(check_xss_reflection(&mock_client(t), "http://example.com", "").await.is_empty());
    }
    #[tokio::test]
    async fn test_xss_no_finding_when_vercel_waf() {
        let t = MockTransport::sequence(vec![]);
        assert!(check_xss_reflection(&mock_client(t.clone()), "http://example.com", "Vercel").await.is_empty());
        assert_eq!(t.call_count(), 0);
    }

    // ── run_web_analysis ──
    #[tokio::test]
    async fn test_run_web_analysis_no_web_services() {
        let mut state = EngagementState::new("127.0.0.1", crate::core::Mode::Pentest);
        state.recon_data.web = Vec::new();
        state.recon_data.open_ports = Vec::new();
        let t = MockTransport::constant(HttpResponse::status_body(200, ""));
        let r = run_web_analysis(&mut state, &mock_client(t)).await;
        assert!(r.is_empty());
        assert!(state.notes.iter().any(|n| n.contains("No web services found")));
    }

    #[tokio::test]
    async fn test_run_web_analysis_with_mock_service() {
        let mut state = EngagementState::new("127.0.0.1", crate::core::Mode::Pentest);
        state.recon_data.open_ports = vec![(80, PortInfo { service: "HTTP".into(), banner: String::new(), source: None })];
        state.recon_data.web = vec![(
            80,
            WebServiceInfo {
                url: "http://127.0.0.1".into(),
                status_code: Some(200),
                ..Default::default()
            },
        )];
        // Every request returns a small 200 page with only CSP set.
        let t = MockTransport::responder(|_req| {
            Some(
                HttpResponse::new(
                    200,
                    vec![("content-security-policy".into(), "default-src 'self'".into())],
                    b"<html><body>hello</body></html>".to_vec(),
                ),
            )
        });
        let r = run_web_analysis(&mut state, &mock_client(t)).await;
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].0, "80");
        assert!(state.web_data.iter().any(|(k, _)| k == "80"));
        // Missing header findings were produced (e.g. HSTS)
        assert!(state.findings.iter().any(|f| f.title == "Missing security header: Strict-Transport-Security"));
    }
}

#[cfg(test)]
mod v3_deep_checks_tests {
    use super::*;
    use crate::http::{HttpResponse, MockTransport};

    fn client(
        responder: impl Fn(&HttpRequest) -> Option<HttpResponse> + Send + Sync + 'static,
    ) -> HttpClient {
        HttpClient::with_transport(MockTransport::responder(responder))
    }

    #[tokio::test]
    async fn deep_sqli_confirms_error_based_with_clean_control() {
        let c = client(|req| {
            let url = req.url.as_str();
            if url.contains("id=1'") {
                Some(HttpResponse::status_body(
                    500,
                    "You have an error in your SQL syntax near '1'' at line 1",
                ))
            } else if url.contains("id=") {
                Some(HttpResponse::status_body(200, "Welcome to the site"))
            } else {
                Some(HttpResponse::status_body(200, "ok"))
            }
        });
        let r = check_sqli_deep(&c, "http://example.com/", "").await;
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].param, "id");
        assert_eq!(r[0].payload, "'");
        assert!(!r[0].error_pattern.starts_with("boolean"));
    }

    #[tokio::test]
    async fn deep_sqli_rejects_when_control_also_errors() {
        // Every request with id= that starts with 1 triggers the same "SQL" text,
        // including the benign control -> not SQL-injection specific.
        let c = client(|req| {
            let url = req.url.as_str();
            if url.contains("id=1") {
                Some(HttpResponse::status_body(
                    500,
                    "You have an error in your SQL syntax near '1''",
                ))
            } else {
                Some(HttpResponse::status_body(200, "ok"))
            }
        });
        let r = check_sqli_deep(&c, "http://example.com/", "").await;
        assert!(r.is_empty(), "control-triggered error must not be reported: {r:?}");
    }

    #[tokio::test]
    async fn deep_sqli_boolean_differential_is_suspected() {
        let c = client(|req| {
            let url = req.url.as_str();
            if url.contains("id=1%27%20AND%20%271%27%3D%271") {
                Some(HttpResponse::status_body(200, &"T".repeat(300)))
            } else if url.contains("id=1%27%20AND%20%271%27%3D%272") {
                Some(HttpResponse::status_body(200, "F"))
            } else if url.contains("id=1") {
                Some(HttpResponse::status_body(200, &"B".repeat(100)))
            } else {
                Some(HttpResponse::status_body(200, "ok"))
            }
        });
        let r = check_sqli_deep(&c, "http://example.com/", "").await;
        assert_eq!(r.len(), 1);
        assert!(r[0].error_pattern.starts_with("boolean differential"), "{:?}", r[0]);
        assert!(r[0].error_pattern.contains("true=300B"));
    }

    #[tokio::test]
    async fn deep_sqli_no_finding_when_no_differential() {
        let c = client(|req| {
            if req.url.contains("id=") {
                Some(HttpResponse::status_body(200, "same body"))
            } else {
                Some(HttpResponse::status_body(200, "ok"))
            }
        });
        assert!(check_sqli_deep(&c, "http://example.com/", "").await.is_empty());
    }

    #[tokio::test]
    async fn extended_xss_finds_payload_on_more_params() {
        let c = client(|req| {
            if req.url.contains("name=") {
                Some(HttpResponse::status_body(200, "Hello <script>xss</script>"))
            } else {
                Some(HttpResponse::status_body(200, "clean"))
            }
        });
        let r = check_xss_extended(&c, "http://example.com/", "").await;
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].param, "name");
        assert!(r[0].payload.contains("<script>xss</script>"));
    }
}
