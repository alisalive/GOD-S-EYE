//! Active vulnerability probes (v3): LFI/path traversal, SSTI, OS command
//! injection, open redirect and SSRF.
//!
//! Every probe is evidence-based and non-destructive:
//! - LFI confirms by reading an OS fingerprint line (e.g. `root:x:0:0:`)
//! - SSTI confirms by arithmetic evaluation of a unique marker (`godseye49`)
//! - command injection confirms by arithmetic evaluation of a unique marker
//!   (`godseye_cmdi_49`) that cannot appear from a literal echo
//! - open redirect confirms by a Location header pointing at a neutral canary
//! - SSRF is reported only as `suspected` when a local-address fetch error
//!   differs from the external-host baseline (no OOB collaborator is available)
//!
//! WAF/CDN-fronted targets are skipped (same guard as the SQLi/XSS probes).

use crate::core::{Finding, Severity};
use crate::http::{HttpClient, HttpRequest};
use crate::modules::web::waf_blocks_probes;
use crate::util::url_quote;

// ── Check toggles ────────────────────────────────────────────────────────────

/// Per-check enable/disable switches (`--checks` / `--skip-checks`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckSet {
    pub headers: bool,
    pub cookies: bool,
    pub endpoints: bool,
    pub sqli: bool,
    pub xss: bool,
    pub lfi: bool,
    pub ssti: bool,
    pub cmdi: bool,
    pub open_redirect: bool,
    pub ssrf: bool,
}

impl Default for CheckSet {
    fn default() -> Self {
        CheckSet {
            headers: true,
            cookies: true,
            endpoints: true,
            sqli: true,
            xss: true,
            lfi: true,
            ssti: true,
            cmdi: true,
            open_redirect: true,
            ssrf: true,
        }
    }
}

pub const CHECK_NAMES: [&str; 10] = [
    "headers",
    "cookies",
    "endpoints",
    "sqli",
    "xss",
    "lfi",
    "ssti",
    "cmdi",
    "open_redirect",
    "ssrf",
];

impl CheckSet {
    fn set(&mut self, name: &str, on: bool) -> Result<(), String> {
        match name {
            "headers" => self.headers = on,
            "cookies" => self.cookies = on,
            "endpoints" => self.endpoints = on,
            "sqli" => self.sqli = on,
            "xss" => self.xss = on,
            "lfi" => self.lfi = on,
            "ssti" => self.ssti = on,
            "cmdi" => self.cmdi = on,
            "open_redirect" => self.open_redirect = on,
            "ssrf" => self.ssrf = on,
            other => return Err(format!("unknown check '{other}' (valid: {})", CHECK_NAMES.join(", "))),
        }
        Ok(())
    }

    /// Build from `--checks` (only these, comma-separated; empty = all) and
    /// `--skip-checks` (disable these).
    pub fn from_cli(only: &[String], skip: &[String]) -> Result<CheckSet, String> {
        let mut set = if only.is_empty() {
            CheckSet::default()
        } else {
            let mut s = CheckSet::default();
            for name in CHECK_NAMES {
                s.set(name, false)?;
            }
            s
        };
        for entry in only {
            for part in entry.split(',') {
                let part = part.trim();
                if !part.is_empty() {
                    set.set(part, true)?;
                }
            }
        }
        for entry in skip {
            for part in entry.split(',') {
                let part = part.trim();
                if !part.is_empty() {
                    set.set(part, false)?;
                }
            }
        }
        Ok(set)
    }

    pub fn enabled_names(&self) -> Vec<String> {
        let mut out = Vec::new();
        for name in CHECK_NAMES {
            let on = match name {
                "headers" => self.headers,
                "cookies" => self.cookies,
                "endpoints" => self.endpoints,
                "sqli" => self.sqli,
                "xss" => self.xss,
                "lfi" => self.lfi,
                "ssti" => self.ssti,
                "cmdi" => self.cmdi,
                "open_redirect" => self.open_redirect,
                "ssrf" => self.ssrf,
                _ => false,
            };
            if on {
                out.push(name.to_string());
            }
        }
        out
    }
}

// ── Shared helpers ───────────────────────────────────────────────────────────

pub const LFI_PARAMS: [&str; 10] = [
    "file", "path", "page", "include", "template", "view", "doc", "document", "download", "lang",
];
/// (payload, url_encode_payload?)
pub const LFI_PAYLOADS: [(&str, bool); 4] = [
    ("../../../../etc/passwd", true),
    ("....//....//....//etc/passwd", true),
    ("/etc/passwd", true),
    ("..%2f..%2f..%2f..%2fetc%2fpasswd", false),
];
pub const LFI_SIGNATURES: [&str; 5] = [
    "root:x:0:0:",
    "root:*:0:0:",
    "bin:x:1:1:",
    "daemon:x:2:2:",
    "[extensions]",
];

pub const SSTI_PARAMS: [&str; 6] = ["name", "q", "search", "template", "msg", "message"];
pub const SSTI_PAYLOADS: [&str; 3] = ["godseye{{7*7}}", "godseye${7*7}", "godseye<%= 7*7 %>"];

pub const CMDI_PARAMS: [&str; 7] = ["cmd", "exec", "command", "ping", "host", "ip", "q"];
pub const CMDI_PAYLOADS: [&str; 4] = [
    "; echo godseye_cmdi_$((7*7))",
    "$(echo godseye_cmdi_$((7*7)))",
    "| echo godseye_cmdi_$((7*7))",
    "`echo godseye_cmdi_$((7*7))`",
];

pub const REDIRECT_PARAMS: [&str; 14] = [
    "next", "url", "redirect", "redirect_uri", "redirect_url", "return", "returnUrl", "dest",
    "destination", "to", "continue", "callback", "target", "r",
];
pub const REDIRECT_CANARY: &str = "https://example.com/godseye-redirect";

pub const SSRF_PARAMS: [&str; 18] = [
    "url", "uri", "link", "src", "dest", "redirect", "proxy", "fetch", "image", "file", "callback",
    "webhook", "host", "domain", "site", "target", "view", "path",
];
const SSRF_LOCAL_TARGET: &str = "http://127.0.0.1:1/";
const SSRF_EXTERNAL_BASELINE: &str = "http://godseye-baseline.invalid/";
const SSRF_INDICATORS: [&str; 6] = [
    "connection refused",
    "econnrefused",
    "could not connect",
    "failed to connect",
    "no route to host",
    "connection reset",
];

/// Append `param=value` to a URL (value URL-encoded).
pub fn with_param(base_url: &str, param: &str, value: &str) -> String {
    let sep = if base_url.contains('?') { '&' } else { '?' };
    format!("{base_url}{sep}{param}={}", url_quote(value))
}

/// Append `param=value` without encoding the value.
pub fn with_param_raw(base_url: &str, param: &str, value: &str) -> String {
    let sep = if base_url.contains('?') { '&' } else { '?' };
    format!("{base_url}{sep}{param}={value}")
}

/// Strip query/fragment to get a clean probe base URL.
pub fn strip_query(url: &str) -> String {
    match url::Url::parse(url) {
        Ok(mut u) => {
            u.set_query(None);
            u.set_fragment(None);
            u.to_string()
        }
        Err(_) => url.to_string(),
    }
}

/// Unique probe targets: the base URL plus query-stripped versions of any
/// discovered same-host URLs (capped).
pub fn probe_targets(base_url: &str, extra_urls: &[String]) -> Vec<String> {
    let mut targets: Vec<String> = vec![strip_query(base_url)];
    for u in extra_urls {
        if targets.len() >= 4 {
            break;
        }
        let clean = strip_query(u);
        if !clean.is_empty() && !targets.contains(&clean) {
            targets.push(clean);
        }
    }
    targets
}

async fn fetch(client: &HttpClient, url: &str, follow: bool) -> crate::http::HttpResponse {
    client
        .send(HttpRequest::get(url).timeout_secs(4.0).follow(follow))
        .await
}

fn snippet(body: &str, needle: &str) -> String {
    match body.find(needle) {
        Some(idx) => {
            let start = idx.saturating_sub(40);
            let chars: String = body[start..].chars().take(160).collect();
            chars.replace(['\r', '\n'], " ")
        }
        None => String::new(),
    }
}

// ── LFI / path traversal ─────────────────────────────────────────────────────

pub async fn check_lfi(client: &HttpClient, base_url: &str, waf: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    if waf_blocks_probes(waf) {
        return findings;
    }
    'outer: for param in LFI_PARAMS {
        for (payload, encode) in LFI_PAYLOADS {
            let probe_url = if encode {
                with_param(base_url, param, payload)
            } else {
                with_param_raw(base_url, param, payload)
            };
            let resp = fetch(client, &probe_url, true).await;
            if resp.error.is_some() || resp.status >= 500 || resp.status == 404 {
                continue;
            }
            let body = resp.text();
            for sig in LFI_SIGNATURES {
                if body.contains(sig) {
                    findings.push(
                        Finding::new(
                            format!("Path traversal / LFI: {param} parameter"),
                            Severity::High,
                            format!(
                                "The '{param}' parameter is vulnerable to local file inclusion / path traversal: the response contained the OS file signature '{sig}'."
                            ),
                        )
                        .evidence(format!(
                            "Payload: {payload} | Signature: {sig} | Response: {}",
                            snippet(&body, sig)
                        ))
                        .mitre("Initial Access", "T1190 - Exploit Public-Facing Application")
                        .remediation(
                            "Resolve and canonicalize file paths server-side, reject '..' and absolute paths, and use an allowlist of permitted files.",
                        )
                        .cvss(7.5)
                        .confidence("confirmed")
                        .verify(format!(
                            "curl -s '{}' | grep -F '{}'",
                            probe_url, sig
                        ))
                        .phase("web"),
                    );
                    break 'outer;
                }
            }
        }
    }
    findings
}

// ── SSTI ─────────────────────────────────────────────────────────────────────

pub async fn check_ssti(client: &HttpClient, base_url: &str, waf: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    if waf_blocks_probes(waf) {
        return findings;
    }
    'outer: for param in SSTI_PARAMS {
        for payload in SSTI_PAYLOADS {
            let probe_url = with_param(base_url, param, payload);
            let resp = fetch(client, &probe_url, true).await;
            if resp.error.is_some() || resp.status >= 500 {
                continue;
            }
            let body = resp.text();
            if body.contains("godseye49") {
                findings.push(
                    Finding::new(
                        format!("Server-side template injection (SSTI): {param} parameter"),
                        Severity::High,
                        format!(
                            "The '{param}' parameter is evaluated as a server-side template expression: the payload '{payload}' was rendered as 'godseye49'."
                        ),
                    )
                    .evidence(format!(
                        "Payload: {payload} -> rendered 'godseye49' | Response: {}",
                        snippet(&body, "godseye49")
                    ))
                    .mitre("Execution", "T1059 - Command and Scripting Interpreter")
                    .remediation(
                        "Never build templates from user input. Pass user data as template variables and use a sandboxed/autoescaping template engine.",
                    )
                    .cvss(8.8)
                    .confidence("confirmed")
                    .verify(format!(
                        "curl -s '{}' | grep -F 'godseye49'",
                        probe_url
                    ))
                    .phase("web"),
                );
                break 'outer;
            }
        }
    }
    findings
}

// ── OS command injection ─────────────────────────────────────────────────────

pub async fn check_cmdi(client: &HttpClient, base_url: &str, waf: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    if waf_blocks_probes(waf) {
        return findings;
    }
    'outer: for param in CMDI_PARAMS {
        for payload in CMDI_PAYLOADS {
            let probe_url = with_param(base_url, param, payload);
            let resp = fetch(client, &probe_url, true).await;
            if resp.error.is_some() || resp.status >= 500 {
                continue;
            }
            let body = resp.text();
            if body.contains("godseye_cmdi_49") {
                findings.push(
                    Finding::new(
                        format!("OS command injection: {param} parameter"),
                        Severity::Critical,
                        format!(
                            "The '{param}' parameter is passed to a shell: the payload executed and echoed the arithmetic result 'godseye_cmdi_49'."
                        ),
                    )
                    .evidence(format!(
                        "Payload: {payload} -> executed output 'godseye_cmdi_49' | Response: {}",
                        snippet(&body, "godseye_cmdi_49")
                    ))
                    .mitre("Execution", "T1059 - Command and Scripting Interpreter")
                    .remediation(
                        "Avoid invoking a shell with user input. Use an argument array (execve-style) with a fixed command and strict allowlist validation.",
                    )
                    .cvss(9.8)
                    .confidence("confirmed")
                    .verify(format!(
                        "curl -s '{}' | grep -F 'godseye_cmdi_49'",
                        probe_url
                    ))
                    .phase("web"),
                );
                break 'outer;
            }
        }
    }
    findings
}

// ── Open redirect ────────────────────────────────────────────────────────────

pub async fn check_open_redirect(client: &HttpClient, base_url: &str, waf: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    if waf_blocks_probes(waf) {
        return findings;
    }
    let canary_host = "example.com";
    for param in REDIRECT_PARAMS {
        let probe_url = with_param(base_url, param, REDIRECT_CANARY);
        let resp = fetch(client, &probe_url, false).await;
        if resp.error.is_some() || !(300..400).contains(&resp.status) {
            continue;
        }
        let location = resp.header("location").unwrap_or("").to_string();
        let loc_lower = location.to_ascii_lowercase();
        let points_to_canary = loc_lower.contains(&format!("//{canary_host}"))
            || loc_lower.starts_with("https://example.com/")
            || loc_lower.starts_with("http://example.com/");
        if points_to_canary {
            findings.push(
                Finding::new(
                    format!("Open redirect: {param} parameter"),
                    Severity::Medium,
                    format!(
                        "The '{param}' parameter controls a redirect target: the server answered HTTP {} with a Location header pointing to an external domain.",
                        resp.status
                    ),
                )
                .evidence(format!(
                    "HTTP {} | Location: {location} | Payload: {REDIRECT_CANARY}",
                    resp.status
                ))
                .mitre("Initial Access", "T1566 - Phishing")
                .remediation(
                    "Restrict redirect targets to a server-side allowlist of relative paths; never redirect to user-supplied absolute URLs.",
                )
                .cvss(6.1)
                .confidence("confirmed")
                .verify(format!(
                    "curl -si '{}' | grep -i '^location:'",
                    probe_url
                ))
                .phase("web"),
            );
        }
    }
    findings
}

// ── SSRF (heuristic, suspected only) ─────────────────────────────────────────

fn contains_any(haystack_lower: &str, needles: &[&str]) -> Option<String> {
    needles
        .iter()
        .find(|n| haystack_lower.contains(**n))
        .map(|n| n.to_string())
}

pub async fn check_ssrf(client: &HttpClient, base_url: &str, waf: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    if waf_blocks_probes(waf) {
        return findings;
    }
    for param in SSRF_PARAMS {
        let baseline_url = with_param(base_url, param, SSRF_EXTERNAL_BASELINE);
        let base_resp = fetch(client, &baseline_url, true).await;
        if base_resp.error.is_some() {
            continue;
        }
        let base_body = base_resp.text().to_ascii_lowercase();
        let probe_url = with_param(base_url, param, SSRF_LOCAL_TARGET);
        let resp = fetch(client, &probe_url, true).await;
        if resp.error.is_some() || resp.status >= 500 {
            continue;
        }
        let body = resp.text();
        let body_lower = body.to_ascii_lowercase();
        let Some(indicator) = contains_any(&body_lower, &SSRF_INDICATORS) else {
            continue;
        };
        if base_body.contains(&indicator) {
            continue; // baseline already has this error → not parameter-specific
        }
        findings.push(
            Finding::new(
                format!("Possible SSRF: {param} parameter"),
                Severity::High,
                format!(
                    "The '{param}' parameter appears to make the server fetch a URL: a local-address value returned a connection error ('{indicator}') that the external-host baseline did not."
                ),
            )
            .evidence(format!(
                "Payload: {SSRF_LOCAL_TARGET} | Indicator: {indicator} | Response: {}",
                snippet(&body, &indicator)
            ))
            .mitre("Initial Access", "T1190 - Exploit Public-Facing Application")
            .remediation(
                "Validate URL schemes/hosts against an allowlist, resolve and block private/link-local addresses (127.0.0.0/8, 169.254.0.0/16, ::1), and disable unused URL schemes.",
            )
            .cvss(7.5)
            .confidence("suspected")
            .verify(format!(
                "curl -s '{}' && curl -s '{}'  # compare the two responses",
                probe_url, baseline_url
            ))
            .phase("web"),
        );
    }
    findings
}

/// Run every enabled parameter probe against the target(s). Skips WAF/CDN
/// fronted targets (see `waf_blocks_probes`).
pub async fn run_param_checks(
    client: &HttpClient,
    base_url: &str,
    waf: &str,
    checks: &CheckSet,
    extra_urls: &[String],
) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();
    if waf_blocks_probes(waf) {
        return findings;
    }
    let targets = probe_targets(base_url, extra_urls);
    for target in &targets {
        let mut add = |mut fs: Vec<Finding>| {
            for f in fs.drain(..) {
                if !findings.iter().any(|x| x.title == f.title) {
                    findings.push(f);
                }
            }
        };
        if checks.open_redirect {
            add(check_open_redirect(client, target, waf).await);
        }
        if checks.lfi {
            add(check_lfi(client, target, waf).await);
        }
        if checks.ssti {
            add(check_ssti(client, target, waf).await);
        }
        if checks.cmdi {
            add(check_cmdi(client, target, waf).await);
        }
        if checks.ssrf {
            add(check_ssrf(client, target, waf).await);
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{HttpResponse, MockTransport};
    use std::sync::Arc;

    fn client(responder: impl Fn(&HttpRequest) -> Option<HttpResponse> + Send + Sync + 'static) -> HttpClient {
        HttpClient::with_transport(MockTransport::responder(responder))
    }

    #[test]
    fn check_set_parsing() {
        let all = CheckSet::from_cli(&[], &[]).unwrap();
        assert_eq!(all.enabled_names().len(), 10);
        let only = CheckSet::from_cli(&["sqli,xss".to_string()], &[]).unwrap();
        assert_eq!(only.enabled_names(), vec!["sqli", "xss"]);
        let skip = CheckSet::from_cli(&[], &["ssrf".to_string(), "lfi".to_string()]).unwrap();
        assert!(!skip.ssrf && !skip.lfi && skip.sqli);
        assert!(CheckSet::from_cli(&["nope".to_string()], &[]).is_err());
    }

    #[test]
    fn url_helpers() {
        assert_eq!(with_param("http://h/p", "q", "a b"), "http://h/p?q=a%20b");
        assert_eq!(with_param("http://h/p?x=1", "q", "a"), "http://h/p?x=1&q=a");
        assert_eq!(strip_query("http://h/p?a=1#f"), "http://h/p");
        let targets = probe_targets("http://h/", &["http://h/x?id=1".into(), "http://h/x?id=2".into()]);
        assert_eq!(targets, vec!["http://h/".to_string(), "http://h/x".to_string()]);
    }

    #[tokio::test]
    async fn lfi_detected_by_passwd_signature() {
        let c = client(|req| {
            if req.url.contains("etc/passwd") {
                Some(HttpResponse::status_body(200, ".... root:x:0:0:root:/root:/bin/bash \n"))
            } else {
                Some(HttpResponse::status_body(200, "home page"))
            }
        });
        let fs = check_lfi(&c, "http://target/", "Generic").await;
        assert_eq!(fs.len(), 1);
        assert!(fs[0].title.contains("LFI"));
        assert!(fs[0].title.contains("file"));
        assert_eq!(fs[0].severity, Severity::High);
        assert_eq!(fs[0].confidence, "confirmed");
        assert!(fs[0].verify.contains("curl"));
        assert!(fs[0].evidence.contains("root:x:0:0:"));
    }

    #[tokio::test]
    async fn lfi_not_triggered_by_normal_page() {
        let c = client(|_| Some(HttpResponse::status_body(200, "hello")));
        assert!(check_lfi(&c, "http://target/", "Generic").await.is_empty());
    }

    #[tokio::test]
    async fn ssti_detected_by_arithmetic_evaluation() {
        let c = client(|req| {
            if req.url.contains("7%2A7") {
                Some(HttpResponse::status_body(200, "<h1>Hello godseye49</h1>"))
            } else {
                Some(HttpResponse::status_body(200, "hello"))
            }
        });
        let fs = check_ssti(&c, "http://target/", "Generic").await;
        assert_eq!(fs.len(), 1);
        assert_eq!(fs[0].severity, Severity::High);
        assert!(fs[0].title.contains("SSTI"));
        assert!(fs[0].description.contains("godseye49"));
    }

    #[tokio::test]
    async fn ssti_not_triggered_by_literal_echo() {
        let c = client(|req| {
            // Server reflects the literal payload without evaluating it.
            let val = req.url.split("name=").nth(1).unwrap_or("").to_string();
            Some(HttpResponse::status_body(200, &format!("You searched for {val}")))
        });
        assert!(check_ssti(&c, "http://target/", "Generic").await.is_empty());
    }

    #[tokio::test]
    async fn cmdi_detected_by_evaluated_marker() {
        let c = client(|req| {
            if req.url.contains("echo") {
                Some(HttpResponse::status_body(200, "output: godseye_cmdi_49\n"))
            } else {
                Some(HttpResponse::status_body(200, "ok"))
            }
        });
        let fs = check_cmdi(&c, "http://target/", "Generic").await;
        assert_eq!(fs.len(), 1);
        assert_eq!(fs[0].severity, Severity::Critical);
        assert!(fs[0].title.contains("command injection"));
    }

    #[tokio::test]
    async fn open_redirect_detected_by_location_header() {
        let c = client(|req| {
            if req.url.contains("next=") {
                Some(
                    HttpResponse::status_body(302, "")
                        .with_header("location", "https://example.com/godseye-redirect"),
                )
            } else {
                Some(HttpResponse::status_body(200, "ok"))
            }
        });
        let fs = check_open_redirect(&c, "http://target/", "Generic").await;
        assert_eq!(fs.len(), 1);
        assert!(fs[0].title.contains("Open redirect: next"));
        assert_eq!(fs[0].severity, Severity::Medium);
        assert_eq!(fs[0].confidence, "confirmed");
    }

    #[tokio::test]
    async fn ssrf_reported_as_suspected_on_fetch_error_differential() {
        let c = client(|req| {
            let is_url_param = req.url.contains("?url=") || req.url.contains("&url=");
            if is_url_param && req.url.contains("127.0.0.1") {
                Some(HttpResponse::status_body(200, "Fetch failed: Connection refused (127.0.0.1:1)"))
            } else if is_url_param && req.url.contains("godseye-baseline.invalid") {
                Some(HttpResponse::status_body(200, "Fetch failed: could not resolve host"))
            } else {
                Some(HttpResponse::status_body(200, "ok"))
            }
        });
        let fs = check_ssrf(&c, "http://target/", "Generic").await;
        assert_eq!(fs.len(), 1);
        assert!(fs[0].title.contains("SSRF: url"));
        assert_eq!(fs[0].confidence, "suspected");
        assert_eq!(fs[0].severity, Severity::High);
    }

    #[tokio::test]
    async fn probes_skip_waf_protected_targets() {
        let t = MockTransport::sequence(vec![]);
        let c = HttpClient::with_transport(t.clone());
        let checks = CheckSet::default();
        let fs = run_param_checks(&c, "http://target/", "Cloudflare", &checks, &[]).await;
        assert!(fs.is_empty());
        assert_eq!(t.call_count(), 0);
    }

    #[tokio::test]
    async fn checkset_gates_probes_and_dedupes() {
        let t = MockTransport::responder(|req| {
            if req.url.contains("next=") {
                Some(HttpResponse::status_body(302, "").with_header("location", "https://example.com/x"))
            } else {
                Some(HttpResponse::status_body(200, "safe"))
            }
        });
        let c = HttpClient::with_transport(Arc::clone(&t) as Arc<dyn crate::http::Transport>);
        let checks = CheckSet::from_cli(&["open_redirect".to_string()], &[]).unwrap();
        let fs = run_param_checks(&c, "http://target/", "Generic", &checks, &[]).await;
        assert_eq!(fs.len(), 1);
        // other probes never ran
        assert!(t.calls().iter().all(|r| !r.url.contains("etc/passwd")));
    }
}
