//! Directory Brute-Force — port of modules/dirbrute.py (async HTTP path discovery).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::core::{DirbruteData, DirbruteEntry, EngagementState, Finding, Severity};
use crate::http::{HttpClient, HttpRequest};

pub const CONCURRENT: usize = 20;
pub const RATE_LIMIT_PAUSE: f64 = 5.0;

const ENDPOINTS_TXT: &str = include_str!("../../data/wordlists/endpoints.txt");

pub const DEFAULT_PATHS: &[&str] = &[
    "/admin", "/login", "/wp-admin", "/phpmyadmin", "/dashboard", "/.env", "/.git/HEAD",
    "/config", "/backup", "/api", "/api/v1", "/swagger", "/swagger-ui", "/swagger.json",
    "/openapi.json", "/actuator", "/actuator/health", "/actuator/env", "/actuator/mappings",
    "/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/server-status",
    "/server-info", "/nginx_status", "/admin.php", "/admin.html", "/login.php", "/wp-login.php",
    "/xmlrpc.php", "/wp-config.php.bak", "/web.config", "/web.config.bak", "/debug", "/test",
    "/staging", "/dev", "/.htaccess", "/.htpasswd", "/etc/passwd", "/proc/self/environ",
    "/console", "/manager", "/jmx-console", "/admin-console", "/api/swagger", "/api/docs", "/v1",
    "/v2", "/graphql", "/graphiql", "/upload", "/uploads", "/files", "/file", "/static",
    "/assets", "/backup.zip", "/backup.tar.gz", "/db.sql", "/dump.sql", "/old", "/temp", "/tmp",
    "/cache", "/.DS_Store", "/Thumbs.db", "/crossdomain.xml", "/clientaccesspolicy.xml",
    "/info.php", "/phpinfo.php", "/test.php", "/trace.axd", "/elmah.axd", "/health", "/status",
    "/ping", "/version", "/info",
];

/// STATUS_SEVERITY table: status → (Severity, label).
pub fn status_severity(status: u16) -> Option<(Severity, &'static str)> {
    match status {
        200 => Some((Severity::High, "Accessible path discovered")),
        201 => Some((Severity::High, "Resource created endpoint accessible")),
        204 => Some((Severity::Medium, "No-content endpoint accessible")),
        301 => Some((Severity::Info, "Redirect (may indicate valid path)")),
        302 => Some((Severity::Info, "Redirect (may indicate valid path)")),
        401 => Some((Severity::Medium, "Authentication required (path exists)")),
        403 => Some((Severity::Low, "Forbidden (path exists but protected)")),
        _ => None,
    }
}

/// Load the endpoints wordlist (embedded config/wordlists/endpoints.txt, with
/// DEFAULT_PATHS fallback).
pub fn load_wordlist() -> Vec<String> {
    let lines: Vec<String> = ENDPOINTS_TXT
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| l.trim().to_string())
        .collect();
    if !lines.is_empty() {
        lines
    } else {
        DEFAULT_PATHS.iter().map(|s| s.to_string()).collect()
    }
}

pub enum PathOutcome {
    Hit(DirbruteEntry),
    RateLimited,
    Skip,
}

/// Probe a single path (allow_redirects=false).
pub async fn check_path(
    client: &HttpClient,
    base_url: &str,
    path: &str,
    rate_limited: &AtomicBool,
) -> PathOutcome {
    if rate_limited.load(Ordering::SeqCst) {
        tokio::time::sleep(std::time::Duration::from_secs_f64(RATE_LIMIT_PAUSE)).await;
        rate_limited.store(false, Ordering::SeqCst);
    }
    let url = format!("{}{}", base_url.trim_end_matches('/'), path);
    let resp = client
        .send(
            HttpRequest::get(&url)
                .follow(false)
                .timeout_secs(8.0)
                .max_body(64 * 1024),
        )
        .await;
    if resp.error.is_some() {
        return PathOutcome::Skip;
    }
    let status = resp.status;
    if status == 429 {
        rate_limited.store(true, Ordering::SeqCst);
        return PathOutcome::RateLimited;
    }
    let content_length = resp
        .header("content-length")
        .map(|s| s.to_string())
        .unwrap_or_else(|| "?".to_string());
    let location = resp.header("location").unwrap_or("").to_string();
    if status_severity(status).is_some() || (200..400).contains(&status) {
        PathOutcome::Hit(DirbruteEntry {
            path: path.to_string(),
            url,
            status,
            content_length,
            redirect: location,
        })
    } else {
        PathOutcome::Skip
    }
}

const JUICY_KEYWORDS: [&str; 14] = [
    ".env", ".git", "backup", "config", "phpinfo", "admin", "swagger", "actuator", "debug",
    "console", "passwd", "sql", "dump", ".htpasswd",
];

/// Brute-force directories on all discovered web ports.
pub async fn run_dirbrute(
    state: &mut EngagementState,
    client: &HttpClient,
    extra_paths: Option<Vec<String>>,
) -> DirbruteData {
    let open_ports = state.recon_data.open_ports.clone();
    let mut web_ports: Vec<(u16, &'static str)> = Vec::new();
    for (port, info) in &open_ports {
        let svc = info.service.to_lowercase();
        if matches!(*port, 80 | 443 | 8080 | 8443 | 8888 | 3000 | 5000 | 9000) || svc.contains("http")
        {
            let scheme = if *port == 443 || *port == 8443 { "https" } else { "http" };
            web_ports.push((*port, scheme));
        }
    }

    if web_ports.is_empty() {
        return DirbruteData::default();
    }

    let mut wordlist = load_wordlist();
    if let Some(extra) = extra_paths {
        for e in extra {
            if !wordlist.contains(&e) {
                wordlist.push(e);
            }
        }
    }

    let target = state.target.clone();
    let mut all_results: Vec<(String, Vec<DirbruteEntry>)> = Vec::new();

    for (port, scheme) in &web_ports {
        let base_url = format!("{scheme}://{target}:{port}");
        let rate_limited = Arc::new(AtomicBool::new(false));
        let sem = Arc::new(tokio::sync::Semaphore::new(CONCURRENT));
        let mut set = tokio::task::JoinSet::new();
        for (idx, path) in wordlist.iter().enumerate() {
            let c = client.clone();
            let base = base_url.clone();
            let p = path.clone();
            let sem = sem.clone();
            let rl = rate_limited.clone();
            set.spawn(async move {
                let _permit = sem.acquire_owned().await.ok();
                (idx, check_path(&c, &base, &p, &rl).await)
            });
        }
        let mut port_results: Vec<(usize, DirbruteEntry)> = Vec::new();
        while let Some(r) = set.join_next().await {
            if let Ok((idx, PathOutcome::Hit(entry))) = r {
                port_results.push((idx, entry));
            }
        }
        port_results.sort_by_key(|(i, _)| *i);
        let port_entries: Vec<DirbruteEntry> = port_results.into_iter().map(|(_, e)| e).collect();

        // Generate findings for this port
        for entry in &port_entries {
            let status = entry.status;
            let Some((mut sev, label)) = status_severity(status) else {
                continue;
            };
            let path = &entry.path;
            let url = &entry.url;
            let path_lower = path.to_lowercase();
            let mut extra = String::new();
            if JUICY_KEYWORDS.iter().any(|k| path_lower.contains(k)) {
                if sev == Severity::High {
                    sev = Severity::Critical;
                }
                extra = " [SENSITIVE]".to_string();
            }
            let mut evidence = format!(
                "URL: {url} | Status: {status} | Content-Length: {}",
                entry.content_length
            );
            if !entry.redirect.is_empty() {
                evidence.push_str(&format!(" | Redirect: {}", entry.redirect));
            }
            state.add_finding(
                Finding::new(
                    format!("Dirbrute: {label}{extra} — {path} (HTTP {status})"),
                    sev,
                    format!("Path '{path}' returned HTTP {status} on {base_url}. {label}."),
                )
                .evidence(evidence)
                .mitre("Discovery", "T1083 - File and Directory Discovery")
                .remediation("Restrict access to sensitive paths. Remove or protect admin panels, backup files, and configuration endpoints.")
                .phase("dirbrute"),
            );
        }
        all_results.push((port.to_string(), port_entries));
    }

    let total: usize = all_results.iter().map(|(_, v)| v.len()).sum();
    let data = DirbruteData {
        results: all_results,
        total,
        wordlist_size: wordlist.len(),
    };
    state.dirbrute_data = data.clone();
    state.add_note(format!(
        "Dirbrute: {total} interesting paths found across {} port(s)",
        web_ports.len()
    ));
    data
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{Mode, PortInfo};
    use crate::http::{HttpResponse, MockTransport};

    #[test]
    fn test_embedded_wordlist() {
        let wl = load_wordlist();
        assert!(wl.len() > 200, "expected 200+ entries, got {}", wl.len());
        assert!(wl.contains(&"/admin".to_string()));
        assert!(!wl.iter().any(|w| w.starts_with('#')));
    }

    #[test]
    fn test_status_severity_table() {
        assert_eq!(status_severity(200).unwrap().0, Severity::High);
        assert_eq!(status_severity(403).unwrap().0, Severity::Low);
        assert_eq!(status_severity(401).unwrap().0, Severity::Medium);
        assert_eq!(status_severity(302).unwrap().0, Severity::Info);
        assert!(status_severity(404).is_none());
    }

    #[tokio::test]
    async fn test_check_path_404_is_skip() {
        let t = MockTransport::constant(HttpResponse::status_body(404, "nope"));
        let client = HttpClient::with_transport(t);
        let rl = AtomicBool::new(false);
        let out = check_path(&client, "http://127.0.0.1:8080", "/admin", &rl).await;
        assert!(matches!(out, PathOutcome::Skip));
    }

    #[tokio::test]
    async fn test_check_path_200_is_hit() {
        let t = MockTransport::constant(
            HttpResponse::new(
                200,
                vec![("Content-Length".into(), "1234".into())],
                b"x".to_vec(),
            ),
        );
        let client = HttpClient::with_transport(t);
        let rl = AtomicBool::new(false);
        let out = check_path(&client, "http://127.0.0.1:8080/", "/admin", &rl).await;
        match out {
            PathOutcome::Hit(e) => {
                assert_eq!(e.url, "http://127.0.0.1:8080/admin");
                assert_eq!(e.status, 200);
                assert_eq!(e.content_length, "1234");
            }
            _ => panic!("expected hit"),
        }
    }

    #[tokio::test]
    async fn test_check_path_429_sets_rate_limit() {
        let t = MockTransport::constant(HttpResponse::status_body(429, "slow down"));
        let client = HttpClient::with_transport(t);
        let rl = AtomicBool::new(false);
        let out = check_path(&client, "http://127.0.0.1:8080", "/admin", &rl).await;
        assert!(matches!(out, PathOutcome::RateLimited));
        assert!(rl.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn test_run_dirbrute_no_web_ports() {
        let mut state = EngagementState::new("127.0.0.1", Mode::Pentest);
        state.recon_data.open_ports = vec![(
            22,
            PortInfo { service: "SSH".into(), banner: String::new(), source: None },
        )];
        let t = MockTransport::constant(HttpResponse::status_body(404, ""));
        let data = run_dirbrute(&mut state, &HttpClient::with_transport(t), None).await;
        assert_eq!(data.total, 0);
        assert!(data.results.is_empty());
    }

    #[tokio::test]
    async fn test_run_dirbrute_finds_juicy_path() {
        let mut state = EngagementState::new("127.0.0.1", Mode::Pentest);
        state.recon_data.open_ports = vec![(
            8080,
            PortInfo { service: "HTTP-Alt".into(), banner: String::new(), source: None },
        )];
        let t = MockTransport::responder(|req| {
            if req.url.ends_with("/.env") {
                Some(HttpResponse::status_body(200, "DB_PASSWORD=x"))
            } else {
                Some(HttpResponse::status_body(404, "not found"))
            }
        });
        let client = HttpClient::with_transport(t);
        let data = run_dirbrute(&mut state, &client, Some(vec!["/.env".to_string()])).await;
        // both "/.env" and "/storage/.env" from the embedded wordlist match
        assert_eq!(data.total, 2);
        // "/.env" is in the embedded wordlist already; extra dedupes
        assert!(data.wordlist_size == load_wordlist().len());
        let f = state
            .findings
            .iter()
            .find(|f| f.title == "Dirbrute: Accessible path discovered [SENSITIVE] — /.env (HTTP 200)")
            .expect("finding for .env");
        assert_eq!(f.severity, Severity::Critical);
        assert!(f.title.contains("[SENSITIVE]"));
        assert_eq!(f.phase, "dirbrute");
    }
}
