//! Subdomain Enumeration Module — port of modules/subdomain.py (async DNS brute-force).

use std::collections::VecDeque;
use std::sync::Arc;

use crate::core::{EngagementState, Finding, Severity, SubdomainData, SubdomainFound};

pub const CONCURRENT: usize = 50;

const SUBDOMAINS_TXT: &str = include_str!("../../data/wordlists/subdomains.txt");

pub const FALLBACK_SUBDOMAINS: &[&str] = &[
    "www", "mail", "ftp", "admin", "portal", "dev", "staging", "test", "api", "app", "vpn",
    "remote", "webmail", "blog", "shop", "cdn", "static", "media", "images", "docs", "wiki",
    "help", "support", "beta", "alpha", "demo", "sandbox", "uat", "qa", "prod", "backup", "db",
    "mysql", "redis", "mongo", "elastic", "jenkins", "gitlab", "smtp", "ns1", "ns2", "dns",
    "proxy", "gateway", "internal", "intranet", "auth", "login", "sso", "oauth", "accounts",
    "payment", "billing", "search", "graphql", "rest", "webhook", "monitor", "dashboard",
    "panel", "cpanel", "phpmyadmin", "old", "new", "secure",
];

/// Parse a wordlist file body (strip; skip blank lines and lines starting with '#').
pub fn parse_wordlist(text: &str) -> Vec<String> {
    text.lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| l.trim().to_string())
        .collect()
}

/// Load the subdomain wordlist. `path` = explicit file; otherwise the embedded
/// config/wordlists/subdomains.txt (the Rust equivalent of the bundled list).
pub fn load_wordlist(path: Option<&str>) -> Vec<String> {
    if let Some(p) = path {
        if let Ok(text) = std::fs::read_to_string(p) {
            let lines = parse_wordlist(&text);
            if !lines.is_empty() {
                return lines;
            }
        }
        return FALLBACK_SUBDOMAINS.iter().map(|s| s.to_string()).collect();
    }
    let lines = parse_wordlist(SUBDOMAINS_TXT);
    if lines.is_empty() {
        FALLBACK_SUBDOMAINS.iter().map(|s| s.to_string()).collect()
    } else {
        lines
    }
}

/// Python socket.inet_aton acceptance: 1–4 dot-separated numeric parts.
fn is_inet_aton(target: &str) -> bool {
    let parts: Vec<&str> = target.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    let mut nums: Vec<u64> = Vec::new();
    for p in &parts {
        if p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
        match p.parse::<u64>() {
            Ok(n) => nums.push(n),
            Err(_) => return false,
        }
    }
    let n = nums.len();
    for (i, v) in nums.iter().enumerate() {
        if i < n - 1 {
            if *v > 255 {
                return false;
            }
        } else {
            let max = match n {
                1 => u32::MAX as u64,
                2 => 0xFFFFFF,
                3 => 0xFFFF,
                _ => 0xFF,
            };
            if *v > max {
                return false;
            }
        }
    }
    true
}

/// Extract base domain from target (strip subdomains; IPs treated as-is).
pub fn extract_domain(target: &str) -> String {
    if is_inet_aton(target) {
        return target.to_string();
    }
    let parts: Vec<&str> = target.split('.').collect();
    if parts.len() >= 2 {
        parts[parts.len() - 2..].join(".")
    } else {
        target.to_string()
    }
}

async fn resolve_subdomain(subdomain: &str, domain: &str) -> SubdomainFound {
    let fqdn = format!("{subdomain}.{domain}");
    let mut ips: Vec<String> = Vec::new();
    if let Ok(iter) = tokio::net::lookup_host((fqdn.clone(), 0u16)).await {
        for addr in iter {
            let ip = addr.ip().to_string();
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    }
    let found = !ips.is_empty();
    SubdomainFound { fqdn, ips, found }
}

/// DNS brute-force subdomain enumeration.
pub async fn run_subdomain_enum(
    state: &mut EngagementState,
    wordlist_path: Option<&str>,
) -> SubdomainData {
    let target = state.target.clone();
    let domain = extract_domain(&target);
    let wordlist = load_wordlist(wordlist_path);

    let sem = Arc::new(tokio::sync::Semaphore::new(CONCURRENT));
    let mut set = tokio::task::JoinSet::new();
    for (idx, sub) in wordlist.iter().enumerate() {
        let sem = sem.clone();
        let sub = sub.clone();
        let domain = domain.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            (idx, resolve_subdomain(&sub, &domain).await)
        });
    }
    let mut results: Vec<(usize, SubdomainFound)> = Vec::new();
    while let Some(r) = set.join_next().await {
        if let Ok(v) = r {
            results.push(v);
        }
    }
    results.sort_by_key(|(i, _)| *i);

    let mut found: Vec<SubdomainFound> = Vec::new();
    let mut queue: VecDeque<SubdomainFound> = results.into_iter().map(|(_, f)| f).collect();
    while let Some(result) = queue.pop_front() {
        if result.found {
            let ips_repr = crate::util::py_list_repr(&result.ips);
            let f = Finding::new(
                format!("Subdomain found: {}", result.fqdn),
                Severity::Info,
                format!(
                    "Subdomain {} resolves to {}",
                    result.fqdn,
                    result.ips.join(", ")
                ),
            )
            .evidence(format!("DNS resolution: {} → {ips_repr}", result.fqdn))
            .mitre("Reconnaissance", "T1596.001 - DNS/Passive DNS")
            .remediation("Audit all subdomains and ensure none expose unintended services.")
            .phase("subdomain");
            state.add_finding(f);
            found.push(result);
        }
    }

    let subdomain_data = SubdomainData {
        domain: domain.clone(),
        found: found.clone(),
        total_checked: wordlist.len(),
    };
    state.subdomains = found;
    state.recon_data.subdomains = Some(subdomain_data.clone());
    state.add_note(format!(
        "Subdomain enum: {} subdomains found for {domain}",
        subdomain_data.found.len()
    ));
    subdomain_data
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Mode;

    #[test]
    fn test_extract_domain_ip_as_is() {
        assert_eq!(extract_domain("127.0.0.1"), "127.0.0.1");
        assert_eq!(extract_domain("10.0.0.1"), "10.0.0.1");
    }

    #[test]
    fn test_extract_domain_strips_subdomains() {
        assert_eq!(extract_domain("www.example.com"), "example.com");
        assert_eq!(extract_domain("a.b.c.example.co.uk"), "co.uk");
        assert_eq!(extract_domain("example.com"), "example.com");
        assert_eq!(extract_domain("localhost"), "localhost");
    }

    #[test]
    fn test_is_inet_aton() {
        assert!(is_inet_aton("127.0.0.1"));
        assert!(is_inet_aton("127.1"));
        assert!(!is_inet_aton("example.com"));
        assert!(!is_inet_aton("999.1.1.1"));
        assert!(!is_inet_aton(""));
    }

    #[test]
    fn test_parse_wordlist() {
        let text = "# comment\nwww\n  mail  \n\n#another\napi\n";
        assert_eq!(parse_wordlist(text), vec!["www", "mail", "api"]);
    }

    #[test]
    fn test_embedded_wordlist_loads() {
        let wl = load_wordlist(None);
        assert!(wl.len() > 500, "expected 500+ subdomains, got {}", wl.len());
        assert!(wl.contains(&"www".to_string()));
        assert!(!wl.iter().any(|w| w.starts_with('#')));
    }

    #[test]
    fn test_missing_wordlist_path_uses_fallback() {
        let wl = load_wordlist(Some("Z:/definitely/not/here.txt"));
        assert!(wl.contains(&"www".to_string()));
    }

    #[tokio::test]
    async fn test_run_subdomain_enum_invalid_domain_finds_nothing() {
        // www.invalid / mail.invalid never resolve (NXDOMAIN, fast)
        let mut state = EngagementState::new("www.invalid", Mode::Pentest);
        let tmp = std::env::temp_dir().join("godseye_sub_wl_test.txt");
        std::fs::write(&tmp, "www\nmail\n").unwrap();
        let data = run_subdomain_enum(&mut state, Some(tmp.to_str().unwrap())).await;
        // two-part target → extract_domain keeps the whole name
        assert_eq!(data.domain, "www.invalid");
        assert_eq!(data.total_checked, 2);
        assert!(data.found.is_empty());
        assert!(state.recon_data.subdomains.is_some());
        let _ = std::fs::remove_file(tmp);
    }
}
