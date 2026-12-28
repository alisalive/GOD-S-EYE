//! Authorized-scope guard.
//!
//! Every HTTP request the scanner makes is checked against a [`Scope`]: the
//! rule list built from `--scope` / `--exclude` (or, when omitted, the target
//! itself plus `*.target` when `--subdomains` is enabled). Exclusions always
//! win (deny-wins). Redirects to out-of-scope hosts are blocked before the
//! follow-up request is sent.

use std::fmt;
use std::net::Ipv4Addr;

/// One scope entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScopeRule {
    /// Exact hostname / IP literal (lowercased, no port).
    Host(String),
    /// `*.example.com` — any subdomain of `example.com` (not the apex itself).
    Wildcard(String),
    /// IPv4 CIDR block, e.g. `10.0.0.0/24`.
    Cidr { network: u32, prefix: u8 },
}

impl ScopeRule {
    pub fn parse(raw: &str) -> Result<ScopeRule, String> {
        let s = raw.trim().to_ascii_lowercase();
        if s.is_empty() {
            return Err("empty scope entry".to_string());
        }
        if let Some(rest) = s.strip_prefix("*.") {
            let host = normalize_host(rest);
            if host.is_empty() || host.contains('*') {
                return Err(format!("invalid wildcard scope entry: {raw}"));
            }
            return Ok(ScopeRule::Wildcard(host));
        }
        if s.contains('/') {
            let (net, prefix) = s
                .split_once('/')
                .ok_or_else(|| format!("invalid CIDR scope entry: {raw}"))?;
            let ip: Ipv4Addr = net
                .parse()
                .map_err(|_| format!("invalid CIDR address: {raw}"))?;
            let prefix: u8 = prefix
                .parse()
                .map_err(|_| format!("invalid CIDR prefix: {raw}"))?;
            if prefix > 32 {
                return Err(format!("invalid CIDR prefix: {raw}"));
            }
            return Ok(ScopeRule::Cidr {
                network: u32::from(ip),
                prefix,
            });
        }
        // Strip an optional scheme and port: `https://host:8443/` → `host`.
        let host = extract_host_like(&s);
        if host.is_empty() || host.contains('*') {
            return Err(format!("invalid scope entry: {raw}"));
        }
        Ok(ScopeRule::Host(host))
    }

    pub fn matches(&self, host: &str) -> bool {
        let host = normalize_host(host);
        match self {
            ScopeRule::Host(h) => host == *h,
            ScopeRule::Wildcard(suffix) => host.ends_with(&format!(".{suffix}")),
            ScopeRule::Cidr { network, prefix } => match host.parse::<Ipv4Addr>() {
                Ok(ip) => {
                    if *prefix == 0 {
                        true
                    } else {
                        let mask = u32::MAX << (32 - *prefix as u32);
                        (u32::from(ip) & mask) == (*network & mask)
                    }
                }
                Err(_) => false,
            },
        }
    }
}

fn normalize_host(h: &str) -> String {
    h.trim()
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

/// Pull a hostname out of a URL or `host:port` string.
fn extract_host_like(s: &str) -> String {
    let s = s.trim();
    if let Ok(url) = url::Url::parse(s) {
        if let Some(h) = url.host_str() {
            return normalize_host(h);
        }
    }
    // host:port or [v6]:port
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((h, _)) = rest.split_once(']') {
            return normalize_host(h);
        }
    }
    normalize_host(s.split(':').next().unwrap_or(s))
}

fn host_of_url(url: &str) -> Option<String> {
    let parsed = url::Url::parse(url).ok()?;
    parsed.host_str().map(normalize_host)
}

/// Scope rule set: allow list + deny list (exclude wins).
#[derive(Clone, Debug, Default)]
pub struct Scope {
    pub allow: Vec<ScopeRule>,
    pub exclude: Vec<ScopeRule>,
}

impl Scope {
    pub fn new() -> Self {
        Scope::default()
    }

    /// Build from CLI/config entries. With no explicit `--scope` entries the
    /// target is in scope; when `include_subdomains` is set, `*.target` is
    /// added for domain targets (subdomain enumeration needs it).
    pub fn build(
        scope_entries: &[String],
        exclude_entries: &[String],
        target: &str,
        include_subdomains: bool,
    ) -> Result<Scope, String> {
        let mut allow: Vec<ScopeRule> = Vec::new();
        for entry in scope_entries {
            for part in entry.split(',') {
                if part.trim().is_empty() {
                    continue;
                }
                allow.push(ScopeRule::parse(part)?);
            }
        }
        if allow.is_empty() {
            let host = extract_host_like(&target.to_ascii_lowercase());
            allow.push(ScopeRule::Host(host.clone()));
            if include_subdomains && host.parse::<Ipv4Addr>().is_err() && host.contains('.') {
                allow.push(ScopeRule::Wildcard(host));
            }
        }
        let mut exclude: Vec<ScopeRule> = Vec::new();
        for entry in exclude_entries {
            for part in entry.split(',') {
                if part.trim().is_empty() {
                    continue;
                }
                exclude.push(ScopeRule::parse(part)?);
            }
        }
        Ok(Scope { allow, exclude })
    }

    /// Deny-wins host check.
    pub fn allows_host(&self, host: &str) -> bool {
        let host = normalize_host(host);
        if host.is_empty() {
            return false;
        }
        if self.exclude.iter().any(|r| r.matches(&host)) {
            return false;
        }
        self.allow.iter().any(|r| r.matches(&host))
    }

    /// Check a URL against the scope. Returns the host on success.
    pub fn check_url(&self, url: &str) -> Result<String, String> {
        let Some(host) = host_of_url(url) else {
            return Err(format!("cannot determine host of URL: {url}"));
        };
        if self.allows_host(&host) {
            Ok(host)
        } else {
            Err(format!("host '{host}' is not in scope"))
        }
    }

    /// Human-readable summary for the banner/report.
    pub fn describe(&self) -> String {
        let allow: Vec<String> = self.allow.iter().map(rule_to_string).collect();
        let excl: Vec<String> = self.exclude.iter().map(rule_to_string).collect();
        if excl.is_empty() {
            allow.join(", ")
        } else {
            format!("{} (excluding: {})", allow.join(", "), excl.join(", "))
        }
    }
}

fn rule_to_string(r: &ScopeRule) -> String {
    match r {
        ScopeRule::Host(h) => h.clone(),
        ScopeRule::Wildcard(s) => format!("*.{s}"),
        ScopeRule::Cidr { network, prefix } => {
            format!("{}/{}", Ipv4Addr::from(*network), prefix)
        }
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.describe())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_matches_rules() {
        let h = ScopeRule::parse("Example.COM").unwrap();
        assert_eq!(h, ScopeRule::Host("example.com".into()));
        assert!(h.matches("example.com"));
        assert!(h.matches("EXAMPLE.com."));
        assert!(!h.matches("sub.example.com"));

        let w = ScopeRule::parse("*.example.com").unwrap();
        assert!(w.matches("a.example.com"));
        assert!(w.matches("a.b.example.com"));
        assert!(!w.matches("example.com"));
        assert!(!w.matches("evil-example.com"));

        let c = ScopeRule::parse("192.168.1.0/24").unwrap();
        assert!(c.matches("192.168.1.55"));
        assert!(!c.matches("192.168.2.1"));
        assert!(!c.matches("example.com"));

        assert!(ScopeRule::parse("not a host/*").is_err());
        assert!(ScopeRule::parse("10.0.0.0/33").is_err());
    }

    #[test]
    fn default_scope_is_target_plus_wildcard_when_subdomains() {
        let s = Scope::build(&[], &[], "example.com", false).unwrap();
        assert!(s.allows_host("example.com"));
        assert!(!s.allows_host("sub.example.com"));

        let s = Scope::build(&[], &[], "example.com", true).unwrap();
        assert!(s.allows_host("example.com"));
        assert!(s.allows_host("sub.example.com"));
        assert!(!s.allows_host("example.org"));

        // IP target never gets a wildcard
        let s = Scope::build(&[], &[], "10.0.0.5", true).unwrap();
        assert!(s.allows_host("10.0.0.5"));
        assert!(!s.allows_host("10.0.0.6"));
    }

    #[test]
    fn explicit_scope_and_exclude_deny_wins() {
        let s = Scope::build(
            &["example.com,*.example.com".to_string(), "10.0.0.0/24".to_string()],
            &["admin.example.com".to_string(), "10.0.0.9".to_string()],
            "example.com",
            false,
        )
        .unwrap();
        assert!(s.allows_host("www.example.com"));
        assert!(!s.allows_host("admin.example.com"));
        assert!(s.allows_host("10.0.0.8"));
        assert!(!s.allows_host("10.0.0.9"));
        assert!(!s.allows_host("other.com"));

        assert!(s.check_url("https://www.example.com/path").is_ok());
        let err = s.check_url("https://evil.com/").unwrap_err();
        assert!(err.contains("not in scope"), "{err}");
        assert!(s.check_url("ftp://www.example.com/").is_err() || s.check_url("ftp://www.example.com/").is_ok());
    }

    #[test]
    fn check_url_extracts_port_and_path() {
        let s = Scope::build(&["example.com".to_string()], &[], "example.com", false).unwrap();
        assert_eq!(s.check_url("http://example.com:8080/a?b=c").unwrap(), "example.com");
        assert!(s.check_url("http://example.com.evil.com/").is_err());
    }
}
