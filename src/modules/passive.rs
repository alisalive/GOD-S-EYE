//! Passive recon (v3): certificate transparency (crt.sh) and historical URLs
//! (Wayback Machine CDX). Opt-in via `--passive`: the target domain is sent to
//! those third-party services (crt.sh, web.archive.org), which is disclosed in
//! the scan output before any request is made.

use serde_json::{json, Value};

use crate::core::{EngagementState, Finding, Severity, SubdomainFound};
use crate::http::{HttpClient, HttpRequest};
use crate::modules::subdomain::extract_domain;
use crate::util::trunc_chars;

pub const CRT_SH_URL: &str = "https://crt.sh/";
pub const WAYBACK_CDX_URL: &str = "https://web.archive.org/cdx/search/cdx";

/// Parse crt.sh JSON output into in-domain hostnames (wildcards stripped).
pub fn parse_crt_json(text: &str, domain: &str) -> Vec<String> {
    let Ok(Value::Array(entries)) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let domain = domain.to_ascii_lowercase();
    let mut out: Vec<String> = Vec::new();
    for entry in entries {
        let Some(name_value) = entry.get("name_value").and_then(|v| v.as_str()) else {
            continue;
        };
        for raw in name_value.split_whitespace() {
            let host = raw
                .trim()
                .trim_start_matches("*.")
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if host.is_empty() || host.contains('/') || host.contains(' ') {
                continue;
            }
            let in_domain = host == domain || host.ends_with(&format!(".{domain}"));
            if in_domain && !out.contains(&host) && out.len() < 300 {
                out.push(host);
            }
        }
    }
    out
}

/// Parse Wayback CDX JSON rows (`[["original"], ["url1"], ...]`).
pub fn parse_wayback_json(text: &str) -> Vec<String> {
    let Ok(Value::Array(rows)) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        if i == 0 {
            continue; // header row
        }
        if let Some(Value::Array(cols)) = Some(row) {
            if let Some(Value::String(u)) = cols.first() {
                if !out.contains(u) && out.len() < 300 {
                    out.push(u.clone());
                }
            }
        }
    }
    out
}

/// Query crt.sh for certificate-transparency hostnames.
pub async fn fetch_crt(client: &HttpClient, domain: &str) -> Vec<String> {
    let url = format!("{CRT_SH_URL}?q=%25.{domain}&output=json");
    let resp = client
        .send(HttpRequest::get(&url).timeout_secs(20.0).follow(true))
        .await;
    if resp.error.is_some() || resp.status != 200 {
        return Vec::new();
    }
    parse_crt_json(&resp.text(), domain)
}

/// Query the Wayback Machine CDX API for historical URLs.
pub async fn fetch_wayback(client: &HttpClient, domain: &str) -> Vec<String> {
    let url = format!(
        "{WAYBACK_CDX_URL}?url=*.{domain}/*&output=json&fl=original&collapse=urlkey&limit=200"
    );
    let resp = client
        .send(HttpRequest::get(&url).timeout_secs(20.0).follow(true))
        .await;
    if resp.error.is_some() || resp.status != 200 {
        return Vec::new();
    }
    parse_wayback_json(&resp.text())
}

/// Run passive recon and store the results in `state.passive_data`.
/// `client` must be an unscoped client: these requests go to crt.sh and
/// web.archive.org, not to the target.
pub async fn run_passive_recon(state: &mut EngagementState, client: &HttpClient) -> Value {
    let domain = extract_domain(&state.target);
    let hosts = fetch_crt(client, &domain).await;
    let urls = fetch_wayback(client, &domain).await;

    let mut new_hosts: Vec<String> = Vec::new();
    for h in &hosts {
        if !state.recon_data.hostnames.contains(h) {
            state.recon_data.hostnames.push(h.clone());
        }
        if !state.subdomains.iter().any(|s| s.fqdn == *h) {
            state.subdomains.push(SubdomainFound {
                fqdn: h.clone(),
                ips: Vec::new(),
                found: true,
            });
            new_hosts.push(h.clone());
        }
    }

    let param_urls: Vec<String> = urls
        .iter()
        .filter(|u| u.contains('?') && u.contains('='))
        .cloned()
        .collect();
    let js_urls: Vec<String> = urls
        .iter()
        .filter(|u| u.to_ascii_lowercase().split('?').next().unwrap_or("").ends_with(".js"))
        .cloned()
        .collect();

    if !hosts.is_empty() {
        state.add_finding(
            Finding::new(
                format!("Passive recon (crt.sh): {} hostname(s) for {domain}", hosts.len()),
                Severity::Info,
                format!(
                    "Certificate transparency logs list {} hostname(s) for {domain}. Review them for forgotten / staging assets in scope.",
                    hosts.len()
                ),
            )
            .evidence(format!(
                "Source: crt.sh | Hosts: {}",
                trunc_chars(&hosts.iter().take(30).cloned().collect::<Vec<_>>().join(", "), 1000)
            ))
            .mitre("Reconnaissance", "T1595 - Active Scanning")
            .remediation("Remove stale DNS records and review certificate issuance for unexpected hostnames.")
            .confidence("confirmed")
            .phase("passive"),
        );
    }
    if !urls.is_empty() {
        let mut sample: Vec<String> = param_urls.iter().take(10).cloned().collect();
        sample.extend(js_urls.iter().take(10).cloned());
        if sample.is_empty() {
            sample = urls.iter().take(15).cloned().collect();
        }
        state.add_finding(
            Finding::new(
                format!("Passive recon (Wayback): {} historical URL(s) for {domain}", urls.len()),
                Severity::Info,
                format!(
                    "The Wayback Machine has {} archived URL(s) for {domain} ({} with query parameters, {} JavaScript files). Archived parameters are good candidates for access-control and injection review.",
                    urls.len(),
                    param_urls.len(),
                    js_urls.len()
                ),
            )
            .evidence(format!("Source: web.archive.org CDX | Sample: {}", trunc_chars(&sample.join(", "), 1000)))
            .mitre("Reconnaissance", "T1596 - Search Open Technical Databases")
            .remediation("Review historical endpoints for parameters that still work today and remove legacy functionality.")
            .confidence("confirmed")
            .phase("passive"),
        );
    }

    let summary = json!({
        "source_domain": domain,
        "crt_sh_hosts": hosts,
        "wayback_urls_total": urls.len(),
        "wayback_urls_with_params": param_urls,
        "wayback_js_urls": js_urls,
        "new_hosts": new_hosts,
    });
    state.passive_data = summary.clone();
    state.add_note(format!(
        "Passive recon: {} host(s) from crt.sh, {} historical URL(s) from Wayback",
        hosts.len(),
        urls.len()
    ));
    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Mode;
    use crate::http::{HttpResponse, MockTransport};

    #[test]
    fn parses_crt_json_and_strips_wildcards() {
        let body = r#"[
            {"name_value": "www.example.com\n*.example.com"},
            {"name_value": "api.example.com"},
            {"name_value": "evil.com"},
            {"name_value": "EXAMPLE.com"}
        ]"#;
        let hosts = parse_crt_json(body, "example.com");
        assert_eq!(
            hosts,
            vec![
                "www.example.com".to_string(),
                "example.com".to_string(),
                "api.example.com".to_string()
            ]
        );
        assert!(parse_crt_json("not json", "example.com").is_empty());
    }

    #[test]
    fn parses_wayback_cdx_rows() {
        let body = r#"[["original"],["http://example.com/old?id=1"],["http://example.com/app.js"],["http://example.com/old?id=1"]]"#;
        let urls = parse_wayback_json(body);
        assert_eq!(urls.len(), 2);
        assert_eq!(urls[0], "http://example.com/old?id=1");
        assert!(parse_wayback_json("{}").is_empty());
    }

    #[tokio::test]
    async fn passive_recon_merges_hosts_and_urls() {
        let t = MockTransport::responder(|req| {
            if req.url.starts_with("https://crt.sh/") {
                Some(HttpResponse::status_body(
                    200,
                    r#"[{"name_value":"www.example.com"},{"name_value":"*.example.com"}]"#,
                ))
            } else if req.url.starts_with("https://web.archive.org/") {
                Some(HttpResponse::status_body(
                    200,
                    r#"[["original"],["https://example.com/search?q=1"],["https://example.com/app.js"]]"#,
                ))
            } else {
                None
            }
        });
        let client = HttpClient::with_transport(t);
        let mut state = EngagementState::new("example.com", Mode::Pentest);
        let summary = run_passive_recon(&mut state, &client).await;
        assert_eq!(summary["crt_sh_hosts"].as_array().unwrap().len(), 2);
        assert_eq!(summary["wayback_urls_with_params"].as_array().unwrap().len(), 1);
        assert_eq!(summary["wayback_js_urls"].as_array().unwrap().len(), 1);
        assert!(state.recon_data.hostnames.contains(&"www.example.com".to_string()));
        assert!(state.subdomains.iter().any(|s| s.fqdn == "www.example.com"));
        assert!(state.findings.iter().any(|f| f.title.contains("Passive recon (crt.sh)")));
        assert!(state.findings.iter().any(|f| f.title.contains("Passive recon (Wayback)")));
        assert!(state.notes.iter().any(|n| n.contains("Passive recon")));
    }
}
