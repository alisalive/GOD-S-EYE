//! Shodan Integration — port of modules/shodan_recon.py.
//! Enriches recon data using the Shodan REST API (requires an API key).

use serde_json::Value;

use crate::core::{EngagementState, Finding, Severity};
use crate::http::{HttpClient, HttpRequest};
use crate::util::{py_float, trunc_chars};

pub const SHODAN_HOST_URL: &str = "https://api.shodan.io/shodan/host/{ip}";

/// Fetch host data from Shodan API. Returns raw JSON or None on failure.
pub async fn fetch_shodan_host(client: &HttpClient, ip: &str, api_key: &str, timeout: f64) -> Option<Value> {
    let url = format!(
        "{}?key={}",
        SHODAN_HOST_URL.replace("{ip}", ip),
        crate::util::url_quote_strict(api_key)
    );
    let resp = client
        .send(HttpRequest::get(&url).timeout_secs(timeout).follow(true))
        .await;
    if resp.error.is_some() || resp.status != 200 {
        return None;
    }
    serde_json::from_slice::<Value>(&resp.body).ok()
}

/// Create findings from Shodan vulnerability data.
pub fn extract_shodan_findings(shodan_data: &Value, state: &mut EngagementState) -> Vec<Finding> {
    let mut findings = Vec::new();
    let Some(vulns) = shodan_data.get("vulns").and_then(|v| v.as_object()) else {
        return findings;
    };
    for (cve_id, vuln_info) in vulns {
        let cvss = vuln_info
            .get("cvss")
            .and_then(|v| v.as_f64().or_else(|| v.as_str().and_then(|s| s.parse::<f64>().ok())))
            .unwrap_or(0.0);
        let summary = vuln_info
            .get("summary")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("Shodan-reported vulnerability: {cve_id}"));
        let sev = if cvss >= 9.0 {
            Severity::Critical
        } else if cvss >= 7.0 {
            Severity::High
        } else {
            Severity::Medium
        };
        let f = Finding::new(
            format!("Shodan: {cve_id} (CVSS {})", py_float(cvss)),
            sev,
            trunc_chars(&summary, 400),
        )
        .evidence(format!(
            "Reported by Shodan for {} | CVSS: {}",
            state.target,
            py_float(cvss)
        ))
        .mitre("Initial Access", "T1190 - Exploit Public-Facing Application")
        .remediation(format!(
            "Patch {cve_id}. See https://nvd.nist.gov/vuln/detail/{cve_id}"
        ))
        .cvss(cvss)
        .phase("shodan");
        state.add_finding(f.clone());
        findings.push(f);
    }
    findings
}

fn str_list(v: Option<&Value>) -> Vec<String> {
    match v.and_then(|x| x.as_array()) {
        Some(arr) => arr
            .iter()
            .map(|x| match x {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .collect(),
        None => Vec::new(),
    }
}

/// Merge Shodan data into recon_data and return structured summary.
pub fn parse_shodan_data(shodan_data: &Value, state: &mut EngagementState) -> Value {
    if shodan_data.is_null() || !shodan_data.is_object() {
        return Value::Null;
    }
    let ports = str_list(shodan_data.get("ports"));
    let hostnames = str_list(shodan_data.get("hostnames"));
    let org = shodan_data.get("org").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let isp = shodan_data.get("isp").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let country = shodan_data
        .get("country_name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let os_str = shodan_data.get("os").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let tags = str_list(shodan_data.get("tags"));

    // Merge ports into existing open_ports
    if let Some(data) = shodan_data.get("data").and_then(|v| v.as_array()) {
        for svc in data {
            if let Some(port) = svc.get("port").and_then(|p| p.as_u64()) {
                let port = port as u16;
                if !state.recon_data.has_port(port) {
                    let module = svc
                        .get("_shodan")
                        .and_then(|s| s.get("module"))
                        .and_then(|m| m.as_str())
                        .unwrap_or("unknown")
                        .to_string();
                    let banner = svc
                        .get("data")
                        .and_then(|d| d.as_str())
                        .unwrap_or("");
                    let banner = trunc_chars(banner, 200);
                    state.recon_data.open_ports.push((
                        port,
                        crate::core::PortInfo {
                            service: module,
                            banner,
                            source: Some("shodan".to_string()),
                        },
                    ));
                }
            }
        }
    }

    // Merge hostnames
    for h in &hostnames {
        if !state.recon_data.hostnames.contains(h) {
            state.recon_data.hostnames.push(h.clone());
        }
    }

    let vuln_count = shodan_data
        .get("vulns")
        .and_then(|v| v.as_object())
        .map(|m| m.len())
        .unwrap_or(0);
    let summary = serde_json::json!({
        "ports": ports,
        "hostnames": hostnames,
        "org": org,
        "isp": isp,
        "country": country,
        "os": os_str,
        "tags": tags,
        "vuln_count": vuln_count,
    });
    state.recon_data.shodan = Some(summary.clone());
    summary
}

/// Resolve target to an IPv4 address (gethostbyname) or return the target itself.
async fn resolve_ip(target: &str) -> String {
    if let Ok(addrs) = tokio::net::lookup_host((target, 0u16)).await {
        for a in addrs {
            if let std::net::IpAddr::V4(v4) = a.ip() {
                return v4.to_string();
            }
        }
    }
    target.to_string()
}

/// Main entry point: fetch Shodan data, merge into state, generate findings.
pub async fn run_shodan_recon(state: &mut EngagementState, api_key: &str, client: &HttpClient) -> Value {
    if api_key.is_empty() {
        return Value::Null;
    }
    let ip = resolve_ip(&state.target).await;
    let Some(shodan_data) = fetch_shodan_host(client, &ip, api_key, 15.0).await else {
        return Value::Null;
    };
    let summary = parse_shodan_data(&shodan_data, state);
    if summary.is_null() {
        return Value::Null;
    }
    let _ = extract_shodan_findings(&shodan_data, state);
    state.add_note(format!(
        "Shodan: {} vulnerabilities, org={}, country={}",
        summary["vuln_count"],
        summary["org"].as_str().unwrap_or("unknown"),
        summary["country"].as_str().unwrap_or("unknown")
    ));
    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Mode;
    use crate::http::{HttpResponse, MockTransport};

    #[tokio::test]
    async fn test_fetch_shodan_host_parse() {
        let body = r#"{"ip_str":"203.0.113.5","ports":[80,443],"org":"Acme","country_name":"US","vulns":{"CVE-2021-41773":{"cvss":9.8,"summary":"Path traversal"}}}"#;
        let t = MockTransport::sequence(vec![HttpResponse::status_body(200, body)]);
        let client = HttpClient::with_transport(t.clone());
        let data = fetch_shodan_host(&client, "203.0.113.5", "KEY123", 15.0).await.unwrap();
        assert_eq!(data["org"], "Acme");
        let calls = t.calls();
        assert!(calls[0].url.contains("api.shodan.io/shodan/host/203.0.113.5?key=KEY123"));
    }

    #[tokio::test]
    async fn test_fetch_shodan_host_404_returns_none() {
        let t = MockTransport::sequence(vec![HttpResponse::status_body(404, "")]);
        let client = HttpClient::with_transport(t);
        assert!(fetch_shodan_host(&client, "203.0.113.5", "KEY", 15.0).await.is_none());
    }

    #[test]
    fn test_parse_and_findings() {
        let mut state = EngagementState::new("203.0.113.5", Mode::Pentest);
        let data = serde_json::json!({
            "ports": [80, 443],
            "hostnames": ["web.example.org"],
            "org": "Acme",
            "isp": "ISP",
            "country_name": "US",
            "os": "Linux",
            "tags": ["cloud"],
            "data": [{"port": 8080, "data": "HTTP/1.1 200", "_shodan": {"module": "http"}}],
            "vulns": {"CVE-2021-41773": {"cvss": 9.8, "summary": "Path traversal"}}
        });
        let summary = parse_shodan_data(&data, &mut state);
        assert_eq!(summary["vuln_count"], 1);
        assert!(state.recon_data.has_port(8080));
        assert_eq!(state.recon_data.port_info(8080).unwrap().source.as_deref(), Some("shodan"));
        assert!(state.recon_data.hostnames.contains(&"web.example.org".to_string()));
        let f = extract_shodan_findings(&data, &mut state);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].title, "Shodan: CVE-2021-41773 (CVSS 9.8)");
        assert_eq!(f[0].severity, Severity::Critical);
        assert_eq!(f[0].phase, "shodan");
    }

    #[tokio::test]
    async fn test_run_shodan_recon_no_key() {
        let mut state = EngagementState::new("203.0.113.5", Mode::Pentest);
        let t = MockTransport::sequence(vec![]);
        let client = HttpClient::with_transport(t.clone());
        let r = run_shodan_recon(&mut state, "", &client).await;
        assert!(r.is_null());
        assert_eq!(t.call_count(), 0);
    }
}
