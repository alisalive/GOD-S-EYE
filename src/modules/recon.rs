//! Recon Module — port of modules/recon.py (TCP port scan, DNS, web fingerprint,
//! deep-scan bridge, findings with false-positive guards, post-processing).

use crate::core::{EngagementState, Finding, Severity, VulnEntry, WebServiceInfo};
use crate::http::{HttpClient, HttpRequest, HttpResponse};
use crate::modules::deep_scan::{self, DeepScanResult};
use crate::net::{self, NetProbe};
use crate::util::{decode_utf8_ignore, re_search, re_search_ci, trunc_chars};

// ── Bridge: deep scan result → recon_data['web'] format ──────────────────────

pub fn gods_eye_to_recon_format(ge: &DeepScanResult, _port: u16, _ssl: bool) -> WebServiceInfo {
    // Bridge only forwards WAF results with confidence > 30
    let waf_filtered: Vec<crate::core::WafResult> =
        ge.waf.iter().filter(|w| w.confidence > 30).cloned().collect();
    let mut waf_name: Option<String> = None;
    let mut waf_confidence = 0;
    for w in &waf_filtered {
        if w.confidence > waf_confidence {
            waf_name = Some(w.name.clone());
            waf_confidence = w.confidence;
        }
    }
    WebServiceInfo {
        url: ge.url.clone(),
        status_code: Some(200),
        server: ge.server.clone(),
        technologies: ge.technologies.iter().map(|t| t.name.clone()).collect(),
        technologies_detailed: ge.technologies.clone(),
        waf: waf_name,
        waf_results: waf_filtered,
        headers: Vec::new(),
        error: ge.error.clone(),
        cves: ge.cves.clone(),
        vulns: ge.vulns.clone(),
        crawl_urls: ge.crawl_urls.clone(),
        title: ge.title.clone(),
        body: String::new(),
    }
}

// ── Fallback web fingerprinting ──────────────────────────────────────────────

const TECH_FINGERPRINTS: [(&str, &[&str]); 12] = [
    ("WordPress", &[r"wp-content", r"wp-includes", r"WordPress"]),
    ("Joomla", &[r"Joomla!", r"/components/com_"]),
    ("Drupal", &[r"Drupal", r"/sites/default/"]),
    ("Laravel", &[r"laravel_session", r"Laravel"]),
    ("Django", &[r"csrfmiddlewaretoken", r"django"]),
    ("React", &[r"react\.production\.min\.js", r"__NEXT_DATA__", r"data-reactroot"]),
    ("Angular", &[r"ng-version", r"angular\.min\.js"]),
    ("Vue.js", &[r"vue\.runtime", r"__vue__"]),
    ("Apache", &[r"Apache/", r"Server: Apache"]),
    ("Nginx", &[r"nginx/", r"Server: nginx"]),
    ("IIS", &[r"Microsoft-IIS", r"X-Powered-By: ASP.NET"]),
    ("PHP", &[r"X-Powered-By: PHP", r"PHPSESSID"]),
];

const WAF_SIGNATURES_FALLBACK: [(&str, &[&str]); 8] = [
    ("Cloudflare", &["cf-ray", "cloudflare", "__cfduid"]),
    ("ModSecurity", &["mod_security", "NAXSI", "modsec"]),
    ("Sucuri", &["sucuri", "x-sucuri-id"]),
    ("Imperva", &["imperva", "incapsula", "visid_incap"]),
    ("AWS WAF", &["awselb", "x-amzn-requestid"]),
    ("Akamai", &["akamai", "ak_bmsc"]),
    ("F5 BIG-IP", &["bigipserver", "f5_cspm"]),
    ("Barracuda", &["barra_counter_session", "barracuda_"]),
];

/// Fallback web fingerprinting when the deep scan is unavailable.
pub async fn web_fingerprint_fallback(
    client: &HttpClient,
    target: &str,
    port: u16,
    ssl: bool,
) -> WebServiceInfo {
    let proto = if ssl || port == 443 { "https" } else { "http" };
    let url = if port != 80 && port != 443 {
        format!("{proto}://{target}:{port}")
    } else {
        format!("{proto}://{target}")
    };

    let mut result = WebServiceInfo {
        url: url.clone(),
        ..Default::default()
    };

    let resp = client
        .send(HttpRequest::get(&url).follow(true).timeout_secs(8.0))
        .await;
    if let Some(err) = &resp.error {
        result.error = Some(trunc_chars(err, 100));
        return result;
    }
    result.status_code = Some(resp.status);
    result.server = Some(resp.header_or_empty("server"));
    result.headers = resp.headers.clone();
    let body = resp.text();
    result.body = body.clone();
    let all_content = format!("{body}{}", resp.header_py_dict_str());

    for (tech, patterns) in TECH_FINGERPRINTS {
        for pattern in patterns {
            if re_search_ci(pattern, &all_content) {
                if !result.technologies.contains(&tech.to_string()) {
                    result.technologies.push(tech.to_string());
                }
                break;
            }
        }
    }

    let headers_lower: Vec<(String, String)> = resp
        .to_header_pairs_lower_last_wins()
        .into_iter()
        .map(|(k, v)| (k, v.to_lowercase()))
        .collect();
    'waf: for (waf, sigs) in WAF_SIGNATURES_FALLBACK {
        for sig in sigs {
            if headers_lower.iter().any(|(_, v)| v.contains(sig)) {
                result.waf = Some(waf.to_string());
                break 'waf;
            }
        }
    }
    result
}

// ── HTTPS redirect check ─────────────────────────────────────────────────────

async fn sync_check_redirect(client: &HttpClient, url: &str) -> bool {
    let resp = client
        .send(HttpRequest::get(url).follow(false).timeout_secs(3.0))
        .await;
    if resp.error.is_some() {
        return true; // can't confirm — assume redirect, suppress finding
    }
    if matches!(resp.status, 301 | 302 | 307 | 308) {
        let loc = resp.header("location").unwrap_or("");
        return loc.to_lowercase().starts_with("https://");
    }
    false
}

/// Return True if an HTTP request to this port receives a 3xx redirect to https.
pub async fn check_https_redirect(client: &HttpClient, target: &str, port: u16) -> bool {
    let url = if port == 80 {
        format!("http://{target}")
    } else {
        format!("http://{target}:{port}")
    };
    let resp = client
        .send(HttpRequest::get(&url).follow(false).timeout_secs(5.0))
        .await;
    if resp.error.is_none() {
        if matches!(resp.status, 301 | 302 | 307 | 308) {
            let location = resp.header("location").unwrap_or("");
            return location.to_lowercase().starts_with("https://");
        }
        // Non-redirect — try the fallback probe
        return sync_check_redirect(client, &url).await;
    }
    // Primary probe failed entirely — try fallback before giving up
    sync_check_redirect(client, &url).await
}

/// HEAD request; returns response headers, or empty on any failure.
async fn fetch_response_headers(client: &HttpClient, url: &str) -> Vec<(String, String)> {
    if url.is_empty() {
        return Vec::new();
    }
    let resp = client
        .send(HttpRequest::head(url).follow(true).timeout_secs(3.0))
        .await;
    if resp.error.is_some() {
        return Vec::new();
    }
    resp.headers.clone()
}

// ── Dangerous ports ──────────────────────────────────────────────────────────

struct DangerousPort {
    port: u16,
    title: &'static str,
    severity: Severity,
    desc: &'static str,
    remediation: &'static str,
}

const DANGEROUS_PORTS: [DangerousPort; 13] = [
    DangerousPort {
        port: 22,
        title: "SSH exposed on port 22",
        severity: Severity::Medium,
        desc: "SSH service is publicly accessible. Brute-force and credential-stuffing attacks are common against internet-facing SSH.",
        remediation: "Restrict SSH access to trusted IPs via firewall. Disable password authentication; use key-based auth only. Consider moving to a non-standard port.",
    },
    DangerousPort {
        port: 23,
        title: "Telnet exposed on port 23",
        severity: Severity::High,
        desc: "Telnet transmits all data (including credentials) in plaintext. Any network observer can capture login sessions.",
        remediation: "Disable Telnet immediately and replace with SSH. Block port 23 at the perimeter firewall.",
    },
    DangerousPort {
        port: 139,
        title: "NetBIOS exposed on port 139",
        severity: Severity::High,
        desc: "NetBIOS/SMB on port 139 enables Windows file sharing and is a frequent vector for lateral movement and credential relay attacks.",
        remediation: "Block port 139 at the perimeter firewall. Disable NetBIOS over TCP/IP unless required for internal Windows networking.",
    },
    DangerousPort {
        port: 445,
        title: "SMB port exposed (ransomware risk)",
        severity: Severity::High,
        desc: "SMB port 445 is directly reachable from the internet. Exploits like EternalBlue (MS17-010) target this port and have been used by WannaCry, NotPetya, and other ransomware campaigns.",
        remediation: "Block SMB port 445 at the perimeter firewall immediately. Apply MS17-010 patches. Disable SMBv1. Use VPN for legitimate file-share access.",
    },
    DangerousPort {
        port: 3000,
        title: "Development port exposed (port 3000)",
        severity: Severity::Medium,
        desc: "Port 3000 is commonly used by Node.js applications, Grafana dashboards, and development servers. Development services often lack proper hardening.",
        remediation: "Ensure this is not a development server exposed to the internet. Restrict access to port 3000 via firewall if the service is internal.",
    },
    DangerousPort {
        port: 3306,
        title: "MySQL port publicly exposed",
        severity: Severity::High,
        desc: "MySQL database port is directly reachable from the internet. Database services should never be exposed publicly; they are prime targets for brute-force and data exfiltration attacks.",
        remediation: "Block port 3306 at the firewall. Bind MySQL to 127.0.0.1 only. Use SSH tunnels or a VPN for remote database access.",
    },
    DangerousPort {
        port: 3389,
        title: "RDP exposed on port 3389",
        severity: Severity::Medium,
        desc: "Remote Desktop Protocol is publicly accessible. RDP has a history of critical vulnerabilities (BlueKeep, DejaBlue) and is targeted by ransomware operators.",
        remediation: "Restrict RDP to trusted IPs via firewall. Enable NLA. Apply all Windows security updates. Use VPN for remote access.",
    },
    DangerousPort {
        port: 5432,
        title: "PostgreSQL port publicly exposed",
        severity: Severity::High,
        desc: "PostgreSQL database port is directly reachable from the internet. Exposed database ports enable brute-force attacks and potential data theft.",
        remediation: "Block port 5432 at the firewall. Bind PostgreSQL to 127.0.0.1 only or use pg_hba.conf to restrict connections to trusted IPs.",
    },
    DangerousPort {
        port: 5900,
        title: "VNC exposed on port 5900",
        severity: Severity::High,
        desc: "VNC (Virtual Network Computing) is publicly accessible. VNC is often weakly authenticated and provides full graphical desktop access.",
        remediation: "Block port 5900 at the firewall. If VNC is needed, tunnel it over SSH. Enable strong VNC authentication; avoid password-only auth.",
    },
    DangerousPort {
        port: 6379,
        title: "Redis port exposed (unauthenticated access likely)",
        severity: Severity::Critical,
        desc: "Redis on port 6379 is publicly reachable. Redis has no authentication by default and attackers can read/write all keys, execute Lua code, and in some configurations achieve remote code execution via CONFIG SET.",
        remediation: "Block port 6379 at the firewall immediately. Enable Redis authentication (requirepass). Bind Redis to 127.0.0.1 only. Disable dangerous commands (CONFIG, DEBUG, SLAVEOF) in production.",
    },
    DangerousPort {
        port: 8888,
        title: "Jupyter Notebook port exposed",
        severity: Severity::Critical,
        desc: "Jupyter Notebook on port 8888 is publicly accessible. An unauthenticated or weakly authenticated Jupyter server grants full code execution on the host — attackers can run arbitrary Python/shell commands.",
        remediation: "Block port 8888 at the firewall immediately. Enable token or password authentication. Run Jupyter only on localhost and use an SSH tunnel for remote access. Never expose Jupyter directly to the internet.",
    },
    DangerousPort {
        port: 9200,
        title: "Elasticsearch port exposed (data leak risk)",
        severity: Severity::Critical,
        desc: "Elasticsearch HTTP API on port 9200 is publicly reachable. Elasticsearch has no authentication by default; all stored indices are readable and writable by anyone. Billions of records have been leaked via exposed Elasticsearch clusters.",
        remediation: "Block port 9200 at the firewall immediately. Enable Elasticsearch security features (X-Pack/security). Use TLS and role-based access control. Never expose the Elasticsearch API directly to the internet.",
    },
    DangerousPort {
        port: 27017,
        title: "MongoDB port exposed (unauthenticated access likely)",
        severity: Severity::Critical,
        desc: "MongoDB on port 27017 is publicly reachable. MongoDB has no authentication enabled by default; the entire database is readable and writable without credentials. Mass data breaches have exploited this configuration.",
        remediation: "Block port 27017 at the firewall immediately. Enable MongoDB authentication (--auth). Bind to 127.0.0.1 only. Apply security hardening checklist from the MongoDB documentation.",
    },
];

// ── False-positive guards on deep-scan vulns ─────────────────────────────────

/// Returns true if the finding should be KEPT (not suppressed by a guard).
fn vuln_passes_guards(
    port: u16,
    target: &str,
    wdata: &WebServiceInfo,
    vuln: &VulnEntry,
    redirects_to_https: bool,
) -> bool {
    let vuln_name = vuln.name.as_str();
    let evidence = vuln.evidence.as_str();
    let vuln_name_lc = vuln_name.to_lowercase();
    let server_hdr = wdata.server.clone().unwrap_or_default();
    let body_text = &wdata.body;
    let technologies = &wdata.technologies;

    // 1. "HTTPS not used / missing / not enforced / HTTP only"
    let is_https_vuln = (vuln_name_lc.contains("https")
        && ["not", "miss", "no ", "lack", "without", "enforc"]
            .iter()
            .any(|w| vuln_name_lc.contains(w)))
        || vuln_name_lc.contains("http only");
    if is_https_vuln {
        let url_is_https = wdata.url.starts_with("https://");
        if url_is_https || port == 443 || port == 8443 {
            return false;
        }
        if redirects_to_https {
            return false;
        }
    }

    // 2. "Open redirect" — only when Location is an absolute URL to another host
    if vuln_name_lc.contains("redirect") {
        let loc = crate::util::rx(r"[Ll]ocation:\s*(\S+)", false)
            .and_then(|re| re.captures(evidence).map(|c| c[1].to_string()));
        match loc {
            Some(location) => {
                let is_absolute =
                    location.starts_with("http://") || location.starts_with("https://");
                let is_external = !location.contains(target);
                if !(is_absolute && is_external) {
                    return false;
                }
            }
            None => return false, // no Location in evidence — can't verify
        }
    }

    // 3. "jQuery outdated / vulnerable" — skip when jQuery not on the page
    if vuln_name_lc.contains("jquery") {
        let jquery_present = technologies.iter().any(|t| t.to_lowercase().contains("jquery"))
            || body_text.to_lowercase().contains("jquery");
        if !jquery_present {
            return false;
        }
    }

    // 4. "Server version disclosed / banner" — need an actual version number
    if vuln_name_lc.contains("server")
        && ["version", "banner", "disclos"]
            .iter()
            .any(|w| vuln_name_lc.contains(w))
        && !re_search(r"\w+/\d+[\d.]+", &server_hdr)
    {
        return false;
    }

    // 5. "X-Content-Type-Options missing / not set"
    if vuln_name_lc.contains("x-content-type-options") {
        let xcto_in_hdrs = wdata
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("x-content-type-options"));
        let xcto_in_evidence = evidence.to_lowercase().contains("nosniff");
        if xcto_in_hdrs || xcto_in_evidence {
            return false;
        }
    }

    // 6. "SSL certificate expiring soon" — re-verify live, report only <= 30 days
    if vuln_name_lc.contains("ssl") && vuln_name_lc.contains("expir") {
        let ssl_days = net::check_ssl_expiry_days(target, 443);
        if !(0..=30).contains(&ssl_days) {
            return false;
        }
    }

    true
}

// ── run_recon ────────────────────────────────────────────────────────────────

/// Run the full recon pipeline. Returns the recon data snapshot (state.recon_data
/// is also populated, mirroring the Python behaviour).
pub async fn run_recon(
    state: &mut EngagementState,
    client: &HttpClient,
    net: &NetProbe,
    stealth: bool,
) -> crate::core::ReconData {
    let target = state.target.clone();

    let t0 = std::time::Instant::now();
    let dbg = std::env::var("GODSEYE_TIMING").is_ok();
    // 1. DNS lookup
    let dns = net::dns_lookup(&target);
    if dbg { eprintln!("[timing]   recon.dns: {:.2}s", t0.elapsed().as_secs_f64()); }
    let t0 = std::time::Instant::now();

    // 2. Port scan
    let port_list: Vec<u16> = if stealth {
        net::STEALTH_PORTS.to_vec()
    } else {
        net::COMMON_PORTS.to_vec()
    };
    let timeout = if stealth { 3.0 } else { 2.0 };
    let open_ports = net.port_scan(&target, Some(&port_list), timeout, stealth).await;
    if dbg { eprintln!("[timing]   recon.port_scan: {:.2}s ({})", t0.elapsed().as_secs_f64(), open_ports.len()); }
    let t0 = std::time::Instant::now();

    // 3. Web ports → TCP pre-check
    let http_ports: Vec<u16> = open_ports
        .iter()
        .filter(|(_, info)| {
            matches!(info.service.as_str(), "HTTP" | "HTTP-Alt" | "HTTPS" | "HTTPS-Alt")
        })
        .map(|(p, _)| *p)
        .collect();

    let mut responsive_http: Vec<u16> = Vec::new();
    if !http_ports.is_empty() {
        let mut set = tokio::task::JoinSet::new();
        for p in &http_ports {
            let n = net.clone();
            let t = target.clone();
            let p = *p;
            set.spawn(async move { (p, n.tcp_ok(&t, p, 3.0).await) });
        }
        while let Some(r) = set.join_next().await {
            if let Ok((p, ok)) = r {
                if ok {
                    responsive_http.push(p);
                }
            }
        }
        responsive_http.sort();
    }

    if dbg { eprintln!("[timing]   recon.tcp_ok: {:.2}s", t0.elapsed().as_secs_f64()); }
    let t0 = std::time::Instant::now();
    // 4. Deep scan per responsive HTTP port (concurrently, 30 s ceiling total)
    let mut web_results: Vec<(u16, WebServiceInfo)> = Vec::new();
    if !responsive_http.is_empty() {
        let mut set = tokio::task::JoinSet::new();
        for port in responsive_http.clone() {
            let info = open_ports
                .iter()
                .find(|(p, _)| *p == port)
                .map(|(_, i)| i.clone())
                .unwrap_or_default();
            let c = client.clone();
            let t = target.clone();
            set.spawn(async move {
                let svc = info.service.as_str();
                let ssl = svc == "HTTPS" || svc == "HTTPS-Alt";
                let proto = if ssl { "https" } else { "http" };
                let url = if port != 80 && port != 443 {
                    format!("{proto}://{t}:{port}")
                } else {
                    format!("{proto}://{t}")
                };
                let scan = tokio::time::timeout(
                    std::time::Duration::from_secs(20),
                    deep_scan::run_deep_scan(&c, &url),
                )
                .await;
                let result: Option<WebServiceInfo> = match scan {
                    Ok(ge) => {
                        let mut res = gods_eye_to_recon_format(&ge, port, ssl);
                        if ge.error.is_some() {
                            res = tokio::time::timeout(
                                std::time::Duration::from_secs(8),
                                web_fingerprint_fallback(&c, &t, port, ssl),
                            )
                            .await
                            .unwrap_or_default();
                        }
                        Some(res)
                    }
                    Err(_) => tokio::time::timeout(
                        std::time::Duration::from_secs(8),
                        web_fingerprint_fallback(&c, &t, port, ssl),
                    )
                    .await
                    .ok(),
                };
                (port, result)
            });
        }
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            match tokio::time::timeout_at(deadline, set.join_next()).await {
                Ok(Some(Ok((port, Some(res))))) => web_results.push((port, res)),
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(_) => {
                    set.abort_all();
                    break;
                }
            }
        }
        web_results.sort_by_key(|(p, _)| *p);
    }

    if dbg { eprintln!("[timing]   recon.deep_scan_all: {:.2}s", t0.elapsed().as_secs_f64()); }
    let t0 = std::time::Instant::now();
    // 5. Fallback stubs: ensure ports 80/443 always have a web_results entry
    for (p, proto, ssl) in [(80u16, "http", false), (443u16, "https", true)] {
        let _ = ssl;
        if !open_ports.iter().any(|(port, _)| *port == p) {
            continue;
        }
        if web_results.iter().any(|(port, _)| *port == p) {
            continue;
        }
        let url = format!("{proto}://{target}");
        web_results.push((
            p,
            WebServiceInfo {
                url,
                status_code: None,
                ..Default::default()
            },
        ));
    }
    web_results.sort_by_key(|(p, _)| *p);

    state.recon_data.dns = Some(dns);
    state.recon_data.open_ports = open_ports.clone();
    state.recon_data.web = web_results.clone();
    state.recon_data.stealth = stealth;

    // ── Dangerous-port findings ──────────────────────────────────────────────
    for dp in &DANGEROUS_PORTS {
        if let Some((_, info)) = open_ports.iter().find(|(p, _)| *p == dp.port) {
            let banner = info.banner.clone();
            let f = Finding::new(dp.title, dp.severity, dp.desc)
                .evidence(format!("Port {} open, banner: {banner}", dp.port))
                .mitre("Discovery", "T1046 - Network Service Scanning")
                .remediation(dp.remediation)
                .phase("recon");
            if !state.findings.iter().any(|x| x.title == f.title) {
                state.add_finding(f);
            }
        }
    }

    // ── Per-web-service findings ─────────────────────────────────────────────
    for (port, wdata_snapshot) in web_results.clone() {
        let mut wdata = wdata_snapshot;

        // Pre-compute HTTPS-redirect flag for HTTP ports
        let mut redirects_to_https = false;
        if port == 80 || port == 8080 {
            redirects_to_https = check_https_redirect(client, &target, port).await;
        }

        // Fetch response headers with a HEAD request if the bridge omitted them
        if wdata.headers.is_empty() {
            wdata.headers = fetch_response_headers(client, &wdata.url).await;
        }

        if let Some(waf) = &wdata.waf {
            let f = Finding::new(
                format!("WAF detected: {waf} on port {port}"),
                Severity::Info,
                format!("{waf} WAF protecting port {port}. Bypass attempts needed."),
            )
            .evidence("WAF signatures found in response headers")
            .mitre("Defense Evasion", "T1562 - Impair Defenses")
            .phase("recon");
            if !state.findings.iter().any(|x| x.title == f.title) {
                state.add_finding(f);
            }
        }

        // Deep-scan CVE findings
        for cve in &wdata.cves {
            if cve.cvss_score >= 7.0 {
                let sev = if cve.cvss_score >= 9.0 {
                    Severity::Critical
                } else {
                    Severity::High
                };
                let f = Finding::new(
                    format!("{}: {} vulnerability", cve.cve_id, cve.technology),
                    sev,
                    trunc_chars(&cve.description, 300),
                )
                .evidence(format!(
                    "Detected version matches affected range: {}",
                    cve.affected_versions
                ))
                .mitre("Initial Access", "T1190 - Exploit Public-Facing Application")
                .remediation(format!(
                    "Upgrade {} to version {} or later.",
                    cve.technology, cve.fixed_version
                ))
                .cvss(cve.cvss_score)
                .phase("recon");
                if !state.findings.iter().any(|x| x.title == f.title) {
                    state.add_finding(f);
                }
            }
        }

        // Deep-scan vuln findings (with FP guards)
        for vuln in &wdata.vulns {
            if !vuln_passes_guards(port, &target, &wdata, vuln, redirects_to_https) {
                continue;
            }
            let sev = Severity::from_str_or_info(&vuln.severity);
            let evidence = vuln.evidence.clone();
            let f = Finding::new(
                vuln.name.clone(),
                sev,
                trunc_chars(&evidence, 300),
            )
            .evidence(evidence)
            .mitre("Discovery", "T1083 - File and Directory Discovery")
            .remediation(vuln.recommendation.clone())
            .phase("recon");
            if !state.findings.iter().any(|x| x.title == f.title) {
                state.add_finding(f);
            }
        }

        // Persist any mutated headers back into state.recon_data
        if let Some(slot) = state.recon_data.web_get_mut(port) {
            slot.headers = wdata.headers.clone();
        }
    }

    if dbg { eprintln!("[timing]   recon.findings_loop: {:.2}s", t0.elapsed().as_secs_f64()); }
    let t0 = std::time::Instant::now();
    // ── Post-processing false-positive filter ────────────────────────────────
    let https_ports_open = state
        .recon_data
        .web
        .iter()
        .any(|(p, _)| *p == 443 || *p == 8443);

    let first_web_port: Option<u16> = state.recon_data.web.first().map(|(p, _)| *p);
    let mut xcto_by_port: Vec<(u16, Finding)> = Vec::new();
    let mut findings_to_remove: Vec<usize> = Vec::new();

    for (idx, f) in state.findings.iter().enumerate() {
        if f.title.is_empty() {
            continue;
        }
        let title_lc = f.title.to_lowercase();

        // "HTTPS not used" — meaningless when the same host has 443/8443 open
        if title_lc.contains("https") && title_lc.contains("not") && title_lc.contains("used") {
            if https_ports_open {
                findings_to_remove.push(idx);
            }
            continue;
        }

        // "X-Content-Type-Options missing" — remove now, re-add only if confirmed
        if title_lc.contains("x-content-type-options") {
            if let Some(p) = first_web_port {
                xcto_by_port.push((p, f.clone()));
            }
            findings_to_remove.push(idx);
        }
    }
    for idx in findings_to_remove.into_iter().rev() {
        state.findings.remove(idx);
    }

    // Re-verify X-Content-Type-Options with a live HEAD call (concurrently across ports)
    let mut verified_xcto_ports: Vec<u16> = Vec::new();
    let web_ports_after: Vec<(u16, String)> = state
        .recon_data
        .web
        .iter()
        .map(|(p, w)| (*p, w.url.clone()))
        .collect();
    let mut head_results: Vec<(u16, String, HttpResponse)> = Vec::new();
    {
        let mut set = tokio::task::JoinSet::new();
        for (p, url) in &web_ports_after {
            if url.is_empty() {
                continue;
            }
            let check_url = if url.starts_with("https://") {
                url.clone()
            } else {
                format!("https://{target}")
            };
            let c = client.clone();
            let p = *p;
            let cu = check_url.clone();
            set.spawn(async move {
                let resp = c
                    .send(HttpRequest::head(&cu).follow(true).timeout_secs(3.0))
                    .await;
                (p, cu, resp)
            });
        }
        while let Some(r) = set.join_next().await {
            if let Ok(v) = r {
                head_results.push(v);
            }
        }
    }
    head_results.sort_by_key(|(p, _, _)| *p);
    for (p, check_url, resp) in head_results {
        if verified_xcto_ports.contains(&p) {
            continue;
        }
        if resp.error.is_none() {
            let has_xcto = resp
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("x-content-type-options"));
            if !has_xcto {
                let xcto_title = "X-Content-Type-Options missing";
                if !state.findings.iter().any(|f| f.title == xcto_title) {
                    state.add_finding(
                        Finding::new(
                            xcto_title,
                            Severity::Medium,
                            "The X-Content-Type-Options: nosniff header is not set. Browsers may MIME-sniff responses away from the declared content-type, enabling drive-by download attacks.",
                        )
                        .evidence(format!("Header absent in live HEAD {check_url}"))
                        .mitre("Defense Evasion", "T1562 - Impair Defenses")
                        .remediation("Add 'X-Content-Type-Options: nosniff' to all HTTP responses.")
                        .phase("recon"),
                    );
                }
            }
            verified_xcto_ports.push(p);
        } else {
            // Live check failed — restore original finding conservatively
            if let Some((_, original)) = xcto_by_port.iter().find(|(port, _)| *port == p) {
                if !state.findings.iter().any(|f| f.title == original.title) {
                    state.add_finding(original.clone());
                }
            }
            verified_xcto_ports.push(p);
        }
    }

    // ── Global deduplication: keep only the first occurrence of each title ───
    let mut seen_titles: Vec<String> = Vec::new();
    let mut unique: Vec<Finding> = Vec::new();
    for f in state.findings.drain(..) {
        if !seen_titles.contains(&f.title) {
            seen_titles.push(f.title.clone());
            unique.push(f);
        }
    }
    state.findings = unique;

    if dbg { eprintln!("[timing]   recon.post: {:.2}s", t0.elapsed().as_secs_f64()); }
    state.recon_data.gods_eye_used = true;
    state.add_note(format!(
        "Recon complete: {} open ports, {} web services",
        state.recon_data.open_ports.len(),
        state.recon_data.web.len()
    ));
    state.recon_data.clone()
}

/// (Unused helper) decode helper kept for parity with Python's errors="ignore".
#[allow(dead_code)]
fn text_of(resp: &HttpResponse) -> String {
    decode_utf8_ignore(&resp.body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Mode;
    use crate::http::MockTransport;
    use crate::net::FnConnector;
    use std::sync::Arc;

    fn test_net(open: Vec<(u16, String)>) -> NetProbe {
        let open = open.clone();
        NetProbe::with_connector(Arc::new(FnConnector {
            f: move |_h, p| open.iter().find(|(port, _)| *port == p).map(|(_, b)| b.clone()),
        }))
    }

    #[tokio::test]
    async fn test_run_recon_basic() {
        let mut state = EngagementState::new("127.0.0.1", Mode::Pentest);
        let net = test_net(vec![(22, "SSH-2.0-OpenSSH_9.0".to_string())]);
        let t = MockTransport::constant(HttpResponse::status_body(200, ""));
        let client = HttpClient::with_transport(t);
        let recon = run_recon(&mut state, &client, &net, false).await;
        assert!(recon.open_ports.iter().any(|(p, _)| *p == 22));
        assert!(recon.dns.is_some());
        assert!(state.findings.iter().any(|f| f.title == "SSH exposed on port 22"));
        assert!(recon.gods_eye_used);
    }

    #[test]
    fn test_fallback_fingerprint_wordpress() {
        // Pure sanity on constant tables
        assert!(TECH_FINGERPRINTS.iter().any(|(n, _)| *n == "WordPress"));
        assert_eq!(WAF_SIGNATURES_FALLBACK.len(), 8);
    }

    #[tokio::test]
    async fn test_fallback_fingerprint_http() {
        // Header "Name: Value" patterns never match str(CIMultiDictProxy(...))
        // (quoted keys), exactly like the Python original — body patterns do.
        let t = MockTransport::constant(
            HttpResponse::new(
                200,
                vec![
                    ("Server".into(), "nginx/1.18.0".into()),
                    ("X-Powered-By".into(), "PHP/8.1".into()),
                    ("CF-Ray".into(), "abc".into()),
                ],
                b"<html><a href='/wp-content/x.css'></a>PHPSESSID</html>".to_vec(),
            ),
        );
        let client = HttpClient::with_transport(t);
        let r = web_fingerprint_fallback(&client, "example.com", 8080, false).await;
        assert_eq!(r.url, "http://example.com:8080");
        assert!(r.technologies.contains(&"WordPress".to_string()));
        assert!(r.technologies.contains(&"PHP".to_string())); // via PHPSESSID body pattern
        assert_eq!(r.server.as_deref(), Some("nginx/1.18.0"));
        assert_eq!(r.status_code, Some(200));

        // WAF signature is matched against lowercased header *values*
        let t2 = MockTransport::constant(HttpResponse::new(
            200,
            vec![("Server".into(), "cloudflare".into())],
            b"<html></html>".to_vec(),
        ));
        let client2 = HttpClient::with_transport(t2);
        let r2 = web_fingerprint_fallback(&client2, "example.com", 80, false).await;
        assert_eq!(r2.url, "http://example.com");
        assert_eq!(r2.waf.as_deref(), Some("Cloudflare"));
    }

    #[tokio::test]
    async fn test_https_redirect_detection() {
        let t = MockTransport::sequence(vec![
            HttpResponse::new(301, vec![("Location".into(), "https://example.com/".into())], vec![]),
        ]);
        let client = HttpClient::with_transport(t);
        assert!(check_https_redirect(&client, "example.com", 80).await);
    }

    #[tokio::test]
    async fn test_https_redirect_non_redirect_falls_back() {
        // First probe returns 200 (non-redirect) → second probe (fallback) returns 302 to https
        let t = MockTransport::sequence(vec![
            HttpResponse::status_body(200, "ok"),
            HttpResponse::new(302, vec![("Location".into(), "https://example.com/".into())], vec![]),
        ]);
        let client = HttpClient::with_transport(t.clone());
        assert!(check_https_redirect(&client, "example.com", 80).await);
        assert_eq!(t.call_count(), 2);
    }

    #[test]
    fn test_vuln_guards_https() {
        let wdata = WebServiceInfo {
            url: "http://example.com".into(),
            ..Default::default()
        };
        let v = VulnEntry {
            name: "HTTPS not used".into(),
            severity: "HIGH".into(),
            url: "http://example.com".into(),
            evidence: "Target URL uses HTTP (not HTTPS)".into(),
            ..Default::default()
        };
        assert!(!vuln_passes_guards(80, "example.com", &wdata, &v, true)); // redirects → suppressed
        assert!(vuln_passes_guards(80, "example.com", &wdata, &v, false));
        assert!(!vuln_passes_guards(443, "example.com", &wdata, &v, false));
        let mut w2 = wdata.clone();
        w2.url = "https://example.com".into();
        assert!(!vuln_passes_guards(80, "example.com", &w2, &v, false));
    }

    #[test]
    fn test_vuln_guards_open_redirect() {
        let wdata = WebServiceInfo {
            url: "http://example.com".into(),
            ..Default::default()
        };
        let mut v = VulnEntry {
            name: "Open redirect".into(),
            severity: "MEDIUM".into(),
            evidence: "Redirect to '/foo' via parameter 'url'".into(),
            ..Default::default()
        };
        // Evidence without "Location:" cannot be verified → suppressed (mirrors Python)
        assert!(!vuln_passes_guards(80, "example.com", &wdata, &v, false));
        v.evidence = "Location: https://evil.com/".into();
        assert!(vuln_passes_guards(80, "example.com", &wdata, &v, false));
        v.evidence = "Location: /foo".into();
        assert!(!vuln_passes_guards(80, "example.com", &wdata, &v, false));
        v.evidence = "Location: https://example.com/x".into();
        assert!(!vuln_passes_guards(80, "example.com", &wdata, &v, false));
    }

    #[test]
    fn test_vuln_guards_jquery_and_server_and_xcto() {
        let wdata = WebServiceInfo {
            url: "http://example.com".into(),
            server: Some("nginx".into()), // no version
            ..Default::default()
        };
        let mut v = VulnEntry {
            name: "Outdated software: jQuery 2.2.4".into(),
            severity: "HIGH".into(),
            ..Default::default()
        };
        assert!(!vuln_passes_guards(80, "example.com", &wdata, &v, false));
        let mut w2 = wdata.clone();
        w2.technologies = vec!["jQuery".into()];
        assert!(vuln_passes_guards(80, "example.com", &w2, &v, false));
        assert!(vuln_passes_guards(80, "example.com", &w2, &v, false));

        v.name = "Server version disclosed".into();
        assert!(!vuln_passes_guards(80, "example.com", &w2, &v, false));
        let mut w3 = w2.clone();
        w3.server = Some("nginx/1.24.0".into());
        assert!(vuln_passes_guards(80, "example.com", &w3, &v, false));

        v.name = "X-Content-Type-Options missing".into();
        v.evidence = "Response does not include 'X-Content-Type-Options' header".into();
        let mut w4 = w3.clone();
        w4.headers = vec![("X-Content-Type-Options".into(), "nosniff".into())];
        assert!(!vuln_passes_guards(80, "example.com", &w4, &v, false));
        w4.headers = vec![];
        assert!(vuln_passes_guards(80, "example.com", &w4, &v, false));
        v.evidence = "header value nosniff".into();
        assert!(!vuln_passes_guards(80, "example.com", &w4, &v, false));
    }

    #[tokio::test]
    async fn test_gods_eye_to_recon_format_picks_top_waf() {
        let ge = DeepScanResult {
            url: "http://x".into(),
            waf: vec![
                crate::core::WafResult { name: "A".into(), confidence: 20, evidence: vec![] },
                crate::core::WafResult { name: "B".into(), confidence: 65, evidence: vec![] },
            ],
            technologies: vec![crate::core::DeepTech {
                name: "Apache".into(),
                category: "Server".into(),
                version: Some("2.4.50".into()),
                confidence: 95,
            }],
            ..Default::default()
        };
        let w = gods_eye_to_recon_format(&ge, 80, false);
        assert_eq!(w.waf.as_deref(), Some("B"));
        assert_eq!(w.waf_results.len(), 1); // confidence > 30 filter in bridge
        assert_eq!(w.status_code, Some(200));
        assert_eq!(w.technologies, vec!["Apache".to_string()]);
    }
}
