//! Default Credentials Checker — port of modules/default_creds.py.
//! MITRE ATT&CK: T1078 - Valid Accounts

use std::time::Duration;

use base64::Engine;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::core::{DefaultCredVuln, DefaultCredsData, EngagementState, Finding, Severity};
use crate::http::{HttpClient, HttpRequest};

pub const DEFAULT_CREDS_FTP: [(&str, &str); 6] = [
    ("anonymous", ""),
    ("anonymous", "anonymous"),
    ("ftp", "ftp"),
    ("admin", "admin"),
    ("admin", "password"),
    ("root", "root"),
];

pub const DEFAULT_CREDS_SSH: [(&str, &str); 7] = [
    ("root", "root"),
    ("root", "toor"),
    ("admin", "admin"),
    ("admin", "password"),
    ("pi", "raspberry"),
    ("ubuntu", "ubuntu"),
    ("user", "user"),
];

pub const DEFAULT_CREDS_HTTP: [(&str, &str); 7] = [
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", ""),
    ("administrator", "administrator"),
    ("admin", "1234"),
    ("admin", "admin123"),
    ("root", "root"),
];

pub const DEFAULT_CREDS_TELNET: [(&str, &str); 4] = [
    ("admin", "admin"),
    ("root", "root"),
    ("admin", "password"),
    ("", ""),
];

pub fn creds_for(service: &str) -> &'static [(&'static str, &'static str)] {
    match service {
        "ftp" => &DEFAULT_CREDS_FTP,
        "ssh" => &DEFAULT_CREDS_SSH,
        "http" => &DEFAULT_CREDS_HTTP,
        "telnet" => &DEFAULT_CREDS_TELNET,
        _ => &[],
    }
}

/// SERVICE_PORTS mapping.
pub fn service_for_port(port: u16) -> Option<&'static str> {
    match port {
        21 => Some("ftp"),
        22 => Some("ssh"),
        23 => Some("telnet"),
        80 | 443 | 8080 | 8443 | 8888 => Some("http"),
        _ => None,
    }
}

pub fn mask(password: &str) -> String {
    if password.is_empty() {
        "(empty)".to_string()
    } else {
        "****".to_string()
    }
}

/// FTP default-cred test: banner must start with 220, PASS reply must start with 230.
pub async fn test_ftp(
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    timeout_secs: f64,
) -> bool {
    let dur = Duration::from_secs_f64(timeout_secs.max(0.05));
    let stream = match tokio::time::timeout(dur, TcpStream::connect((host, port))).await {
        Ok(Ok(s)) => s,
        _ => return false,
    };
    let (rd, mut wr) = stream.into_split();
    let mut reader = BufReader::new(rd);
    let mut line = String::new();

    // Banner
    match tokio::time::timeout(dur, reader.read_line(&mut line)).await {
        Ok(Ok(_)) => {}
        _ => return false,
    }
    if !line.starts_with("220") {
        return false;
    }
    if wr
        .write_all(format!("USER {username}\r\n").as_bytes())
        .await
        .is_err()
    {
        return false;
    }
    line.clear();
    let _ = tokio::time::timeout(dur, reader.read_line(&mut line)).await;
    if wr
        .write_all(format!("PASS {password}\r\n").as_bytes())
        .await
        .is_err()
    {
        return false;
    }
    line.clear();
    match tokio::time::timeout(dur, reader.read_line(&mut line)).await {
        Ok(Ok(_)) => line.starts_with("230"),
        _ => false,
    }
}

/// HTTP Basic default-cred test. True only when unauth → 401/403 AND auth → 200.
pub async fn test_http_basic(
    client: &HttpClient,
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    timeout_secs: f64,
) -> bool {
    let scheme = if port == 443 || port == 8443 { "https" } else { "http" };
    let url = format!("{scheme}://{host}:{port}/");

    // Step 1: unauthenticated probe
    let unauth = client
        .send(HttpRequest::get(&url).follow(false).timeout_secs(timeout_secs))
        .await;
    if unauth.error.is_some() {
        return false;
    }
    if unauth.status == 200 {
        // Server returns 200 without credentials — not a real auth wall
        return false;
    }
    if unauth.status != 401 && unauth.status != 403 {
        return false;
    }

    // Step 2: authenticated attempt
    let creds = base64::engine::general_purpose::STANDARD
        .encode(format!("{username}:{password}").as_bytes());
    let auth = client
        .send(
            HttpRequest::get(&url)
                .follow(false)
                .timeout_secs(timeout_secs)
                .header("Authorization", format!("Basic {creds}")),
        )
        .await;
    auth.error.is_none() && auth.status == 200
}

/// Telnet default-cred test: handles login:/password: prompts and looks for a shell prompt.
pub async fn test_telnet(
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    timeout_secs: f64,
) -> bool {
    let dur = Duration::from_secs_f64(timeout_secs.max(0.05));
    let stream = match tokio::time::timeout(dur, TcpStream::connect((host, port))).await {
        Ok(Ok(s)) => s,
        _ => return false,
    };
    let (rd, mut wr) = stream.into_split();
    let mut reader = BufReader::new(rd);
    let mut data: Vec<u8> = Vec::new();
    let mut buf = [0u8; 1024];

    for _ in 0..10 {
        match tokio::time::timeout(Duration::from_secs(2), reader.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                data.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&data).to_lowercase();
                if text.contains("login:") || text.contains("username:") {
                    let _ = wr.write_all(format!("{username}\r\n").as_bytes()).await;
                    data.clear();
                } else if text.contains("password:") {
                    let _ = wr.write_all(format!("{password}\r\n").as_bytes()).await;
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    let mut resp = [0u8; 1024];
                    let resp_text = match tokio::time::timeout(Duration::from_secs(2), reader.read(&mut resp)).await {
                        Ok(Ok(n)) => String::from_utf8_lossy(&resp[..n]).to_lowercase(),
                        _ => String::new(),
                    };
                    return resp_text.contains('$') || resp_text.contains('#') || resp_text.contains('>');
                }
            }
            _ => break,
        }
    }
    false
}

/// Test a single service for default credentials. Returns the first successful (user, pass).
pub async fn check_service_default_creds(
    client: &HttpClient,
    host: &str,
    port: u16,
    service: &str,
) -> Option<(String, String)> {
    for (username, password) in creds_for(service) {
        let success = match service {
            "ftp" => test_ftp(host, port, username, password, 3.0).await,
            "ssh" => false, // SSH credential testing is not available in this build
            "http" => test_http_basic(client, host, port, username, password, 3.0).await,
            "telnet" => test_telnet(host, port, username, password, 3.0).await,
            _ => false,
        };
        if success {
            return Some((username.to_string(), password.to_string()));
        }
    }
    None
}

/// Check all open ports for default credentials.
pub async fn run_default_creds_check(
    state: &mut EngagementState,
    client: &HttpClient,
) -> DefaultCredsData {
    let open_ports = state.recon_data.open_ports.clone();
    if open_ports.is_empty() {
        return DefaultCredsData::default();
    }

    // Determine which ports to check
    let mut targets: Vec<(u16, &'static str)> = Vec::new();
    for (port, info) in &open_ports {
        let service = match service_for_port(*port) {
            Some(s) => Some(s),
            None => {
                let svc_name = info.service.to_lowercase();
                if svc_name.contains("ftp") {
                    Some("ftp")
                } else if svc_name.contains("ssh") {
                    Some("ssh")
                } else if svc_name.contains("telnet") {
                    Some("telnet")
                } else if svc_name.contains("http") {
                    Some("http")
                } else {
                    None
                }
            }
        };
        if let Some(s) = service {
            targets.push((*port, s));
        }
    }
    if targets.is_empty() {
        return DefaultCredsData::default();
    }

    let host = state.target.clone();
    let mut vulnerable: Vec<DefaultCredVuln> = Vec::new();
    type CredResult = (u16, &'static str, Option<(String, String)>);
    let mut results: Vec<CredResult> = Vec::new();
    {
        let mut set = tokio::task::JoinSet::new();
        for (port, service) in &targets {
            let c = client.clone();
            let h = host.clone();
            let p = *port;
            let s = *service;
            set.spawn(async move { (p, s, check_service_default_creds(&c, &h, p, s).await) });
        }
        while let Some(r) = set.join_next().await {
            if let Ok(v) = r {
                results.push(v);
            }
        }
    }
    results.sort_by_key(|(p, _, _)| *p);

    for (port, service, found) in results {
        let Some((username, password)) = found else { continue };
        let masked = mask(&password);
        vulnerable.push(DefaultCredVuln {
            port,
            service: service.to_string(),
            username: username.clone(),
            password: masked.clone(),
        });
        state.add_finding(
            Finding::new(
                format!(
                    "Default Credentials: {} on port {port} ({username}:{masked})",
                    service.to_uppercase()
                ),
                Severity::Critical,
                format!(
                    "Service {} on port {port} accepts default credentials (username: {username}). Immediate remediation required.",
                    service.to_uppercase()
                ),
            )
            .evidence(format!(
                "Successful login with {username}:{masked} on {host}:{port}"
            ))
            .mitre("Initial Access", "T1078 - Valid Accounts")
            .remediation(format!(
                "Change default credentials on {} service immediately. Enforce strong password policy and disable anonymous/default accounts.",
                service.to_uppercase()
            ))
            .cvss(9.8)
            .phase("default_creds"),
        );
    }

    let data = DefaultCredsData {
        checked: targets.len(),
        vulnerable,
    };
    state.default_creds_data = data.clone();
    state.add_note(format!(
        "Default creds: {} service(s) with default credentials found",
        data.vulnerable.len()
    ));
    data
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{Mode, PortInfo};
    use crate::http::{HttpResponse, MockTransport};

    #[test]
    fn test_mask() {
        assert_eq!(mask(""), "(empty)");
        assert_eq!(mask("secret"), "****");
    }

    #[test]
    fn test_service_for_port() {
        assert_eq!(service_for_port(21), Some("ftp"));
        assert_eq!(service_for_port(22), Some("ssh"));
        assert_eq!(service_for_port(23), Some("telnet"));
        assert_eq!(service_for_port(80), Some("http"));
        assert_eq!(service_for_port(443), Some("http"));
        assert_eq!(service_for_port(8080), Some("http"));
        assert_eq!(service_for_port(8443), Some("http"));
        assert_eq!(service_for_port(8888), Some("http"));
        assert_eq!(service_for_port(3306), None);
    }

    #[tokio::test]
    async fn test_http_basic_unauth_200_not_vulnerable() {
        let t = MockTransport::constant(HttpResponse::status_body(200, "open"));
        let client = HttpClient::with_transport(t.clone());
        assert!(!test_http_basic(&client, "127.0.0.1", 8080, "admin", "admin", 3.0).await);
        assert_eq!(t.call_count(), 1); // no auth attempt when already 200
    }

    #[tokio::test]
    async fn test_http_basic_401_then_200_is_vulnerable() {
        let t = MockTransport::sequence(vec![
            HttpResponse::status_body(401, "auth required"),
            HttpResponse::status_body(200, "welcome"),
        ]);
        let client = HttpClient::with_transport(t.clone());
        assert!(test_http_basic(&client, "127.0.0.1", 8080, "admin", "admin", 3.0).await);
        let calls = t.calls();
        assert!(calls[1]
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v.starts_with("Basic ")));
    }

    #[tokio::test]
    async fn test_http_basic_redirect_skipped() {
        let t = MockTransport::sequence(vec![HttpResponse::status_body(302, "")]);
        let client = HttpClient::with_transport(t.clone());
        assert!(!test_http_basic(&client, "127.0.0.1", 8080, "admin", "admin", 3.0).await);
        assert_eq!(t.call_count(), 1);
    }

    #[tokio::test]
    async fn test_run_default_creds_check_vulnerable_http() {
        let mut state = EngagementState::new("127.0.0.1", Mode::Pentest);
        state.recon_data.open_ports = vec![(
            8080,
            PortInfo {
                service: "HTTP-Alt".into(),
                banner: String::new(),
                source: None,
            },
        )];
        // First credential pair: admin:admin → unauth 401, auth 200
        let t = MockTransport::sequence(vec![
            HttpResponse::status_body(401, ""),
            HttpResponse::status_body(200, ""),
        ]);
        let client = HttpClient::with_transport(t);
        let data = run_default_creds_check(&mut state, &client).await;
        assert_eq!(data.checked, 1);
        assert_eq!(data.vulnerable.len(), 1);
        assert_eq!(data.vulnerable[0].username, "admin");
        assert_eq!(data.vulnerable[0].password, "****");
        assert_eq!(data.vulnerable[0].port, 8080);
        assert_eq!(data.vulnerable[0].service, "http");
        assert!(state.findings.iter().any(|f| f.title
            == "Default Credentials: HTTP on port 8080 (admin:****)"
            && f.severity == Severity::Critical));
    }

    #[tokio::test]
    async fn test_run_default_creds_check_no_open_ports() {
        let mut state = EngagementState::new("127.0.0.1", Mode::Pentest);
        let t = MockTransport::constant(HttpResponse::status_body(200, ""));
        let data = run_default_creds_check(&mut state, &HttpClient::with_transport(t)).await;
        assert_eq!(data.checked, 0);
        assert!(data.vulnerable.is_empty());
    }

    #[tokio::test]
    async fn test_ftp_against_local_mock_server() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else { break };
                tokio::spawn(async move {
                    let (rd, mut wr) = stream.into_split();
                    let mut r = BufReader::new(rd);
                    let _ = wr.write_all(b"220 mock ftp\r\n").await;
                    let mut line = String::new();
                    let _ = r.read_line(&mut line).await;
                    let _ = wr.write_all(b"331 password please\r\n").await;
                    line.clear();
                    let _ = r.read_line(&mut line).await;
                    if line.starts_with("PASS secret") {
                        let _ = wr.write_all(b"230 logged in\r\n").await;
                    } else {
                        let _ = wr.write_all(b"530 login incorrect\r\n").await;
                    }
                });
            }
        });
        assert!(test_ftp("127.0.0.1", addr.port(), "admin", "secret", 3.0).await);
        assert!(!test_ftp("127.0.0.1", addr.port(), "admin", "wrong", 3.0).await);
    }
}
