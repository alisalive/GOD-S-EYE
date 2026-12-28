//! End-to-end v3 test: runs the real `godseye` binary against a local mock
//! HTTP server and verifies scope handling, the new probes, JS analysis,
//! confidence/verify fields, JSON/SARIF exports and the baseline diff.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

struct MockServer {
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Unblock the accept loop.
        let _ = std::net::TcpStream::connect(("127.0.0.1", self.port));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn http_response(status: u16, content_type: &str, extra_headers: &[(&str, &str)], body: &str) -> String {
    let mut out = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    out.push_str(body);
    out
}

fn route(method: &str, target: &str) -> String {
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    let q_lower = query.to_ascii_lowercase();

    // LFI: any file/path-style parameter containing etc/passwd
    if (q_lower.contains("file=") || q_lower.contains("path=") || q_lower.contains("page="))
        && (q_lower.contains("etc") || q_lower.contains("passwd"))
    {
        return http_response(200, "text/plain", &[], "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n");
    }
    // Open redirect
    if q_lower.contains("next=") && q_lower.contains("example.com") {
        return http_response(302, "text/html", &[("Location", "https://example.com/godseye-redirect")], "");
    }
    // SSTI: evaluate godseye{{7*7}} (URL-encoded) → godseye49
    if q_lower.contains("name=") && q_lower.contains("7%2a7") {
        return http_response(200, "text/html", &[], "<h1>Hello godseye49</h1>");
    }
    // Reflected XSS
    if (q_lower.contains("q=") || q_lower.contains("search=")) && q_lower.contains("%3cscript%3e") {
        return http_response(200, "text/html", &[], "Results for: <script>xss</script>");
    }
    // SSRF: local address fetch error vs external baseline DNS error
    if q_lower.contains("url=") && q_lower.contains("127.0.0.1%3a1") {
        return http_response(200, "text/html", &[], "Fetch failed: Connection refused (127.0.0.1:1)");
    }
    if q_lower.contains("url=") && q_lower.contains("godseye-baseline.invalid") {
        return http_response(200, "text/html", &[], "Fetch failed: could not resolve host");
    }

    match path {
        "/js/app.js" => http_response(
            200,
            "application/javascript",
            &[],
            "fetch('/api/v1/internal');\nconst cfg = { apiKey: 'AKIAIOSFODNN7EXAMPLE' };\n",
        ),
        "/js/app.js.map" => http_response(
            200,
            "application/json",
            &[],
            r#"{"version":3,"file":"app.js","mappings":"AAAA","sources":["app.ts"]}"#,
        ),
        "/" => {
            let html = r#"<!DOCTYPE html><html><head><title>Mock v3 target</title></head>
<body><h1>Welcome</h1><script src="/js/app.js"></script></body></html>"#;
            http_response(
                200,
                "text/html; charset=utf-8",
                &[("Server", "Apache/2.4.54 (Unix)")],
                html,
            )
        }
        _ => http_response(404, "text/plain", &[], "not found"),
    }
    .replace("__METHOD__", method)
}

fn start_server(port: u16) -> Option<MockServer> {
    let listener = TcpListener::bind(("127.0.0.1", port)).ok()?;
    listener.set_nonblocking(true).ok()?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = stop.clone();
    let handle = std::thread::spawn(move || {
        while !stop_thread.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                    let mut buf = [0u8; 8192];
                    let mut data = Vec::new();
                    loop {
                        match stream.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                data.extend_from_slice(&buf[..n]);
                                if data.windows(4).any(|w| w == b"\r\n\r\n") || data.len() > 16 * 1024 {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let text = String::from_utf8_lossy(&data);
                    let first = text.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("GET");
                    let target = parts.next().unwrap_or("/");
                    let response = route(method, target);
                    let _ = stream.write_all(response.as_bytes());
                    let _ = stream.flush();
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    Some(MockServer {
        port,
        stop,
        handle: Some(handle),
    })
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_godseye")
}

fn tmp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("godseye_v3_e2e_{}_{}", tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn cli_validation_and_version() {
    let out = Command::new(bin()).arg("--version").output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success());
    assert!(stdout.contains("3.0.0"), "version output: {stdout}");

    let out = Command::new(bin()).output().unwrap();
    assert_eq!(out.status.code(), Some(2), "missing target must exit 2");

    let out = Command::new(bin())
        .args(["127.0.0.1", "--scope", "10.0.0.0/33"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid scope"));

    let out = Command::new(bin())
        .args(["127.0.0.1", "--checks", "nope"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown check"));

    let out = Command::new(bin())
        .args(["127.0.0.1", "--ai"])
        .env_remove("ANTHROPIC_API_KEY")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "--ai without key must exit 2");
}

#[test]
fn e2e_scan_against_local_mock_server_with_baseline_and_sarif() {
    // Port 8080 is in the scanner's common port list.
    let Some(_server) = start_server(8080) else {
        eprintln!("skipping e2e test: 127.0.0.1:8080 is not bindable in this environment");
        return;
    };
    let dir = tmp_dir("scan");
    let dir_str = dir.to_string_lossy().to_string();

    let out = Command::new(bin())
        .args([
            "127.0.0.1",
            "--scope", "127.0.0.1",
            "--output", &dir_str,
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "scan failed: {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        stdout,
        stderr
    );
    assert!(stdout.contains("Scope:   127.0.0.1"), "stdout: {stdout}");
    assert!(stdout.contains("Checks:"), "stdout: {stdout}");
    assert!(stdout.contains("JAVASCRIPT ANALYSIS"), "stdout: {stdout}");
    assert!(stdout.contains("WAF bypass"), "stdout: {stdout}");
    assert!(stdout.contains("Default credentials check skipped"), "stdout: {stdout}");

    // Locate the JSON report.
    let json_path = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .expect("report json written");
    let report_text = std::fs::read_to_string(&json_path).unwrap();
    let report: serde_json::Value = serde_json::from_str(&report_text).unwrap();
    assert_eq!(report["schema_version"], 2);
    assert_eq!(report["scan_meta"]["scope"], "127.0.0.1");
    assert!(report["scan_meta"]["checks"].as_array().unwrap().len() == 10);

    let findings = report["findings"].as_array().unwrap();
    let find = |needle: &str| -> &serde_json::Value {
        findings
            .iter()
            .find(|f| f["title"].as_str().unwrap_or("").contains(needle))
            .unwrap_or_else(|| panic!("finding containing {needle:?} not found in {:#?}",
                findings.iter().map(|f| f["title"].as_str().unwrap_or("")).collect::<Vec<_>>()))
    };

    // v3 probes with confirmed/suspected confidence + verify commands.
    let lfi = find("Path traversal / LFI: file parameter");
    assert_eq!(lfi["confidence"], "confirmed");
    assert!(lfi["verify"].as_str().unwrap().contains("curl"));
    assert_eq!(lfi["severity"], "high");

    let redirect = find("Open redirect: next parameter");
    assert_eq!(redirect["confidence"], "confirmed");
    assert!(redirect["evidence"].as_str().unwrap().contains("Location: https://example.com"));

    let ssti = find("template injection (SSTI): name parameter");
    assert_eq!(ssti["confidence"], "confirmed");

    let xss = find("Reflected XSS: q parameter");
    assert_eq!(xss["confidence"], "confirmed");

    let ssrf = find("Possible SSRF: url parameter");
    assert_eq!(ssrf["confidence"], "suspected");

    let secret = find("Secret exposed in JavaScript: AWS access key");
    assert_eq!(secret["confidence"], "confirmed");
    assert!(secret["title"].as_str().unwrap().contains("AKIA…MPLE"));

    find("Source map exposed");
    find("JavaScript analysis:");

    // The raw secret must never appear in any output file.
    let html_path = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("html"))
        .expect("report html written");
    let html_text = std::fs::read_to_string(&html_path).unwrap();
    assert!(!report_text.contains("AKIAIOSFODNN7EXAMPLE"), "raw secret leaked in json");
    assert!(!html_text.contains("AKIAIOSFODNN7EXAMPLE"), "raw secret leaked in html");
    assert!(html_text.contains("AKIA…MPLE"));
    assert!(report_text.contains("AKIA…MPLE") || report_text.contains("AKIA\\u2026MPLE"));
    assert!(html_text.contains("verify &gt;&gt;") || html_text.contains("verify >>"));

    // Second run with the previous report as baseline + SARIF.
    let dir2 = tmp_dir("scan2");
    let dir2_str = dir2.to_string_lossy().to_string();
    let out2 = Command::new(bin())
        .args([
            "127.0.0.1",
            "--scope", "127.0.0.1",
            "--output", &dir2_str,
            "--baseline", &json_path.to_string_lossy(),
            "--sarif",
        ])
        .output()
        .unwrap();
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(out2.status.success(), "second scan failed: {stdout2}");
    assert!(
        stdout2.contains("Baseline diff: +0 new, -0 resolved"),
        "expected zero-diff baseline, got:\n{stdout2}"
    );
    let sarif_path = std::fs::read_dir(&dir2)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("sarif"))
        .expect("sarif written");
    let sarif: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&sarif_path).unwrap()).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert!(!results.is_empty());
    assert!(results.iter().any(|r| r["properties"]["verify"].as_str().unwrap_or("").contains("curl")));

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&dir2);
}
