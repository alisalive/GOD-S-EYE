//! Screenshot Module — port of modules/screenshot.py.
//! Native implementation: drives a local Chromium/Chrome/Edge in headless mode
//! (`--headless --screenshot=...`) instead of Playwright. Each capture uses a
//! throw-away browser profile so the user's own browser data is never touched.

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine;

use crate::core::{EngagementState, ScreenshotEntry};

pub const SCREENSHOT_DIR: &str = "reports/screenshots";

/// All Chromium-based browsers we know how to drive, in preference order:
/// env override → Playwright headless shell → Playwright chromium → system installs.
pub fn find_browsers() -> Vec<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(p) = std::env::var("GODSEYE_BROWSER") {
        let pb = PathBuf::from(&p);
        if pb.is_file() {
            candidates.push(pb);
        }
    }
    let pw_root: Option<PathBuf> = if cfg!(windows) {
        std::env::var("LOCALAPPDATA").ok().map(|d| PathBuf::from(d).join("ms-playwright"))
    } else if cfg!(target_os = "macos") {
        std::env::var("HOME").ok().map(|d| PathBuf::from(d).join("Library/Caches/ms-playwright"))
    } else {
        std::env::var("HOME").ok().map(|d| PathBuf::from(d).join(".cache/ms-playwright"))
    };
    if let Some(root) = pw_root {
        if let Ok(entries) = std::fs::read_dir(&root) {
            let all: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
            // 1) chromium_headless_shell-*
            let mut shells: Vec<PathBuf> = all
                .iter()
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| n.starts_with("chromium_headless_shell-"))
                        .unwrap_or(false)
                })
                .cloned()
                .collect();
            shells.sort();
            for d in shells.into_iter().rev() {
                if cfg!(windows) {
                    candidates.push(d.join("chrome-headless-shell-win64").join("chrome-headless-shell.exe"));
                    candidates.push(d.join("chrome-win").join("chrome-headless-shell.exe"));
                } else if cfg!(target_os = "macos") {
                    candidates.push(d.join("chrome-headless-shell-mac").join("chrome-headless-shell"));
                } else {
                    candidates.push(d.join("chrome-headless-shell-linux64").join("chrome-headless-shell"));
                }
            }
            // 2) chromium-* full builds
            let mut dirs: Vec<PathBuf> = all
                .iter()
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| n.starts_with("chromium-"))
                        .unwrap_or(false)
                })
                .cloned()
                .collect();
            dirs.sort();
            for d in dirs.into_iter().rev() {
                if cfg!(windows) {
                    candidates.push(d.join("chrome-win64").join("chrome.exe"));
                    candidates.push(d.join("chrome-win").join("chrome.exe"));
                } else if cfg!(target_os = "macos") {
                    candidates.push(d.join("chrome-mac").join("Chromium.app/Contents/MacOS/Chromium"));
                } else {
                    candidates.push(d.join("chrome-linux").join("chrome"));
                    candidates.push(d.join("chrome-linux64").join("chrome"));
                }
            }
        }
    }
    if cfg!(windows) {
        for p in [
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        ] {
            candidates.push(PathBuf::from(p));
        }
    } else if cfg!(target_os = "macos") {
        candidates.push(PathBuf::from("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"));
    } else {
        for p in [
            "/usr/bin/chromium",
            "/usr/bin/chromium-browser",
            "/usr/bin/google-chrome",
            "/usr/bin/microsoft-edge",
        ] {
            candidates.push(PathBuf::from(p));
        }
    }
    // Dedupe, keep only existing files
    let mut out: Vec<PathBuf> = Vec::new();
    for c in candidates {
        if c.is_file() && !out.contains(&c) {
            out.push(c);
        }
    }
    out
}

/// First available browser.
pub fn find_browser() -> Option<PathBuf> {
    find_browsers().into_iter().next()
}

/// Unique throw-away profile directory for a headless browser run.
pub fn temp_profile_dir() -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "godseye_profile_{}_{}_{}",
        std::process::id(),
        n,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0)
    ));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// Sanitize a URL into a safe file-name fragment (no path separators / traversal).
fn safe_name(url: &str) -> String {
    let replaced = url
        .replace("://", "_")
        .replace(['/', ':'], "_");
    let mut out: String = replaced
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .collect();
    while out.contains("..") {
        out = out.replace("..", "_");
    }
    out = out.trim_matches('.').to_string();
    out.chars().take(50).collect()
}

/// Take a screenshot of a URL with a headless browser. Returns path + base64 PNG.
/// Tries each available browser until one produces the PNG.
pub async fn take_screenshot(url: &str, output_path: &str, timeout_ms: u64) -> ScreenshotEntry {
    let mut result = ScreenshotEntry {
        url: url.to_string(),
        ..Default::default()
    };
    let browsers = find_browsers();
    if browsers.is_empty() {
        result.error = Some(
            "no Chromium/Chrome/Edge browser found — install Chrome/Edge, run `playwright install chromium`, or set GODSEYE_BROWSER".to_string(),
        );
        return result;
    }
    let out_path = PathBuf::from(output_path);
    if let Some(parent) = out_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    let mut last_err = String::new();
    for browser in browsers.iter().take(4) {
        // Remove a stale file so we can detect success reliably.
        let _ = std::fs::remove_file(&out_path);
        let profile = temp_profile_dir();
        let mut cmd = tokio::process::Command::new(browser);
        cmd.arg("--headless=new")
            .arg("--disable-gpu");
        // Keep Chromium's sandbox enabled; opt out only when explicitly asked
        // (e.g. inside locked-down CI containers).
        if std::env::var("GODSEYE_NO_SANDBOX").is_ok() {
            cmd.arg("--no-sandbox").arg("--disable-setuid-sandbox");
        }
        cmd.arg("--ignore-certificate-errors")
            .arg("--hide-scrollbars")
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--disable-extensions")
            .arg("--disable-background-networking")
            .arg("--window-size=1280,800")
            .arg(format!("--user-data-dir={}", profile.display()))
            .arg(format!("--screenshot={}", out_path.display()))
            .arg("--virtual-time-budget=3000")
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = cmd.spawn();
        let mut child = match child {
            Ok(c) => c,
            Err(e) => {
                last_err = format!("failed to launch browser: {e}");
                let _ = std::fs::remove_dir_all(&profile);
                continue;
            }
        };
        let wait = tokio::time::timeout(Duration::from_millis(timeout_ms.max(1000)), child.wait()).await;
        let ok = match wait {
            Ok(Ok(_status)) => true,
            Ok(Err(e)) => {
                last_err = format!("browser wait error: {e}");
                false
            }
            Err(_) => {
                let _ = child.kill().await;
                last_err = format!("screenshot timed out after {timeout_ms}ms");
                false
            }
        };
        let read = if ok { std::fs::read(&out_path) } else { Err(std::io::Error::other("skip")) };
        let _ = std::fs::remove_dir_all(&profile);
        match read {
            Ok(bytes) if !bytes.is_empty() => {
                result.base64 = Some(base64::engine::general_purpose::STANDARD.encode(&bytes));
                result.path = Some(output_path.to_string());
                result.error = None;
                return result;
            }
            _ => {
                if last_err.is_empty() {
                    last_err = "browser did not produce a screenshot".to_string();
                }
            }
        }
    }
    result.error = Some(if last_err.is_empty() {
        "browser did not produce a screenshot".to_string()
    } else {
        last_err
    });
    result
}

/// Screenshot all open web ports.
pub async fn run_screenshots(
    state: &mut EngagementState,
    output_dir: Option<&str>,
) -> Vec<(String, ScreenshotEntry)> {
    let screenshot_dir = output_dir.unwrap_or(SCREENSHOT_DIR).to_string();
    let _ = std::fs::create_dir_all(&screenshot_dir);

    let web_services = state.recon_data.web.clone();
    if web_services.is_empty() {
        return Vec::new();
    }

    let mut targets: Vec<(String, String, String)> = Vec::new(); // (port, url, out_path)
    for (port, winfo) in &web_services {
        if winfo.url.is_empty() {
            continue;
        }
        let sname = safe_name(&winfo.url);
        let out_path = PathBuf::from(&screenshot_dir)
            .join(format!("screenshot_{sname}.png"));
        targets.push((port.to_string(), winfo.url.clone(), out_path.to_string_lossy().to_string()));
    }
    if targets.is_empty() {
        return Vec::new();
    }

    let mut set = tokio::task::JoinSet::new();
    for (idx, (port, url, out_path)) in targets.iter().enumerate() {
        let port = port.clone();
        let url = url.clone();
        let out_path = out_path.clone();
        set.spawn(async move {
            let res = take_screenshot(&url, &out_path, 15000).await;
            (idx, port, url, res)
        });
    }
    let mut results: Vec<(usize, String, String, ScreenshotEntry)> = Vec::new();
    while let Some(r) = set.join_next().await {
        if let Ok(v) = r {
            results.push(v);
        }
    }
    results.sort_by_key(|(i, _, _, _)| *i);

    let mut screenshots: Vec<(String, ScreenshotEntry)> = Vec::new();
    for (_, port, url, res) in results {
        if res.error.is_some() {
            screenshots.push((
                port,
                ScreenshotEntry {
                    url,
                    path: None,
                    base64: None,
                    error: res.error,
                },
            ));
        } else {
            screenshots.push((port, res));
        }
    }

    let captured = screenshots.iter().filter(|(_, s)| s.error.is_none()).count();
    state.recon_data.screenshots = screenshots.clone();
    state.add_note(format!("Screenshots: {captured} captured"));
    screenshots
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{Mode, WebServiceInfo};

    #[test]
    fn test_safe_name_strips_separators() {
        let n = safe_name("http://127.0.0.1:8080/../../etc/passwd");
        assert!(!n.contains('/'));
        assert!(!n.contains(':'));
        assert!(!n.contains(".."));
        assert!(n.len() <= 50);
        assert_eq!(safe_name("https://example.com/"), "https_example.com_");
    }

    #[tokio::test]
    async fn test_run_screenshots_no_web_services() {
        let mut state = EngagementState::new("127.0.0.1", Mode::Pentest);
        let r = run_screenshots(&mut state, None).await;
        assert!(r.is_empty());
    }

    #[tokio::test]
    async fn test_run_screenshots_skips_empty_url() {
        let mut state = EngagementState::new("127.0.0.1", Mode::Pentest);
        state.recon_data.web = vec![(80, WebServiceInfo::default())];
        let r = run_screenshots(&mut state, None).await;
        assert!(r.is_empty());
    }
}
