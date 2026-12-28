//! Engagement pipeline — port of main.py run_engagement() and helpers.

use std::collections::HashMap;
use std::sync::Arc;

use crate::config::{load_config, Config};
use crate::core::{EngagementState, Finding, Mode, Severity, TechEntry};
use crate::http::HttpClient;
use crate::modules::ai_engine::{get_ai_analysis, AiAnalysis};
use crate::modules::cve::{self, run_cve_correlation};
use crate::modules::js_analysis;
use crate::modules::passive;
use crate::modules::probes::CheckSet;
use crate::modules::shodan;
use crate::modules::default_creds::run_default_creds_check;
use crate::modules::dirbrute::run_dirbrute;
use crate::modules::fingerprint::run_fingerprint_http;
use crate::modules::jwt_analyzer::run_jwt_analysis;
use crate::modules::msf_bridge::run_msf_bridge;
use crate::modules::opsec::calculate_opsec_score;
use crate::modules::recon::run_recon;
use crate::modules::screenshot::run_screenshots;
use crate::modules::subdomain::run_subdomain_enum;
use crate::modules::waf_bypass;
use crate::modules::web::run_web_analysis_with_checks;
use crate::net::NetProbe;
use crate::output::pdf_export::export_pdf;
use crate::output::report::{
    compute_baseline_diff, load_baseline, save_report_with_context, BaselineDiff, ReportContext,
    ReportPaths,
};
use crate::output::sarif;
use crate::scope::Scope;
use crate::VERSION;
use crate::util::{py_float, sanitize_terminal, version_string, Pep440};

pub const BANNER: &str = r#"
  ██████╗  ██████╗ ██████╗ ███████╗    ███████╗██╗   ██╗███████╗
 ██╔════╝ ██╔═══██╗██╔══██╗██╔════╝    ██╔════╝╚██╗ ██╔╝██╔════╝
 ██║  ███╗██║   ██║██║  ██║███████╗    █████╗   ╚████╔╝ █████╗
 ██║   ██║██║   ██║██║  ██║╚════██╗    ██╔══╝    ╚██╔╝  ██╔══╝
 ╚██████╔╝╚██████╔╝██████╔╝███████║    ███████╗   ██║   ███████╗
  ╚═════╝  ╚═════╝ ╚═════╝ ╚══════╝    ╚══════╝   ╚═╝   ╚══════╝
  GOD'S EYE v3.0.0 -- by alisalive
  For authorized security testing only
"#;

#[derive(Clone, Debug)]
pub struct EngagementOptions {
    pub target: String,
    pub mode: String,
    pub api_key: Option<String>,
    pub output_dir: String,
    pub enable_ai: bool,
    pub stealth: bool,
    pub interactive: bool,
    pub enable_subdomains: bool,
    pub enable_screenshots: bool,
    pub config_path: Option<String>,
    pub no_report: bool,
    pub enable_dirbrute: bool,
    pub enable_pdf: bool,
    // ── v3 ──
    pub scope: Vec<String>,
    pub exclude: Vec<String>,
    pub checks: Vec<String>,
    pub skip_checks: Vec<String>,
    pub enable_default_creds: bool,
    pub enable_passive: bool,
    pub shodan_key: Option<String>,
    pub wordlist_dir: Option<String>,
    pub baseline: Option<String>,
    pub sarif: bool,
    pub ai_base_url: Option<String>,
    pub cve_db: Option<String>,
}

impl Default for EngagementOptions {
    fn default() -> Self {
        EngagementOptions {
            target: String::new(),
            mode: "pentest".to_string(),
            api_key: None,
            output_dir: "./reports".to_string(),
            enable_ai: false,
            stealth: false,
            interactive: false,
            enable_subdomains: false,
            enable_screenshots: false,
            config_path: None,
            no_report: false,
            enable_dirbrute: false,
            enable_pdf: false,
            scope: Vec::new(),
            exclude: Vec::new(),
            checks: Vec::new(),
            skip_checks: Vec::new(),
            enable_default_creds: false,
            enable_passive: false,
            shodan_key: None,
            wordlist_dir: None,
            baseline: None,
            sarif: false,
            ai_base_url: None,
            cve_db: None,
        }
    }
}

/// Resolve a wordlist file from `--wordlist-dir` or the configured
/// `paths.wordlists` directory; returns None when the file does not exist
/// (callers fall back to the embedded wordlist).
fn resolve_wordlist_file(opt_dir: Option<&str>, cfg_dir: &str, name: &str) -> Option<String> {
    for dir in [opt_dir, Some(cfg_dir)].into_iter().flatten() {
        if dir.trim().is_empty() {
            continue;
        }
        let candidate = std::path::Path::new(dir).join(name);
        if candidate.is_file() {
            return Some(candidate.to_string_lossy().to_string());
        }
    }
    None
}

fn read_wordlist_lines(path: &str) -> Vec<String> {
    std::fs::read_to_string(path)
        .map(|text| {
            text.lines()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(|l| l.to_string())
                .collect()
        })
        .unwrap_or_default()
}

fn out(msg: &str) {
    println!("{}", sanitize_terminal(msg));
}

fn print_banner() {
    out(BANNER);
    out(&"─".repeat(60));
}

fn print_phase_header(phase: &str) {
    println!();
    out(&format!("◆ {}", phase.to_uppercase()));
    out(&"─".repeat(60));
}

fn timing_enabled() -> bool {
    std::env::var("GODSEYE_TIMING").is_ok()
}

fn tick(label: &str, last: &mut std::time::Instant) {
    if timing_enabled() {
        eprintln!("[timing] {label}: {:.2}s", last.elapsed().as_secs_f64());
    }
    *last = std::time::Instant::now();
}

async fn stealth_delay(config: &Config) {
    use rand::Rng;
    let min_d = config.stealth.min_delay;
    let max_d = config.stealth.max_delay;
    let delay = if max_d > min_d {
        rand::thread_rng().gen_range(min_d..max_d)
    } else {
        min_d
    };
    if delay > 0.0 {
        tokio::time::sleep(std::time::Duration::from_secs_f64(delay)).await;
    }
}

// ── Outdated library findings (Phase 3b+) ────────────────────────────────────

pub type OutdatedRule = (&'static str, &'static str, &'static str);
pub const OUTDATED_VERSIONS: [(&str, &[OutdatedRule]); 4] = [
    (
        "jquery",
        &[
            ("< 1.9.0", "high", "CVE-2011-4969 XSS vulnerability"),
            ("< 3.0.0", "high", "CVE-2019-11358 prototype pollution"),
            ("< 3.5.0", "high", "CVE-2020-11022 XSS via HTML parsing"),
        ],
    ),
    (
        "bootstrap",
        &[
            ("< 3.4.1", "medium", "CVE-2019-8331 XSS in tooltip/popover"),
            ("< 4.3.1", "medium", "CVE-2019-8331 XSS in tooltip/popover"),
        ],
    ),
    (
        "angularjs",
        &[("< 1.8.0", "high", "Multiple XSS vulnerabilities (sandbox escape)")],
    ),
    (
        "angular",
        &[("< 1.8.0", "high", "Multiple XSS vulnerabilities (sandbox escape)")],
    ),
];

/// Generate "Outdated library" findings from detected technologies.
pub fn outdated_library_findings(all_techs: &[TechEntry]) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();
    let mut seen_lib_findings: Vec<String> = Vec::new();

    for tech in all_techs {
        let tname = tech.name.to_lowercase();
        let tver = tech.version.clone();
        if tver.is_empty() {
            continue;
        }
        let Some(detected_ver) = Pep440::parse(&tver) else {
            continue; // InvalidVersion
        };
        for (lib_key, rules) in OUTDATED_VERSIONS {
            if !tname.contains(lib_key) {
                continue;
            }
            // Find highest applicable threshold
            let mut best: Option<(&str, &str, &str, Pep440)> = None;
            for (threshold_str, sev, cve_ref) in rules {
                let mut parts = threshold_str.split_whitespace();
                let op = parts.next().unwrap_or("");
                let ver_str = parts.next().unwrap_or("");
                let Some(threshold_ver) = Pep440::parse(ver_str) else {
                    continue;
                };
                if op == "<" && detected_ver < threshold_ver {
                    match &best {
                        None => best = Some((threshold_str, sev, cve_ref, threshold_ver)),
                        Some(b) => {
                            if threshold_ver > b.3 {
                                best = Some((threshold_str, sev, cve_ref, threshold_ver));
                            }
                        }
                    }
                }
            }
            if let Some((threshold_str, sev, cve_ref, threshold_ver)) = best {
                let key = format!("{tname}:{tver}");
                if !seen_lib_findings.contains(&key) {
                    seen_lib_findings.push(key);
                    let below = threshold_str.replacen("< ", "", 1);
                    let threshold_ver_str = version_string(&threshold_ver);
                    findings.push(
                        Finding::new(
                            format!("Outdated library: {} {tver} ({cve_ref})", tech.name),
                            Severity::from_str_or_info(sev),
                            format!(
                                "Detected version {tver} of {} is below {below}. Known vulnerability: {cve_ref}.",
                                tech.name
                            ),
                        )
                        .evidence(format!(
                            "Detected version: {tver} | Vulnerable range: {threshold_str} | CVE reference: {cve_ref}"
                        ))
                        .mitre("Initial Access", "T1190 - Exploit Public-Facing Application")
                        .remediation(format!(
                            "Upgrade {} to {threshold_ver_str} or later. Check the project's official changelog for migration notes.",
                            tech.name
                        ))
                        .confidence("suspected")
                        .phase("web"),
                    );
                }
            }
            break; // matched a lib key — no need to check further keys
        }
    }
    findings
}

// ── Global deduplication (PART 9) ────────────────────────────────────────────

pub const TITLE_ALIASES: [(&str, &str); 21] = [
    // CSP variants
    ("csp header missing", "content-security-policy"),
    ("csp missing", "content-security-policy"),
    ("missing csp header", "content-security-policy"),
    ("content security policy missing", "content-security-policy"),
    ("content-security-policy header missing", "content-security-policy"),
    // HSTS variants
    ("hsts header missing", "strict-transport-security"),
    ("hsts missing", "strict-transport-security"),
    ("missing hsts header", "strict-transport-security"),
    ("http strict transport security missing", "strict-transport-security"),
    ("strict-transport-security header missing", "strict-transport-security"),
    // X-Frame-Options variants
    ("x-frame-options header missing", "x-frame-options"),
    ("x-frame-options missing", "x-frame-options"),
    ("clickjacking protection missing", "x-frame-options"),
    // X-Content-Type-Options variants
    ("x-content-type-options header missing", "x-content-type-options"),
    ("x-content-type-options missing", "x-content-type-options"),
    // Referrer-Policy variants
    ("referrer-policy header missing", "referrer-policy"),
    ("referrer-policy missing", "referrer-policy"),
    // Permissions-Policy variants
    ("permissions-policy header missing", "permissions-policy"),
    ("permissions-policy missing", "permissions-policy"),
    ("feature-policy header missing", "permissions-policy"),
    ("feature-policy missing", "permissions-policy"),
];

/// Normalise a finding title for dedupe (mirrors `_norm_title`).
pub fn norm_title(t: &str) -> String {
    let s = t.trim().to_lowercase();
    if let Some((_, alias)) = TITLE_ALIASES.iter().find(|(k, _)| *k == s) {
        return alias.to_string();
    }
    let mut s = s.as_str();
    if let Some(rest) = s.strip_prefix("missing security header: ") {
        s = rest;
    }
    if let Some(rest) = s.strip_suffix(" missing") {
        s = rest;
    }
    s.trim().to_string()
}

fn phase_priority(phase: &str) -> u8 {
    match phase {
        "web" => 0,
        "recon" => 1,
        _ => 99,
    }
}

/// Deduplicate findings by normalised title, preferring web > recon > others,
/// keeping first-encounter order.
pub fn dedupe_findings(findings: &mut Vec<Finding>) {
    // norm_title → best finding index
    let mut best: HashMap<String, usize> = HashMap::new();
    for (i, f) in findings.iter().enumerate() {
        let key = norm_title(&f.title);
        match best.get(&key) {
            None => {
                best.insert(key, i);
            }
            Some(&curr) => {
                if phase_priority(&f.phase) < phase_priority(&findings[curr].phase) {
                    best.insert(key, i);
                }
            }
        }
    }
    let mut seen_keys: Vec<String> = Vec::new();
    let mut unique: Vec<Finding> = Vec::new();
    for f in findings.iter() {
        let key = norm_title(&f.title);
        if !seen_keys.contains(&key) {
            seen_keys.push(key.clone());
            if let Some(&idx) = best.get(&key) {
                unique.push(findings[idx].clone());
            }
        }
    }
    *findings = unique;
}

// ── Console output helpers ───────────────────────────────────────────────────

fn print_ports_table(state: &EngagementState) {
    let mut ports = state.recon_data.open_ports.clone();
    ports.sort_by_key(|(p, _)| *p);
    out("  Port   Service        Banner");
    for (port, info) in ports {
        let banner = if info.banner.is_empty() {
            "—".to_string()
        } else {
            info.banner.clone()
        };
        let banner = crate::util::trunc_chars(&banner, 50);
        out(&format!(
            "  {:<6} {:<14} {}",
            port,
            sanitize_terminal(&info.service),
            sanitize_terminal(&banner)
        ));
    }
}

fn print_summary_panel(state: &EngagementState) {
    let counts = state.finding_counts();
    let total: usize = counts.iter().sum();
    let bar = |n: usize| -> String {
        let pct = (((n as f64 / total.max(1) as f64) * 20.0) as usize).min(20);
        format!("{}{} {n}", "#".repeat(pct), ".".repeat(20usize.saturating_sub(pct)))
    };
    let opsec_color = if state.opsec_score >= 70 {
        "green"
    } else if state.opsec_score >= 40 {
        "yellow"
    } else {
        "red"
    };
    println!();
    out("╭─────────────────── Engagement Summary ───────────────────╮");
    out(&format!("│ Target:  {:<46} │", sanitize_terminal(&state.target)));
    out(&format!("│ Mode:    {:<46} │", state.mode.as_str().to_uppercase()));
    out(&format!("│ Duration: {:<45} │", state.elapsed()));
    out(&format!(
        "│ OPSEC:   {:<46} │",
        format!("{}/100 ({opsec_color})", state.opsec_score)
    ));
    out("│                                                          │");
    out(&format!("│ CRITICAL {} │", bar(counts[0])));
    out(&format!("│ HIGH     {} │", bar(counts[1])));
    out(&format!("│ MEDIUM   {} │", bar(counts[2])));
    out(&format!("│ LOW      {} │", bar(counts[3])));
    out(&format!("│ INFO     {} │", bar(counts[4])));
    out("│                                                          │");
    out(&format!("│ Total: {total} findings{:>36} │", ""));
    out("╰──────────────────────────────────────────────────────────╯");
}

fn print_findings_table(state: &EngagementState) {
    if state.findings.is_empty() {
        out("  No findings yet");
        return;
    }
    let mut sorted: Vec<&Finding> = state.findings.iter().collect();
    sorted.sort_by_key(|f| f.severity as usize);
    out("  SEV      TITLE                                                        MITRE      PHASE");
    for f in sorted {
        let tactic = if f.mitre_tactic.chars().count() > 10 {
            format!("{}..", crate::util::trunc_chars(&f.mitre_tactic, 8))
        } else {
            f.mitre_tactic.clone()
        };
        out(&format!(
            "  {:<8} {:<60} {:<10} {}",
            f.severity.as_str().to_uppercase(),
            sanitize_terminal(&crate::util::trunc_chars(&f.title, 60)),
            sanitize_terminal(&crate::util::trunc_chars(&tactic, 10)),
            sanitize_terminal(&f.phase),
        ));
    }
}

fn print_msf_table(state: &EngagementState) {
    let mapped: Vec<(&Finding, &str)> = state
        .findings
        .iter()
        .filter(|f| !f.msf_module.is_empty())
        .map(|f| (f, f.msf_module.as_str()))
        .collect();
    if mapped.is_empty() {
        out("  No Metasploit modules mapped");
        return;
    }
    out("  Finding                                                  MSF Module");
    for (finding, module) in mapped {
        out(&format!(
            "  {:<56} {}",
            sanitize_terminal(&crate::util::trunc_chars(&finding.title, 50)),
            sanitize_terminal(module)
        ));
    }
}

// ── run_engagement ───────────────────────────────────────────────────────────

pub struct EngagementResult {
    pub state: EngagementState,
    pub paths: Option<ReportPaths>,
}

pub async fn run_engagement(opts: &EngagementOptions) -> EngagementResult {
    print_banner();
    let config = load_config(opts.config_path.as_deref());

    let mut output_dir = opts.output_dir.clone();
    if output_dir == "./reports" {
        output_dir = config.paths.reports.clone();
    }
    let gods_eye_path = config.paths.gods_eye.clone();

    let mode = Mode::parse(&opts.mode).unwrap_or(Mode::Pentest);
    let mut state = EngagementState::new(opts.target.clone(), mode);

    // ── v3: checks, scope guard, optional CVE overlay ─────────────────────────
    let checks = match CheckSet::from_cli(&opts.checks, &opts.skip_checks) {
        Ok(c) => c,
        Err(e) => {
            out(&format!("  ⚠ Invalid check selection: {e} — using defaults"));
            CheckSet::default()
        }
    };
    let scope = match Scope::build(&opts.scope, &opts.exclude, &opts.target, opts.enable_subdomains) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            out(&format!("  ⚠ Invalid scope configuration: {e}"));
            return EngagementResult {
                state,
                paths: None,
            };
        }
    };
    if let Some(db_path) = &opts.cve_db {
        match cve::load_overlay(db_path) {
            Ok(n) => out(&format!("  ✓ CVE overlay loaded: {n} entries from {db_path}")),
            Err(e) => out(&format!("  ⚠ CVE overlay failed: {e}")),
        }
    }

    out("╭─────────────────── Engagement Start ─────────────────────╮");
    out(&format!("│ Target:  {}", sanitize_terminal(&opts.target)));
    out(&format!("│ Mode:    {}", opts.mode.to_uppercase()));
    out(&format!(
        "│ Stealth: {}",
        if opts.stealth { "ON" } else { "OFF" }
    ));
    out(&format!("│ Scope:   {}", sanitize_terminal(&scope.describe())));
    out(&format!("│ Time:    {}", crate::util::py_now_str()));
    out("╰──────────────────────────────────────────────────────────╯");
    out(&format!("  ✓ Config loaded | GOD'S EYE: {gods_eye_path}"));
    out(&format!(
        "  ✓ Checks: {}",
        checks.enabled_names().join(", ")
    ));

    let mut client = HttpClient::real().with_stealth_ua(opts.stealth).with_scope(scope.clone());
    if opts.stealth {
        // Per-request jitter on top of the per-phase stealth delays.
        client = client.with_throttle(0.05, 0.25);
    }
    let unscoped_client = HttpClient::real().with_stealth_ua(opts.stealth);
    let net = NetProbe::real();
    let stealth = opts.stealth;

    state.scan_meta = serde_json::json!({
        "tool_version": VERSION,
        "scope": scope.describe(),
        "checks": checks.enabled_names(),
        "options": {
            "mode": opts.mode,
            "stealth": opts.stealth,
            "subdomains": opts.enable_subdomains,
            "default_creds": opts.enable_default_creds,
            "passive": opts.enable_passive,
            "dirbrute": opts.enable_dirbrute,
            "screenshots": opts.enable_screenshots,
            "ai": opts.enable_ai,
        },
        "cve_db": cve::db_info(),
    });

    let mut tmark = std::time::Instant::now();
    // ── Phase 1: Recon ────────────────────────────────────────────────────────
    print_phase_header("Phase 1 — Reconnaissance (GOD'S EYE)");
    if stealth {
        out("  ⚡ Stealth mode: slow scan, UA rotation, random delays");
    }
    run_recon(&mut state, &client, &net, stealth).await;
    tick("recon", &mut tmark);
    if stealth {
        stealth_delay(&config).await;
    }
    let open_port_count = state.recon_data.open_ports.len();
    out(&format!(
        "  ✓ Recon complete: {open_port_count} open ports found"
    ));
    if state.recon_data.has_open_ports() {
        print_ports_table(&state);
    }
    if opts.interactive {
        out("\n  Press Enter to continue to next phase...");
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
    }

    // ── Phase 1b: Passive recon (crt.sh / Wayback) ───────────────────────────
    if opts.enable_passive {
        print_phase_header("Phase 1b — Passive Recon (crt.sh, Wayback Machine)");
        out("  → Passive mode contacts crt.sh and web.archive.org (the target domain is disclosed to those third parties)");
        let summary = passive::run_passive_recon(&mut state, &unscoped_client).await;
        out(&format!(
            "  ✓ Passive recon: {} crt.sh hostname(s), {} historical URL(s)",
            summary["crt_sh_hosts"].as_array().map(|a| a.len()).unwrap_or(0),
            summary["wayback_urls_total"].as_u64().unwrap_or(0)
        ));
    }

    // ── Phase 1c: Shodan enrichment (API key) ─────────────────────────────────
    let shodan_key = opts
        .shodan_key
        .clone()
        .filter(|k| !k.is_empty())
        .or_else(|| std::env::var("SHODAN_API_KEY").ok().filter(|k| !k.is_empty()));
    if let Some(key) = shodan_key {
        print_phase_header("Phase 1c — Shodan Enrichment");
        let summary = shodan::run_shodan_recon(&mut state, &key, &unscoped_client).await;
        if summary.is_null() {
            out("  ⚠ Shodan: no data (invalid key, rate limit or host not indexed)");
        } else {
            out(&format!(
                "  ✓ Shodan: {} vuln(s), org={}, country={}",
                summary["vuln_count"],
                summary["org"].as_str().unwrap_or("unknown"),
                summary["country"].as_str().unwrap_or("unknown")
            ));
        }
    }

    // ── Phase 2: Subdomain enum ───────────────────────────────────────────────
    if opts.enable_subdomains {
        print_phase_header("Phase 2 — Subdomain Enumeration");
        let sub_wordlist = resolve_wordlist_file(
            opts.wordlist_dir.as_deref(),
            &config.paths.wordlists,
            "subdomains.txt",
        );
        if let Some(p) = &sub_wordlist {
            out(&format!("  → Wordlist: {p}"));
        }
        let sub_data = run_subdomain_enum(&mut state, sub_wordlist.as_deref()).await;
        out(&format!(
            "  ✓ Subdomains: {} found",
            sub_data.found.len()
        ));
        if stealth {
            stealth_delay(&config).await;
        }
    }

    // ── Phase 3: Web analysis ─────────────────────────────────────────────────
    print_phase_header("Phase 3 — Web Analysis");
    run_web_analysis_with_checks(&mut state, &client, &checks).await;
    tick("web_analysis", &mut tmark);
    let web_count = state.web_data.len();
    out(&format!(
        "  ✓ Web analysis: {web_count} services analyzed"
    ));
    let emails = state.recon_data.emails.clone();
    if !emails.is_empty() {
        let shown: Vec<String> = emails.iter().take(6).map(|e| sanitize_terminal(e)).collect();
        let more = if emails.len() > 6 {
            format!(" (+{} more)", emails.len() - 6)
        } else {
            String::new()
        };
        out(&format!("  ✓ Emails: {}{more}", shown.join(", ")));
    }
    if !state.web_data.is_empty() {
        run_jwt_analysis(&mut state).await;
    }

    // ── Phase 3a: WAF bypass payload catalogue (wired in v3) ─────────────────
    if !state.web_data.is_empty() {
        let waf_data = waf_bypass::run_waf_bypass_analysis(&mut state);
        let waf_count = waf_data.as_object().map(|o| o.len()).unwrap_or(0);
        if waf_count > 0 {
            out(&format!(
                "  ✓ WAF bypass payload catalogue generated for {waf_count} port(s)"
            ));
        }
    }

    // ── Phase 3b: Technology fingerprinting ──────────────────────────────────
    print_phase_header("Phase 3b — Technology Fingerprinting (50+ detections)");
    let mut all_techs: Vec<TechEntry> = Vec::new();
    let web_services = state.recon_data.web.clone();
    if !web_services.is_empty() {
        let mut set = tokio::task::JoinSet::new();
        let mut idx = 0usize;
        for (_port, winfo) in &web_services {
            if winfo.url.is_empty() {
                continue;
            }
            let c = client.clone();
            let url = winfo.url.clone();
            let i = idx;
            idx += 1;
            set.spawn(async move {
                let res = tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    run_fingerprint_http(&c, &url),
                )
                .await;
                (i, res.ok())
            });
        }
        let mut results: Vec<(usize, Option<crate::modules::fingerprint::FingerprintResult>)> =
            Vec::new();
        while let Some(r) = set.join_next().await {
            if let Ok(v) = r {
                results.push(v);
            }
        }
        results.sort_by_key(|(i, _)| *i);
        for (_, res) in results {
            if let Some(fp) = res {
                all_techs.extend(fp.technologies);
            }
        }
    }
    state.recon_data.technologies = all_techs.clone();
    tick("fingerprint", &mut tmark);

    // Outdated library findings
    for f in outdated_library_findings(&all_techs) {
        state.add_finding(f);
    }

    // Display by category
    let cat_order = |c: &str| -> i32 {
        match c {
            "Server" => 0,
            "Language" => 1,
            "CDN" | "CDN/Hosting" => 2,
            "CMS" => 3,
            "E-commerce" => 4,
            "Framework" => 5,
            "Library" => 6,
            "Analytics" => 7,
            "Security" => 8,
            _ => 9,
        }
    };
    if !all_techs.is_empty() {
        let mut sorted = all_techs.clone();
        sorted.sort_by(|a, b| {
            cat_order(&a.category)
                .cmp(&cat_order(&b.category))
                .then_with(|| a.name.cmp(&b.name))
        });
        for t in &sorted {
            let ver = if !t.version.is_empty() {
                format!(" {}", t.version)
            } else {
                String::new()
            };
            out(&format!(
                "  → [{}]: {}{ver} ({})",
                sanitize_terminal(&t.category),
                sanitize_terminal(&t.name),
                sanitize_terminal(&t.confidence)
            ));
        }
        out(&format!("  ✓ Technologies: {} detected", all_techs.len()));
    } else {
        out("  → No technologies detected");
    }
    if stealth {
        stealth_delay(&config).await;
    }

    // ── Phase 3d: JavaScript bundle analysis (endpoints / secrets / maps) ────
    if !state.recon_data.web.is_empty() {
        print_phase_header("Phase 3d — JavaScript Analysis");
        let scripts = js_analysis::run_js_analysis(&mut state, &client).await;
        out(&format!(
            "  ✓ JS analysis: {scripts} script(s), {} endpoint(s), {} secret(s)",
            state.js_data["endpoints"].as_array().map(|a| a.len()).unwrap_or(0),
            state.js_data["secrets_found"].as_u64().unwrap_or(0)
        ));
    }

    // ── Phase 2.5: Default Credentials (opt-in active check) ─────────────────
    if state.recon_data.has_open_ports() {
        if opts.enable_default_creds {
            print_phase_header("Phase 2.5 — Default Credentials Check");
            let creds_data = run_default_creds_check(&mut state, &client).await;
            tick("default_creds", &mut tmark);
            let vuln_count = creds_data.vulnerable.len();
            if vuln_count > 0 {
                out(&format!("  ⚠ {vuln_count} service(s) with default credentials!"));
            } else {
                out("  ✓ No default credentials found");
            }
            if stealth {
                stealth_delay(&config).await;
            }
        } else {
            out("  → Default credentials check skipped (active check; enable with --default-creds)");
        }
    }

    // ── Directory Brute-Force (optional) ──────────────────────────────────────
    if opts.enable_dirbrute {
        print_phase_header("Phase 3c — Directory Brute-Force");
        let extra_endpoints = resolve_wordlist_file(
            opts.wordlist_dir.as_deref(),
            &config.paths.wordlists,
            "endpoints.txt",
        )
        .map(|p| {
            out(&format!("  → Extra endpoints wordlist: {p}"));
            read_wordlist_lines(&p)
        });
        let dirbrute_data = run_dirbrute(&mut state, &client, extra_endpoints).await;
        out(&format!(
            "  ✓ Dirbrute: {} interesting paths",
            dirbrute_data.total
        ));
        if stealth {
            stealth_delay(&config).await;
        }
    }

    // ── Phase 4: CVE correlation ──────────────────────────────────────────────
    print_phase_header("Phase 4 — CVE Correlation");
    let cve_data = run_cve_correlation(&mut state).await;
    tick("cve_correlation", &mut tmark);
    out(&format!(
        "  ✓ CVE correlation: {} CVEs found",
        cve_data.total
    ));

    // ── Metasploit Bridge ─────────────────────────────────────────────────────
    let msf = run_msf_bridge(&mut state);
    let mapped_count = state
        .findings
        .iter()
        .filter(|f| !f.msf_module.is_empty())
        .count();
    out(&format!(
        "  → Metasploit: {mapped_count} finding(s) mapped to MSF modules"
    ));
    let _ = msf;
    if !state.findings.is_empty() && mapped_count > 0 {
        out(&format!("  MSF modules mapped: {mapped_count} finding(s)"));
        print_msf_table(&state);
    }

    // ── Phase 5: Screenshots ──────────────────────────────────────────────────
    if opts.enable_screenshots {
        print_phase_header("Phase 5 — Screenshots");
        let screenshot_dir = std::path::Path::new(&output_dir)
            .join("screenshots")
            .to_string_lossy()
            .to_string();
        let screenshots = run_screenshots(&mut state, Some(&screenshot_dir)).await;
        let ss_count = screenshots.iter().filter(|(_, s)| s.error.is_none()).count();
        out(&format!("  ✓ Screenshots: {ss_count} captured"));
    }

    // ── OPSEC score ───────────────────────────────────────────────────────────
    let opsec_score = calculate_opsec_score(&mut state, stealth, stealth, stealth);
    out(&format!(
        "\n  OPSEC Score: {opsec_score}/100 ({})",
        state.opsec_tracker_data.rating
    ));

    // ── Phase 6: AI analysis ──────────────────────────────────────────────────
    let mut ai_result: Option<AiAnalysis> = None;
    if opts.enable_ai {
        print_phase_header("Phase 6 — AI Analysis (Claude)");
        if let Some(base) = &opts.ai_base_url {
            std::env::set_var("ANTHROPIC_BASE_URL", base);
        }
        let ai_host = std::env::var("ANTHROPIC_BASE_URL")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "https://api.anthropic.com".to_string());
        out(&format!(
            "  → Sending a redacted, bounded findings summary to {ai_host} (secrets are masked before sending)"
        ));
        let ai = get_ai_analysis(&state, opts.api_key.as_deref(), &unscoped_client).await;
        if ai.error.is_none() {
            out(&format!(
                "  ✓ AI analysis complete ({} tokens)",
                ai.tokens_used
                    .map(|t| t.to_string())
                    .unwrap_or_else(|| "?".to_string())
            ));
        } else {
            out(&format!(
                "  ⚠ AI: {} — using fallback",
                ai.error.as_deref().unwrap_or("failed")
            ));
        }
        ai_result = Some(ai);
    } else {
        out("\n  Phase 6 — AI Analysis skipped (use --ai to enable)");
    }

    // ── PART 9: Global deduplication ──────────────────────────────────────────
    dedupe_findings(&mut state.findings);

    // ── v3: Baseline diff (optional) ──────────────────────────────────────────
    let baseline_diff: Option<BaselineDiff> = match &opts.baseline {
        Some(bp) => match load_baseline(bp) {
            Ok(base) => {
                let diff = compute_baseline_diff(&state.findings, &base, bp);
                out(&format!(
                    "  ✓ Baseline diff: +{} new, -{} resolved, {} persisting",
                    diff.new_findings.len(),
                    diff.resolved.len(),
                    diff.persisting
                ));
                Some(diff)
            }
            Err(e) => {
                out(&format!("  ⚠ Baseline unreadable ({e}); skipping diff"));
                None
            }
        },
        None => None,
    };

    // ── Summary ───────────────────────────────────────────────────────────────
    print_summary_panel(&state);
    out("\nAll Findings:");
    print_findings_table(&state);

    // ── Phase 7: Report ───────────────────────────────────────────────────────
    let mut paths: Option<ReportPaths> = None;
    if !opts.no_report {
        print_phase_header("Phase 7 — Report Generation");
        let _ = std::fs::create_dir_all(&output_dir);
        let ai_ref = ai_result.as_ref().filter(|a| a.has_analysis());
        let report_ctx = ReportContext {
            baseline_diff: baseline_diff.clone(),
        };
        match save_report_with_context(&state, ai_ref, &output_dir, &report_ctx) {
            Ok(p) => {
                out(&format!("  ✓ HTML report: {}", p.html));
                out(&format!("  ✓ JSON export: {}", p.json));
                if opts.sarif {
                    match sarif::save_sarif(&state, &output_dir) {
                        Ok(sp) => out(&format!("  ✓ SARIF export: {sp}")),
                        Err(e) => out(&format!("  ⚠ SARIF export failed: {e}")),
                    }
                }
                if opts.enable_pdf {
                    let pdf_path = export_pdf(&p.html, &output_dir, &opts.target);
                    if !pdf_path.is_empty() {
                        out(&format!("  ✓ PDF export: {pdf_path}"));
                    }
                }
                paths = Some(p);
            }
            Err(e) => {
                out(&format!("  ⚠ Report generation failed: {e}"));
            }
        }
    } else {
        out("  Report skipped (--no-report)");
    }

    println!();
    out(&"─".repeat(60));
    let counts = state.finding_counts();
    let risk = if counts[0] > 0 {
        "CRITICAL"
    } else if counts[1] > 0 {
        "HIGH"
    } else if counts[2] > 0 {
        "MEDIUM"
    } else if counts[3] > 0 {
        "LOW"
    } else if counts[4] > 0 {
        "INFO"
    } else {
        "NONE"
    };
    out(&format!(
        "Engagement complete. Risk: {risk} | {} findings | OPSEC: {}/100",
        counts.iter().sum::<usize>(),
        state.opsec_score
    ));
    out("For authorized security testing only.");
    println!();

    EngagementResult { state, paths }
}

/// Format a CVSS float in logs (helper for parity with Python str()).
#[allow(dead_code)]
pub fn cvss_str(v: f64) -> String {
    py_float(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_norm_title_aliases() {
        assert_eq!(norm_title("CSP header missing"), "content-security-policy");
        assert_eq!(norm_title("HSTS header missing"), "strict-transport-security");
        assert_eq!(norm_title("X-Frame-Options missing"), "x-frame-options");
        assert_eq!(norm_title("Clickjacking protection missing"), "x-frame-options");
        assert_eq!(norm_title("X-Content-Type-Options missing"), "x-content-type-options");
        assert_eq!(norm_title("Referrer-Policy missing"), "referrer-policy");
        assert_eq!(norm_title("Permissions-Policy missing"), "permissions-policy");
    }

    #[test]
    fn test_norm_title_prefix_suffix() {
        assert_eq!(
            norm_title("Missing security header: Content-Security-Policy"),
            "content-security-policy"
        );
        assert_eq!(
            norm_title("Missing security header: X-Frame-Options"),
            "x-frame-options"
        );
        assert_eq!(norm_title("Some Finding missing"), "some finding");
        assert_eq!(norm_title("  Mixed CASE Title  "), "mixed case title");
    }

    #[test]
    fn test_dedupe_prefers_web_phase() {
        let mut findings = vec![
            Finding::new("CSP header missing", Severity::High, "d").phase("recon"),
            Finding::new("Missing security header: Content-Security-Policy", Severity::High, "d").phase("web"),
            Finding::new("Other finding", Severity::Low, "d").phase("web"),
        ];
        dedupe_findings(&mut findings);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].title, "Missing security header: Content-Security-Policy");
        assert_eq!(findings[0].phase, "web");
    }

    #[test]
    fn test_dedupe_keeps_order_and_first_when_same_priority() {
        let mut findings = vec![
            Finding::new("A finding", Severity::High, "d").phase("recon"),
            Finding::new("A finding", Severity::High, "d").phase("recon"),
            Finding::new("B finding", Severity::Low, "d").phase("web"),
        ];
        dedupe_findings(&mut findings);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[1].title, "B finding");
    }

    #[test]
    fn test_outdated_library_jquery_224() {
        let techs = vec![TechEntry {
            name: "jQuery".into(),
            version: "2.2.4".into(),
            confidence: "high".into(),
            category: "Library".into(),
            evidence: String::new(),
        }];
        let fs = outdated_library_findings(&techs);
        assert_eq!(fs.len(), 1);
        assert_eq!(fs[0].title, "Outdated library: jQuery 2.2.4 (CVE-2020-11022 XSS via HTML parsing)");
        assert_eq!(fs[0].severity, Severity::High);
        assert!(fs[0].description.contains("is below 3.5.0."));
        assert!(fs[0].remediation.starts_with("Upgrade jQuery to 3.5.0 or later."));
        assert!(fs[0].evidence.contains("Vulnerable range: < 3.5.0"));
        assert_eq!(fs[0].phase, "web");
    }

    #[test]
    fn test_outdated_library_jquery_old_and_bootstrap() {
        let techs = vec![
            TechEntry { name: "jQuery".into(), version: "1.8.3".into(), confidence: "high".into(), category: "Library".into(), evidence: String::new() },
            TechEntry { name: "Bootstrap".into(), version: "3.3.7".into(), confidence: "high".into(), category: "Library".into(), evidence: String::new() },
            TechEntry { name: "jQuery".into(), version: "3.7.1".into(), confidence: "high".into(), category: "Library".into(), evidence: String::new() },
            TechEntry { name: "jQuery".into(), version: "not-a-version".into(), confidence: "high".into(), category: "Library".into(), evidence: String::new() },
        ];
        let fs = outdated_library_findings(&techs);
        // jQuery 1.8.3 → highest threshold that applies is < 3.5.0
        let jq: Vec<&Finding> = fs.iter().filter(|f| f.title.starts_with("Outdated library: jQuery")).collect();
        assert_eq!(jq.len(), 1);
        assert!(jq[0].title.contains("CVE-2020-11022"));
        let bs: Vec<&Finding> = fs.iter().filter(|f| f.title.starts_with("Outdated library: Bootstrap")).collect();
        assert_eq!(bs.len(), 1);
        assert_eq!(bs[0].severity, Severity::Medium);
        assert!(bs[0].title.contains("CVE-2019-8331"));
    }

    #[test]
    fn test_outdated_library_angularjs_vs_angular() {
        let techs = vec![TechEntry {
            name: "AngularJS".into(),
            version: "1.6.9".into(),
            confidence: "high".into(),
            category: "Library".into(),
            evidence: String::new(),
        }];
        let fs = outdated_library_findings(&techs);
        assert_eq!(fs.len(), 1);
        assert!(fs[0].title.contains("sandbox escape"));
    }
}
