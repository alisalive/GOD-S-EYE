#![forbid(unsafe_code)]
//! GOD'S EYE v3 — Main CLI. For authorized security testing only.
//!
//! Usage:
//!   godseye example.com --mode pentest
//!   godseye example.com --mode redteam --stealth --subdomains --screenshot
//!   godseye example.com --scope example.com,*.example.com --exclude admin.example.com
//!   godseye example.com --passive --default-creds --sarif --baseline prev.json

use clap::Parser;

use godseye::app::{run_engagement, EngagementOptions};
use godseye::modules::probes::CheckSet;
use godseye::scope::Scope;

#[derive(Parser, Debug)]
#[command(
    name = "godseye",
    version = env!("CARGO_PKG_VERSION"),
    about = "GOD'S EYE v3 — Web exposure assessment (fingerprinting, recon, evidence-based probes, reports)\nFor authorized security testing only.",
    long_about = None
)]
struct Cli {
    /// Target IP or hostname (positional)
    target: Option<String>,

    /// Target IP or hostname (flag form)
    #[arg(short = 't', long = "target")]
    target_flag: Option<String>,

    /// Scan mode
    #[arg(short = 'm', long = "mode", value_parser = ["pentest", "redteam"], default_value = "pentest")]
    mode: String,

    /// Enable Claude AI analysis (requires --api-key or ANTHROPIC_API_KEY)
    #[arg(long = "ai")]
    ai: bool,

    /// Anthropic API key (or ANTHROPIC_API_KEY env var)
    #[arg(short = 'k', long = "api-key")]
    api_key: Option<String>,

    /// Anthropic-compatible API base URL (use a local proxy to keep data on-network)
    #[arg(long = "ai-base-url")]
    ai_base_url: Option<String>,

    /// Output directory
    #[arg(short = 'o', long = "output", default_value = "./reports")]
    output: String,

    /// Output directory (alias)
    #[arg(long = "output-dir")]
    output_dir: Option<String>,

    /// Enable stealth mode (delays, UA rotation, per-request jitter)
    #[arg(long = "stealth")]
    stealth: bool,

    /// Pause between phases
    #[arg(long = "interactive")]
    interactive: bool,

    /// Enable subdomain enumeration (adds *.target to the default scope)
    #[arg(long = "subdomains")]
    subdomains: bool,

    /// Enable screenshots (requires Chromium/Chrome/Edge)
    #[arg(long = "screenshot")]
    screenshot: bool,

    /// Config file path (YAML)
    #[arg(long = "config")]
    config: Option<String>,

    /// Skip report generation
    #[arg(long = "no-report")]
    no_report: bool,

    /// Enable directory brute-force
    #[arg(long = "dirbrute")]
    dirbrute: bool,

    /// Export report as PDF
    #[arg(long = "pdf")]
    pdf: bool,

    // ── v3: scope guard ────────────────────────────────────────────────────────
    /// In-scope asset (repeatable / comma-separated): host, *.domain or CIDR.
    /// Defaults to the target (plus *.target when --subdomains is used).
    #[arg(long = "scope", action = clap::ArgAction::Append)]
    scope: Vec<String>,

    /// Out-of-scope asset (deny-wins): host, *.domain or CIDR.
    #[arg(long = "exclude", action = clap::ArgAction::Append)]
    exclude: Vec<String>,

    // ── v3: check selection ────────────────────────────────────────────────────
    /// Run only these checks (comma-separated): headers,cookies,endpoints,sqli,xss,lfi,ssti,cmdi,open_redirect,ssrf
    #[arg(long = "checks", action = clap::ArgAction::Append)]
    checks: Vec<String>,

    /// Disable these checks (comma-separated, same names as --checks)
    #[arg(long = "skip-checks", action = clap::ArgAction::Append)]
    skip_checks: Vec<String>,

    // ── v3: opt-in active / third-party features ───────────────────────────────
    /// Enable the active default-credentials check (off by default)
    #[arg(long = "default-creds")]
    default_creds: bool,

    /// Passive recon via crt.sh and the Wayback Machine (domain sent to those third parties)
    #[arg(long = "passive")]
    passive: bool,

    /// Shodan API key (or SHODAN_API_KEY env var) for passive host enrichment
    #[arg(long = "shodan-key")]
    shodan_key: Option<String>,

    /// Directory with custom wordlists: endpoints.txt and subdomains.txt
    #[arg(long = "wordlist-dir")]
    wordlist_dir: Option<String>,

    // ── v3: reporting / data ───────────────────────────────────────────────────
    /// Previous report JSON: report new/resolved findings against this baseline
    #[arg(long = "baseline")]
    baseline: Option<String>,

    /// Also write a SARIF 2.1.0 report (report_*.sarif)
    #[arg(long = "sarif")]
    sarif: bool,

    /// Extra CVE database overlay file (same schema as data/cve_db.json)
    #[arg(long = "cve-db")]
    cve_db: Option<String>,
}

fn main() {
    let cli = Cli::parse();

    let target = match cli.target.clone().or(cli.target_flag.clone()) {
        Some(t) if !t.is_empty() => t,
        _ => {
            eprintln!(
                "error: target is required: pass it as a positional argument or via --target/-t\n  e.g.  godseye example.com\n  e.g.  godseye --target example.com"
            );
            std::process::exit(2);
        }
    };

    let api_key = cli
        .api_key
        .clone()
        .filter(|k| !k.is_empty())
        .or_else(|| std::env::var("ANTHROPIC_API_KEY").ok().filter(|k| !k.is_empty()));
    let output_dir = cli.output_dir.clone().unwrap_or_else(|| cli.output.clone());

    if cli.ai && api_key.is_none() {
        eprintln!(
            "--ai flag requires --api-key or the ANTHROPIC_API_KEY environment variable.\n  Set it with:  --api-key sk-ant-...\n  Or export:    set ANTHROPIC_API_KEY=sk-ant-..."
        );
        std::process::exit(2);
    }

    // Validate --checks / --skip-checks early.
    if let Err(e) = CheckSet::from_cli(&cli.checks, &cli.skip_checks) {
        eprintln!("error: {e}");
        std::process::exit(2);
    }
    // Validate the scope configuration early.
    if let Err(e) = Scope::build(&cli.scope, &cli.exclude, &target, cli.subdomains) {
        eprintln!("error: invalid scope: {e}");
        std::process::exit(2);
    }

    let opts = EngagementOptions {
        target,
        mode: cli.mode.clone(),
        api_key,
        output_dir,
        enable_ai: cli.ai,
        stealth: cli.stealth,
        interactive: cli.interactive,
        enable_subdomains: cli.subdomains,
        enable_screenshots: cli.screenshot,
        config_path: cli.config.clone(),
        no_report: cli.no_report,
        enable_dirbrute: cli.dirbrute,
        enable_pdf: cli.pdf,
        scope: cli.scope.clone(),
        exclude: cli.exclude.clone(),
        checks: cli.checks.clone(),
        skip_checks: cli.skip_checks.clone(),
        enable_default_creds: cli.default_creds,
        enable_passive: cli.passive,
        shodan_key: cli.shodan_key.clone(),
        wordlist_dir: cli.wordlist_dir.clone(),
        baseline: cli.baseline.clone(),
        sarif: cli.sarif,
        ai_base_url: cli.ai_base_url.clone(),
        cve_db: cli.cve_db.clone(),
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to build tokio runtime");
    let result = rt.block_on(run_engagement(&opts));
    let _ = result.paths;
}
