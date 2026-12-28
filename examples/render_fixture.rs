//! Render an HTML report from a JSON state fixture (used by html_parity.py).
//! Usage: render_fixture <fixture.json> <out.html>

use std::time::{Duration, Instant};

use godseye::core::*;
use godseye::modules::ai_engine::AiAnalysis;
use godseye::output::report::generate_html_report;
use serde_json::Value;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: render_fixture <fixture.json> <out.html>");
        std::process::exit(2);
    }
    let text = std::fs::read_to_string(&args[1]).expect("read fixture");
    let v: Value = serde_json::from_str(&text).expect("parse fixture");
    let mode = Mode::parse(v["mode"].as_str().unwrap_or("pentest")).unwrap_or(Mode::Pentest);
    let mut state = EngagementState::new(v["target"].as_str().unwrap_or("").to_string(), mode);

    let mut findings: Vec<Finding> = Vec::new();
    for f in v["findings"].as_array().cloned().unwrap_or_default() {
        let sev = Severity::parse(f["severity"].as_str().unwrap_or("info")).unwrap_or(Severity::Info);
        let mut fnd = Finding::new(
            f["title"].as_str().unwrap_or("").to_string(),
            sev,
            f["description"].as_str().unwrap_or("").to_string(),
        );
        fnd.evidence = f["evidence"].as_str().unwrap_or("").to_string();
        fnd.mitre_tactic = f["mitre_tactic"].as_str().unwrap_or("").to_string();
        fnd.mitre_technique = f["mitre_technique"].as_str().unwrap_or("").to_string();
        fnd.remediation = f["remediation"].as_str().unwrap_or("").to_string();
        fnd.cvss = f["cvss"].as_f64().unwrap_or(0.0);
        fnd.phase = f["phase"].as_str().unwrap_or("").to_string();
        if let Some(ts) = f["timestamp"].as_str() {
            fnd.timestamp = ts.to_string();
        }
        fnd.msf_module = f["msf_module"].as_str().unwrap_or("").to_string();
        findings.push(fnd);
    }
    state.findings = findings;

    if let Some(rd) = v.get("recon_data") {
        state.recon_data = serde_json::from_value::<ReconData>(rd.clone()).unwrap_or_default();
    }
    if let Some(cd) = v.get("cve_data") {
        state.cve_data = serde_json::from_value::<CveData>(cd.clone()).unwrap_or_default();
    }
    if let Some(od) = v.get("opsec_tracker_data") {
        state.opsec_tracker_data =
            serde_json::from_value::<OpsecTrackerData>(od.clone()).unwrap_or_default();
        state.opsec_score = state.opsec_tracker_data.score;
    }
    if let Some(dd) = v.get("default_creds_data") {
        state.default_creds_data =
            serde_json::from_value::<DefaultCredsData>(dd.clone()).unwrap_or_default();
    }
    if let Some(dd) = v.get("dirbrute_data") {
        state.dirbrute_data = serde_json::from_value::<DirbruteData>(dd.clone()).unwrap_or_default();
    }
    if let Some(md) = v.get("msf_data") {
        state.msf_data = serde_json::from_value::<MsfData>(md.clone()).unwrap_or_default();
    }
    state.notes = v["notes"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|x| x.as_str().map(|s| s.to_string()))
        .collect();

    let ai = v.get("ai").map(|a| AiAnalysis {
        analysis: a["analysis"].as_str().map(|s| s.to_string()),
        tokens_used: a["tokens_used"].as_u64(),
        model: a["model"].as_str().map(|s| s.to_string()),
        ..Default::default()
    });

    let elapsed_secs = v["elapsed_secs"].as_u64().unwrap_or(0);
    state.start_time = Instant::now() - Duration::from_secs(elapsed_secs);

    let html = generate_html_report(&state, ai.as_ref());
    std::fs::write(&args[2], html).expect("write html");
}
