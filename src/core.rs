//! Core engine types — port of core/orchestrator.py.

use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::util::py_now_iso;

// ── Enums ────────────────────────────────────────────────────────────────────

/// Severity, ordered worst → least severe (Critical < High < Medium < Low < Info).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Info => "info",
        }
    }

    pub fn parse(s: &str) -> Option<Severity> {
        match s.to_ascii_lowercase().as_str() {
            "critical" => Some(Severity::Critical),
            "high" => Some(Severity::High),
            "medium" => Some(Severity::Medium),
            "low" => Some(Severity::Low),
            "info" => Some(Severity::Info),
            _ => None,
        }
    }

    pub fn from_str_or_info(s: &str) -> Severity {
        Severity::parse(s).unwrap_or(Severity::Info)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Pentest,
    Redteam,
}

impl Mode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Mode::Pentest => "pentest",
            Mode::Redteam => "redteam",
        }
    }

    pub fn parse(s: &str) -> Option<Mode> {
        match s {
            "pentest" => Some(Mode::Pentest),
            "redteam" => Some(Mode::Redteam),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    Recon,
    Subdomain,
    Web,
    Ad,
    Cve,
    Screenshot,
    Ai,
    Report,
}

// ── Finding ──────────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub title: String,
    pub severity: Severity,
    pub description: String,
    #[serde(default)]
    pub evidence: String,
    #[serde(default)]
    pub mitre_tactic: String,
    #[serde(default)]
    pub mitre_technique: String,
    #[serde(default)]
    pub remediation: String,
    #[serde(default)]
    pub cvss: f64,
    #[serde(default)]
    pub phase: String,
    #[serde(default = "py_now_iso")]
    pub timestamp: String,
    /// Metasploit module path attached by the MSF bridge (not serialized).
    #[serde(skip)]
    pub msf_module: String,
    /// Evidence confidence: "confirmed" (observed directly), "suspected"
    /// (heuristic / version-based), or "informational".
    #[serde(default = "default_confidence")]
    pub confidence: String,
    /// Copy-paste command a human can run to verify the finding.
    #[serde(default)]
    pub verify: String,
}

fn default_confidence() -> String {
    "confirmed".to_string()
}

impl Finding {
    pub fn new(
        title: impl Into<String>,
        severity: Severity,
        description: impl Into<String>,
    ) -> Self {
        Finding {
            title: title.into(),
            severity,
            description: description.into(),
            evidence: String::new(),
            mitre_tactic: String::new(),
            mitre_technique: String::new(),
            remediation: String::new(),
            cvss: 0.0,
            phase: String::new(),
            timestamp: py_now_iso(),
            msf_module: String::new(),
            confidence: "confirmed".to_string(),
            verify: String::new(),
        }
    }

    pub fn evidence(mut self, s: impl Into<String>) -> Self {
        self.evidence = s.into();
        self
    }

    pub fn mitre(mut self, tactic: impl Into<String>, technique: impl Into<String>) -> Self {
        self.mitre_tactic = tactic.into();
        self.mitre_technique = technique.into();
        self
    }

    pub fn remediation(mut self, s: impl Into<String>) -> Self {
        self.remediation = s.into();
        self
    }

    pub fn cvss(mut self, v: f64) -> Self {
        self.cvss = v;
        self
    }

    pub fn phase(mut self, s: &str) -> Self {
        self.phase = s.to_string();
        self
    }

    /// Set the evidence confidence ("confirmed" / "suspected" / "informational").
    pub fn confidence(mut self, s: &str) -> Self {
        self.confidence = s.to_string();
        self
    }

    /// Set a copy-paste verification command for this finding.
    pub fn verify(mut self, s: impl Into<String>) -> Self {
        self.verify = s.into();
        self
    }

    /// Python `Finding.to_dict()` — exact key order.
    pub fn to_dict(&self) -> serde_json::Value {
        serde_json::json!({
            "title": self.title,
            "severity": self.severity.as_str(),
            "description": self.description,
            "evidence": self.evidence,
            "mitre_tactic": self.mitre_tactic,
            "mitre_technique": self.mitre_technique,
            "remediation": self.remediation,
            "cvss": self.cvss,
            "phase": self.phase,
            "timestamp": self.timestamp,
            "confidence": self.confidence,
            "verify": self.verify,
        })
    }
}

// ── Data structures stored inside the engagement state ───────────────────────

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DnsResult {
    pub hostname: String,
    #[serde(default)]
    pub ips: Vec<String>,
    #[serde(default)]
    pub reverse: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PortInfo {
    pub service: String,
    #[serde(default)]
    pub banner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CveEntry {
    pub cve_id: String,
    pub technology: String,
    pub severity: String,
    pub cvss_score: f64,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub reference_url: String,
    #[serde(default)]
    pub affected_versions: String,
    #[serde(default)]
    pub fixed_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_version: Option<String>,
}

/// A vulnerability reported by the deep-scan layer (gods_eye.vuln.Finding).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VulnEntry {
    pub name: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub evidence: String,
    #[serde(default)]
    pub recommendation: String,
    #[serde(default)]
    pub category: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct WafResult {
    pub name: String,
    pub confidence: i32,
    #[serde(default)]
    pub evidence: Vec<String>,
}

/// Technology entry produced by the deep-scan layer (gods_eye.fingerprint.Technology).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DeepTech {
    pub name: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub confidence: i32,
}

/// Technology entry produced by modules/fingerprint.py.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TechEntry {
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub confidence: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub evidence: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct WebServiceInfo {
    pub url: String,
    #[serde(default)]
    pub status_code: Option<u16>,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub technologies: Vec<String>,
    #[serde(default)]
    pub technologies_detailed: Vec<DeepTech>,
    #[serde(default)]
    pub waf: Option<String>,
    #[serde(default)]
    pub waf_results: Vec<WafResult>,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub cves: Vec<CveEntry>,
    #[serde(default)]
    pub vulns: Vec<VulnEntry>,
    #[serde(default)]
    pub crawl_urls: Vec<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(skip)]
    pub body: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SubdomainFound {
    pub fqdn: String,
    pub ips: Vec<String>,
    pub found: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SubdomainData {
    pub domain: String,
    #[serde(default)]
    pub found: Vec<SubdomainFound>,
    #[serde(default)]
    pub total_checked: usize,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ScreenshotEntry {
    pub url: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub base64: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SqliFinding {
    pub url: String,
    pub param: String,
    pub payload: String,
    pub error_pattern: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct EndpointResult {
    pub url: String,
    pub status: u16,
    #[serde(default)]
    pub size: Option<String>,
    #[serde(default)]
    pub content_type: String,
    #[serde(default)]
    pub content_length: usize,
    #[serde(default)]
    pub body_text: String,
    #[serde(default)]
    pub interesting: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MissingHeader {
    pub header: String,
    pub description: String,
    pub severity: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SecurityHeadersResult {
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub missing: Vec<MissingHeader>,
    #[serde(default)]
    pub present: Vec<String>,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
}

/// Security finding produced by cookie analysis (web.py analyze_set_cookie_headers).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CookieFinding {
    pub title: String,
    pub severity: String,
    pub description: String,
    pub evidence: String,
    pub remediation: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PortWebData {
    pub base_url: String,
    #[serde(default)]
    pub technologies: Vec<String>,
    #[serde(default)]
    pub waf: Option<String>,
    #[serde(default)]
    pub security_headers: SecurityHeadersResult,
    #[serde(default)]
    pub endpoints: Vec<EndpointResult>,
    #[serde(default)]
    pub sqli_findings: Vec<SqliFinding>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CveData {
    #[serde(default)]
    pub cves: Vec<CveEntry>,
    #[serde(default)]
    pub total: usize,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct OpsecEvent {
    #[serde(rename = "type")]
    pub kind: String,
    pub key: String,
    pub label: String,
    pub delta: i32,
    pub score_after: i32,
    pub timestamp: f64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct OpsecTrackerData {
    pub score: i32,
    pub rating: String,
    #[serde(default)]
    pub events: Vec<OpsecEvent>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MsfData {
    #[serde(default)]
    pub modules: Vec<(String, Vec<String>)>,
    #[serde(default)]
    pub total: usize,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DirbruteEntry {
    pub path: String,
    pub url: String,
    pub status: u16,
    pub content_length: String,
    pub redirect: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DirbruteData {
    /// port (string) → entries
    #[serde(default)]
    pub results: Vec<(String, Vec<DirbruteEntry>)>,
    #[serde(default)]
    pub total: usize,
    #[serde(default)]
    pub wordlist_size: usize,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DefaultCredVuln {
    pub port: u16,
    pub service: String,
    pub username: String,
    pub password: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DefaultCredsData {
    pub checked: usize,
    pub vulnerable: Vec<DefaultCredVuln>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct JwtData {
    pub scanned: usize,
    pub issues: usize,
}

// ── Recon data ───────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ReconData {
    #[serde(default)]
    pub dns: Option<DnsResult>,
    #[serde(default)]
    pub open_ports: Vec<(u16, PortInfo)>,
    #[serde(default)]
    pub web: Vec<(u16, WebServiceInfo)>,
    #[serde(default)]
    pub stealth: bool,
    #[serde(default)]
    pub emails: Vec<String>,
    #[serde(default)]
    pub technologies: Vec<TechEntry>,
    #[serde(default)]
    pub screenshots: Vec<(String, ScreenshotEntry)>,
    #[serde(default)]
    pub subdomains: Option<SubdomainData>,
    #[serde(default)]
    pub gods_eye_used: bool,
    #[serde(default)]
    pub hostnames: Vec<String>,
    #[serde(default)]
    pub shodan: Option<serde_json::Value>,
    #[serde(default)]
    pub real_ips: Vec<serde_json::Value>,
}

impl ReconData {
    pub fn has_open_ports(&self) -> bool {
        !self.open_ports.is_empty()
    }

    pub fn port_info(&self, port: u16) -> Option<&PortInfo> {
        self.open_ports.iter().find(|(p, _)| *p == port).map(|(_, v)| v)
    }

    pub fn has_port(&self, port: u16) -> bool {
        self.open_ports.iter().any(|(p, _)| *p == port)
    }

    pub fn web_get(&self, port: u16) -> Option<&WebServiceInfo> {
        self.web.iter().find(|(p, _)| *p == port).map(|(_, v)| v)
    }

    pub fn web_get_mut(&mut self, port: u16) -> Option<&mut WebServiceInfo> {
        self.web.iter_mut().find(|(p, _)| *p == port).map(|(_, v)| v)
    }

    /// Insert or replace a web service entry for `port`.
    pub fn web_set(&mut self, port: u16, info: WebServiceInfo) {
        if let Some(slot) = self.web.iter_mut().find(|(p, _)| *p == port) {
            slot.1 = info;
        } else {
            self.web.push((port, info));
        }
    }

    pub fn port_keys(&self) -> Vec<u16> {
        self.open_ports.iter().map(|(p, _)| *p).collect()
    }

    pub fn web_keys(&self) -> Vec<u16> {
        self.web.iter().map(|(p, _)| *p).collect()
    }
}

// ── Engagement state ─────────────────────────────────────────────────────────

pub struct EngagementState {
    pub target: String,
    pub mode: Mode,
    pub scope: Vec<String>,
    pub findings: Vec<Finding>,
    pub recon_data: ReconData,
    pub web_data: Vec<(String, PortWebData)>,
    pub ad_data: serde_json::Value,
    pub cve_data: CveData,
    pub subdomains: Vec<SubdomainFound>,
    pub opsec_score: i32,
    pub opsec_tracker_data: OpsecTrackerData,
    pub waf_bypass_data: serde_json::Value,
    pub default_creds_data: DefaultCredsData,
    pub msf_data: MsfData,
    pub dirbrute_data: DirbruteData,
    pub jwt_data: JwtData,
    pub shodan_data: serde_json::Value,
    pub current_phase: Phase,
    pub start_time: Instant,
    pub notes: Vec<String>,
    /// Passive recon results (crt.sh / Wayback), when enabled.
    pub passive_data: serde_json::Value,
    /// JavaScript analysis results (endpoints, masked secrets), when run.
    pub js_data: serde_json::Value,
    /// Scan metadata for reports (scope, enabled checks, version).
    pub scan_meta: serde_json::Value,
}

impl EngagementState {
    pub fn new(target: impl Into<String>, mode: Mode) -> Self {
        let target = target.into();
        EngagementState {
            scope: vec![target.clone()],
            target,
            mode,
            findings: Vec::new(),
            recon_data: ReconData::default(),
            web_data: Vec::new(),
            ad_data: serde_json::json!({}),
            cve_data: CveData::default(),
            subdomains: Vec::new(),
            opsec_score: 100,
            opsec_tracker_data: OpsecTrackerData::default(),
            waf_bypass_data: serde_json::json!({}),
            default_creds_data: DefaultCredsData::default(),
            msf_data: MsfData::default(),
            dirbrute_data: DirbruteData::default(),
            jwt_data: JwtData::default(),
            shodan_data: serde_json::json!({}),
            current_phase: Phase::Recon,
            start_time: Instant::now(),
            notes: Vec::new(),
            passive_data: serde_json::json!({}),
            js_data: serde_json::json!({}),
            scan_meta: serde_json::json!({}),
        }
    }

    pub fn add_finding(&mut self, finding: Finding) {
        self.findings.push(finding);
    }

    pub fn add_note(&mut self, note: impl AsRef<str>) {
        let ts = chrono::Local::now().format("%H:%M:%S");
        self.notes.push(format!("[{ts}] {}", note.as_ref()));
    }

    /// `Xm Ys` elapsed string.
    pub fn elapsed(&self) -> String {
        let secs = self.start_time.elapsed().as_secs();
        format!("{}m {}s", secs / 60, secs % 60)
    }

    /// Counts for every severity, in critical..info order.
    pub fn finding_counts(&self) -> [usize; 5] {
        let mut c = [0usize; 5];
        for f in &self.findings {
            c[f.severity as usize] += 1;
        }
        c
    }

    pub fn count(&self, sev: Severity) -> usize {
        self.findings.iter().filter(|f| f.severity == sev).count()
    }

    pub fn web_data_get(&self, key: &str) -> Option<&PortWebData> {
        self.web_data.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_finding_to_dict_keys_order() {
        let f = Finding::new("T", Severity::High, "D");
        let v = f.to_dict();
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(|s| s.as_str()).collect();
        assert_eq!(
            keys,
            vec![
                "title",
                "severity",
                "description",
                "evidence",
                "mitre_tactic",
                "mitre_technique",
                "remediation",
                "cvss",
                "phase",
                "timestamp",
                "confidence",
                "verify"
            ]
        );
        assert_eq!(v["severity"], "high");
        assert_eq!(v["cvss"], 0.0);
    }

    #[test]
    fn test_severity_order() {
        assert!(Severity::Critical < Severity::High);
        assert!(Severity::High < Severity::Medium);
        assert!(Severity::Medium < Severity::Low);
        assert!(Severity::Low < Severity::Info);
        assert_eq!(Severity::parse("CRITICAL"), Some(Severity::Critical));
        assert_eq!(Severity::from_str_or_info("nonsense"), Severity::Info);
    }

    #[test]
    fn test_state_counts_and_notes() {
        let mut s = EngagementState::new("127.0.0.1", Mode::Pentest);
        s.add_finding(Finding::new("a", Severity::Critical, "d"));
        s.add_finding(Finding::new("b", Severity::High, "d"));
        s.add_finding(Finding::new("c", Severity::High, "d"));
        let c = s.finding_counts();
        assert_eq!(c, [1, 2, 0, 0, 0]);
        s.add_note("hello");
        assert!(s.notes[0].ends_with("] hello"));
        assert!(s.notes[0].starts_with('['));
        assert!(s.elapsed().len() >= 5);
    }

    #[test]
    fn test_recon_data_maps() {
        let mut r = ReconData::default();
        r.web_set(80, WebServiceInfo { url: "http://x".into(), ..Default::default() });
        r.web_set(443, WebServiceInfo { url: "https://x".into(), ..Default::default() });
        assert_eq!(r.web_keys(), vec![80, 443]);
        assert!(r.web_get(80).is_some());
        assert!(!r.has_open_ports());
    }
}
