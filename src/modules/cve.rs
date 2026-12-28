//! CVE Correlation Module — port of modules/cve.py + the version-aware CVE
//! database of gods_eye/cve.py (embedded as data/cve_db.json, 157 CVEs).

use std::sync::{Mutex, OnceLock};

use serde::Deserialize;

use crate::core::{CveData, CveEntry, EngagementState, Finding, Severity};
use crate::util::{py_float, version_cmp};

#[derive(Clone, Debug, Deserialize)]
pub struct CveDef {
    pub cve_id: String,
    pub technology: String,
    pub affected_versions: String,
    pub fixed_version: String,
    pub severity: String,
    pub cvss_score: f64,
    pub description: String,
    pub reference_url: String,
}

const CVE_DB_JSON: &str = include_str!("../../data/cve_db.json");
const CVE_DB_META_JSON: &str = include_str!("../../data/cve_db_meta.json");

#[derive(Clone, Debug, Deserialize)]
pub struct CveDbMeta {
    pub source: String,
    pub snapshot_date: String,
    pub verification: String,
    pub update: String,
    #[serde(default)]
    pub references: Vec<String>,
}

/// Provenance / methodology metadata for the embedded CVE snapshot.
pub fn db_meta() -> &'static CveDbMeta {
    static META: OnceLock<CveDbMeta> = OnceLock::new();
    META.get_or_init(|| serde_json::from_str(CVE_DB_META_JSON).expect("cve_db_meta.json"))
}

/// Provenance summary + count for reports and banners.
pub fn db_info() -> serde_json::Value {
    let meta = db_meta();
    serde_json::json!({
        "entries": db().len(),
        "overlay_entries": overlay_snapshot().len(),
        "source": meta.source,
        "snapshot_date": meta.snapshot_date,
        "verification": meta.verification,
        "update": meta.update,
    })
}

pub fn db() -> &'static Vec<CveDef> {
    static DB: OnceLock<Vec<CveDef>> = OnceLock::new();
    DB.get_or_init(|| serde_json::from_str(CVE_DB_JSON).unwrap_or_default())
}

fn overlay_cell() -> &'static Mutex<Vec<CveDef>> {
    static OVERLAY: OnceLock<Mutex<Vec<CveDef>>> = OnceLock::new();
    OVERLAY.get_or_init(|| Mutex::new(Vec::new()))
}

fn overlay_snapshot() -> Vec<CveDef> {
    overlay_cell().lock().map(|g| g.clone()).unwrap_or_default()
}

/// Load a user-supplied CVE overlay file (JSON array, or object with a
/// "cves" array). Entries use the same schema as data/cve_db.json.
pub fn load_overlay(path: &str) -> Result<usize, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{e}"))?;
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("invalid JSON in {path}: {e}"))?;
    let array = match &value {
        serde_json::Value::Array(a) => a.clone(),
        serde_json::Value::Object(o) => o
            .get("cves")
            .and_then(|v| v.as_array())
            .cloned()
            .ok_or_else(|| format!("{path}: expected a JSON array or an object with 'cves'"))?,
        _ => return Err(format!("{path}: expected a JSON array or object")),
    };
    let mut parsed: Vec<CveDef> = Vec::new();
    for (i, item) in array.iter().enumerate() {
        let def: CveDef = serde_json::from_value(item.clone())
            .map_err(|e| format!("{path}: entry {i} invalid: {e}"))?;
        if def.cve_id.is_empty() || def.technology.is_empty() || def.affected_versions.is_empty() {
            return Err(format!("{path}: entry {i} missing cve_id/technology/affected_versions"));
        }
        parsed.push(def);
    }
    let count = parsed.len();
    if let Ok(mut guard) = overlay_cell().lock() {
        *guard = parsed;
    }
    Ok(count)
}

/// Fallback tuple comparison `_t(v)`: split on [.-], take first numeric prefix of
/// up to 4 parts, pad with zeros.
fn version_tuple(v: &str) -> [u64; 4] {
    let mut out = [0u64; 4];
    let parts: Vec<&str> = v.trim().split(['.', '-']).collect();
    for (i, p) in parts.iter().take(4).enumerate() {
        let digits: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
        out[i] = if digits.is_empty() {
            0
        } else {
            digits.parse::<u64>().unwrap_or(0)
        };
    }
    out
}

/// Evaluate expressions like "< 6.4.3", ">= 2.4.49, < 2.4.51", "= 2.4.49", "all".
pub fn version_in_range(detected: &str, affected_expr: &str) -> bool {
    let expr = affected_expr.trim();
    if expr.eq_ignore_ascii_case("all") {
        return true;
    }
    let clauses: Vec<&str> = expr.split([',', ';']).collect();
    let mut results: Vec<bool> = Vec::new();
    for clause in clauses {
        let clause = clause.trim();
        // re.match(r"([<>]=?|=)\s*([\d][^\s,;]*)", clause)
        let (op, ver_str) = match parse_clause(clause) {
            Some(v) => v,
            None => continue,
        };
        // Preferred: PEP 440 comparison when both parse (packaging.version)
        if let Some(ord) = version_cmp(detected, &ver_str) {
            use std::cmp::Ordering::*;
            let r = match op {
                "<" => ord == Less,
                "<=" => ord == Less || ord == Equal,
                ">" => ord == Greater,
                ">=" => ord == Greater || ord == Equal,
                "=" => ord == Equal,
                _ => continue,
            };
            results.push(r);
            continue;
        }
        // Fallback: tuple comparison
        let dv = version_tuple(detected);
        let bv = version_tuple(&ver_str);
        let r = match op {
            "<" => dv < bv,
            "<=" => dv <= bv,
            ">" => dv > bv,
            ">=" => dv >= bv,
            "=" => dv == bv,
            _ => continue,
        };
        results.push(r);
    }
    !results.is_empty() && results.iter().all(|r| *r)
}

fn parse_clause(clause: &str) -> Option<(&'static str, String)> {
    let (op, rest) = if let Some(r) = clause.strip_prefix(">=") {
        (">=", r)
    } else if let Some(r) = clause.strip_prefix("<=") {
        ("<=", r)
    } else if let Some(r) = clause.strip_prefix('>') {
        (">", r)
    } else if let Some(r) = clause.strip_prefix('<') {
        ("<", r)
    } else {
        let r = clause.strip_prefix('=')?;
        ("=", r)
    };
    let rest = rest.trim_start();
    let mut chars = rest.chars();
    match chars.next() {
        Some(c) if c.is_ascii_digit() => {}
        _ => return None,
    }
    let ver: String = rest
        .chars()
        .take_while(|c| !c.is_whitespace() && *c != ',' && *c != ';')
        .collect();
    Some((op, ver))
}

fn tech_alias(technology: &str) -> String {
    match technology {
        "Apache HTTP Server" | "Apache HTTPD" => "Apache".to_string(),
        "nginx" => "Nginx".to_string(),
        "jquery" => "jQuery".to_string(),
        "Ruby on Rails" => "Rails".to_string(),
        // Detector naming used by modules/fingerprint.py
        "Node.js/Express" => "Node.js".to_string(),
        other => other.to_string(),
    }
}

/// Return all CVEs for `technology` (optionally filtered by detected version).
/// If version is None, returns every CVE for the technology (no range check).
pub fn lookup(technology: &str, version: Option<&str>) -> Vec<CveEntry> {
    let tech = tech_alias(technology);
    let mut results: Vec<CveEntry> = Vec::new();
    let overlay = overlay_snapshot();
    for row in db().iter().chain(overlay.iter()) {
        if tech_alias(&row.technology) != tech {
            continue;
        }
        let include = match version {
            None => true,
            Some(v) => version_in_range(v, &row.affected_versions),
        };
        if include {
            results.push(CveEntry {
                cve_id: row.cve_id.clone(),
                technology: row.technology.clone(),
                severity: row.severity.clone(),
                cvss_score: row.cvss_score,
                description: row.description.clone(),
                reference_url: row.reference_url.clone(),
                affected_versions: row.affected_versions.clone(),
                fixed_version: row.fixed_version.clone(),
                detected_version: version.map(|v| v.to_string()),
            });
        }
    }
    // SQL: ORDER BY cvss_score DESC (stable)
    results.sort_by(|a, b| b.cvss_score.partial_cmp(&a.cvss_score).unwrap_or(std::cmp::Ordering::Equal));
    results
}

/// Run lookup() for every (name, version) pair with a known version.
/// Deduplicates by CVE ID, sorted by CVSS descending.
pub fn lookup_all(technologies: &[(String, Option<String>)]) -> Vec<CveEntry> {
    let mut seen_ids: Vec<String> = Vec::new();
    let mut results: Vec<CveEntry> = Vec::new();
    for (name, version) in technologies {
        let Some(v) = version.as_deref() else { continue };
        if v.is_empty() {
            continue;
        }
        for cve in lookup(name, Some(v)) {
            if !seen_ids.contains(&cve.cve_id) {
                seen_ids.push(cve.cve_id.clone());
                results.push(cve);
            }
        }
    }
    results.sort_by(|a, b| b.cvss_score.partial_cmp(&a.cvss_score).unwrap_or(std::cmp::Ordering::Equal));
    results
}

/// Correlate detected technologies with the CVE database.
pub async fn run_cve_correlation(state: &mut EngagementState) -> CveData {
    let mut all_technologies: Vec<(String, Option<String>)> = Vec::new();
    for (_, wdata) in &state.recon_data.web {
        for tech in &wdata.technologies_detailed {
            if !tech.name.is_empty() {
                all_technologies.push((tech.name.clone(), tech.version.clone()));
            }
        }
    }

    if all_technologies.is_empty() {
        return CveData::default();
    }

    let mut all_cves = lookup_all(&all_technologies);
    all_cves.sort_by(|a, b| b.cvss_score.partial_cmp(&a.cvss_score).unwrap_or(std::cmp::Ordering::Equal));

    let cve_data = CveData {
        total: all_cves.len(),
        cves: all_cves.clone(),
    };
    state.cve_data = cve_data.clone();

    for cve in &all_cves {
        if cve.cvss_score >= 7.0 {
            let sev = if cve.cvss_score >= 9.0 {
                Severity::Critical
            } else {
                Severity::High
            };
            state.add_finding(
                Finding::new(
                    format!("{}: {} ({})", cve.cve_id, cve.technology, cve.severity),
                    sev,
                    crate::util::trunc_chars(&cve.description, 300),
                )
                .evidence(format!(
                    "CVSS: {} | Affected: {} | Fixed: {}",
                    py_float(cve.cvss_score),
                    cve.affected_versions,
                    cve.fixed_version
                ))
                .mitre("Initial Access", "T1190 - Exploit Public-Facing Application")
                .remediation(format!(
                    "Upgrade {} to fixed version. See {}",
                    cve.technology, cve.reference_url
                ))
                .cvss(cve.cvss_score)
                .confidence("suspected")
                .phase("cve"),
            );
        }
    }

    let high_plus = all_cves.iter().filter(|c| c.cvss_score >= 7.0).count();
    state.add_note(format!(
        "CVE correlation: {} total, {} high+",
        all_cves.len(),
        high_plus
    ));
    cve_data
}

/// Python `sum(1 for c in cvss >= 9.0)` helper used for logging.
pub fn critical_count(cves: &[CveEntry]) -> usize {
    cves.iter().filter(|c| c.cvss_score >= 9.0).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_db_loaded() {
        assert_eq!(db().len(), 157);
    }

    #[test]
    fn test_version_in_range_simple() {
        assert!(version_in_range("6.4.2", "< 6.5.3"));
        assert!(!version_in_range("6.5.3", "< 6.5.3"));
        assert!(version_in_range("2.4.49", ">= 2.4.49, < 2.4.50"));
        assert!(version_in_range("2.4.49", ">= 2.4.49, < 2.4.51"));
        assert!(!version_in_range("2.4.50", ">= 2.4.49, < 2.4.50"));
        assert!(version_in_range("1.0.1", "< 1.0.2"));
        assert!(version_in_range("1.0.2h", "< 1.1.1i")); // tuple fallback
        assert!(version_in_range("anything", "all"));
        assert!(!version_in_range("1.0", "garbage"));
    }

    #[test]
    fn test_lookup_wordpress() {
        let cves = lookup("WordPress", Some("6.4.1"));
        assert!(cves.iter().any(|c| c.cve_id == "CVE-2024-27956"));
        assert!(cves.iter().any(|c| c.cve_id == "CVE-2024-4439"));
        // Sorted by CVSS descending
        for w in cves.windows(2) {
            assert!(w[0].cvss_score >= w[1].cvss_score);
        }
    }

    #[test]
    fn test_lookup_jquery() {
        let cves = lookup("jQuery", Some("2.2.4"));
        assert!(cves.iter().any(|c| c.cve_id == "CVE-2020-11022"));
        assert!(cves.iter().any(|c| c.cve_id == "CVE-2019-11358"));
        assert!(cves.iter().all(|c| c.detected_version.as_deref() == Some("2.2.4")));
    }

    #[test]
    fn test_lookup_aliases() {
        let cves = lookup("Node.js/Express", Some("16.0.0"));
        assert!(!cves.is_empty());
        assert!(cves.iter().all(|c| c.technology == "Node.js"));
    }

    #[test]
    fn test_lookup_no_version_returns_all() {
        let cves = lookup("jQuery", None);
        assert_eq!(cves.len(), 6);
        assert!(cves.iter().all(|c| c.detected_version.is_none()));
    }

    #[test]
    fn test_lookup_all_dedup_and_sort() {
        let techs = vec![
            ("jQuery".to_string(), Some("2.2.4".to_string())),
            ("WordPress".to_string(), Some("5.0".to_string())),
            ("React".to_string(), None),
        ];
        let cves = lookup_all(&techs);
        let mut ids: Vec<String> = cves.iter().map(|c| c.cve_id.clone()).collect();
        let n = ids.len();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), n);
        for w in cves.windows(2) {
            assert!(w[0].cvss_score >= w[1].cvss_score);
        }
        assert!(cves.iter().any(|c| c.technology == "WordPress"));
    }

    #[tokio::test]
    async fn test_run_cve_correlation_empty() {
        let mut state = EngagementState::new("127.0.0.1", crate::core::Mode::Pentest);
        let d = run_cve_correlation(&mut state).await;
        assert_eq!(d.total, 0);
        assert!(state.findings.is_empty());
    }

    #[tokio::test]
    async fn test_run_cve_correlation_with_tech() {
        let mut state = EngagementState::new("127.0.0.1", crate::core::Mode::Pentest);
        state.recon_data.web.push((
            80,
            crate::core::WebServiceInfo {
                url: "http://x".into(),
                technologies_detailed: vec![crate::core::DeepTech {
                    name: "jQuery".into(),
                    category: "Library".into(),
                    version: Some("2.2.4".into()),
                    confidence: 95,
                }],
                ..Default::default()
            },
        ));
        let d = run_cve_correlation(&mut state).await;
        assert!(d.total > 0);
        // CVE-2020-11022 is MEDIUM 6.1 → not a finding; any cvss>=7?
        let has_high = d.cves.iter().any(|c| c.cvss_score >= 7.0);
        assert_eq!(has_high, !state.findings.is_empty());
    }
}

#[cfg(test)]
mod provenance_and_overlay_tests {
    use super::*;

    #[test]
    fn meta_loaded_and_counts_match() {
        let meta = db_meta();
        assert!(!meta.source.is_empty());
        assert!(!meta.verification.is_empty());
        assert_eq!(meta.snapshot_date, "2026-12-28");
        let info = db_info();
        assert_eq!(info["entries"], db().len());
        assert!(db().len() >= 157);
    }

    #[test]
    fn version_ranges_use_semver_style_ordering() {
        // 1.10.0 is newer than 1.9.0 (string comparison would get this wrong)
        assert!(!version_in_range("1.10.0", "< 1.9.0"));
        assert!(version_in_range("1.8.9", "< 1.9.0"));
        // Multi-clause
        assert!(version_in_range("2.4.50", ">= 2.4.49, < 2.4.51"));
        assert!(!version_in_range("2.4.51", ">= 2.4.49, < 2.4.51"));
        assert!(!version_in_range("2.4.48", ">= 2.4.49, < 2.4.51"));
        // Equality
        assert!(version_in_range("2.4.49", "= 2.4.49"));
        assert!(!version_in_range("2.4.50", "= 2.4.49"));
        // "all"
        assert!(version_in_range("9.9.9", "all"));
    }

    #[test]
    fn overlay_adds_and_dedupes_entries() {
        let tmp = std::env::temp_dir().join(format!("godseye_cve_overlay_{}.json", std::process::id()));
        std::fs::write(
            &tmp,
            r#"[{"cve_id":"CVE-2099-0001","technology":"OverlayTech","affected_versions":"< 2.0.0","fixed_version":"2.0.0","severity":"high","cvss_score":8.8,"description":"test overlay","reference_url":"https://example.invalid/cve"}]"#,
        )
        .unwrap();
        let n = load_overlay(tmp.to_str().unwrap()).unwrap();
        assert_eq!(n, 1);
        let res = lookup("OverlayTech", Some("1.5.0"));
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].cve_id, "CVE-2099-0001");
        assert!(lookup("OverlayTech", Some("2.1.0")).is_empty());
        // clear overlay so other tests stay unaffected
        *overlay_cell().lock().unwrap() = Vec::new();
        let _ = std::fs::remove_file(tmp);
    }

    #[test]
    fn overlay_rejects_invalid_file() {
        let tmp = std::env::temp_dir().join(format!("godseye_cve_bad_{}.json", std::process::id()));
        std::fs::write(&tmp, "{\"nope\": 1}").unwrap();
        assert!(load_overlay(tmp.to_str().unwrap()).is_err());
        let _ = std::fs::remove_file(tmp);
    }
}
