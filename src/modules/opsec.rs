//! OPSEC Module — port of modules/opsec.py (operational security scoring).

use std::time::Instant;

use crate::core::{EngagementState, OpsecEvent, OpsecTrackerData};

/// Deduction table: key → (label, delta).
pub const DEDUCTIONS: [(&str, &str, i32); 7] = [
    ("port_scan", "Port scan performed", -15),
    ("web_crawl", "Web crawl / endpoint enum", -10),
    ("sqli_test", "SQL injection probe", -20),
    ("ad_enum", "Active Directory enumeration", -15),
    ("waf_bypass", "WAF bypass attempts", -25),
    ("screenshot", "Browser-based screenshots", -5),
    ("subdomain_enum", "Subdomain enumeration", -10),
];

/// Bonus table: key → (label, delta).
pub const BONUSES: [(&str, &str, i32); 3] = [
    ("ua_rotation", "User-Agent rotation enabled", 10),
    ("delays", "Random delays between requests", 10),
    ("stealth_mode", "Stealth mode active", 20),
];

pub struct OpsecTracker {
    pub score: i32,
    pub events: Vec<OpsecEvent>,
    pub start_time: Instant,
}

impl OpsecTracker {
    pub fn new(base_score: i32) -> Self {
        OpsecTracker {
            score: base_score,
            events: Vec::new(),
            start_time: Instant::now(),
        }
    }

    pub fn deduct(&mut self, event_key: &str) -> i32 {
        if let Some((_, label, delta)) = DEDUCTIONS.iter().find(|(k, _, _)| *k == event_key) {
            self.score = (self.score + delta).max(0);
            self.events.push(OpsecEvent {
                kind: "deduction".into(),
                key: event_key.to_string(),
                label: label.to_string(),
                delta: *delta,
                score_after: self.score,
                timestamp: self.start_time.elapsed().as_secs_f64(),
            });
        }
        self.score
    }

    pub fn bonus(&mut self, event_key: &str) -> i32 {
        if let Some((_, label, delta)) = BONUSES.iter().find(|(k, _, _)| *k == event_key) {
            self.score = (self.score + delta).min(120); // allow score above 100 before clamping
            self.events.push(OpsecEvent {
                kind: "bonus".into(),
                key: event_key.to_string(),
                label: label.to_string(),
                delta: *delta,
                score_after: self.score,
                timestamp: self.start_time.elapsed().as_secs_f64(),
            });
        }
        self.score
    }

    pub fn get_rating(&self) -> String {
        if self.score >= 80 {
            "NINJA".to_string()
        } else if self.score >= 60 {
            "GHOST".to_string()
        } else if self.score >= 40 {
            "NOISY".to_string()
        } else if self.score >= 20 {
            "LOUD".to_string()
        } else {
            "BUSTED".to_string()
        }
    }

    pub fn to_dict(&self) -> OpsecTrackerData {
        OpsecTrackerData {
            score: self.score,
            rating: self.get_rating(),
            events: self.events.clone(),
        }
    }
}

/// Calculate OPSEC score based on engagement state; updates state.opsec_score
/// and state.opsec_tracker_data.
pub fn calculate_opsec_score(
    state: &mut EngagementState,
    stealth: bool,
    ua_rotation: bool,
    delays: bool,
) -> i32 {
    let mut tracker = OpsecTracker::new(100);

    // Bonuses first
    if stealth {
        tracker.bonus("stealth_mode");
    }
    if ua_rotation {
        tracker.bonus("ua_rotation");
    }
    if delays {
        tracker.bonus("delays");
    }

    // Deductions based on what was done
    if state.recon_data.has_open_ports() {
        tracker.deduct("port_scan");
    }
    if !state.recon_data.web.is_empty() {
        tracker.deduct("web_crawl");
    }
    if let Some(subs) = &state.recon_data.subdomains {
        if !subs.found.is_empty() {
            tracker.deduct("subdomain_enum");
        }
    }
    if !state.recon_data.screenshots.is_empty() {
        tracker.deduct("screenshot");
    }
    let sqli_found = state
        .web_data
        .iter()
        .any(|(_, v)| !v.sqli_findings.is_empty());
    if sqli_found {
        tracker.deduct("sqli_test");
    }
    if state
        .ad_data
        .get("ad_detected")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        tracker.deduct("ad_enum");
    }
    let waf_bypass_truthy = match &state.waf_bypass_data {
        serde_json::Value::Null => false,
        serde_json::Value::Object(m) => !m.is_empty(),
        serde_json::Value::Array(a) => !a.is_empty(),
        _ => true,
    };
    if waf_bypass_truthy {
        tracker.deduct("waf_bypass");
    }

    state.opsec_score = tracker.score;
    state.opsec_tracker_data = tracker.to_dict();
    tracker.score
}

/// Recommendations for a given OPSEC score.
pub fn get_opsec_recommendations(score: i32) -> Vec<String> {
    let mut recs: Vec<String> = Vec::new();
    if score < 80 {
        recs.push("Enable --stealth mode to add random delays between requests".to_string());
    }
    if score < 70 {
        recs.push("Use User-Agent rotation to blend with normal traffic".to_string());
    }
    if score < 50 {
        recs.push("Avoid aggressive scanning — use targeted probes only".to_string());
    }
    if score < 30 {
        recs.push("HIGH NOISE LEVEL — consider stopping to avoid detection".to_string());
    }
    recs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{Mode, PortInfo, SqliFinding, WebServiceInfo};

    #[test]
    fn test_tracker_rating_boundaries() {
        let mut t = OpsecTracker::new(100);
        assert_eq!(t.get_rating(), "NINJA");
        t.score = 79;
        assert_eq!(t.get_rating(), "GHOST");
        t.score = 59;
        assert_eq!(t.get_rating(), "NOISY");
        t.score = 39;
        assert_eq!(t.get_rating(), "LOUD");
        t.score = 19;
        assert_eq!(t.get_rating(), "BUSTED");
    }

    #[test]
    fn test_tracker_bonus_caps_at_120() {
        let mut t = OpsecTracker::new(100);
        t.bonus("stealth_mode");
        t.bonus("ua_rotation");
        t.bonus("delays");
        assert_eq!(t.score, 120);
        assert_eq!(t.events.len(), 3);
        assert_eq!(t.events[0].kind, "bonus");
    }

    #[test]
    fn test_tracker_deduct_floors_at_zero() {
        let mut t = OpsecTracker::new(10);
        let s = t.deduct("waf_bypass");
        assert_eq!(s, 0);
        assert_eq!(t.events[0].delta, -25);
        assert_eq!(t.events[0].score_after, 0);
    }

    #[test]
    fn test_calculate_opsec_empty_state() {
        let mut state = EngagementState::new("x", Mode::Pentest);
        let score = calculate_opsec_score(&mut state, false, false, false);
        assert_eq!(score, 100);
        assert_eq!(state.opsec_score, 100);
        assert_eq!(state.opsec_tracker_data.rating, "NINJA");
    }

    #[test]
    fn test_calculate_opsec_deductions() {
        let mut state = EngagementState::new("x", Mode::Pentest);
        state.recon_data.open_ports = vec![(
            80,
            PortInfo { service: "HTTP".into(), banner: String::new(), source: None },
        )];
        state.recon_data.web = vec![(80, WebServiceInfo { url: "http://x".into(), ..Default::default() })];
        state.web_data = vec![(
            "80".to_string(),
            crate::core::PortWebData {
                sqli_findings: vec![SqliFinding::default()],
                ..Default::default()
            },
        )];
        let score = calculate_opsec_score(&mut state, false, false, false);
        assert_eq!(score, 100 - 15 - 10 - 20);
        let keys: Vec<String> = state.opsec_tracker_data.events.iter().map(|e| e.key.clone()).collect();
        assert_eq!(keys, vec!["port_scan", "web_crawl", "sqli_test"]);
    }

    #[test]
    fn test_calculate_opsec_stealth_bonuses() {
        let mut state = EngagementState::new("x", Mode::Pentest);
        state.recon_data.open_ports = vec![(
            80,
            PortInfo { service: "HTTP".into(), banner: String::new(), source: None },
        )];
        let score = calculate_opsec_score(&mut state, true, true, true);
        // 100 + 20 + 10 + 10 (capped 120) - 15 = 105
        assert_eq!(score, 105);
        let rating = state.opsec_tracker_data.rating.clone();
        assert_eq!(rating, "NINJA");
    }

    #[test]
    fn test_recommendations() {
        assert_eq!(get_opsec_recommendations(90).len(), 0);
        assert_eq!(get_opsec_recommendations(75).len(), 1);
        assert_eq!(get_opsec_recommendations(60).len(), 2);
        assert_eq!(get_opsec_recommendations(40).len(), 3);
        assert_eq!(get_opsec_recommendations(10).len(), 4);
    }
}
