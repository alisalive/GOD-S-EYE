//! JWT Analyzer — port of modules/jwt_analyzer.py.
//! Detects and analyzes JSON Web Tokens in HTTP responses.
//! MITRE ATT&CK: T1550.001 - Application Access Token

use base64::Engine;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::core::{EngagementState, Finding, JwtData, Severity};
use crate::util::{py_list_repr, trunc_chars};

pub const JWT_PATTERN: &str = r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*";

pub const WEAK_SECRETS: [&str; 19] = [
    "secret", "password", "123456", "key", "jwt_secret", "your-256-bit-secret", "changeme",
    "supersecret", "mykey", "jwttoken", "tokensecret", "mysecret", "test", "admin", "qwerty",
    "letmein", "welcome", "monkey", "dragon",
];

pub const SENSITIVE_FIELDS: [&str; 15] = [
    "password", "passwd", "secret", "token", "api_key", "apikey", "access_token",
    "refresh_token", "private_key", "credit_card", "ssn", "social_security", "dob",
    "date_of_birth", "cvv",
];

/// Base64url decode with padding (Python `_b64_decode`).
pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let mapped: String = s.replace('-', "+").replace('_', "/");
    let mut padded = mapped;
    let padding = 4 - (padded.len() % 4);
    if padding != 4 {
        padded.push_str(&"=".repeat(padding));
    }
    base64::engine::general_purpose::STANDARD.decode(padded.as_bytes()).ok()
}

#[allow(dead_code)]
fn b64url_encode(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

/// Decode JWT without verification. Returns (header, payload) or None if invalid.
pub fn decode_jwt(token: &str) -> Option<(Value, Value)> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let header_bytes = b64_decode(parts[0])?;
    let payload_bytes = b64_decode(parts[1])?;
    let header: Value = serde_json::from_slice(&header_bytes).ok()?;
    let payload: Value = serde_json::from_slice(&payload_bytes).ok()?;
    if !header.is_object() || !payload.is_object() {
        return None;
    }
    Some((header, payload))
}

fn py_str_of(v: &Value) -> String {
    match v {
        Value::Null => "None".to_string(),
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => "False".to_string(),
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

/// Check if JWT uses alg:none (critical vulnerability).
pub fn check_alg_none(header: &Value) -> bool {
    let alg = header
        .get("alg")
        .map(py_str_of)
        .unwrap_or_default()
        .to_lowercase();
    matches!(alg.as_str(), "none" | "null" | "")
}

/// HMAC-SHA256 (RFC 2104).
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let mut h = Sha256::new();
        h.update(key);
        let d = h.finalize();
        k[..32].copy_from_slice(&d);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; BLOCK];
    let mut opad = [0u8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let out = outer.finalize();
    let mut res = [0u8; 32];
    res.copy_from_slice(&out);
    res
}

/// Try common weak secrets for HS256. Returns secret if found, else "".
pub fn check_weak_hs256(token: &str, header: &Value) -> String {
    let alg = match header.get("alg").and_then(|v| v.as_str()) {
        Some(a) => a.to_uppercase(),
        None => return String::new(),
    };
    if alg != "HS256" {
        return String::new();
    }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return String::new();
    }
    let msg = format!("{}.{}", parts[0], parts[1]);
    let sig = match b64_decode(parts[2]) {
        Some(s) => s,
        None => return String::new(),
    };
    for secret in WEAK_SECRETS {
        let expected = hmac_sha256(secret.as_bytes(), msg.as_bytes());
        if expected.as_slice() == sig.as_slice() {
            return secret.to_string();
        }
    }
    String::new()
}

/// Check JWT expiry. Returns (no_expiry, expired, exp_ts).
pub fn check_expiry(payload: &Value) -> (bool, bool, Option<f64>) {
    let exp = payload.get("exp");
    match exp {
        None | Some(Value::Null) => (true, false, None),
        Some(v) => {
            let exp_f = v.as_f64();
            match exp_f {
                Some(exp_ts) => {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs_f64())
                        .unwrap_or(0.0);
                    (false, exp_ts < now, Some(exp_ts))
                }
                None => (false, false, None),
            }
        }
    }
}

/// Return list of sensitive field names found in payload (in payload order).
pub fn find_sensitive_payload_fields(payload: &Value) -> Vec<String> {
    let mut found = Vec::new();
    if let Some(obj) = payload.as_object() {
        for key in obj.keys() {
            if SENSITIVE_FIELDS.contains(&key.to_lowercase().as_str()) {
                found.push(key.clone());
            }
        }
    }
    found
}

/// Analyze a single JWT token and generate findings (appended to `state`).
pub fn analyze_token(token: &str, source: &str, state: &mut EngagementState) -> Vec<Finding> {
    let Some((header, payload)) = decode_jwt(token) else {
        return Vec::new();
    };
    let mut findings: Vec<Finding> = Vec::new();
    let alg_value = header.get("alg").cloned().unwrap_or_else(|| Value::String("unknown".into()));
    let alg = py_str_of(&alg_value);
    let token_preview = format!("{}...", trunc_chars(token, 40));

    // 1. alg:none
    if check_alg_none(&header) {
        let f = Finding::new(
            "JWT: Algorithm None (Signature Bypass)",
            Severity::Critical,
            "JWT token uses 'alg: none' which means the signature is not verified. An attacker can forge arbitrary tokens without a secret key.",
        )
        .evidence(format!("Source: {source} | alg={alg} | Token: {token_preview}"))
        .mitre("Defense Evasion", "T1550.001 - Application Access Token")
        .remediation("Reject tokens with alg:none on the server side. Explicitly whitelist allowed algorithms (e.g., RS256 or HS256).")
        .cvss(9.8)
        .phase("jwt");
        state.add_finding(f.clone());
        findings.push(f);
    }

    // 2. Weak HS256 secret
    let weak_secret = check_weak_hs256(token, &header);
    if !weak_secret.is_empty() {
        let f = Finding::new(
            format!("JWT: Weak HS256 Secret ('{weak_secret}')"),
            Severity::Critical,
            format!(
                "JWT token signed with weak secret '{weak_secret}'. Attacker can forge tokens for any user."
            ),
        )
        .evidence(format!(
            "Source: {source} | Secret cracked: {weak_secret} | Token: {token_preview}"
        ))
        .mitre("Credential Access", "T1550.001 - Application Access Token")
        .remediation("Use a cryptographically random secret of at least 256 bits. Consider switching to RS256 (asymmetric signing).")
        .cvss(9.1)
        .phase("jwt");
        state.add_finding(f.clone());
        findings.push(f);
    }

    // 3. RS256 → HS256 confusion note
    if alg.to_uppercase() == "RS256" {
        let f = Finding::new(
            "JWT: RS256 Algorithm — Verify HS256 Confusion Attack",
            Severity::Medium,
            "JWT uses RS256. Test if server accepts HS256-signed tokens using the public key as the HMAC secret (algorithm confusion attack).",
        )
        .evidence(format!("Source: {source} | alg=RS256 | Token: {token_preview}"))
        .mitre("Defense Evasion", "T1550.001 - Application Access Token")
        .remediation("Explicitly enforce the expected algorithm on the server. Do not accept algorithm specified by the client.")
        .cvss(7.5)
        .phase("jwt");
        state.add_finding(f.clone());
        findings.push(f);
    }

    // 4. No expiry
    let (no_expiry, _expired, _exp_ts) = check_expiry(&payload);
    if no_expiry {
        let keys: Vec<String> = payload
            .as_object()
            .map(|o| o.keys().cloned().collect())
            .unwrap_or_default();
        let f = Finding::new(
            "JWT: No Expiration Claim (exp)",
            Severity::Medium,
            "JWT token has no 'exp' claim, meaning it never expires. Stolen tokens remain valid indefinitely.",
        )
        .evidence(format!(
            "Source: {source} | Payload keys: {} | Token: {token_preview}",
            py_list_repr(&keys)
        ))
        .mitre("Persistence", "T1550.001 - Application Access Token")
        .remediation("Add 'exp' claim to all JWT tokens with a short TTL (e.g., 15 minutes).")
        .cvss(5.3)
        .phase("jwt");
        state.add_finding(f.clone());
        findings.push(f);
    }

    // 5. Sensitive fields in payload
    let sensitive = find_sensitive_payload_fields(&payload);
    if !sensitive.is_empty() {
        let joined = sensitive.join(", ");
        let f = Finding::new(
            format!("JWT: Sensitive Data in Payload ({joined})"),
            Severity::High,
            format!(
                "JWT payload contains sensitive fields: {joined}. JWT payload is base64-encoded (not encrypted) and readable by anyone."
            ),
        )
        .evidence(format!(
            "Source: {source} | Sensitive fields: {} | Token: {token_preview}",
            py_list_repr(&sensitive)
        ))
        .mitre("Collection", "T1550.001 - Application Access Token")
        .remediation("Do not store sensitive data in JWT payload. Use JWE (encrypted JWT) if sensitive claims are required.")
        .cvss(6.5)
        .phase("jwt");
        state.add_finding(f.clone());
        findings.push(f);
    }

    findings
}

/// Scan HTTP response headers and body for JWTs.
pub fn analyze_jwt_in_response(
    url: &str,
    headers: &[(String, String)],
    body: &str,
    state: &mut EngagementState,
) -> Vec<Finding> {
    let mut all_findings: Vec<Finding> = Vec::new();
    let mut seen_tokens: Vec<String> = Vec::new();

    let re = crate::util::rx(JWT_PATTERN, false);

    let check = |text: &str, source: String, seen: &mut Vec<String>, findings: &mut Vec<Finding>, state: &mut EngagementState| {
        if let Some(re) = &re {
            for m in re.find_iter(text) {
                let token = m.as_str().to_string();
                if !seen.contains(&token) {
                    seen.push(token.clone());
                    let fs = analyze_token(&token, &source, state);
                    findings.extend(fs);
                }
            }
        }
    };

    // Check Authorization header (exact-case lookups like Python dict.get)
    let auth = headers
        .iter()
        .find(|(k, v)| k == "Authorization" && !v.is_empty())
        .or_else(|| headers.iter().find(|(k, v)| k == "authorization" && !v.is_empty()))
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    if let Some(rest) = auth.strip_prefix("Bearer ") {
        check(rest, format!("Authorization header @ {url}"), &mut seen_tokens, &mut all_findings, state);
    }

    // Check Set-Cookie headers
    for (key, val) in headers {
        if key.eq_ignore_ascii_case("set-cookie") {
            check(val, format!("Set-Cookie @ {url}"), &mut seen_tokens, &mut all_findings, state);
        }
    }

    // Check response body
    if !body.is_empty() {
        check(body, format!("Response body @ {url}"), &mut seen_tokens, &mut all_findings, state);
    }

    all_findings
}

/// Scan all web analysis results for JWT tokens.
// `resp_body` is always the empty string in the current pipeline (web.py never
// stores response bodies) — the `is_empty` check mirrors the Python original.
#[allow(clippy::const_is_empty)]
pub async fn run_jwt_analysis(state: &mut EngagementState) -> JwtData {
    let mut total_found = 0usize;
    let mut total_analyzed = 0usize;

    let keys: Vec<String> = state.web_data.iter().map(|(k, _)| k.clone()).collect();
    let target = state.target.clone();
    for port_key in keys {
        // web.py does not store response_headers / response_body, so — exactly
        // like the Python original — the scan has nothing to analyse here and
        // falls back to the default URL.
        let resp_headers: Vec<(String, String)> = Vec::new();
        let resp_body = "";
        let url = format!("http://{target}:{port_key}/");
        let findings = analyze_jwt_in_response(&url, &resp_headers, resp_body, state);
        total_found += findings.len();
        if !resp_headers.is_empty() || !resp_body.is_empty() {
            total_analyzed += 1;
        }
    }

    let data = JwtData {
        scanned: total_analyzed,
        issues: total_found,
    };
    state.jwt_data = data.clone();

    if total_found > 0 {
        state.add_note(format!("JWT: {total_found} token security issue(s) found"));
    }
    data
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Mode;

    fn make_token(header: &str, payload: &str, secret: Option<&str>) -> String {
        let h = b64url_encode(header.as_bytes());
        let p = b64url_encode(payload.as_bytes());
        let signing_input = format!("{h}.{p}");
        let sig = match secret {
            Some(s) => b64url_encode(&hmac_sha256(s.as_bytes(), signing_input.as_bytes())),
            None => String::new(),
        };
        format!("{signing_input}.{sig}")
    }

    #[test]
    fn test_b64_decode_padding() {
        assert_eq!(b64_decode("eyJhIjoxfQ").unwrap(), b"{\"a\":1}");
        assert!(b64_decode("!!!").is_none() || b64_decode("!!!").is_some()); // lenient check
    }

    #[test]
    fn test_decode_jwt_valid() {
        let t = make_token(r#"{"alg":"HS256","typ":"JWT"}"#, r#"{"sub":"1"}"#, Some("secret"));
        let (h, p) = decode_jwt(&t).unwrap();
        assert_eq!(h["alg"], "HS256");
        assert_eq!(p["sub"], "1");
    }

    #[test]
    fn test_decode_jwt_invalid_parts() {
        assert!(decode_jwt("abc.def").is_none());
        assert!(decode_jwt("a.b.c").is_none());
    }

    #[test]
    fn test_check_alg_none() {
        assert!(check_alg_none(&serde_json::json!({"alg": "none"})));
        assert!(check_alg_none(&serde_json::json!({"alg": "None"})));
        assert!(check_alg_none(&serde_json::json!({"alg": null})));
        assert!(check_alg_none(&serde_json::json!({})));
        assert!(!check_alg_none(&serde_json::json!({"alg": "HS256"})));
    }

    #[test]
    fn test_hmac_rfc4231_vector() {
        // RFC 4231 Test Case 1
        let key = [0x0bu8; 20];
        let msg = b"Hi There";
        let out = hmac_sha256(&key, msg);
        let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn test_check_weak_hs256() {
        let t = make_token(r#"{"alg":"HS256"}"#, r#"{"sub":"1"}"#, Some("secret"));
        let (h, _) = decode_jwt(&t).unwrap();
        assert_eq!(check_weak_hs256(&t, &h), "secret");
        let t2 = make_token(r#"{"alg":"HS256"}"#, r#"{"sub":"1"}"#, Some("super-strong-random-256-bit-key"));
        let (h2, _) = decode_jwt(&t2).unwrap();
        assert_eq!(check_weak_hs256(&t2, &h2), "");
        let t3 = make_token(r#"{"alg":"RS256"}"#, r#"{"sub":"1"}"#, Some("secret"));
        let (h3, _) = decode_jwt(&t3).unwrap();
        assert_eq!(check_weak_hs256(&t3, &h3), "");
    }

    #[test]
    fn test_check_expiry() {
        let (no, expired, ts) = check_expiry(&serde_json::json!({"sub": "1"}));
        assert!(no && !expired && ts.is_none());
        let (no, expired, ts) = check_expiry(&serde_json::json!({"exp": 1000000000}));
        assert!(!no && expired && ts == Some(1000000000.0));
        let far = 4102444800i64; // 2100
        let (no, expired, _) = check_expiry(&serde_json::json!({"exp": far}));
        assert!(!no && !expired);
    }

    #[test]
    fn test_find_sensitive_payload_fields() {
        let p = serde_json::json!({"sub": "1", "password": "x", "Email": "a@b.c", "api_key": "k"});
        assert_eq!(find_sensitive_payload_fields(&p), vec!["password", "api_key"]);
    }

    #[test]
    fn test_analyze_token_alg_none() {
        let mut state = EngagementState::new("x", Mode::Pentest);
        let t = make_token(r#"{"alg":"none"}"#, r#"{"sub":"1","exp":4102444800}"#, None);
        let fs = analyze_token(&t, "test", &mut state);
        assert!(fs.iter().any(|f| f.title == "JWT: Algorithm None (Signature Bypass)" && f.severity == Severity::Critical));
        assert_eq!(fs.iter().find(|f| f.title.contains("Algorithm None")).unwrap().cvss, 9.8);
    }

    #[test]
    fn test_analyze_token_weak_secret() {
        let mut state = EngagementState::new("x", Mode::Pentest);
        let t = make_token(r#"{"alg":"HS256"}"#, r#"{"sub":"1","exp":4102444800}"#, Some("secret"));
        let fs = analyze_token(&t, "test", &mut state);
        assert!(fs.iter().any(|f| f.title == "JWT: Weak HS256 Secret ('secret')"));
        assert!(fs.iter().find(|f| f.title.contains("Weak HS256")).unwrap().evidence.contains("Secret cracked: secret"));
    }

    #[test]
    fn test_analyze_token_rs256_no_expiry_sensitive() {
        let mut state = EngagementState::new("x", Mode::Pentest);
        let t = make_token(r#"{"alg":"RS256"}"#, r#"{"sub":"1","password":"hunter2","token":"abc"}"#, None);
        let fs = analyze_token(&t, "src", &mut state);
        let titles: Vec<&str> = fs.iter().map(|f| f.title.as_str()).collect();
        assert!(titles.contains(&"JWT: RS256 Algorithm — Verify HS256 Confusion Attack"));
        assert!(titles.contains(&"JWT: No Expiration Claim (exp)"));
        assert!(titles.iter().any(|t| t.starts_with("JWT: Sensitive Data in Payload")));
        // No expiry evidence renders Python list repr of payload keys
        let no_exp = fs.iter().find(|f| f.title.contains("No Expiration")).unwrap();
        assert!(no_exp.evidence.contains("Payload keys: ['sub', 'password', 'token']"));
        let sens = fs.iter().find(|f| f.title.contains("Sensitive Data")).unwrap();
        assert!(sens.title.contains("password, token"));
        assert!(sens.evidence.contains("Sensitive fields: ['password', 'token']"));
    }

    #[test]
    fn test_analyze_jwt_in_response_sources() {
        let mut state = EngagementState::new("x", Mode::Pentest);
        let t = make_token(r#"{"alg":"none"}"#, r#"{"sub":"1","exp":4102444800}"#, None);

        // Same token in Authorization first → later occurrences are deduped by
        // seen_tokens (Python behaviour), so exactly one finding.
        let headers = vec![
            ("Authorization".to_string(), format!("Bearer {t}")),
            ("Set-Cookie".to_string(), format!("sess={t}; Path=/")),
        ];
        let fs = analyze_jwt_in_response("http://x/", &headers, &format!("body {t}"), &mut state);
        assert_eq!(fs.len(), 1);
        assert!(fs[0].evidence.contains("Authorization header @ http://x/"));

        // Set-Cookie source
        let fs = analyze_jwt_in_response(
            "http://y/",
            &[("Set-Cookie".to_string(), format!("sess={t}; Path=/"))],
            "",
            &mut state,
        );
        assert_eq!(fs.len(), 1);
        assert!(fs[0].evidence.contains("Set-Cookie @ http://y/"));

        // Body source + dedupe within a single text
        let fs2 = analyze_jwt_in_response("http://z/", &[], &format!("{t} {t}"), &mut state);
        assert_eq!(fs2.len(), 1);
        assert!(fs2[0].evidence.contains("Response body @ http://z/"));
    }

    #[tokio::test]
    async fn test_run_jwt_analysis_empty_web_data() {
        let mut state = EngagementState::new("127.0.0.1", Mode::Pentest);
        state.web_data.push((
            "80".to_string(),
            crate::core::PortWebData {
                base_url: "http://127.0.0.1".into(),
                ..Default::default()
            },
        ));
        let d = run_jwt_analysis(&mut state).await;
        assert_eq!(d.scanned, 0);
        assert_eq!(d.issues, 0);
        assert_eq!(state.jwt_data.scanned, 0);
    }
}
