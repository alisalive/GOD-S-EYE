//! Shared helpers (python-compatible formatting, regex cache, version compare).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use regex::Regex;

type RegexCache = Mutex<HashMap<(String, bool), Option<Arc<Regex>>>>;

/// Compile a regex (cached). `ci` = Python re.IGNORECASE.
pub fn rx(pattern: &str, ci: bool) -> Option<Arc<Regex>> {
    static CACHE: OnceLock<RegexCache> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = (pattern.to_string(), ci);
    if let Some(hit) = cache.lock().unwrap().get(&key) {
        return hit.clone();
    }
    let full = if ci {
        format!("(?i){pattern}")
    } else {
        pattern.to_string()
    };
    let compiled = Regex::new(&full).ok().map(Arc::new);
    cache.lock().unwrap().insert(key, compiled.clone());
    compiled
}

/// Python `re.search(pattern, text, re.IGNORECASE)` truthiness.
pub fn re_search_ci(pattern: &str, text: &str) -> bool {
    rx(pattern, true).map(|r| r.is_match(text)).unwrap_or(false)
}

/// Python `re.search(pattern, text)` truthiness (case-sensitive).
pub fn re_search(pattern: &str, text: &str) -> bool {
    rx(pattern, false).map(|r| r.is_match(text)).unwrap_or(false)
}

/// First capture group of `re.search(pattern, text, re.I)`.
pub fn re_capture_ci(pattern: &str, text: &str) -> Option<String> {
    let r = rx(pattern, true)?;
    let caps = r.captures(text)?;
    Some(caps.get(1).map(|m| m.as_str().to_string()).unwrap_or_default())
}

/// First capture group of `re.search(pattern, text)`.
pub fn re_capture(pattern: &str, text: &str) -> Option<String> {
    let r = rx(pattern, false)?;
    let caps = r.captures(text)?;
    Some(caps.get(1).map(|m| m.as_str().to_string()).unwrap_or_default())
}

/// Decode bytes as UTF-8, skipping invalid sequences (Python `errors="ignore"`).
pub fn decode_utf8_ignore(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut rest = bytes;
    loop {
        match std::str::from_utf8(rest) {
            Ok(s) => {
                out.push_str(s);
                break;
            }
            Err(e) => {
                let valid = e.valid_up_to();
                // SAFETY-free: valid_up_to guarantees validity.
                if let Ok(s) = std::str::from_utf8(&rest[..valid]) {
                    out.push_str(s);
                }
                match e.error_len() {
                    Some(n) => rest = &rest[valid + n..],
                    None => break, // incomplete trailing sequence — drop it
                }
            }
        }
    }
    out
}

/// Python `str(value)` for a float: 9.8 -> "9.8", 0.0 -> "0.0", 10.0 -> "10.0".
pub fn py_float(v: f64) -> String {
    if v == v.trunc() && v.is_finite() {
        format!("{v:.1}")
    } else {
        format!("{v}")
    }
}

/// Python `repr()` of a list of strings: ['a', 'b'].
pub fn py_list_repr(items: &[String]) -> String {
    let mut s = String::from("[");
    for (i, it) in items.iter().enumerate() {
        if i > 0 {
            s.push_str(", ");
        }
        s.push_str(&py_str_repr(it));
    }
    s.push(']');
    s
}

/// Python `repr()` of a single string using single quotes when possible.
pub fn py_str_repr(s: &str) -> String {
    let use_double = s.contains('\'') && !s.contains('"');
    let quote = if use_double { '"' } else { '\'' };
    let mut out = String::new();
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// Truncate to at most `n` characters (Python slicing counts code points).
pub fn trunc_chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Python `urllib.parse.quote(s, safe="")` — RFC 3986 unreserved plus `_.-~`.
pub fn url_quote_strict(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}

/// Python `urllib.parse.quote(s)` with default safe='/'.
pub fn url_quote(s: &str) -> String {
    // NON_ALPHANUMERIC encodes more than quote(safe='/'); do our own byte loop.
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        let ch = b as char;
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-' | '~' | '/') {
            out.push(ch);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

/// Python report `_escape`: & < > "
pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
    out
}

/// Strip terminal control characters (ANSI escapes, C0/C1 controls) from text
/// before printing untrusted content to a terminal.
pub fn sanitize_terminal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // Drop ESC and a following CSI/OSC sequence when present.
            match chars.peek() {
                Some('[') => {
                    chars.next();
                    while let Some(&n) = chars.peek() {
                        chars.next();
                        if ('@'..='~').contains(&n) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(&n) = chars.peek() {
                        chars.next();
                        if n == '\u{7}' || n == '\u{1b}' {
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        if (c as u32) < 0x20 && c != '\n' && c != '\t' {
            continue;
        }
        if (0x7f..=0x9f).contains(&(c as u32)) {
            continue;
        }
        out.push(c);
    }
    out
}

/// Escape non-ASCII characters as \uXXXX (Python json.dumps ensure_ascii=True).
pub fn escape_non_ascii_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if (c as u32) < 0x80 {
            out.push(c);
        } else {
            let mut buf = [0u16; 2];
            for unit in c.encode_utf16(&mut buf) {
                out.push_str(&format!("\\u{:04x}", unit));
            }
        }
    }
    out
}

/// Python `json.dumps(value, indent=2)`: 2-space indent, `,` / `: ` separators,
/// non-ASCII escaped.
pub fn py_json_pretty(v: &serde_json::Value) -> String {
    let s = serde_json::to_string_pretty(v).unwrap_or_else(|_| "null".to_string());
    escape_non_ascii_json(&s)
}

/// Python `datetime.now().isoformat()` (microsecond precision, omitted if zero).
pub fn py_now_iso() -> String {
    let now = chrono::Local::now();
    let micros = now.timestamp_subsec_micros();
    let base = now.format("%Y-%m-%dT%H:%M:%S").to_string();
    if micros == 0 {
        base
    } else {
        format!("{base}.{micros:06}")
    }
}

/// Python `datetime.now().strftime("%Y-%m-%d %H:%M:%S")`.
pub fn py_now_str() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

// ── PEP 440-ish version comparison (mirrors packaging.version for common forms) ──

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pep440 {
    pub epoch: u64,
    pub release: Vec<u64>,
    pub pre: Option<(u8, u64)>,   // 0=a,1=b,2=rc
    pub post: Option<u64>,
    pub dev: Option<u64>,
}

fn pre_rank(s: &str) -> Option<u8> {
    match s {
        "a" | "alpha" => Some(0),
        "b" | "beta" => Some(1),
        "c" | "rc" | "pre" | "preview" => Some(2),
        _ => None,
    }
}

impl Pep440 {
    /// Parse a version string; returns None on invalid (like packaging InvalidVersion).
    pub fn parse(v: &str) -> Option<Pep440> {
        let s = v.trim();
        if s.is_empty() {
            return None;
        }
        let lower = s.to_ascii_lowercase();
        // epoch
        let (epoch, rest) = if let Some(idx) = lower.find('!') {
            let (e, r) = lower.split_at(idx);
            if !e.chars().all(|c| c.is_ascii_digit()) || e.is_empty() {
                return None;
            }
            (e.parse::<u64>().ok()?, &r[1..])
        } else {
            (0u64, lower.as_str())
        };
        // local version ignored (after '+')
        let rest = rest.split('+').next().unwrap_or(rest);
        // release: leading numeric segments separated by '.'
        let mut release = Vec::new();
        let mut rest = rest;
        loop {
            let mut digits_end = 0;
            for (i, c) in rest.char_indices() {
                if c.is_ascii_digit() {
                    digits_end = i + c.len_utf8();
                } else {
                    break;
                }
            }
            if digits_end == 0 {
                break;
            }
            let num: u64 = rest[..digits_end].parse().ok()?;
            release.push(num);
            rest = &rest[digits_end..];
            if let Some(r) = rest.strip_prefix('.') {
                // Only consume '.' if followed by a digit (e.g. "1.0.dev3" -> no)
                if r.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                    rest = r;
                    continue;
                }
            }
            break;
        }
        if release.is_empty() {
            return None;
        }
        let mut pre = None;
        let mut post = None;
        let mut dev = None;
        // remaining suffix: pre / post / dev (common forms: "b1", ".dev3", ".post1", "rc1", "-alpha1")
        let mut r = rest;
        // strip separators
        while r.starts_with('.') || r.starts_with('-') || r.starts_with('_') {
            r = &r[1..];
        }
        if let Some(after) = r.strip_prefix("dev") {
            let num = after
                .trim_start_matches(['.', '-', '_'])
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>();
            if num.is_empty() {
                return None;
            }
            dev = Some(num.parse().ok()?);
            r = "";
        }
        if !r.is_empty() {
            // find split between alpha prefix and digits
            let idx = r
                .find(|c: char| c.is_ascii_digit())
                .unwrap_or(r.len());
            let (alpha, numpart) = r.split_at(idx);
            let alpha_trim = alpha.trim_end_matches(['.', '-', '_']);
            if let Some(rank) = pre_rank(alpha_trim) {
                let num = numpart
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect::<String>();
                let n = if num.is_empty() { 0 } else { num.parse().ok()? };
                pre = Some((rank, n));
                r = "";
            } else if let Some(after) = alpha_trim.strip_prefix("post") {
                let num = numpart
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect::<String>();
                let n = if num.is_empty() {
                    if after.is_empty() { 0 } else { return None }
                } else {
                    num.parse().ok()?
                };
                post = Some(n);
                r = "";
            } else if alpha_trim.starts_with("rev") {
                let num = numpart
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect::<String>();
                post = Some(num.parse().ok()?);
                r = "";
            } else {
                return None;
            }
        }
        // optional dev after post (e.g. "1.0.post1.dev0") — tolerate
        if r.is_empty() {
            // nothing
        }
        Some(Pep440 {
            epoch,
            release,
            pre,
            post,
            dev,
        })
    }

    pub fn cmp_key(&self) -> (u64, Vec<u64>, u8, u64, i64, i64) {
        // Normalize release to equal length by trimming trailing zeros for comparison.
        let mut rel = self.release.clone();
        while rel.len() > 1 && *rel.last().unwrap() == 0 {
            rel.pop();
        }
        // pre: no pre (final release) sorts after any pre of same release
        let (pre_flag, pre_rank, pre_num) = match self.pre {
            Some((rank, num)) => (0u8, rank as u64, num),
            None => (1u8, 0u64, 0u64),
        };
        // post: None -> -1
        let post = match self.post {
            Some(p) => p as i64,
            None => -1,
        };
        // dev: Some(n) sorts before no-dev; None -> i64::MAX
        let dev = match self.dev {
            Some(d) => d as i64,
            None => i64::MAX,
        };
        (self.epoch, rel, pre_flag, pre_rank.wrapping_mul(1000).wrapping_add(pre_num), post, dev)
    }
}

impl PartialOrd for Pep440 {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Pep440 {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.cmp_key().cmp(&other.cmp_key())
    }
}

/// Compare two version strings using PEP 440 semantics (like `packaging.version.Version`).
/// Returns None if either string is invalid.
pub fn version_cmp(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    let va = Pep440::parse(a)?;
    let vb = Pep440::parse(b)?;
    Some(va.cmp(&vb))
}

/// Render a parsed version back to its canonical-ish string (used for
/// remediation text "Upgrade X to {version} or later").
pub fn version_string(v: &Pep440) -> String {
    let mut s = String::new();
    if v.epoch != 0 {
        s.push_str(&format!("{}!", v.epoch));
    }
    s.push_str(
        &v.release
            .iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join("."),
    );
    if let Some((rank, num)) = v.pre {
        let label = match rank {
            0 => "a",
            1 => "b",
            _ => "rc",
        };
        s.push_str(&format!("{label}{num}"));
    }
    if let Some(p) = v.post {
        s.push_str(&format!(".post{p}"));
    }
    if let Some(d) = v.dev {
        s.push_str(&format!(".dev{d}"));
    }
    s
}

/// Lowercase hex SHA-256 digest (used for SARIF fingerprints and stable ids).
pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in out {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_py_float() {
        assert_eq!(py_float(9.8), "9.8");
        assert_eq!(py_float(0.0), "0.0");
        assert_eq!(py_float(10.0), "10.0");
        assert_eq!(py_float(9.1), "9.1");
    }

    #[test]
    fn test_py_list_repr() {
        assert_eq!(
            py_list_repr(&["exp".to_string(), "sub".to_string()]),
            "['exp', 'sub']"
        );
        assert_eq!(py_list_repr(&[]), "[]");
    }

    #[test]
    fn test_url_quote() {
        assert_eq!(url_quote("<script>xss</script>"), "%3Cscript%3Exss%3C/script%3E");
        assert_eq!(url_quote_strict("a b/c"), "a%20b%2Fc");
        assert_eq!(url_quote_strict("<svg/onload=alert(1)>"), "%3Csvg%2Fonload%3Dalert%281%29%3E");
    }

    #[test]
    fn test_html_escape() {
        assert_eq!(
            html_escape("<script>alert(\"xss\")</script>"),
            "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"
        );
        assert_eq!(html_escape("a & b"), "a &amp; b");
    }

    #[test]
    fn test_version_cmp() {
        use std::cmp::Ordering::*;
        assert_eq!(version_cmp("3.7.1", "3.9.0"), Some(Less));
        assert_eq!(version_cmp("2.2.4", "3.5.0"), Some(Less));
        assert_eq!(version_cmp("3.5.0", "3.5.0"), Some(Equal));
        assert_eq!(version_cmp("1.24.0", "1.21.0"), Some(Greater));
        assert_eq!(version_cmp("2.4.49", "2.4.50"), Some(Less));
        assert_eq!(version_cmp("6.4.2", "6.4.3"), Some(Less));
        assert_eq!(version_cmp("1.0", "1.0.0"), Some(Equal));
        assert_eq!(version_cmp("bogus", "1.0"), None);
        assert_eq!(version_cmp("1.0rc1", "1.0"), Some(Less));
        assert_eq!(version_cmp("1.0.post1", "1.0"), Some(Greater));
    }

    #[test]
    fn test_decode_utf8_ignore() {
        let b = b"ab\xffcd";
        assert_eq!(decode_utf8_ignore(b), "abcd");
    }

    #[test]
    fn test_sanitize_terminal() {
        assert_eq!(sanitize_terminal("\x1b[31mred\x1b[0m"), "red");
        assert_eq!(sanitize_terminal("a\x07b"), "ab");
        assert_eq!(sanitize_terminal("keep\nnewline"), "keep\nnewline");
    }
}
