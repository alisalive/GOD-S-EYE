//! Logger utility — port of utils/logger.py.
//! File logging with credential masking.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

use crate::util::rx;

/// Credential-masking patterns (ordered, same as Python `_MASK_PATTERNS`).
pub const MASK_PATTERNS: [(&str, &str); 8] = [
    (r#"(password["\s:=]+)[^\s'"&,;]+"#, "${1}****"),
    (r#"(passwd["\s:=]+)[^\s'"&,;]+"#, "${1}****"),
    (r#"(secret["\s:=]+)[^\s'"&,;]+"#, "${1}****"),
    (r#"(api[_-]?key["\s:=]+)[^\s'"&,;]+"#, "${1}****"),
    (r#"(token["\s:=]+)[^\s'"&,;]+"#, "${1}****"),
    (r#"(hash["\s:=]+)[a-fA-F0-9]{16,}"#, "${1}****"),
    (r#"(sk-ant-[a-zA-Z0-9\-]+)"#, "sk-ant-****"),
    (r"\b[a-fA-F0-9]{32}:[a-fA-F0-9]{32}\b", "****:****"),
];

/// Apply all masking patterns (case-insensitive) to a log message.
pub fn mask(message: &str) -> String {
    let mut out = message.to_string();
    for (pattern, replacement) in MASK_PATTERNS {
        if let Some(re) = rx(pattern, true) {
            out = re.replace_all(&out, replacement).to_string();
        }
    }
    out
}

pub struct Logger {
    pub name: String,
    file: Option<Mutex<File>>,
    log_file: Option<PathBuf>,
}

impl Logger {
    /// Create a logger writing to `<log_dir>/engagement_<ts>.log`.
    pub fn new(name: &str, log_dir: &str) -> Logger {
        let dir = PathBuf::from(log_dir);
        let _ = std::fs::create_dir_all(&dir);
        let ts = chrono::Local::now().format("%Y%m%d_%H%M%S");
        let path = dir.join(format!("engagement_{ts}.log"));
        let file = OpenOptions::new().create(true).append(true).open(&path).ok();
        Logger {
            name: name.to_string(),
            file: file.map(Mutex::new),
            log_file: Some(path),
        }
    }

    pub fn log_file(&self) -> Option<&PathBuf> {
        self.log_file.as_ref()
    }

    /// Write a formatted, masked log line.
    pub fn log(&self, level: &str, message: &str) {
        let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
        let masked = mask(message);
        let line = format!(
            "{ts} [{:<8}] {}: {masked}\n",
            level, self.name
        );
        if let Some(f) = &self.file {
            if let Ok(mut fh) = f.lock() {
                let _ = fh.write_all(line.as_bytes());
            }
        }
    }

    pub fn debug(&self, message: &str) {
        self.log("DEBUG", message);
    }
    pub fn info(&self, message: &str) {
        self.log("INFO", message);
    }
    pub fn warning(&self, message: &str) {
        self.log("WARNING", message);
    }
    pub fn error(&self, message: &str) {
        self.log("ERROR", message);
    }
}

/// Convenience: logger with the orchestrator's default name.
pub fn get_logger(name: &str, log_dir: &str) -> Logger {
    Logger::new(name, log_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mask_password() {
        assert_eq!(mask("password=hunter2"), "password=****");
        assert_eq!(mask("PASSWORD: secret123 more"), "PASSWORD: **** more");
        assert_eq!(mask(r#"passwd="abc" x"#), r#"passwd="****" x"#);
    }

    #[test]
    fn test_mask_secret_key_token() {
        assert_eq!(mask("secret=topsecret"), "secret=****");
        assert_eq!(mask("api_key=abc123"), "api_key=****");
        assert_eq!(mask("api-key: xyz"), "api-key: ****");
        assert_eq!(mask("token=abcdef"), "token=****");
    }

    #[test]
    fn test_mask_hash_and_anthropic_key() {
        assert_eq!(
            mask("hash=0123456789abcdef0123456789abcdef"),
            "hash=****"
        );
        assert_eq!(mask("key is sk-ant-api03-ABCdef123"), "key is sk-ant-****");
    }

    #[test]
    fn test_mask_ntlm_pair() {
        let h = "a".repeat(32);
        let b = "b".repeat(32);
        assert_eq!(mask(&format!("{h}:{b}")), "****:****");
    }

    #[test]
    fn test_logger_writes_masked_line() {
        let dir = std::env::temp_dir().join(format!("godseye_log_test_{}", std::process::id()));
        let logger = Logger::new("test", dir.to_str().unwrap());
        logger.info("api_key=SECRETVALUE done");
        let path = logger.log_file().unwrap().clone();
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("[INFO    ] test: api_key=**** done"));
        assert!(!content.contains("SECRETVALUE"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
