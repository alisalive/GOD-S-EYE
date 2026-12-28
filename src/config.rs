//! Config loading — port of main.py load_config (YAML with defaults).

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanConfig {
    pub timeout: f64,
    pub max_parallel_ports: u32,
    pub port_list: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AiConfig {
    pub model: String,
    pub max_tokens: u32,
    pub enabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OutputConfig {
    pub screenshots: bool,
    pub json: bool,
    pub html: bool,
    pub open_browser: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StealthConfig {
    pub min_delay: f64,
    pub max_delay: f64,
    pub rotate_ua: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PathsConfig {
    pub gods_eye: String,
    pub wordlists: String,
    pub reports: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Config {
    pub scan: ScanConfig,
    pub ai: AiConfig,
    pub output: OutputConfig,
    pub stealth: StealthConfig,
    pub paths: PathsConfig,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            scan: ScanConfig {
                timeout: 2.0,
                max_parallel_ports: 50,
                port_list: "common".to_string(),
            },
            ai: AiConfig {
                model: "claude-sonnet-4-6".to_string(),
                max_tokens: 2000,
                enabled: true,
            },
            output: OutputConfig {
                screenshots: true,
                json: true,
                html: true,
                open_browser: false,
            },
            stealth: StealthConfig {
                min_delay: 1.0,
                max_delay: 3.0,
                rotate_ua: true,
            },
            paths: PathsConfig {
                gods_eye: String::new(),
                wordlists: "./config/wordlists".to_string(),
                reports: "./reports".to_string(),
            },
        }
    }
}

fn merge_yaml(cfg: &mut Config, v: &serde_yaml::Value) {
    if let Some(s) = v.get("scan") {
        if let Some(x) = s.get("timeout").and_then(|x| x.as_f64()) {
            cfg.scan.timeout = x;
        }
        if let Some(x) = s.get("max_parallel_ports").and_then(|x| x.as_u64()) {
            cfg.scan.max_parallel_ports = x as u32;
        }
        if let Some(x) = s.get("port_list").and_then(|x| x.as_str()) {
            cfg.scan.port_list = x.to_string();
        }
    }
    if let Some(s) = v.get("ai") {
        if let Some(x) = s.get("model").and_then(|x| x.as_str()) {
            cfg.ai.model = x.to_string();
        }
        if let Some(x) = s.get("max_tokens").and_then(|x| x.as_u64()) {
            cfg.ai.max_tokens = x as u32;
        }
        if let Some(x) = s.get("enabled").and_then(|x| x.as_bool()) {
            cfg.ai.enabled = x;
        }
    }
    if let Some(s) = v.get("output") {
        if let Some(x) = s.get("screenshots").and_then(|x| x.as_bool()) {
            cfg.output.screenshots = x;
        }
        if let Some(x) = s.get("json").and_then(|x| x.as_bool()) {
            cfg.output.json = x;
        }
        if let Some(x) = s.get("html").and_then(|x| x.as_bool()) {
            cfg.output.html = x;
        }
        if let Some(x) = s.get("open_browser").and_then(|x| x.as_bool()) {
            cfg.output.open_browser = x;
        }
    }
    if let Some(s) = v.get("stealth") {
        if let Some(x) = s.get("min_delay").and_then(|x| x.as_f64()) {
            cfg.stealth.min_delay = x;
        }
        if let Some(x) = s.get("max_delay").and_then(|x| x.as_f64()) {
            cfg.stealth.max_delay = x;
        }
        if let Some(x) = s.get("rotate_ua").and_then(|x| x.as_bool()) {
            cfg.stealth.rotate_ua = x;
        }
    }
    if let Some(s) = v.get("paths") {
        if let Some(x) = s.get("gods_eye").and_then(|x| x.as_str()) {
            cfg.paths.gods_eye = x.to_string();
        }
        if let Some(x) = s.get("wordlists").and_then(|x| x.as_str()) {
            cfg.paths.wordlists = x.to_string();
        }
        if let Some(x) = s.get("reports").and_then(|x| x.as_str()) {
            cfg.paths.reports = x.to_string();
        }
    }
}

/// Load config from YAML: explicit path → ./config/config.yaml → default.
pub fn load_config(config_path: Option<&str>) -> Config {
    let mut cfg = Config::default();
    let mut candidates: Vec<String> = Vec::new();
    if let Some(p) = config_path {
        candidates.push(p.to_string());
    }
    candidates.push("config/config.yaml".to_string());
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("config").join("config.yaml").to_string_lossy().to_string());
        }
    }
    for path in candidates {
        if path.is_empty() || !std::path::Path::new(&path).is_file() {
            continue;
        }
        match std::fs::read_to_string(&path) {
            Ok(text) => match serde_yaml::from_str::<serde_yaml::Value>(&text) {
                Ok(v) => merge_yaml(&mut cfg, &v),
                Err(e) => eprintln!("Config load warning: {e}"),
            },
            Err(e) => eprintln!("Config load warning: {e}"),
        }
        break;
    }
    cfg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_defaults() {
        let c = Config::default();
        assert_eq!(c.scan.timeout, 2.0);
        assert_eq!(c.ai.model, "claude-sonnet-4-6");
        assert_eq!(c.paths.reports, "./reports");
        assert_eq!(c.stealth.min_delay, 1.0);
    }

    #[test]
    fn test_load_config_nonexistent_path_uses_defaults() {
        let c = load_config(Some("Z:/definitely/not/here.yaml"));
        assert_eq!(c.scan.timeout, 2.0);
    }

    #[test]
    fn test_load_config_merges_sections() {
        let tmp = std::env::temp_dir().join(format!("godseye_cfg_test_{}.yaml", std::process::id()));
        std::fs::write(
            &tmp,
            "scan:\n  timeout: 5.0\npaths:\n  reports: ./out\n  gods_eye: \"C:/ge\"\nstealth:\n  max_delay: 9.0\n",
        )
        .unwrap();
        let c = load_config(Some(tmp.to_str().unwrap()));
        assert_eq!(c.scan.timeout, 5.0);
        assert_eq!(c.scan.max_parallel_ports, 50); // untouched default
        assert_eq!(c.paths.reports, "./out");
        assert_eq!(c.paths.gods_eye, "C:/ge");
        assert_eq!(c.stealth.max_delay, 9.0);
        assert_eq!(c.stealth.min_delay, 1.0);
        let _ = std::fs::remove_file(tmp);
    }

    #[test]
    fn test_load_repo_config_yaml() {
        // Running from the crate root: config/config.yaml doesn't exist in the crate,
        // but ../gh-audit doesn't either — defaults must be kept without panic.
        let c = load_config(None);
        assert!(!c.ai.model.is_empty());
    }
}
