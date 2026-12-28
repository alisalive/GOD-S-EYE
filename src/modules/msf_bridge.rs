//! Metasploit Bridge — port of modules/msf_bridge.py.
//! Maps findings to Metasploit modules (attaches msf_module to Finding objects).

use crate::core::{EngagementState, Finding, MsfData};

/// Pattern (lowercase substring) → MSF module path.
pub const MSF_MODULE_MAP: [(&str, &str); 53] = [
    // CVE / specific vulnerabilities
    ("ms17-010", "exploit/windows/smb/ms17_010_eternalblue"),
    ("eternalblue", "exploit/windows/smb/ms17_010_eternalblue"),
    ("heartbleed", "auxiliary/scanner/ssl/openssl_heartbleed"),
    ("shellshock", "exploit/multi/http/apache_mod_cgi_bash_env_exec"),
    ("log4shell", "exploit/multi/http/log4shell_header_injection"),
    ("log4j", "exploit/multi/http/log4shell_header_injection"),
    ("struts", "exploit/multi/http/struts2_content_type_ognl"),
    ("cve-2021-44228", "exploit/multi/http/log4shell_header_injection"),
    ("cve-2014-0160", "auxiliary/scanner/ssl/openssl_heartbleed"),
    ("cve-2017-0144", "exploit/windows/smb/ms17_010_eternalblue"),
    ("cve-2021-34527", "exploit/windows/smb/ms17_010_eternalblue"),
    ("printnightmare", "exploit/windows/smb/ms17_010_eternalblue"),
    ("bluekeep", "exploit/windows/rdp/cve_2019_0708_bluekeep_rce"),
    ("cve-2019-0708", "exploit/windows/rdp/cve_2019_0708_bluekeep_rce"),
    // Default credentials
    ("ftp: anonymous", "auxiliary/scanner/ftp/anonymous"),
    ("default credentials: ftp", "auxiliary/scanner/ftp/anonymous"),
    ("default credentials: ssh", "auxiliary/scanner/ssh/ssh_login"),
    ("default credentials: http", "auxiliary/scanner/http/http_login"),
    ("default credentials: telnet", "auxiliary/scanner/telnet/telnet_login"),
    // Web vulnerabilities
    ("sql injection", "auxiliary/scanner/http/blind_sql_query"),
    ("sqli", "auxiliary/scanner/http/blind_sql_query"),
    ("xss", "auxiliary/scanner/http/xss"),
    ("lfi", "auxiliary/scanner/http/lfi"),
    ("rfi", "auxiliary/scanner/http/rfi"),
    ("ssrf", "auxiliary/scanner/http/ssrf"),
    ("rce", "exploit/multi/http/php_cgi_arg_injection"),
    ("directory traversal", "auxiliary/scanner/http/dir_traversal"),
    ("path traversal", "auxiliary/scanner/http/dir_traversal"),
    // SMB
    ("smb signing", "auxiliary/scanner/smb/smb_signing"),
    ("smb", "auxiliary/scanner/smb/smb_ms17_010"),
    ("ntlm relay", "auxiliary/server/capture/smb"),
    // LDAP
    ("ldap anonymous", "auxiliary/scanner/ldap/ldap_login"),
    ("anonymous bind", "auxiliary/scanner/ldap/ldap_login"),
    // Authentication
    ("kerberos", "auxiliary/scanner/kerberos/kerberos_enumusers"),
    ("as-rep", "auxiliary/gather/kerberos_enumusers"),
    // Network services
    ("open rdp", "auxiliary/scanner/rdp/rdp_scanner"),
    ("rdp", "auxiliary/scanner/rdp/rdp_scanner"),
    ("vnc", "auxiliary/scanner/vnc/vnc_login"),
    ("redis", "auxiliary/scanner/redis/redis_server"),
    ("mongodb", "auxiliary/scanner/mongodb/mongodb_login"),
    ("mysql", "auxiliary/scanner/mysql/mysql_login"),
    ("mssql", "auxiliary/scanner/mssql/mssql_login"),
    ("postgresql", "auxiliary/scanner/postgres/postgres_login"),
    ("elasticsearch", "auxiliary/scanner/elasticsearch/indices_enum"),
    ("memcached", "auxiliary/scanner/memcached/memcached_amp"),
    // JWT
    ("jwt", "auxiliary/scanner/http/jwt_token_manipulation"),
    ("alg: none", "auxiliary/scanner/http/jwt_token_manipulation"),
    // TLS/SSL
    ("weak ssl", "auxiliary/scanner/ssl/ssl_version"),
    ("tls", "auxiliary/scanner/ssl/ssl_version"),
    ("self-signed", "auxiliary/scanner/ssl/cert"),
    // Directory brute force hits
    ("exposed admin panel", "auxiliary/scanner/http/http_login"),
    ("exposed backup", "auxiliary/scanner/http/backup_file"),
    ("exposed config", "auxiliary/scanner/http/files_dir"),
];

/// Return MSF module path for a finding, or empty string if none found.
pub fn get_msf_module(finding: &Finding) -> String {
    let text = format!("{} {}", finding.title, finding.description).to_lowercase();
    for (pattern, module) in MSF_MODULE_MAP {
        if text.contains(pattern) {
            return module.to_string();
        }
    }
    String::new()
}

/// Attach msf_module to all findings. Returns summary {module: [titles]}.
pub fn annotate_findings_with_msf(state: &mut EngagementState) -> MsfData {
    let mut summary: Vec<(String, Vec<String>)> = Vec::new();
    for finding in state.findings.iter_mut() {
        let module = get_msf_module(finding);
        finding.msf_module = module.clone();
        if !module.is_empty() {
            if let Some(slot) = summary.iter_mut().find(|(m, _)| *m == module) {
                slot.1.push(finding.title.clone());
            } else {
                summary.push((module, vec![finding.title.clone()]));
            }
        }
    }
    let data = MsfData {
        total: summary.len(),
        modules: summary,
    };
    state.msf_data = data.clone();
    data
}

/// Annotate findings and return the MSF summary.
pub fn run_msf_bridge(state: &mut EngagementState) -> MsfData {
    annotate_findings_with_msf(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{Mode, Severity};

    #[test]
    fn test_get_msf_module_sql_injection() {
        let f = Finding::new("Possible SQL injection: id parameter", Severity::Critical, "SQL error triggered");
        assert_eq!(get_msf_module(&f), "auxiliary/scanner/http/blind_sql_query");
    }

    #[test]
    fn test_get_msf_module_case_insensitive() {
        let f = Finding::new("Log4Shell detected", Severity::Critical, "");
        assert_eq!(get_msf_module(&f), "exploit/multi/http/log4shell_header_injection");
    }

    #[test]
    fn test_get_msf_module_none() {
        let f = Finding::new("Missing security header: Permissions-Policy", Severity::Low, "absent");
        assert_eq!(get_msf_module(&f), "");
    }

    #[test]
    fn test_annotate_findings_summary() {
        let mut state = EngagementState::new("x", Mode::Pentest);
        state.add_finding(Finding::new("SMB port exposed (ransomware risk)", Severity::High, "SMB port 445"));
        state.add_finding(Finding::new("Reflected XSS: q parameter", Severity::High, "reflected"));
        state.add_finding(Finding::new("Some info finding", Severity::Info, "nothing"));
        let data = run_msf_bridge(&mut state);
        assert_eq!(data.total, 2);
        assert!(data.modules.iter().any(|(m, _)| m == "auxiliary/scanner/smb/smb_ms17_010"));
        assert!(data.modules.iter().any(|(m, _)| m == "auxiliary/scanner/http/xss"));
        assert_eq!(state.findings[2].msf_module, "");
        assert_eq!(state.msf_data.total, 2);
    }
}
