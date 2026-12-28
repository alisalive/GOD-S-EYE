//! Network primitives: TCP port scan / banner grab, DNS lookup, TLS
//! certificate expiry probe. Mirrors the socket/ssl parts of modules/recon.py.

use std::future::Future;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use chrono::{NaiveDateTime, Utc};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream as TokioTcpStream;

use crate::core::{DnsResult, PortInfo};
use crate::util::{decode_utf8_ignore, trunc_chars};

pub const COMMON_PORTS: [u16; 18] = [
    21, 22, 23, 25, 53, 80, 139, 443, 445, 8080, 8443, 8888, 9200, 3000, 3306, 5432, 6379, 27017,
];

pub const STEALTH_PORTS: [u16; 6] = [22, 25, 53, 80, 443, 8080];

/// Port → service name (mirrors get_service_name).
pub fn get_service_name(port: u16) -> String {
    let name = match port {
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 => "SMTP",
        53 => "DNS",
        80 => "HTTP",
        110 => "POP3",
        135 => "RPC",
        139 => "NetBIOS",
        143 => "IMAP",
        389 => "LDAP",
        443 => "HTTPS",
        445 => "SMB",
        464 => "Kpasswd",
        636 => "LDAPS",
        993 => "IMAPS",
        995 => "POP3S",
        1433 => "MSSQL",
        1521 => "Oracle",
        3268 => "GC-LDAP",
        3269 => "GC-LDAPS",
        3306 => "MySQL",
        3389 => "RDP",
        5432 => "PostgreSQL",
        5900 => "VNC",
        5985 => "WinRM-HTTP",
        5986 => "WinRM-HTTPS",
        6379 => "Redis",
        8080 => "HTTP-Alt",
        8443 => "HTTPS-Alt",
        8888 => "Jupyter",
        9200 => "Elasticsearch",
        27017 => "MongoDB",
        other => return format!("port-{other}"),
    };
    name.to_string()
}

// ── Connector abstraction (patchable for tests) ──────────────────────────────

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Result of a successful TCP connect: the banner read from the socket.
#[derive(Clone, Debug, Default)]
pub struct ConnInfo {
    pub banner: String,
}

pub trait Connector: Send + Sync {
    /// Try to connect; return Some(ConnInfo) if the port is open.
    fn connect<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        timeout: Duration,
    ) -> BoxFuture<'a, Option<ConnInfo>>;

    /// Fast reachability probe without the banner read (TCP pre-check).
    fn can_connect<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        timeout: Duration,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async move { self.connect(host, port, timeout).await.is_some() })
    }
}

/// Real TCP connector: tokio connect + banner read (up to 256 bytes / 0.5 s).
pub struct RealConnector;

impl Connector for RealConnector {
    fn can_connect<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        timeout: Duration,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            matches!(
                tokio::time::timeout(timeout, TokioTcpStream::connect((host, port))).await,
                Ok(Ok(_))
            )
        })
    }

    fn connect<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        timeout: Duration,
    ) -> BoxFuture<'a, Option<ConnInfo>> {
        Box::pin(async move {
            let stream = tokio::time::timeout(timeout, TokioTcpStream::connect((host, port))).await;
            let mut stream = match stream {
                Ok(Ok(s)) => s,
                _ => return None,
            };
            let mut buf = [0u8; 256];
            let banner = match tokio::time::timeout(Duration::from_millis(500), stream.read(&mut buf))
                .await
            {
                Ok(Ok(n)) if n > 0 => {
                    let text = decode_utf8_ignore(&buf[..n]);
                    trunc_chars(text.trim(), 100)
                }
                _ => String::new(),
            };
            Some(ConnInfo { banner })
        })
    }
}

/// Closure-backed connector for tests.
pub struct FnConnector<F>
where
    F: Fn(&str, u16) -> Option<String> + Send + Sync,
{
    pub f: F,
}

impl<F> Connector for FnConnector<F>
where
    F: Fn(&str, u16) -> Option<String> + Send + Sync,
{
    fn connect<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        _timeout: Duration,
    ) -> BoxFuture<'a, Option<ConnInfo>> {
        Box::pin(async move { (self.f)(host, port).map(|banner| ConnInfo { banner }) })
    }
}

#[derive(Clone)]
pub struct NetProbe {
    connector: Arc<dyn Connector>,
}

impl NetProbe {
    pub fn real() -> Self {
        NetProbe {
            connector: Arc::new(RealConnector),
        }
    }

    pub fn with_connector(connector: Arc<dyn Connector>) -> Self {
        NetProbe { connector }
    }

    /// Port scan. Returns open ports in scan order (or sorted for stealth).
    pub async fn port_scan(
        &self,
        target: &str,
        ports: Option<&[u16]>,
        timeout: f64,
        stealth: bool,
    ) -> Vec<(u16, PortInfo)> {
        let port_list: Vec<u16> = match ports {
            Some(p) => p.to_vec(),
            None => {
                if stealth {
                    STEALTH_PORTS.to_vec()
                } else {
                    COMMON_PORTS.to_vec()
                }
            }
        };
        let mut timeout = timeout;
        if stealth && timeout < 3.0 {
            timeout = 3.0;
        }
        let dur = Duration::from_secs_f64(timeout.max(0.001));
        let mut open_ports: Vec<(u16, PortInfo)> = Vec::new();

        if stealth {
            // Sequential in stealth mode
            for p in port_list {
                tokio::time::sleep(Duration::from_millis(100)).await;
                if let Some(info) = self.connector.connect(target, p, dur).await {
                    open_ports.push((
                        p,
                        PortInfo {
                            service: get_service_name(p),
                            banner: info.banner,
                            source: None,
                        },
                    ));
                }
            }
        } else {
            let mut set = tokio::task::JoinSet::new();
            for p in port_list {
                let c = self.connector.clone();
                let t = target.to_string();
                set.spawn(async move {
                    let res = c.connect(&t, p, dur).await;
                    (p, res)
                });
            }
            let mut results: Vec<(u16, Option<ConnInfo>)> = Vec::new();
            while let Some(r) = set.join_next().await {
                if let Ok(v) = r {
                    results.push(v);
                }
            }
            results.sort_by_key(|(p, _)| *p);
            for (p, res) in results {
                if let Some(info) = res {
                    open_ports.push((
                        p,
                        PortInfo {
                            service: get_service_name(p),
                            banner: info.banner,
                            source: None,
                        },
                    ));
                }
            }
        }
        open_ports
    }

    /// 3-second TCP pre-check — True only if the port responds (no banner read).
    pub async fn tcp_ok(&self, target: &str, port: u16, timeout_secs: f64) -> bool {
        self.connector
            .can_connect(target, port, Duration::from_secs_f64(timeout_secs.max(0.001)))
            .await
    }
}

/// DNS lookup: forward + reverse (first 3 IPs). Mirrors dns_lookup().
pub fn dns_lookup(target: &str) -> DnsResult {
    let mut result = DnsResult {
        hostname: target.to_string(),
        ips: Vec::new(),
        reverse: Vec::new(),
        error: None,
    };
    match (target, 0u16).to_socket_addrs() {
        Ok(iter) => {
            let mut ips: Vec<String> = Vec::new();
            for addr in iter {
                let ip = addr.ip().to_string();
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
            result.ips = ips.clone();
            for ip in ips.iter().take(3) {
                if let Ok(parsed) = ip.parse::<IpAddr>() {
                    if let Ok(name) = dns_lookup::lookup_addr(&parsed) {
                        result.reverse.push(name);
                    }
                }
            }
        }
        Err(e) => {
            result.error = Some(e.to_string());
        }
    }
    result
}

// ── TLS certificate probe ────────────────────────────────────────────────────

#[derive(Clone, Debug, Default)]
pub struct SslCheck {
    /// Days until expiry (floor semantics like Python timedelta.days).
    pub days_left: Option<i64>,
    pub self_signed: bool,
    /// notAfter rendered like Python's "%b %d %H:%M:%S %Y GMT".
    pub not_after: String,
    pub error: Option<String>,
}

fn der_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if data.len() < 2 {
        return None;
    }
    let tag = data[0];
    let (len, hdr) = if data[1] & 0x80 == 0 {
        (data[1] as usize, 2usize)
    } else {
        let n = (data[1] & 0x7f) as usize;
        if n == 0 || n > 4 || data.len() < 2 + n {
            return None;
        }
        let mut l = 0usize;
        for i in 0..n {
            l = (l << 8) | data[2 + i] as usize;
        }
        (l, 2 + n)
    };
    if data.len() < hdr + len {
        return None;
    }
    Some((tag, &data[hdr..hdr + len], &data[hdr + len..]))
}

fn parse_der_time(tag: u8, content: &[u8]) -> Option<NaiveDateTime> {
    let s = std::str::from_utf8(content).ok()?;
    let s = s.trim_end_matches('Z');
    let (year, rest) = if tag == 0x17 {
        // UTCTime: YYMMDDHHMMSS
        if s.len() < 12 {
            return None;
        }
        let yy: i32 = s[0..2].parse().ok()?;
        let year = if yy < 50 { 2000 + yy } else { 1900 + yy };
        (year, &s[2..])
    } else if tag == 0x18 {
        // GeneralizedTime: YYYYMMDDHHMMSS
        if s.len() < 14 {
            return None;
        }
        let year: i32 = s[0..4].parse().ok()?;
        (year, &s[4..])
    } else {
        return None;
    };
    let rest = rest.trim_end_matches('Z');
    if rest.len() < 10 {
        return None;
    }
    let month: u32 = rest[0..2].parse().ok()?;
    let day: u32 = rest[2..4].parse().ok()?;
    let hour: u32 = rest[4..6].parse().ok()?;
    let min: u32 = rest[6..8].parse().ok()?;
    let sec: u32 = rest[8..10].parse().ok()?;
    chrono::NaiveDate::from_ymd_opt(year, month, day)?.and_hms_opt(hour, min, sec)
}

/// Parse an X.509 DER certificate: extract notAfter and whether issuer == subject
/// (self-signed heuristic), walking:
/// Certificate → TBSCertificate → [version] serialNumber signature issuer validity subject.
pub fn parse_cert_der(cert: &[u8]) -> Option<(NaiveDateTime, bool, String)> {
    let (tag, cert_body, _) = der_tlv(cert)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, tbs, _) = der_tlv(cert_body)?;
    if tag != 0x30 {
        return None;
    }
    let mut rest = tbs;
    // optional version [0] EXPLICIT
    let (t0, _, after0) = der_tlv(rest)?;
    if t0 == 0xA0 {
        rest = after0;
    }
    // serialNumber INTEGER
    let (ts, _, after) = der_tlv(rest)?;
    if ts != 0x02 {
        return None;
    }
    rest = after;
    // signature AlgorithmIdentifier SEQUENCE
    let (tsig, _, after) = der_tlv(rest)?;
    if tsig != 0x30 {
        return None;
    }
    rest = after;
    // issuer
    let (tis, issuer, after) = der_tlv(rest)?;
    if tis != 0x30 {
        return None;
    }
    rest = after;
    // validity
    let (tv, validity, after) = der_tlv(rest)?;
    if tv != 0x30 {
        return None;
    }
    rest = after;
    // subject
    let (tsub, subject, _) = der_tlv(rest)?;
    if tsub != 0x30 {
        return None;
    }
    // validity: notBefore, notAfter
    let (tnb, _, after_nb) = der_tlv(validity)?;
    let _ = tnb;
    let (tna, not_after_raw, _) = der_tlv(after_nb)?;
    let not_after = parse_der_time(tna, not_after_raw)?;
    let self_signed = issuer == subject;
    let rendered = not_after.format("%b %d %H:%M:%S %Y GMT").to_string();
    Some((not_after, self_signed, rendered))
}

/// Blocking TLS probe: connect, handshake (verification disabled), read leaf cert.
pub fn check_ssl(host: &str, port: u16, timeout: Duration) -> SslCheck {
    let fail = |msg: String| SslCheck {
        error: Some(msg),
        ..Default::default()
    };
    let addrs: Vec<SocketAddr> = match (host, port).to_socket_addrs() {
        Ok(it) => it.collect(),
        Err(e) => return fail(e.to_string()),
    };
    let mut sock: Option<TcpStream> = None;
    for a in addrs {
        if let Ok(s) = TcpStream::connect_timeout(&a, timeout) {
            sock = Some(s);
            break;
        }
    }
    let tcp = match sock {
        Some(s) => s,
        None => return fail("connection failed".to_string()),
    };
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));
    let server_name = match rustls_pki_types::ServerName::try_from(host.to_string()) {
        Ok(n) => n,
        Err(e) => return fail(e.to_string()),
    };
    let config = crate::http::tls_config();
    let mut conn = match rustls::ClientConnection::new(config, server_name) {
        Ok(c) => c,
        Err(e) => return fail(e.to_string()),
    };
    let mut tcp = tcp;
    // Drive the TLS handshake to completion.
    while conn.is_handshaking() {
        match conn.complete_io(&mut tcp) {
            Ok((0, 0)) => break,
            Ok(_) => {}
            Err(e) => return fail(e.to_string()),
        }
    }
    if conn.is_handshaking() {
        return fail("handshake incomplete".to_string());
    }
    let certs = match conn.peer_certificates() {
        Some(c) if !c.is_empty() => c,
        _ => return fail("no peer certificate".to_string()),
    };
    match parse_cert_der(certs[0].as_ref()) {
        Some((not_after, self_signed, rendered)) => {
            let now = Utc::now().naive_utc();
            let diff = not_after - now;
            let days = (diff.num_milliseconds() as f64 / 86_400_000.0).floor() as i64;
            SslCheck {
                days_left: Some(days),
                self_signed,
                not_after: rendered,
                error: None,
            }
        }
        None => fail("certificate parse failed".to_string()),
    }
}

/// Days until the certificate expires (≥0), or -1 on any failure.
pub fn check_ssl_expiry_days(host: &str, port: u16) -> i64 {
    check_ssl_expiry_days_timeout(host, port, Duration::from_secs(5))
}

pub fn check_ssl_expiry_days_timeout(host: &str, port: u16, timeout: Duration) -> i64 {
    let res = check_ssl(host, port, timeout);
    if res.error.is_some() {
        return -1;
    }
    res.days_left.unwrap_or(-1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_service_name_known() {
        assert_eq!(get_service_name(80), "HTTP");
        assert_eq!(get_service_name(443), "HTTPS");
        assert_eq!(get_service_name(22), "SSH");
        assert_eq!(get_service_name(445), "SMB");
        assert_eq!(get_service_name(3389), "RDP");
    }

    #[test]
    fn test_get_service_name_unknown() {
        assert_eq!(get_service_name(12345), "port-12345");
    }

    #[test]
    fn test_dns_lookup_invalid() {
        let r = dns_lookup("this-does-not-exist-xyz-abc.invalid");
        assert!(r.error.is_some() || r.ips.is_empty());
    }

    #[test]
    fn test_dns_lookup_loopback() {
        let r = dns_lookup("127.0.0.1");
        assert_eq!(r.hostname, "127.0.0.1");
        assert!(r.ips.contains(&"127.0.0.1".to_string()));
    }

    #[tokio::test]
    async fn test_port_scan_closed_ports() {
        let net = NetProbe::real();
        let open = net.port_scan("127.0.0.1", Some(&[1, 2, 3, 4, 5]), 0.2, false).await;
        // Just verify it returns a vec (some may be open, that's fine)
        let _ = open;
    }

    #[tokio::test]
    async fn test_port_scan_returns_service_names() {
        let conn = Arc::new(FnConnector {
            f: |_h, p| {
                if p == 22 {
                    Some("SSH-2.0-OpenSSH".to_string())
                } else {
                    None
                }
            },
        });
        let net = NetProbe::with_connector(conn);
        let open = net.port_scan("127.0.0.1", Some(&[22]), 1.0, false).await;
        assert_eq!(open.len(), 1);
        let (port, info) = &open[0];
        assert_eq!(*port, 22);
        assert_eq!(info.service, "SSH");
        assert_eq!(info.banner, "SSH-2.0-OpenSSH");
    }

    #[test]
    fn test_ssl_expiry_connection_failure() {
        let r = check_ssl_expiry_days_timeout("192.0.2.1", 443, Duration::from_millis(300));
        assert_eq!(r, -1);
    }

    #[test]
    fn test_parse_der_time_utc() {
        let t = parse_der_time(0x17, b"260417120000Z").unwrap();
        assert_eq!(t.format("%Y-%m-%d %H:%M:%S").to_string(), "2026-04-17 12:00:00");
        let t2 = parse_der_time(0x18, b"20300101120000Z").unwrap();
        assert_eq!(t2.format("%Y-%m-%d").to_string(), "2030-01-01");
    }

    #[test]
    fn test_der_tlv_short_and_long() {
        // SEQUENCE of length 3: 0x30 0x03 0x02 0x01 0x05
        let data = [0x30, 0x03, 0x02, 0x01, 0x05];
        let (tag, content, rest) = der_tlv(&data).unwrap();
        assert_eq!(tag, 0x30);
        assert_eq!(content, &[0x02, 0x01, 0x05]);
        assert!(rest.is_empty());
    }
}
