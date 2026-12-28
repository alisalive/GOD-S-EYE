//! Async HTTP layer.
//!
//! `ring` is the only crypto backend compiled in (no aws-lc-rs); rustls marks
//! its provider accessor deprecated for lacking post-quantum algorithms, which
//! is irrelevant for a scanner that intentionally accepts any certificate.
#![allow(deprecated)]
//!
//! All network I/O goes through the object-safe [`Transport`] trait so tests can
//! plug in scripted mock responses (mirrors the aiohttp session mocks of the
//! Python test-suite). The real transport wraps `ureq` (rustls) and runs the
//! blocking call on tokio's blocking pool.

use std::collections::VecDeque;
use std::future::Future;
use std::io::Read;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use crate::scope::Scope;
use crate::util::decode_utf8_ignore;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Default User-Agent used by the Python scanner sessions.
pub const DEFAULT_UA: &str = "Mozilla/5.0 (compatible; SecurityScanner/1.0)";

/// Rotating User-Agents used by the deep-scan engine and stealth mode.
pub const STEALTH_USER_AGENTS: [&str; 10] = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:123.0) Gecko/20100101 Firefox/123.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_3_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.3.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:123.0) Gecko/20100101 Firefox/123.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36 Edg/122.0.0.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.3 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36 OPR/107.0.0.0",
];

/// Default maximum response body we will read (5 MiB) — bounds memory on hostile servers.
pub const DEFAULT_MAX_BODY: usize = 5 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub timeout: Duration,
    pub follow_redirects: bool,
    pub user_agent: Option<String>,
    pub max_body: usize,
    /// Scope guard attached by `HttpClient::send` (redirect containment).
    pub scope: Option<Arc<Scope>>,
}

impl HttpRequest {
    pub fn get(url: impl Into<String>) -> Self {
        HttpRequest {
            method: "GET".into(),
            url: url.into(),
            headers: Vec::new(),
            body: None,
            timeout: Duration::from_secs(10),
            follow_redirects: true,
            user_agent: None,
            max_body: DEFAULT_MAX_BODY,
            scope: None,
        }
    }

    pub fn head(url: impl Into<String>) -> Self {
        let mut r = Self::get(url);
        r.method = "HEAD".into();
        r
    }

    /// POST with a JSON body (used by the AI engine / API calls).
    pub fn post_json(url: impl Into<String>, body: impl Into<Vec<u8>>) -> Self {
        let mut r = Self::get(url);
        r.method = "POST".into();
        r.body = Some(body.into());
        r.headers
            .push(("Content-Type".to_string(), "application/json".to_string()));
        r
    }

    pub fn timeout_secs(mut self, secs: f64) -> Self {
        self.timeout = Duration::from_secs_f64(secs.max(0.001));
        self
    }

    pub fn timeout(mut self, d: Duration) -> Self {
        self.timeout = d;
        self
    }

    pub fn follow(mut self, b: bool) -> Self {
        self.follow_redirects = b;
        self
    }

    pub fn header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.headers.push((k.into(), v.into()));
        self
    }

    pub fn user_agent(mut self, ua: impl Into<String>) -> Self {
        self.user_agent = Some(ua.into());
        self
    }

    pub fn max_body(mut self, n: usize) -> Self {
        self.max_body = n;
        self
    }
}

#[derive(Clone, Debug, Default)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub set_cookies: Vec<String>,
    pub final_url: String,
    pub error: Option<String>,
}

impl HttpResponse {
    pub fn new(status: u16, headers: Vec<(String, String)>, body: impl Into<Vec<u8>>) -> Self {
        let set_cookies = headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .map(|(_, v)| v.clone())
            .collect();
        HttpResponse {
            status,
            headers,
            body: body.into(),
            set_cookies,
            final_url: String::new(),
            error: None,
        }
    }

    pub fn status_body(status: u16, body: &str) -> Self {
        HttpResponse::new(status, Vec::new(), body.as_bytes().to_vec())
    }

    pub fn error(msg: impl Into<String>) -> Self {
        HttpResponse {
            error: Some(msg.into()),
            ..Default::default()
        }
    }

    pub fn with_header(mut self, k: &str, v: &str) -> Self {
        if k.eq_ignore_ascii_case("set-cookie") {
            self.set_cookies.push(v.to_string());
        }
        self.headers.push((k.to_string(), v.to_string()));
        self
    }

    pub fn with_url(mut self, url: &str) -> Self {
        self.final_url = url.to_string();
        self
    }

    /// Case-insensitive header lookup; first non-empty value wins.
    pub fn header(&self, name: &str) -> Option<&str> {
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case(name) && !v.is_empty() {
                return Some(v.as_str());
            }
        }
        None
    }

    pub fn header_or_empty(&self, name: &str) -> String {
        self.header(name).unwrap_or("").to_string()
    }

    /// Exact-match lookup mimicking Python `_hget` on a plain dict: tries
    /// key / key.lower() / key.upper() exact spellings only, first non-empty wins.
    pub fn header_exact_variants(&self, key: &str) -> Option<&str> {
        let variants = [key.to_string(), key.to_lowercase(), key.to_uppercase()];
        for variant in &variants {
            for (k, v) in &self.headers {
                if k == variant && !v.is_empty() {
                    return Some(v.as_str());
                }
            }
        }
        None
    }

    pub fn header_all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    pub fn has_header(&self, name: &str) -> bool {
        self.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
    }

    /// Decoded body text (UTF-8, invalid sequences skipped like Python errors="ignore").
    pub fn text(&self) -> String {
        decode_utf8_ignore(&self.body)
    }

    /// Header names (lowercase) set — for `{k.lower() for k in headers}` checks.
    pub fn header_names_lower(&self) -> Vec<String> {
        self.headers.iter().map(|(k, _)| k.to_lowercase()).collect()
    }

    /// Python `dict(resp.headers)` → Vec of (original-ish name, value). With
    /// lowercase names from ureq the name is lowercase; duplicate keys keep
    /// the last value like a dict comprehension would.
    pub fn to_header_pairs_lower_last_wins(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        for (k, v) in &self.headers {
            let lk = k.to_lowercase();
            if let Some(slot) = out.iter_mut().find(|(ek, _)| *ek == lk) {
                slot.1 = v.clone();
            } else {
                out.push((lk, v.clone()));
            }
        }
        out
    }

    /// Python `str(resp.headers)` rendering for the fallback fingerprint.
    /// aiohttp headers are a CIMultiDictProxy whose str() is
    /// `<CIMultiDictProxy('Server': 'nginx/1.18.0', ...)>` — quoted keys mean
    /// the "Header: Value" regexes in TECH_FINGERPRINTS never match headers
    /// (same as the Python original). ureq lowercases names, so restore
    /// conventional Title-Case for the rendering.
    pub fn header_py_dict_str(&self) -> String {
        let pairs = self.to_header_pairs_lower_last_wins();
        let mut s = String::from("<CIMultiDictProxy(");
        for (i, (k, v)) in pairs.iter().enumerate() {
            if i > 0 {
                s.push_str(", ");
            }
            let title_case: String = k
                .split('-')
                .map(|part| {
                    let mut c = part.chars();
                    match c.next() {
                        Some(first) => first.to_uppercase().collect::<String>() + c.as_str(),
                        None => String::new(),
                    }
                })
                .collect::<Vec<_>>()
                .join("-");
            s.push_str(&crate::util::py_str_repr(&title_case));
            s.push_str(": ");
            s.push_str(&crate::util::py_str_repr(v));
        }
        s.push_str(")>");
        s
    }
}

pub trait Transport: Send + Sync {
    fn send<'a>(&'a self, req: HttpRequest) -> BoxFuture<'a, HttpResponse>;
}

pub struct RealTransport;

impl Transport for RealTransport {
    fn send<'a>(&'a self, req: HttpRequest) -> BoxFuture<'a, HttpResponse> {
        Box::pin(async move { tokio::task::spawn_blocking(move || real_send(req)).await.unwrap_or_else(|e| HttpResponse::error(format!("join error: {e}"))) })
    }
}

/// Build (once) the rustls client config used by the scanner: certificate
/// verification is intentionally disabled because pentest targets routinely
/// use self-signed certificates (same as Python aiohttp ssl=False).
pub fn tls_config() -> Arc<rustls::ClientConfig> {
    static CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let _ = (*provider).clone().install_default();
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("ring provider supports default TLS versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
            .with_no_client_auth();
        Arc::new(cfg)
    })
    .clone()
}

#[derive(Debug)]
struct NoCertVerifier;

impl rustls::client::danger::ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        let provider = rustls::crypto::ring::default_provider();
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        let provider = rustls::crypto::ring::default_provider();
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Per-(timeout, redirect-policy) agent cache: reuses ureq's connection pool so
/// repeated requests to the same host keep their TCP connection alive.
fn agent_for(timeout: Duration, follow_redirects: bool) -> ureq::Agent {
    static CACHE: OnceLock<Mutex<std::collections::HashMap<(u64, bool), ureq::Agent>>> =
        OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
    let key = (timeout.as_millis() as u64, follow_redirects);
    if let Some(a) = cache.lock().ok().and_then(|m| m.get(&key).cloned()) {
        return a;
    }
    let agent = ureq::AgentBuilder::new()
        .timeout(timeout)
        .timeout_connect(timeout)
        .redirects(if follow_redirects { 10 } else { 0 })
        .tls_config(tls_config())
        .build();
    if let Ok(mut m) = cache.lock() {
        m.insert(key, agent.clone());
    }
    agent
}

/// Resolve a `Location` header against the current URL (pure helper, tested).
pub(crate) fn resolve_redirect(current_url: &str, location: &str) -> Option<String> {
    let base = url::Url::parse(current_url).ok()?;
    let next = base.join(location.trim()).ok()?;
    match next.scheme() {
        "http" | "https" => Some(next.to_string()),
        _ => None,
    }
}

fn real_send(req: HttpRequest) -> HttpResponse {
    let Some(scope) = req.scope.clone() else {
        return real_send_single(&req);
    };
    if let Err(e) = scope.check_url(&req.url) {
        return HttpResponse::error(format!("scope guard blocked request: {e}"));
    }
    if !req.follow_redirects {
        return real_send_single(&req);
    }
    // Manual redirect following with scope containment: every hop's target
    // host is checked against the scope before the follow-up request is sent.
    let mut current = req.clone();
    current.follow_redirects = false;
    let mut hops = 0usize;
    loop {
        let resp = real_send_single(&current);
        if resp.error.is_some() || !(300..400).contains(&resp.status) {
            return resp;
        }
        let Some(location) = resp.header("location").map(|v| v.to_string()) else {
            return resp;
        };
        if hops >= 10 {
            return HttpResponse {
                error: Some("too many redirects (max 10)".to_string()),
                ..resp
            };
        }
        let Some(next_url) = resolve_redirect(&current.url, &location) else {
            return resp;
        };
        if let Err(e) = scope.check_url(&next_url) {
            return HttpResponse {
                error: Some(format!("scope guard blocked redirect: {e}")),
                ..resp
            };
        }
        hops += 1;
        let mut next = current.clone();
        next.url = next_url;
        if resp.status == 303
            || ((resp.status == 301 || resp.status == 302)
                && next.method != "GET"
                && next.method != "HEAD")
        {
            next.method = "GET".to_string();
            next.body = None;
        }
        current = next;
    }
}

fn real_send_single(req: &HttpRequest) -> HttpResponse {
    if !req.url.starts_with("http://") && !req.url.starts_with("https://") {
        return HttpResponse::error(format!("unsupported URL scheme: {}", req.url));
    }
    let agent = agent_for(req.timeout, req.follow_redirects);
    let mut r = agent.request(&req.method, &req.url);
    for (k, v) in &req.headers {
        r = r.set(k, v);
    }
    if let Some(ua) = &req.user_agent {
        r = r.set("User-Agent", ua);
    }
    let call_result = match &req.body {
        Some(body) => r.send_bytes(body),
        None => r.call(),
    };
    let resp = match call_result {
        Ok(resp) => resp,
        Err(ureq::Error::Status(_code, resp)) => resp,
        Err(ureq::Error::Transport(t)) => {
            return HttpResponse {
                final_url: req.url.clone(),
                error: Some(t.to_string()),
                ..Default::default()
            }
        }
    };
    let status = resp.status();
    let final_url = resp.get_url().to_string();
    let mut headers: Vec<(String, String)> = Vec::new();
    for name in resp.headers_names() {
        for value in resp.all(&name) {
            headers.push((name.clone(), value.to_string()));
        }
    }
    let set_cookies: Vec<String> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, v)| v.clone())
        .collect();
    let mut body = Vec::new();
    let mut reader = resp.into_reader().take(req.max_body as u64);
    if let Err(e) = reader.read_to_end(&mut body) {
        // Body read errors after a valid status: return what we have but note the error
        return HttpResponse {
            status,
            headers,
            body,
            set_cookies,
            final_url,
            error: Some(format!("body read error: {e}")),
        };
    }
    HttpResponse {
        status,
        headers,
        body,
        set_cookies,
        final_url,
        error: None,
    }
}

// ── Mock transport (tests) ───────────────────────────────────────────────────

type Responder = Box<dyn Fn(&HttpRequest) -> Option<HttpResponse> + Send + Sync>;

#[derive(Default)]
struct MockState {
    sequence: VecDeque<HttpResponse>,
    responder: Option<Responder>,
    fallback: Option<HttpResponse>,
    calls: Vec<HttpRequest>,
}

/// Scripted transport: returns responses in order, then consults the optional
/// responder / fallback. Records every request for assertions.
#[derive(Default)]
pub struct MockTransport {
    state: Mutex<MockState>,
}

impl MockTransport {
    /// Responses are returned in call order (like `_make_session` in test_web.py).
    pub fn sequence(items: Vec<HttpResponse>) -> Arc<Self> {
        let t = MockTransport::default();
        t.state.lock().unwrap().sequence = items.into();
        Arc::new(t)
    }

    /// Dynamic responder: returns Some(resp) to answer a request, None to fall
    /// through to the fallback.
    pub fn responder<F>(f: F) -> Arc<Self>
    where
        F: Fn(&HttpRequest) -> Option<HttpResponse> + Send + Sync + 'static,
    {
        let t = MockTransport::default();
        t.state.lock().unwrap().responder = Some(Box::new(f));
        Arc::new(t)
    }

    pub fn constant(resp: HttpResponse) -> Arc<Self> {
        let t = MockTransport::default();
        t.state.lock().unwrap().fallback = Some(resp);
        Arc::new(t)
    }

    pub fn with_fallback(self: &Arc<Self>, resp: HttpResponse) -> Arc<Self> {
        self.state.lock().unwrap().fallback = Some(resp);
        self.clone()
    }

    pub fn push(&self, resp: HttpResponse) {
        self.state.lock().unwrap().sequence.push_back(resp);
    }

    pub fn calls(&self) -> Vec<HttpRequest> {
        self.state.lock().unwrap().calls.clone()
    }

    pub fn call_count(&self) -> usize {
        self.state.lock().unwrap().calls.len()
    }

    pub fn call_urls(&self) -> Vec<String> {
        self.state
            .lock()
            .unwrap()
            .calls
            .iter()
            .map(|c| c.url.clone())
            .collect()
    }
}

impl Transport for MockTransport {
    fn send<'a>(&'a self, req: HttpRequest) -> BoxFuture<'a, HttpResponse> {
        Box::pin(async move {
            let mut st = self.state.lock().unwrap();
            st.calls.push(req.clone());
            if let Some(r) = st.sequence.pop_front() {
                return r;
            }
            if let Some(f) = &st.responder {
                if let Some(r) = f(&req) {
                    return r;
                }
            }
            if let Some(fb) = &st.fallback {
                return fb.clone();
            }
            HttpResponse::error("mock transport: no scripted response")
        })
    }
}

// ── HttpClient ───────────────────────────────────────────────────────────────

#[derive(Clone)]
pub struct HttpClient {
    transport: Arc<dyn Transport>,
    stealth_ua: bool,
    scope: Option<Arc<Scope>>,
    throttle: Option<(f64, f64)>,
}

impl HttpClient {
    pub fn real() -> Self {
        HttpClient {
            transport: Arc::new(RealTransport),
            stealth_ua: false,
            scope: None,
            throttle: None,
        }
    }

    pub fn with_transport(transport: Arc<dyn Transport>) -> Self {
        HttpClient {
            transport,
            stealth_ua: false,
            scope: None,
            throttle: None,
        }
    }

    pub fn with_stealth_ua(mut self, on: bool) -> Self {
        self.stealth_ua = on;
        self
    }

    /// Attach an authorized-scope guard. Out-of-scope requests are blocked
    /// before they reach the transport, and redirects to out-of-scope hosts
    /// are never followed.
    pub fn with_scope(mut self, scope: Arc<Scope>) -> Self {
        self.scope = Some(scope);
        self
    }

    /// Per-request throttling for stealth mode: sleep a random delay in
    /// `[min_secs, max_secs]` before every request.
    pub fn with_throttle(mut self, min_secs: f64, max_secs: f64) -> Self {
        self.throttle = Some((min_secs.max(0.0), max_secs.max(0.0)));
        self
    }

    pub fn scope(&self) -> Option<&Arc<Scope>> {
        self.scope.as_ref()
    }

    /// Fill in the User-Agent when the caller didn't specify one.
    fn apply_default_ua(&self, req: &mut HttpRequest) {
        if req.user_agent.is_some()
            || req
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
        {
            return;
        }
        if self.stealth_ua {
            use rand::seq::SliceRandom;
            if let Some(ua) = STEALTH_USER_AGENTS.choose(&mut rand::thread_rng()) {
                req.user_agent = Some((*ua).to_string());
            }
        } else {
            req.user_agent = Some(DEFAULT_UA.to_string());
        }
    }

    pub async fn send(&self, mut req: HttpRequest) -> HttpResponse {
        self.apply_default_ua(&mut req);
        req.scope = self.scope.clone();
        if let Some(scope) = &self.scope {
            if let Err(e) = scope.check_url(&req.url) {
                return HttpResponse {
                    final_url: req.url.clone(),
                    error: Some(format!("scope guard blocked request: {e}")),
                    ..Default::default()
                };
            }
        }
        if let Some((min_d, max_d)) = self.throttle {
            use rand::Rng;
            let delay = if max_d > min_d {
                rand::thread_rng().gen_range(min_d..max_d)
            } else {
                min_d
            };
            if delay > 0.0 {
                tokio::time::sleep(Duration::from_secs_f64(delay)).await;
            }
        }
        // 429 / 503 backoff for idempotent methods (honours Retry-After).
        let idempotent = req.method == "GET" || req.method == "HEAD";
        let mut attempt = 0u32;
        loop {
            let resp = self.transport.send(req.clone()).await;
            if idempotent && matches!(resp.status, 429 | 503) && attempt < 2 {
                let retry_after = resp
                    .header("retry-after")
                    .and_then(|v| v.trim().parse::<f64>().ok())
                    .unwrap_or((1u32 << attempt) as f64);
                let wait = retry_after.clamp(0.05, 10.0);
                attempt += 1;
                tokio::time::sleep(Duration::from_secs_f64(wait)).await;
                continue;
            }
            return resp;
        }
    }

    pub async fn get(&self, url: &str) -> HttpResponse {
        self.send(HttpRequest::get(url)).await
    }

    /// GET with timeout + redirect option (mirrors `session.get(url, timeout=..., allow_redirects=...)`).
    pub async fn get_opts(&self, url: &str, timeout_secs: f64, follow: bool) -> HttpResponse {
        self.send(HttpRequest::get(url).timeout_secs(timeout_secs).follow(follow))
            .await
    }

    pub async fn head_opts(&self, url: &str, timeout_secs: f64, follow: bool) -> HttpResponse {
        self.send(HttpRequest::head(url).timeout_secs(timeout_secs).follow(follow))
            .await
    }
}

// ── PageFetcher (patchable primitive for fingerprint.run_fingerprint) ────────

#[derive(Clone, Debug, Default)]
pub struct PageFetch {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub set_cookies: Vec<String>,
}

impl PageFetch {
    pub fn new(status: u16, headers: Vec<(String, String)>, body: &str) -> Self {
        let set_cookies = headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .map(|(_, v)| v.clone())
            .collect();
        PageFetch {
            status,
            headers,
            body: body.to_string(),
            set_cookies,
        }
    }

    pub fn status_headers_body(status: u16, headers: &[(&str, &str)], body: &str) -> Self {
        let hs: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        PageFetch::new(status, hs, body)
    }

    /// `_hget(headers, key)` semantics: exact key / lower / upper spelling.
    pub fn hget(&self, key: &str) -> String {
        for variant in [key.to_string(), key.to_lowercase(), key.to_uppercase()] {
            for (k, v) in &self.headers {
                if *k == variant && !v.is_empty() {
                    return v.clone();
                }
            }
        }
        String::new()
    }
}

pub trait PageFetcher: Send + Sync {
    fn fetch<'a>(&'a self, url: &'a str, timeout_secs: u64) -> BoxFuture<'a, PageFetch>;
}

/// Real fetcher used by run_fingerprint: GET with redirects, 5 MiB cap.
pub struct HttpPageFetcher {
    pub client: HttpClient,
}

impl PageFetcher for HttpPageFetcher {
    fn fetch<'a>(&'a self, url: &'a str, timeout_secs: u64) -> BoxFuture<'a, PageFetch> {
        Box::pin(async move {
            let resp = self
                .client
                .send(
                    HttpRequest::get(url)
                        .timeout_secs(timeout_secs as f64)
                        .follow(true),
                )
                .await;
            if let Some(err) = &resp.error {
                // Connection-level failure → (0, {}, '', []) like _fetch_page
                let _ = err;
                return PageFetch::default();
            }
            if resp.status == 0 {
                return PageFetch::default();
            }
            PageFetch {
                status: resp.status,
                headers: resp.headers.clone(),
                body: resp.text(),
                set_cookies: resp.set_cookies.clone(),
            }
        })
    }
}

/// Closure-based fetcher for tests.
pub struct FnPageFetcher<F>
where
    F: Fn(&str, u64) -> PageFetch + Send + Sync,
{
    pub f: F,
}

impl<F> PageFetcher for FnPageFetcher<F>
where
    F: Fn(&str, u64) -> PageFetch + Send + Sync,
{
    fn fetch<'a>(&'a self, url: &'a str, timeout_secs: u64) -> BoxFuture<'a, PageFetch> {
        Box::pin(async move { (self.f)(url, timeout_secs) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mock_sequence_returns_in_order() {
        let t = MockTransport::sequence(vec![
            HttpResponse::status_body(200, "one"),
            HttpResponse::status_body(500, "two"),
        ]);
        let c = HttpClient::with_transport(t.clone());
        let r1 = c.get("http://x/").await;
        let r2 = c.get("http://x/b").await;
        assert_eq!(r1.status, 200);
        assert_eq!(r1.text(), "one");
        assert_eq!(r2.status, 500);
        assert_eq!(t.call_count(), 2);
        assert_eq!(t.calls()[0].user_agent.as_deref(), Some(DEFAULT_UA));
        assert_eq!(t.call_urls(), vec!["http://x/", "http://x/b"]);
    }

    #[test]
    fn header_lookup_is_case_insensitive() {
        let r = HttpResponse::new(
            200,
            vec![
                ("server".into(), "nginx/1.24".into()),
                ("Set-Cookie".into(), "a=b; Path=/".into()),
                ("set-cookie".into(), "c=d; Path=/".into()),
            ],
            b"x".to_vec(),
        );
        assert_eq!(r.header("Server"), Some("nginx/1.24"));
        assert_eq!(r.header_all("set-cookie").len(), 2);
        assert_eq!(r.set_cookies.len(), 2);
        assert!(r.has_header("SERVER"));
    }

    #[test]
    fn exact_variants_match_python_hget() {
        let r = HttpResponse::new(200, vec![("Server".into(), "Apache".into())], vec![]);
        assert_eq!(r.header_exact_variants("Server"), Some("Apache"));
        let r2 = HttpResponse::new(200, vec![("sErVeR".into(), "Apache".into())], vec![]);
        // odd casing is not found by Python's dict-based _hget
        assert_eq!(r2.header_exact_variants("Server"), None);
    }
}

#[cfg(test)]
mod scope_http_tests {
    use super::*;
    use crate::scope::Scope;
    use crate::http::MockTransport;

    fn test_scope() -> Arc<Scope> {
        Arc::new(Scope::build(&["example.com".to_string()], &[], "example.com", false).unwrap())
    }

    #[test]
    fn resolve_redirect_handles_relative_and_absolute() {
        assert_eq!(
            resolve_redirect("http://example.com/a/b", "/c").unwrap(),
            "http://example.com/c"
        );
        assert_eq!(
            resolve_redirect("http://example.com/a", "https://example.com/x?y=1").unwrap(),
            "https://example.com/x?y=1"
        );
        assert!(resolve_redirect("http://example.com/", "javascript:alert(1)").is_none());
        assert!(resolve_redirect("not a url", "/c").is_none());
    }

    #[tokio::test]
    async fn scope_blocks_out_of_scope_request_before_transport() {
        let t = MockTransport::sequence(vec![HttpResponse::status_body(200, "ok")]);
        let client = HttpClient::with_transport(t.clone()).with_scope(test_scope());
        let resp = client.get("http://evil.com/").await;
        assert!(resp.error.as_deref().unwrap_or("").contains("scope guard blocked"));
        assert_eq!(t.call_count(), 0, "out-of-scope request must never reach the transport");

        let resp = client.get("http://example.com/").await;
        assert_eq!(resp.status, 200);
        assert_eq!(t.call_count(), 1);
        assert!(t.calls()[0].scope.is_some());
    }

    #[tokio::test]
    async fn retries_on_429_for_idempotent_requests() {
        let t = MockTransport::sequence(vec![
            HttpResponse::status_body(429, "slow down").with_header("retry-after", "0.05"),
            HttpResponse::status_body(200, "ok"),
        ]);
        let client = HttpClient::with_transport(t.clone());
        let resp = client.get("http://example.com/").await;
        assert_eq!(resp.status, 200);
        assert_eq!(t.call_count(), 2);
    }

    #[tokio::test]
    async fn does_not_retry_post_on_429() {
        let t = MockTransport::sequence(vec![HttpResponse::status_body(429, "slow down")]);
        let client = HttpClient::with_transport(t.clone());
        let resp = client.send(HttpRequest::post_json("http://example.com/api", "{}")).await;
        assert_eq!(resp.status, 429);
        assert_eq!(t.call_count(), 1);
    }
}
