//! Technology / Version Fingerprinting — port of modules/fingerprint.py.
//!
//! 50+ technologies detected. All network I/O is routed through the
//! [`PageFetcher`] trait so tests can patch it without a real HTTP server.

use crate::core::TechEntry;
use crate::http::{FnPageFetcher, HttpPageFetcher, HttpClient, PageFetch, PageFetcher};
use crate::util::{re_capture, re_capture_ci, re_search, re_search_ci, trunc_chars};

// ── Helpers ──────────────────────────────────────────────────────────────────

/// Case-insensitive multi-key header lookup; returns first non-empty value.
/// Mirrors Python `_hget` (exact key / lower / upper spelling).
pub fn hget(headers: &[(String, String)], keys: &[&str]) -> String {
    for key in keys {
        for k in [key.to_string(), key.to_lowercase(), key.to_uppercase()] {
            for (hk, hv) in headers {
                if *hk == k && !hv.is_empty() {
                    return hv.clone();
                }
            }
        }
    }
    String::new()
}

/// Parse raw Set-Cookie header strings → ordered (name_lower, raw_value).
pub fn cookies_from_set_cookie(set_cookie_list: &[String]) -> Vec<(String, String)> {
    let mut cookies: Vec<(String, String)> = Vec::new();
    for raw in set_cookie_list {
        if raw.is_empty() {
            continue;
        }
        let name_part = raw.split(';').next().unwrap_or("").trim();
        if let Some((name, val)) = name_part.split_once('=') {
            let key = name.trim().to_lowercase();
            let value = val.trim().to_string();
            if let Some(slot) = cookies.iter_mut().find(|(k, _)| *k == key) {
                slot.1 = value;
            } else {
                cookies.push((key, value));
            }
        }
    }
    cookies
}

fn ck_has(cookies: &[(String, String)], key: &str) -> bool {
    cookies.iter().any(|(k, _)| k == key)
}

fn ck_any_prefix(cookies: &[(String, String)], prefix: &str) -> bool {
    cookies.iter().any(|(k, _)| k.starts_with(prefix))
}

fn tech(name: &str, version: &str, confidence: &str, category: &str, evidence: String) -> TechEntry {
    TechEntry {
        name: name.to_string(),
        version: version.to_string(),
        confidence: confidence.to_string(),
        category: category.to_string(),
        evidence,
    }
}

// ── Pure detection functions (zero I/O) ──────────────────────────────────────

/// Detect web server from the Server header.
pub fn detect_server(headers: &[(String, String)]) -> Vec<TechEntry> {
    let mut results = Vec::new();
    let server = hget(headers, &["Server"]);
    if server.is_empty() {
        return results;
    }
    let patterns: [(&str, &str, &str); 9] = [
        (r"Apache(?:/([\d.]+\w*))?", "Apache", "Server"),
        (r"nginx(?:/([\d.]+\w*))?", "Nginx", "Server"),
        (r"Microsoft-IIS(?:/([\d.]+\w*))?", "IIS", "Server"),
        (r"LiteSpeed(?:/([\d.]+\w*))?", "LiteSpeed", "Server"),
        (r"Caddy(?:/([\d.]+))?", "Caddy", "Server"),
        (r"gunicorn(?:/([\d.]+))?", "Gunicorn", "Server"),
        (r"uWSGI(?:/([\d.]+))?", "uWSGI", "Server"),
        (r"TornadoServer(?:/([\d.]+))?", "Tornado", "Server"),
        (r"Werkzeug(?:/([\d.]+))?", "Flask/Werkzeug", "Framework"),
    ];
    for (pattern, name, category) in patterns {
        if let Some(version) = re_capture_ci(pattern, &server) {
            results.push(tech(name, &version, "high", category, format!("Server: {server}")));
        }
    }
    results
}

/// Detect backend language/runtime from X-Powered-By and related headers.
pub fn detect_language(headers: &[(String, String)]) -> Vec<TechEntry> {
    let mut results = Vec::new();
    let powered_by = hget(headers, &["X-Powered-By"]);
    if powered_by.is_empty() {
        return results;
    }
    if let Some(version) = re_capture_ci(r"PHP(?:/([\d.]+))?", &powered_by) {
        results.push(tech("PHP", &version, "high", "Language", format!("X-Powered-By: {powered_by}")));
    }
    if re_search_ci(r"\bExpress\b", &powered_by) {
        results.push(tech(
            "Node.js/Express",
            "",
            "high",
            "Framework",
            format!("X-Powered-By: {powered_by}"),
        ));
    }
    if re_search_ci(r"ASP\.NET", &powered_by) {
        let mv = re_capture(r"([\d.]+)", &powered_by).unwrap_or_default();
        results.push(tech("ASP.NET", &mv, "high", "Framework", format!("X-Powered-By: {powered_by}")));
    }
    results
}

/// Detect CDN and hosting providers from HTTP response headers.
pub fn detect_cdn(headers: &[(String, String)]) -> Vec<TechEntry> {
    let mut results = Vec::new();
    let h = |k: &str| hget(headers, &[k]);

    // Cloudflare
    if !h("CF-Ray").is_empty() || !h("cf-cache-status").is_empty() {
        results.push(tech(
            "Cloudflare",
            "",
            "high",
            "CDN",
            "CF-Ray or cf-cache-status header present".into(),
        ));
    }
    // AWS CloudFront
    if !h("X-Amz-Cf-Id").is_empty() {
        results.push(tech("AWS CloudFront", "", "high", "CDN", "X-Amz-Cf-Id header".into()));
    }
    // Fastly
    if !h("X-Fastly-Request-Id").is_empty() || !h("Fastly-Debug-Digest").is_empty() {
        results.push(tech("Fastly", "", "high", "CDN", "X-Fastly-Request-Id header".into()));
    }
    // Akamai
    if !h("X-Akamai-Request-ID").is_empty()
        || !h("Akamai-Cache-Status").is_empty()
        || !h("X-Check-Cacheable").is_empty()
    {
        results.push(tech("Akamai", "", "high", "CDN", "Akamai-specific header".into()));
    }
    // Vercel
    if !h("X-Vercel-Id").is_empty() || !h("X-Vercel-Cache").is_empty() {
        results.push(tech("Vercel", "", "high", "CDN/Hosting", "X-Vercel-Id header".into()));
    }
    // Netlify
    if !h("X-Nf-Request-Id").is_empty() {
        results.push(tech("Netlify", "", "high", "CDN/Hosting", "X-Nf-Request-Id header".into()));
    }
    // Heroku
    let via = h("Via");
    if via.to_lowercase().contains("heroku") {
        results.push(tech("Heroku", "", "medium", "CDN/Hosting", format!("Via: {via}")));
    }
    results
}

/// Detect CMS from X-Generator, X-Drupal-*, X-Powered-CMS, etc.
pub fn detect_cms_from_headers(headers: &[(String, String)]) -> Vec<TechEntry> {
    let mut results = Vec::new();
    let h = |k: &str| hget(headers, &[k]);

    let xgen = h("X-Generator");
    if !xgen.is_empty() {
        let patterns: [(&str, &str); 4] = [
            ("Drupal", r"Drupal\s*([\d.]+)?"),
            ("WordPress", r"WordPress\s*([\d.]+)?"),
            ("TYPO3", r"TYPO3\s*([\d.]+)?"),
            ("Joomla", r"Joomla!?\s*([\d.]+)?"),
        ];
        for (cms, pattern) in patterns {
            if let Some(version) = re_capture_ci(pattern, &xgen) {
                results.push(tech(cms, &version, "high", "CMS", format!("X-Generator: {xgen}")));
                break;
            }
        }
    }

    // Drupal cache headers
    if !h("X-Drupal-Cache").is_empty() || !h("X-Drupal-Dynamic-Cache").is_empty() {
        results.push(tech(
            "Drupal",
            "",
            "high",
            "CMS",
            "X-Drupal-Cache header present".into(),
        ));
    }

    // Bitrix
    let powered_cms = h("X-Powered-CMS");
    if powered_cms.to_lowercase().contains("bitrix") {
        results.push(tech(
            "Bitrix",
            "",
            "high",
            "CMS",
            format!("X-Powered-CMS: {powered_cms}"),
        ));
    }

    // Spring Boot
    if !h("X-Application-Context").is_empty() {
        results.push(tech(
            "Spring Boot",
            "",
            "high",
            "Framework",
            "X-Application-Context header".into(),
        ));
    }

    // Ruby on Rails (X-Runtime is a float in seconds — very specific)
    let xrt = h("X-Runtime");
    if !xrt.is_empty() && re_search(r"^\d+\.\d{4,}$", &xrt) {
        results.push(tech(
            "Ruby on Rails",
            "",
            "medium",
            "Framework",
            format!("X-Runtime: {xrt} (Rails response timing)"),
        ));
    }
    results
}

/// Score Joomla-specific body signals (0–4 points).
pub fn joomla_body_indicators(body: &str) -> (i32, Vec<String>) {
    let mut score = 0;
    let mut evidence = Vec::new();

    if re_search_ci(r"/media/system/js/", body) {
        score += 1;
        evidence.push("/media/system/js/ asset path".to_string());
    }

    if re_search_ci(
        r#"<meta[^>]+name=["']generator["'][^>]+content=["'][^"']*Joomla"#,
        body,
    ) || re_search_ci(
        r#"content=["'][^"']*Joomla[^"']*["'][^>]+name=["']generator["']"#,
        body,
    ) {
        score += 1;
        evidence.push("meta generator: Joomla".to_string());
    }

    if re_search(r"\bJoomla!", body) {
        score += 1;
        evidence.push("\"Joomla!\" text in body".to_string());
    }

    if re_search_ci(r"/templates/[a-z0-9_-]+/", body) && re_search_ci(r"com_content|com_users", body) {
        score += 1;
        evidence.push("Joomla component + template paths".to_string());
    }

    (score, evidence)
}

/// Detect CMS platforms from HTML body asset paths and markers.
pub fn detect_cms_from_body(body: &str) -> Vec<TechEntry> {
    let mut results = Vec::new();
    if body.is_empty() {
        return results;
    }

    // ── WordPress ────────────────────────────────────────────────────────────
    if re_search_ci(r"/wp-includes/|/wp-content/|/wp-json/", body) {
        let version = re_capture_ci(
            r#"<meta[^>]+name=["']generator["'][^>]+content=["'][^"']*WordPress\s*([\d.]+)"#,
            body,
        )
        .unwrap_or_default();
        results.push(tech(
            "WordPress",
            &version,
            "high",
            "CMS",
            "/wp-content/ or /wp-includes/ in HTML".into(),
        ));
        if re_search_ci(r"\bwoocommerce\b|wc-add-to-cart", body) {
            results.push(tech(
                "WooCommerce",
                "",
                "high",
                "E-commerce",
                "WooCommerce class/reference in body".into(),
            ));
        }
    }

    // ── Joomla (multi-indicator, >=2 required) ───────────────────────────────
    let (jscore, jev) = joomla_body_indicators(body);
    if jscore >= 2 {
        let version = re_capture_ci(r#"content=["'][^"']*Joomla!\s*([\d.]+)"#, body).unwrap_or_default();
        results.push(tech("Joomla", &version, "high", "CMS", jev.join("; ")));
    }

    // ── Drupal ───────────────────────────────────────────────────────────────
    if re_search_ci(
        r"/sites/default/files/|drupalSettings|Drupal\.settings|/modules/system/",
        body,
    ) {
        results.push(tech(
            "Drupal",
            "",
            "medium",
            "CMS",
            "/sites/default/ or drupalSettings in body".into(),
        ));
    }

    // ── Magento ──────────────────────────────────────────────────────────────
    if re_search_ci(
        r"Mage\.Cookies|Magento_Ui|/static/frontend/|mageInit|window\.checkout",
        body,
    ) {
        let version = re_capture_ci(r"Magento[/\s]+([\d.]+)", body).unwrap_or_default();
        results.push(tech(
            "Magento",
            &version,
            "high",
            "CMS",
            "Magento-specific JS/path in body".into(),
        ));
    }

    // ── PrestaShop ───────────────────────────────────────────────────────────
    if re_search_ci(r#"prestashop|class=['"][^'"]*prestashop"#, body) {
        results.push(tech(
            "PrestaShop",
            "",
            "medium",
            "CMS",
            "PrestaShop class/reference in body".into(),
        ));
    }

    // ── OpenCart ─────────────────────────────────────────────────────────────
    if re_search_ci(r"catalog/view/theme|route=common/home|\bOpenCart\b", body) {
        results.push(tech(
            "OpenCart",
            "",
            "high",
            "CMS",
            "OpenCart path/reference in body".into(),
        ));
    }

    // ── Ghost ────────────────────────────────────────────────────────────────
    if re_search_ci(r"/ghost/api/|ghost-blog|ghost-theme|data-ghost", body) {
        results.push(tech("Ghost", "", "high", "CMS", "Ghost CMS reference in body".into()));
    }

    // ── Bitrix ───────────────────────────────────────────────────────────────
    if re_search_ci(r"bitrix/|BX\.|bitrix_sessid|1C-Bitrix", body) {
        results.push(tech("Bitrix", "", "high", "CMS", "Bitrix reference in body".into()));
    }

    // ── TYPO3 ────────────────────────────────────────────────────────────────
    if re_search_ci(r"typo3temp/|typo3conf/|TYPO3\.CMS", body) {
        results.push(tech("TYPO3", "", "high", "CMS", "TYPO3 path/reference in body".into()));
    }

    // ── Concrete CMS ─────────────────────────────────────────────────────────
    if re_search_ci(r"CCM_DISPATCHER_FILENAME|concrete5|/concrete/", body) {
        results.push(tech(
            "Concrete CMS",
            "",
            "high",
            "CMS",
            "Concrete CMS reference in body".into(),
        ));
    }

    // ── MODx ─────────────────────────────────────────────────────────────────
    if re_search_ci(r"assets/components/|modx_|MODx\b", body) {
        results.push(tech("MODx", "", "medium", "CMS", "MODx reference in body".into()));
    }

    // ── Shopify ──────────────────────────────────────────────────────────────
    if re_search_ci(r"cdn\.shopify\.com|Shopify\.theme|shopify_pay", body) {
        results.push(tech(
            "Shopify",
            "",
            "high",
            "E-commerce",
            "Shopify CDN/theme reference in body".into(),
        ));
    }

    // ── Strapi ───────────────────────────────────────────────────────────────
    if re_search_ci(r"/uploads/strapi|strapi\.io", body) {
        results.push(tech("Strapi", "", "medium", "CMS", "Strapi reference in body".into()));
    }

    // ── Generic meta generator (fallback) ────────────────────────────────────
    if let Some(gen_raw) = re_capture_ci(
        r#"<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']"#,
        body,
    ) {
        let gen = gen_raw.trim().to_string();
        let gen_lower = gen.to_lowercase();
        let already = [
            "wordpress", "joomla", "drupal", "magento", "prestashop", "opencart", "ghost", "bitrix",
            "typo3", "modx", "strapi", "concrete", "shopify",
        ];
        let gen_len = gen.chars().count();
        if !already.iter().any(|k| gen_lower.contains(k)) && gen_len > 2 && gen_len < 80 {
            results.push(tech(
                &gen,
                "",
                "medium",
                "CMS",
                format!("meta generator: {gen}"),
            ));
        }
    }

    results
}

/// Detect server-side frameworks from headers, body, and parsed cookies.
pub fn detect_frameworks(
    headers: &[(String, String)],
    body: &str,
    cookies: &[(String, String)],
) -> Vec<TechEntry> {
    let mut results = Vec::new();

    // Laravel
    if ck_has(cookies, "laravel_session")
        || re_search_ci(r"laravel_session|laravel\.js|Laravel\s+Framework", body)
    {
        results.push(tech(
            "Laravel",
            "",
            "high",
            "Framework",
            "laravel_session cookie or Laravel reference".into(),
        ));
    }

    // Django
    if re_search_ci(r"csrfmiddlewaretoken", body) {
        results.push(tech(
            "Django",
            "",
            "high",
            "Framework",
            "csrfmiddlewaretoken in body".into(),
        ));
    }

    // Flask (eyJ… = base64-encoded JSON session cookie)
    if re_search(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+", body) {
        results.push(tech(
            "Flask",
            "",
            "medium",
            "Framework",
            "Flask-style signed session token in body".into(),
        ));
    }

    // Ruby on Rails (session cookie)
    if ck_any_prefix(cookies, "_session") || ck_has(cookies, "_rails") {
        results.push(tech(
            "Ruby on Rails",
            "",
            "medium",
            "Framework",
            "Rails session cookie".into(),
        ));
    }

    // ASP.NET — require at least one strong signal; __VIEWSTATE alone is not
    // sufficient because other frameworks (e.g. Bitrix) use similar hidden fields.
    let aspnet_headers = hget(headers, &["X-Powered-By"]).to_uppercase().contains("ASP.NET")
        || !hget(headers, &["X-AspNet-Version"]).is_empty()
        || !hget(headers, &["X-AspNetMvc-Version"]).is_empty();
    let aspnet_body_strong = re_search_ci(r"WebResource\.axd|ScriptResource\.axd", body);
    let aspnet_viewstate = re_search_ci(r"__VIEWSTATE|__EVENTVALIDATION", body);
    let aspnet_aspx = re_search_ci(r"\.aspx", body);
    if aspnet_headers || aspnet_body_strong || (aspnet_viewstate && aspnet_aspx) {
        let mut parts: Vec<&str> = Vec::new();
        if aspnet_headers {
            parts.push("ASP.NET header");
        }
        if aspnet_body_strong {
            parts.push("WebResource/ScriptResource.axd");
        }
        if aspnet_viewstate && aspnet_aspx {
            parts.push("__VIEWSTATE + .aspx in body");
        }
        let confidence = if aspnet_headers || aspnet_body_strong {
            "high"
        } else {
            "medium"
        };
        results.push(tech(
            "ASP.NET",
            &hget(headers, &["X-AspNet-Version"]),
            confidence,
            "Framework",
            parts.join("; "),
        ));
    }

    // CodeIgniter
    if ck_has(cookies, "ci_session") || re_search(r"\bCodeIgniter\b", body) {
        results.push(tech(
            "CodeIgniter",
            "",
            "high",
            "Framework",
            "ci_session cookie or CodeIgniter reference".into(),
        ));
    }

    // Symfony
    if !hget(headers, &["X-Debug-Token"]).is_empty()
        || ck_any_prefix(cookies, "sf2_")
        || ck_any_prefix(cookies, "sftoken")
    {
        results.push(tech(
            "Symfony",
            "",
            "high",
            "Framework",
            "X-Debug-Token header or sf2_ cookie".into(),
        ));
    }

    // CakePHP
    if ck_any_prefix(cookies, "cake") || re_search_ci(r"cakephp|CakePHP", body) {
        results.push(tech(
            "CakePHP",
            "",
            "high",
            "Framework",
            "CakePHP cookie or reference".into(),
        ));
    }

    // Yii Framework
    if re_search_ci(r"YII_CSRF_TOKEN|yii\.js|Yii\s+Framework", body) {
        results.push(tech("Yii", "", "medium", "Framework", "Yii reference in body".into()));
    }
    results
}

/// Detect JavaScript frameworks and UI libraries from HTML body.
pub fn detect_frontend(body: &str) -> Vec<TechEntry> {
    let mut results = Vec::new();
    if body.is_empty() {
        return results;
    }

    // ── Meta-frameworks (SSR/SSG — checked before bare React/Vue) ────────────
    if re_search_ci(r"__NEXT_DATA__|/_next/static/", body) {
        results.push(tech(
            "Next.js",
            "",
            "high",
            "Framework",
            "__NEXT_DATA__ or /_next/static/".into(),
        ));
    } else if re_search_ci(r"__NUXT__|/_nuxt/", body) {
        results.push(tech(
            "Nuxt.js",
            "",
            "high",
            "Framework",
            "__NUXT__ or /_nuxt/ in body".into(),
        ));
    } else if re_search_ci(r"gatsby-|/page-data/", body) {
        results.push(tech(
            "Gatsby",
            "",
            "high",
            "Framework",
            "gatsby- path reference in body".into(),
        ));
    } else if re_search_ci(
        r"data-react-root|__react_fiber|react-root|_reactFiber|ReactDOM",
        body,
    ) {
        results.push(tech(
            "React",
            "",
            "medium",
            "Framework",
            "React root marker in body".into(),
        ));
    }

    // Vue.js
    if re_search_ci(r"__vue_app__|vue\.min\.js|vue\.global\.js|@vue/", body) {
        results.push(tech(
            "Vue.js",
            "",
            "high",
            "Framework",
            "__vue_app__ or Vue.js script".into(),
        ));
    }

    // Angular (ng-version attribute is definitive)
    if let Some(version) = re_capture_ci(r#"ng-version=["']?([\d.]+)"#, body) {
        results.push(tech(
            "Angular",
            &version,
            "high",
            "Framework",
            format!("ng-version={version}"),
        ));
    } else if re_search_ci(r"angular(?:\.min)?\.js|/angular/core|\bng-app\b", body) {
        results.push(tech(
            "Angular",
            "",
            "medium",
            "Framework",
            "angular.js or ng-app reference".into(),
        ));
    }

    // Svelte (hashed class attribute is the fingerprint)
    if re_search_ci(r#"class="[^"]*svelte-[a-z0-9]+|__SVELTE__|svelte/internal"#, body) {
        results.push(tech(
            "Svelte",
            "",
            "high",
            "Framework",
            "Svelte hashed class or reference".into(),
        ));
    }

    // ── Libraries ────────────────────────────────────────────────────────────

    // jQuery (versioned filename → high; generic → medium)
    if let Some(version) = re_capture_ci(r#"["'/]jquery[/\-]([\d.]+)(?:\.min)?\.js"#, body) {
        results.push(tech(
            "jQuery",
            &version,
            "high",
            "Library",
            format!("jquery-{version}.js in asset path"),
        ));
    } else if re_search_ci(r"jquery(?:\.min)?\.js", body) {
        results.push(tech(
            "jQuery",
            "",
            "medium",
            "Library",
            "jQuery script reference".into(),
        ));
    }

    // Bootstrap (versioned filename → high; generic → medium)
    if let Some(version) = re_capture_ci(r"bootstrap[/\-]([\d.]+)(?:\.min)?\.(?:css|js)", body) {
        results.push(tech(
            "Bootstrap",
            &version,
            "high",
            "Library",
            format!("bootstrap-{version} asset"),
        ));
    } else if re_search_ci(r"bootstrap(?:\.min)?\.(?:css|js)", body) {
        results.push(tech(
            "Bootstrap",
            "",
            "medium",
            "Library",
            "Bootstrap CSS/JS reference".into(),
        ));
    }

    // Tailwind CSS
    if re_search_ci(r"tailwind(?:css)?(?:\.min)?\.css|@tailwindcss", body) {
        results.push(tech(
            "Tailwind CSS",
            "",
            "high",
            "Library",
            "Tailwind CSS stylesheet reference".into(),
        ));
    }

    // Lodash
    if re_search_ci(r"lodash(?:\.min)?\.js|lodash@[\d.]", body) {
        results.push(tech("Lodash", "", "medium", "Library", "Lodash script reference".into()));
    }

    // Moment.js
    if re_search_ci(r"moment(?:\.min)?\.js|moment@[\d.]", body) {
        results.push(tech(
            "Moment.js",
            "",
            "medium",
            "Library",
            "Moment.js script reference".into(),
        ));
    }

    // D3.js (versioned → high)
    if let Some(version) = re_capture_ci(r"d3(?:\.v([\d]+))?(?:\.min)?\.js", body) {
        results.push(tech(
            "D3.js",
            &version,
            "high",
            "Library",
            "D3.js script reference".into(),
        ));
    }

    // Font Awesome
    if let Some(version) = re_capture_ci(r"font-awesome/([\d.]+)|fontawesome", body) {
        results.push(tech(
            "Font Awesome",
            &version,
            "medium",
            "Library",
            "Font Awesome reference".into(),
        ));
    }

    results
}

/// Detect analytics and tracking scripts from body.
pub fn detect_analytics(body: &str) -> Vec<TechEntry> {
    let mut results = Vec::new();
    if body.is_empty() {
        return results;
    }

    if re_search(r"gtag\(|ga\(|UA-\d+-\d+|G-[A-Z0-9]+", body) {
        results.push(tech(
            "Google Analytics",
            "",
            "high",
            "Analytics",
            "gtag()/ga() or tracking ID in body".into(),
        ));
    }
    if re_search(r"GTM-[A-Z0-9]+|googletagmanager\.com/gtm", body) {
        results.push(tech(
            "Google Tag Manager",
            "",
            "high",
            "Analytics",
            "GTM container ID in body".into(),
        ));
    }
    if re_search_ci(r"fbq\(|facebook\.com/tr\?|connect\.facebook\.net.*fbevents", body) {
        results.push(tech(
            "Facebook Pixel",
            "",
            "high",
            "Analytics",
            "fbq() or Facebook Pixel in body".into(),
        ));
    }
    if re_search_ci(r"hjid|hotjar\.com/|_hjSettings", body) {
        results.push(tech(
            "Hotjar",
            "",
            "high",
            "Analytics",
            "Hotjar tracking code in body".into(),
        ));
    }
    if re_search_ci(r"mixpanel\.com/lib|mixpanel\.init|api\.mixpanel\.com", body) {
        results.push(tech("Mixpanel", "", "high", "Analytics", "Mixpanel SDK in body".into()));
    }
    if re_search_ci(r"cdn\.segment\.com|analytics\.load\(|segment\.com/analytics\.js", body) {
        results.push(tech(
            "Segment",
            "",
            "high",
            "Analytics",
            "Segment analytics in body".into(),
        ));
    }
    if re_search_ci(r"cfBeacon|cloudflareinsights\.com", body) {
        results.push(tech(
            "Cloudflare Analytics",
            "",
            "high",
            "Analytics",
            "Cloudflare Web Analytics beacon".into(),
        ));
    }
    results
}

/// Detect CAPTCHA and other security tools from body.
pub fn detect_security_tools(body: &str) -> Vec<TechEntry> {
    let mut results = Vec::new();
    if body.is_empty() {
        return results;
    }
    if re_search_ci(r"www\.google\.com/recaptcha|grecaptcha\.", body) {
        results.push(tech(
            "Google reCAPTCHA",
            "",
            "high",
            "Security",
            "reCAPTCHA script in body".into(),
        ));
    }
    if re_search_ci(r"hcaptcha\.com|h-captcha", body) {
        results.push(tech("hCaptcha", "", "high", "Security", "hCaptcha in body".into()));
    }
    if re_search_ci(r"challenges\.cloudflare\.com/turnstile", body) {
        results.push(tech(
            "Cloudflare Turnstile",
            "",
            "high",
            "Security",
            "Cloudflare Turnstile in body".into(),
        ));
    }
    results
}

/// Detect payment and e-commerce tools from body.
pub fn detect_ecommerce_tools(body: &str) -> Vec<TechEntry> {
    let mut results = Vec::new();
    if body.is_empty() {
        return results;
    }
    if re_search_ci(r"js\.stripe\.com|Stripe\(", body) {
        results.push(tech("Stripe", "", "high", "E-commerce", "Stripe JS in body".into()));
    }
    if re_search_ci(r"paypal\.com/sdk/js|paypalobjects\.com|PayPal\.Buttons", body) {
        results.push(tech("PayPal", "", "high", "E-commerce", "PayPal SDK in body".into()));
    }
    results
}

// ── CMS body-confirmation keywords (used by targeted path probes) ────────────

pub const CMS_BODY_CONFIRM_WORDPRESS: [&str; 2] = ["/wp-content/", "/wp-includes/"];
pub const CMS_BODY_CONFIRM_DRUPAL: [&str; 2] = ["drupalSettings", "Drupal.settings"];

// ── Main async entry point ───────────────────────────────────────────────────

#[derive(Clone, Debug, Default)]
pub struct FingerprintResult {
    pub base_url: String,
    pub technologies: Vec<TechEntry>,
}

fn probe_url(base_url: &str, path: &str) -> String {
    format!("{}{}", base_url.trim_end_matches('/'), path)
}

async fn probe(fetcher: &dyn PageFetcher, base_url: &str, path: &str) -> (String, PageFetch) {
    let url = probe_url(base_url, path);
    let pf = fetcher.fetch(&url, 6).await;
    (path.to_string(), pf)
}

/// Detect technologies for a single base_url.
pub async fn run_fingerprint(fetcher: &dyn PageFetcher, base_url: &str) -> FingerprintResult {
    let mut technologies: Vec<TechEntry> = Vec::new();
    let mut seen: Vec<String> = Vec::new();

    macro_rules! add {
        ($entry:expr) => {{
            let e: TechEntry = $entry;
            let key = e.name.to_lowercase();
            if !seen.contains(&key) {
                seen.push(key);
                technologies.push(e);
            }
        }};
    }

    // ── Step 1: Single homepage fetch ────────────────────────────────────────
    let page = fetcher.fetch(base_url, 10).await;
    if page.status == 0 {
        return FingerprintResult {
            base_url: base_url.to_string(),
            technologies: Vec::new(),
        };
    }
    let headers = &page.headers;
    let body = &page.body;
    let cookies = cookies_from_set_cookie(&page.set_cookies);

    // ── Step 2: All pure detectors against the cached response ───────────────
    for t in detect_server(headers) {
        add!(t);
    }
    for t in detect_language(headers) {
        add!(t);
    }
    for t in detect_cdn(headers) {
        add!(t);
    }
    for t in detect_cms_from_headers(headers) {
        add!(t);
    }
    for t in detect_cms_from_body(body) {
        add!(t);
    }
    for t in detect_frameworks(headers, body, &cookies) {
        add!(t);
    }
    for t in detect_frontend(body) {
        add!(t);
    }
    for t in detect_analytics(body) {
        add!(t);
    }
    for t in detect_security_tools(body) {
        add!(t);
    }
    for t in detect_ecommerce_tools(body) {
        add!(t);
    }

    // ── Step 3: Targeted concurrent path probes ──────────────────────────────
    let mut probe_paths: Vec<&str> = Vec::new();
    let (joomla_body_score, joomla_body_ev) = joomla_body_indicators(body);

    if !seen.contains(&"wordpress".to_string()) {
        probe_paths.push("/wp-login.php");
    }
    if !seen.contains(&"drupal".to_string()) {
        probe_paths.push("/sites/default/");
    }
    if !seen.contains(&"joomla".to_string()) && joomla_body_score == 1 {
        probe_paths.push("/administrator/");
    }

    if !probe_paths.is_empty() {
        let mut results = Vec::new();
        for path in &probe_paths {
            results.push(probe(fetcher, base_url, path).await);
        }
        for (path, pf) in results {
            if pf.status != 200 && pf.status != 301 && pf.status != 302 && pf.status != 403 {
                continue;
            }
            let p_status = pf.status;
            let p_body = &pf.body;

            if path == "/wp-login.php" && !seen.contains(&"wordpress".to_string()) {
                let wp_confirmed = CMS_BODY_CONFIRM_WORDPRESS
                    .iter()
                    .any(|kw| p_body.contains(kw))
                    || re_search_ci(
                        r#"<meta[^>]+name=["']generator["'][^>]+content=["'][^"']*WordPress"#,
                        p_body,
                    );
                if wp_confirmed {
                    add!(tech(
                        "WordPress",
                        "",
                        "high",
                        "CMS",
                        format!("HTTP {p_status} on /wp-login.php (body confirmed)")
                    ));
                }
            } else if path == "/sites/default/" && !seen.contains(&"drupal".to_string()) {
                let p_lower = p_body.to_lowercase();
                if CMS_BODY_CONFIRM_DRUPAL
                    .iter()
                    .any(|kw| p_lower.contains(&kw.to_lowercase()))
                {
                    add!(tech(
                        "Drupal",
                        "",
                        "high",
                        "CMS",
                        format!("HTTP {p_status} on /sites/default/ (body confirmed)")
                    ));
                }
            } else if path == "/administrator/" && !seen.contains(&"joomla".to_string())
                && p_status == 200 && re_search_ci(r"administrator|joomla", p_body) {
                    let mut ev = joomla_body_ev.clone();
                    ev.push("HTTP 200 on /administrator/ with Joomla content".to_string());
                    add!(tech("Joomla", "", "high", "CMS", ev.join("; ")));
                }
        }
    }

    FingerprintResult {
        base_url: base_url.to_string(),
        technologies,
    }
}

/// Convenience wrapper using the real HTTP client.
pub async fn run_fingerprint_http(client: &HttpClient, base_url: &str) -> FingerprintResult {
    let fetcher = HttpPageFetcher {
        client: client.clone(),
    };
    run_fingerprint(&fetcher, base_url).await
}

/// Helper for tests: closure fetcher.
pub fn fn_fetcher<F>(f: F) -> FnPageFetcher<F>
where
    F: Fn(&str, u64) -> PageFetch + Send + Sync,
{
    FnPageFetcher { f }
}

/// Truncate helper re-exported for tests that mimic evidence slices.
#[allow(dead_code)]
pub(crate) fn _slice(s: &str, n: usize) -> String {
    trunc_chars(s, n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hdrs(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }
    fn names(list: &[TechEntry]) -> Vec<String> {
        list.iter().map(|t| t.name.clone()).collect()
    }
    fn find<'a>(list: &'a [TechEntry], name: &str) -> Option<&'a TechEntry> {
        list.iter().find(|t| t.name == name)
    }

    // ── _hget ──
    #[test]
    fn test_hget_exact_key() {
        assert_eq!(hget(&hdrs(&[("Server", "nginx")]), &["Server"]), "nginx");
    }
    #[test]
    fn test_hget_lowercase_key() {
        assert_eq!(hget(&hdrs(&[("server", "nginx")]), &["Server"]), "nginx");
    }
    #[test]
    fn test_hget_uppercase_key() {
        assert_eq!(hget(&hdrs(&[("SERVER", "nginx")]), &["Server"]), "nginx");
    }
    #[test]
    fn test_hget_missing_returns_empty() {
        assert_eq!(hget(&[], &["Server"]), "");
    }
    #[test]
    fn test_hget_first_non_empty_wins() {
        assert_eq!(
            hget(&hdrs(&[("Server", "Apache")]), &["Server", "X-Powered-By"]),
            "Apache"
        );
    }
    #[test]
    fn test_hget_falls_through_to_second() {
        assert_eq!(
            hget(&hdrs(&[("X-Powered-By", "PHP/8.1")]), &["Server", "X-Powered-By"]),
            "PHP/8.1"
        );
    }

    // ── cookies ──
    #[test]
    fn test_cookies_basic() {
        let c = cookies_from_set_cookie(&["PHPSESSID=abc123; Path=/; HttpOnly".into()]);
        assert_eq!(find_ck(&c, "phpsessid").as_deref(), Some("abc123"));
    }
    #[test]
    fn test_cookies_multiple() {
        let c = cookies_from_set_cookie(&[
            "laravel_session=xyz; Path=/".into(),
            "ci_session=foo; Path=/".into(),
        ]);
        assert!(ck_has(&c, "laravel_session"));
        assert!(ck_has(&c, "ci_session"));
    }
    #[test]
    fn test_cookies_empty() {
        assert!(cookies_from_set_cookie(&[]).is_empty());
    }
    #[test]
    fn test_cookies_no_equals() {
        assert!(cookies_from_set_cookie(&["noequal".into()]).is_empty());
    }
    fn find_ck(c: &[(String, String)], k: &str) -> Option<String> {
        c.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
    }

    // ── detect_server ──
    #[test]
    fn test_apache_with_version() {
        let r = detect_server(&hdrs(&[("Server", "Apache/2.4.54 (Ubuntu)")]));
        assert_eq!(r[0].name, "Apache");
        assert_eq!(r[0].version, "2.4.54");
        assert_eq!(r[0].confidence, "high");
    }
    #[test]
    fn test_apache_no_version() {
        let r = detect_server(&hdrs(&[("Server", "Apache")]));
        assert_eq!(r[0].name, "Apache");
        assert_eq!(r[0].version, "");
    }
    #[test]
    fn test_nginx_with_version() {
        let r = detect_server(&hdrs(&[("Server", "nginx/1.24.0")]));
        assert_eq!(r[0].name, "Nginx");
        assert_eq!(r[0].version, "1.24.0");
    }
    #[test]
    fn test_iis_with_version() {
        let r = detect_server(&hdrs(&[("Server", "Microsoft-IIS/10.0")]));
        assert_eq!(r[0].name, "IIS");
        assert_eq!(r[0].version, "10.0");
    }
    #[test]
    fn test_litespeed() {
        let r = detect_server(&hdrs(&[("Server", "LiteSpeed")]));
        assert!(find(&r, "LiteSpeed").is_some());
    }
    #[test]
    fn test_caddy() {
        let r = detect_server(&hdrs(&[("Server", "Caddy/2.7.4")]));
        assert!(find(&r, "Caddy").is_some());
    }
    #[test]
    fn test_gunicorn() {
        let r = detect_server(&hdrs(&[("Server", "gunicorn/21.2.0")]));
        assert!(find(&r, "Gunicorn").is_some());
    }
    #[test]
    fn test_werkzeug() {
        let r = detect_server(&hdrs(&[("Server", "Werkzeug/2.3.4 Python/3.11.0")]));
        assert!(find(&r, "Flask/Werkzeug").is_some());
    }
    #[test]
    fn test_unknown_server_empty() {
        assert!(detect_server(&hdrs(&[("Server", "CoolServer")])).is_empty());
    }
    #[test]
    fn test_no_server_header() {
        assert!(detect_server(&[]).is_empty());
    }
    #[test]
    fn test_lowercase_header() {
        let r = detect_server(&hdrs(&[("server", "nginx/1.18.0")]));
        assert_eq!(r[0].name, "Nginx");
    }

    // ── detect_language ──
    #[test]
    fn test_php_with_version() {
        let r = detect_language(&hdrs(&[("X-Powered-By", "PHP/8.2.1")]));
        assert_eq!(r[0].name, "PHP");
        assert_eq!(r[0].version, "8.2.1");
    }
    #[test]
    fn test_php_no_version() {
        let r = detect_language(&hdrs(&[("X-Powered-By", "PHP")]));
        assert_eq!(r[0].name, "PHP");
    }
    #[test]
    fn test_express() {
        let r = detect_language(&hdrs(&[("X-Powered-By", "Express")]));
        assert!(find(&r, "Node.js/Express").is_some());
    }
    #[test]
    fn test_aspnet() {
        let r = detect_language(&hdrs(&[("X-Powered-By", "ASP.NET")]));
        assert!(find(&r, "ASP.NET").is_some());
    }
    #[test]
    fn test_no_powered_by_header() {
        assert!(detect_language(&[]).is_empty());
    }

    // ── detect_cdn ──
    #[test]
    fn test_cloudflare_cf_ray() {
        let r = detect_cdn(&hdrs(&[("CF-Ray", "abc123-LHR")]));
        assert!(find(&r, "Cloudflare").is_some());
    }
    #[test]
    fn test_cloudflare_cache_status() {
        let r = detect_cdn(&hdrs(&[("cf-cache-status", "HIT")]));
        assert!(find(&r, "Cloudflare").is_some());
    }
    #[test]
    fn test_cloudfront() {
        let r = detect_cdn(&hdrs(&[("X-Amz-Cf-Id", "abc")]));
        assert!(find(&r, "AWS CloudFront").is_some());
    }
    #[test]
    fn test_fastly() {
        let r = detect_cdn(&hdrs(&[("X-Fastly-Request-Id", "abc")]));
        assert!(find(&r, "Fastly").is_some());
    }
    #[test]
    fn test_vercel() {
        let r = detect_cdn(&hdrs(&[("X-Vercel-Id", "iad1::abc")]));
        assert!(find(&r, "Vercel").is_some());
    }
    #[test]
    fn test_netlify() {
        let r = detect_cdn(&hdrs(&[("X-Nf-Request-Id", "abc")]));
        assert!(find(&r, "Netlify").is_some());
    }
    #[test]
    fn test_no_cdn() {
        assert!(detect_cdn(&hdrs(&[("Content-Type", "text/html")])).is_empty());
    }

    // ── detect_cms_from_headers ──
    #[test]
    fn test_drupal_x_generator() {
        let r = detect_cms_from_headers(&hdrs(&[("X-Generator", "Drupal 10 (https://www.drupal.org)")]));
        assert_eq!(r[0].name, "Drupal");
        assert_eq!(r[0].version, "10");
    }
    #[test]
    fn test_wordpress_x_generator() {
        let r = detect_cms_from_headers(&hdrs(&[("X-Generator", "WordPress 6.4.2")]));
        assert_eq!(r[0].name, "WordPress");
        assert_eq!(r[0].version, "6.4.2");
    }
    #[test]
    fn test_typo3_x_generator() {
        let r = detect_cms_from_headers(&hdrs(&[("X-Generator", "TYPO3 11")]));
        assert!(find(&r, "TYPO3").is_some());
    }
    #[test]
    fn test_drupal_cache_header() {
        let r = detect_cms_from_headers(&hdrs(&[("X-Drupal-Cache", "HIT")]));
        assert!(find(&r, "Drupal").is_some());
    }
    #[test]
    fn test_bitrix_powered_cms() {
        let r = detect_cms_from_headers(&hdrs(&[("X-Powered-CMS", "Bitrix Site Manager")]));
        assert!(find(&r, "Bitrix").is_some());
    }
    #[test]
    fn test_spring_boot_context() {
        let r = detect_cms_from_headers(&hdrs(&[("X-Application-Context", "application:8080")]));
        assert!(find(&r, "Spring Boot").is_some());
    }
    #[test]
    fn test_no_relevant_cms_headers() {
        assert!(detect_cms_from_headers(&hdrs(&[("Content-Type", "text/html")])).is_empty());
    }

    // ── _joomla_body_indicators ──
    #[test]
    fn test_joomla_media_system_js_scores_one() {
        let (score, ev) = joomla_body_indicators(r#"<script src="/media/system/js/core.js"></script>"#);
        assert_eq!(score, 1);
        assert!(ev.iter().any(|e| e.contains("media/system/js")));
    }
    #[test]
    fn test_joomla_meta_generator_scores_one() {
        let (score, _) = joomla_body_indicators(r#"<meta name="generator" content="Joomla! 4.3">"#);
        assert!(score >= 1);
    }
    #[test]
    fn test_joomla_text_scores_one() {
        let (score, _) = joomla_body_indicators("<p>Powered by Joomla!</p>");
        assert!(score >= 1);
    }
    #[test]
    fn test_joomla_two_indicators() {
        let body = "<meta name=\"generator\" content=\"Joomla! 4.3\"><script src=\"/media/system/js/core.js\"></script>";
        assert!(joomla_body_indicators(body).0 >= 2);
    }
    #[test]
    fn test_joomla_components_com_zero() {
        let (score, _) = joomla_body_indicators(r#"<script src="/components/com_example/script.js"></script>"#);
        assert_eq!(score, 0);
    }
    #[test]
    fn test_joomla_empty_zero() {
        assert_eq!(joomla_body_indicators("").0, 0);
    }
    #[test]
    fn test_joomla_plain_zero() {
        assert_eq!(joomla_body_indicators("<html><body>Hello</body></html>").0, 0);
    }

    // ── detect_cms_from_body ──
    const WP: &str = r#"<head>
      <meta name="generator" content="WordPress 6.4.2">
      <link href="/wp-content/themes/x/style.css">
    </head>"#;
    const JOOMLA: &str = r#"<head><meta name="generator" content="Joomla! 4.3.3"></head>
    <body><script src="/media/system/js/core.min.js"></script></body>"#;
    const DRUPAL: &str = r#"<script>var drupalSettings = {};</script>
    <link href="/sites/default/files/css/style.css">"#;

    #[test]
    fn test_wordpress_detected() {
        assert!(find(&detect_cms_from_body(WP), "WordPress").is_some());
    }
    #[test]
    fn test_wordpress_version() {
        assert_eq!(find(&detect_cms_from_body(WP), "WordPress").unwrap().version, "6.4.2");
    }
    #[test]
    fn test_joomla_detected() {
        assert!(find(&detect_cms_from_body(JOOMLA), "Joomla").is_some());
    }
    #[test]
    fn test_drupal_detected() {
        assert!(find(&detect_cms_from_body(DRUPAL), "Drupal").is_some());
    }
    #[test]
    fn test_magento() {
        let body = r#"<script>require.config({mageInit: true, "Magento_Ui": {}})</script>"#;
        assert!(find(&detect_cms_from_body(body), "Magento").is_some());
    }
    #[test]
    fn test_opencart() {
        assert!(find(&detect_cms_from_body(r#"<a href="?route=common/home">Home</a>"#), "OpenCart").is_some());
    }
    #[test]
    fn test_ghost() {
        assert!(find(&detect_cms_from_body(r#"<link rel="stylesheet" href="/ghost/api/themes/casper.css">"#), "Ghost").is_some());
    }
    #[test]
    fn test_bitrix() {
        assert!(find(&detect_cms_from_body(r#"<script src="/bitrix/js/main/core.js"></script>"#), "Bitrix").is_some());
    }
    #[test]
    fn test_typo3() {
        assert!(find(&detect_cms_from_body(r#"<link href="/typo3temp/assets/compressed/style.css">"#), "TYPO3").is_some());
    }
    #[test]
    fn test_shopify_ecommerce() {
        assert!(find(&detect_cms_from_body(r#"<script src="https://cdn.shopify.com/s/files/1/theme.js"></script>"#), "Shopify").is_some());
    }
    #[test]
    fn test_woocommerce_with_wp() {
        let body = format!("{WP}<div class=\"woocommerce-cart\">...</div>");
        let n = names(&detect_cms_from_body(&body));
        assert!(n.contains(&"WordPress".to_string()));
        assert!(n.contains(&"WooCommerce".to_string()));
    }
    #[test]
    fn test_joomla_single_indicator_not_reported() {
        let body = r#"<script src="/media/system/js/core.js"></script>"#;
        assert!(find(&detect_cms_from_body(body), "Joomla").is_none());
    }
    #[test]
    fn test_joomla_components_com_not_reported() {
        let body = r#"<script src="/components/com_example/app.js"></script>"#;
        assert!(find(&detect_cms_from_body(body), "Joomla").is_none());
    }
    #[test]
    fn test_cms_empty_body() {
        assert!(detect_cms_from_body("").is_empty());
    }
    #[test]
    fn test_generic_generator() {
        let r = detect_cms_from_body(r#"<meta name="generator" content="MyCustomCMS 2.0">"#);
        assert!(r.iter().any(|t| t.name.contains("MyCustomCMS")));
    }

    // ── detect_frameworks ──
    #[test]
    fn test_laravel_cookie() {
        let r = detect_frameworks(&[], "", &[("laravel_session".into(), "abc".into())]);
        assert!(find(&r, "Laravel").is_some());
    }
    #[test]
    fn test_laravel_body() {
        let r = detect_frameworks(&[], "laravel_session in page", &[]);
        assert!(find(&r, "Laravel").is_some());
    }
    #[test]
    fn test_django_csrf() {
        let r = detect_frameworks(&[], r#"<input name="csrfmiddlewaretoken" value="x">"#, &[]);
        assert!(find(&r, "Django").is_some());
    }
    #[test]
    fn test_aspnet_header() {
        let r = detect_frameworks(&hdrs(&[("X-AspNet-Version", "4.0.30319")]), "", &[]);
        assert!(find(&r, "ASP.NET").is_some());
    }
    #[test]
    fn test_aspnet_axd_resource() {
        let r = detect_frameworks(&[], r#"<script src="/WebResource.axd?d=xyz"></script>"#, &[]);
        assert!(find(&r, "ASP.NET").is_some());
    }
    #[test]
    fn test_aspnet_viewstate_plus_aspx() {
        let body = r#"<input name="__VIEWSTATE" value="x"><a href="/page.aspx">link</a>"#;
        let r = detect_frameworks(&[], body, &[]);
        assert!(find(&r, "ASP.NET").is_some());
    }
    #[test]
    fn test_aspnet_viewstate_alone_no_fp() {
        let r = detect_frameworks(&[], r#"<input type="hidden" name="__VIEWSTATE" value="x">"#, &[]);
        assert!(find(&r, "ASP.NET").is_none());
    }
    #[test]
    fn test_codeigniter_cookie() {
        let r = detect_frameworks(&[], "", &[("ci_session".into(), "xyz".into())]);
        assert!(find(&r, "CodeIgniter").is_some());
    }
    #[test]
    fn test_symfony_header() {
        let r = detect_frameworks(&hdrs(&[("X-Debug-Token", "abc")]), "", &[]);
        assert!(find(&r, "Symfony").is_some());
    }
    #[test]
    fn test_cakephp_cookie() {
        let r = detect_frameworks(&[], "", &[("cakephp".into(), "xyz".into())]);
        assert!(find(&r, "CakePHP").is_some());
    }
    #[test]
    fn test_rails_session_cookie() {
        let r = detect_frameworks(&[], "", &[("_session_id".into(), "abc".into())]);
        assert!(find(&r, "Ruby on Rails").is_some());
    }
    #[test]
    fn test_frameworks_empty_all() {
        assert!(detect_frameworks(&[], "", &[]).is_empty());
    }

    // ── detect_frontend ──
    #[test]
    fn test_nextjs() {
        assert!(find(&detect_frontend(r#"<script id="__NEXT_DATA__">{}</script>"#), "Next.js").is_some());
    }
    #[test]
    fn test_nextjs_static_path() {
        assert!(find(&detect_frontend(r#"<script src="/_next/static/chunks/main.js"></script>"#), "Next.js").is_some());
    }
    #[test]
    fn test_nuxtjs() {
        assert!(find(&detect_frontend("window.__NUXT__ = {}"), "Nuxt.js").is_some());
    }
    #[test]
    fn test_gatsby() {
        assert!(find(&detect_frontend(r#"<link rel="prefetch" href="/page-data/index/page-data.json">"#), "Gatsby").is_some());
    }
    #[test]
    fn test_vuejs() {
        assert!(find(&detect_frontend(r#"<div id="app" __vue_app__></div>"#), "Vue.js").is_some());
    }
    #[test]
    fn test_angular_version() {
        let r = detect_frontend(r#"<app-root ng-version="17.3.1"></app-root>"#);
        assert_eq!(find(&r, "Angular").unwrap().version, "17.3.1");
    }
    #[test]
    fn test_svelte() {
        assert!(find(&detect_frontend(r#"<div class="svelte-abc123">Hello</div>"#), "Svelte").is_some());
    }
    #[test]
    fn test_jquery_version() {
        let r = detect_frontend(r#"<script src="/js/jquery-3.7.1.min.js"></script>"#);
        assert_eq!(find(&r, "jQuery").unwrap().version, "3.7.1");
    }
    #[test]
    fn test_bootstrap_version() {
        let r = detect_frontend(r#"<link href="/css/bootstrap-5.3.2.min.css">"#);
        assert_eq!(find(&r, "Bootstrap").unwrap().version, "5.3.2");
    }
    #[test]
    fn test_tailwind() {
        assert!(find(&detect_frontend(r#"<link href="/css/tailwind.min.css" rel="stylesheet">"#), "Tailwind CSS").is_some());
    }
    #[test]
    fn test_lodash() {
        assert!(find(&detect_frontend(r#"<script src="/js/lodash.min.js"></script>"#), "Lodash").is_some());
    }
    #[test]
    fn test_momentjs() {
        assert!(find(&detect_frontend(r#"<script src="/js/moment.min.js"></script>"#), "Moment.js").is_some());
    }
    #[test]
    fn test_d3() {
        let r = detect_frontend(r#"<script src="/js/d3.v7.min.js"></script>"#);
        assert_eq!(find(&r, "D3.js").unwrap().version, "7");
    }
    #[test]
    fn test_frontend_empty() {
        assert!(detect_frontend("").is_empty());
    }

    // ── detect_analytics ──
    #[test]
    fn test_google_analytics_gtag() {
        assert!(find(&detect_analytics("gtag('config', 'G-ABC123');"), "Google Analytics").is_some());
    }
    #[test]
    fn test_google_analytics_ua() {
        assert!(find(&detect_analytics("ga('create', 'UA-12345-1');"), "Google Analytics").is_some());
    }
    #[test]
    fn test_gtm() {
        assert!(find(&detect_analytics("GTM-WXYZ123"), "Google Tag Manager").is_some());
    }
    #[test]
    fn test_facebook_pixel() {
        assert!(find(&detect_analytics("fbq('init', '123456');"), "Facebook Pixel").is_some());
    }
    #[test]
    fn test_hotjar() {
        assert!(find(&detect_analytics("var hjid = 123456;"), "Hotjar").is_some());
    }
    #[test]
    fn test_mixpanel() {
        assert!(find(&detect_analytics(r#"<script src="https://cdn.mixpanel.com/lib.js"></script>"#), "Mixpanel").is_some());
    }
    #[test]
    fn test_segment() {
        assert!(find(&detect_analytics("cdn.segment.com/analytics.js"), "Segment").is_some());
    }
    #[test]
    fn test_cloudflare_analytics() {
        assert!(find(&detect_analytics(r#"cfBeacon = {token: "abc"};"#), "Cloudflare Analytics").is_some());
    }
    #[test]
    fn test_analytics_empty() {
        assert!(detect_analytics("").is_empty());
    }

    // ── security tools ──
    #[test]
    fn test_recaptcha() {
        assert!(find(&detect_security_tools(r#"<script src="https://www.google.com/recaptcha/api.js"></script>"#), "Google reCAPTCHA").is_some());
    }
    #[test]
    fn test_hcaptcha() {
        assert!(find(&detect_security_tools(r#"<script src="https://hcaptcha.com/1/api.js"></script>"#), "hCaptcha").is_some());
    }
    #[test]
    fn test_turnstile() {
        assert!(find(&detect_security_tools(r#"<script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>"#), "Cloudflare Turnstile").is_some());
    }
    #[test]
    fn test_security_tools_empty() {
        assert!(detect_security_tools("").is_empty());
    }

    // ── ecommerce tools ──
    #[test]
    fn test_stripe() {
        assert!(find(&detect_ecommerce_tools(r#"<script src="https://js.stripe.com/v3/"></script>"#), "Stripe").is_some());
    }
    #[test]
    fn test_paypal() {
        assert!(find(&detect_ecommerce_tools(r#"<script src="https://www.paypal.com/sdk/js?client-id=x"></script>"#), "PayPal").is_some());
    }
    #[test]
    fn test_ecommerce_empty() {
        assert!(detect_ecommerce_tools("").is_empty());
    }

    // ── run_fingerprint (mocked I/O) ──
    const WP_HTML: &str = r#"<!DOCTYPE html>
<html>
<head>
  <meta name="generator" content="WordPress 6.4.2">
  <link rel="stylesheet" href="/wp-content/themes/theme/style.css?ver=6.4.2">
</head>
<body>
  <script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>
  <script>gtag('config', 'G-TEST123');</script>
</body>
</html>"#;

    fn apache_headers() -> Vec<(String, String)> {
        hdrs(&[("Server", "Apache/2.4.54 (Ubuntu)"), ("X-Powered-By", "PHP/8.2.0")])
    }

    #[tokio::test]
    async fn test_run_fingerprint_wordpress_from_body() {
        let f = fn_fetcher(|url, _t| {
            if url.contains("/wp-login.php") || url.contains("/sites/default/") || url.contains("/administrator/") {
                PageFetch::default()
            } else {
                PageFetch::new(200, apache_headers(), WP_HTML)
            }
        });
        let result = run_fingerprint(&f, "https://example.com").await;
        let n = names(&result.technologies);
        assert!(n.contains(&"WordPress".to_string()));
        assert!(n.contains(&"Apache".to_string()));
        assert!(n.contains(&"PHP".to_string()));
        assert!(n.contains(&"Google Analytics".to_string()));
    }

    #[tokio::test]
    async fn test_run_fingerprint_version_extraction() {
        let f = fn_fetcher(|_url, _t| PageFetch::new(200, apache_headers(), WP_HTML));
        let result = run_fingerprint(&f, "https://example.com").await;
        let wp = find(&result.technologies, "WordPress").unwrap();
        assert_eq!(wp.version, "6.4.2");
    }

    #[tokio::test]
    async fn test_run_fingerprint_deduplicates() {
        let f = fn_fetcher(|url, _t| {
            if url.contains("/wp-login.php") {
                PageFetch::status_headers_body(200, &[], "<form action='/wp-login.php'>WordPress Login</form>")
            } else {
                PageFetch::status_headers_body(200, &[], WP_HTML)
            }
        });
        let result = run_fingerprint(&f, "https://example.com").await;
        assert_eq!(result.technologies.iter().filter(|t| t.name == "WordPress").count(), 1);
    }

    #[tokio::test]
    async fn test_run_fingerprint_failed_fetch_returns_empty() {
        let f = fn_fetcher(|_u, _t| PageFetch::default());
        let result = run_fingerprint(&f, "https://unreachable.example").await;
        assert!(result.technologies.is_empty());
    }

    #[tokio::test]
    async fn test_run_fingerprint_result_schema() {
        let f = fn_fetcher(|_u, _t| {
            PageFetch::new(
                200,
                hdrs(&[("Server", "nginx/1.24.0"), ("X-Powered-By", "PHP/8.1")]),
                WP_HTML,
            )
        });
        let result = run_fingerprint(&f, "https://example.com").await;
        for t in &result.technologies {
            assert!(!t.name.is_empty());
            assert!(["high", "medium", "low"].contains(&t.confidence.as_str()));
            assert!(!t.category.is_empty());
        }
    }

    #[tokio::test]
    async fn test_run_fingerprint_cloudflare_cdn() {
        let f = fn_fetcher(|_u, _t| {
            PageFetch::new(200, hdrs(&[("CF-Ray", "abc-LHR"), ("cf-cache-status", "HIT")]), "<html></html>")
        });
        let result = run_fingerprint(&f, "https://example.com").await;
        assert!(find(&result.technologies, "Cloudflare").is_some());
    }

    #[tokio::test]
    async fn test_run_fingerprint_multiple_categories() {
        let body = r#"<html>
    <script>gtag('config', 'G-XYZ');</script>
    <script src="/_next/static/main.js"></script>
    <script src="https://www.google.com/recaptcha/api.js"></script>
    </html>"#;
        let headers = hdrs(&[("CF-Ray", "abc"), ("Server", "nginx/1.25.0")]);
        let f = fn_fetcher(move |_u, _t| PageFetch::new(200, headers.clone(), body));
        let result = run_fingerprint(&f, "https://example.com").await;
        let cats: Vec<String> = result.technologies.iter().map(|t| t.category.clone()).collect();
        for c in ["Server", "CDN", "Analytics", "Framework", "Security"] {
            assert!(cats.contains(&c.to_string()), "missing category {c}");
        }
    }

    #[tokio::test]
    async fn test_run_fingerprint_returns_base_url() {
        let f = fn_fetcher(|_u, _t| PageFetch::default());
        let result = run_fingerprint(&f, "https://target.example.com").await;
        assert_eq!(result.base_url, "https://target.example.com");
    }

    #[tokio::test]
    async fn test_run_fingerprint_wordpress_probe_body_confirmation() {
        let f = fn_fetcher(|url, _t| {
            if url.contains("/wp-login.php") {
                PageFetch::status_headers_body(403, &[], "<html><body><h1>403 Forbidden</h1></body></html>")
            } else if url.contains("/sites/default/") || url.contains("/administrator/") {
                PageFetch::default()
            } else {
                PageFetch::status_headers_body(200, &[], "<html><body><p>CDN landing page</p></body></html>")
            }
        });
        let result = run_fingerprint(&f, "https://openai.com").await;
        assert!(find(&result.technologies, "WordPress").is_none());
    }

    #[tokio::test]
    async fn test_run_fingerprint_drupal_probe_body_confirmation() {
        let f = fn_fetcher(|url, _t| {
            if url.contains("/sites/default/") {
                PageFetch::status_headers_body(403, &[], "<html><body>403 Forbidden</body></html>")
            } else if url.contains("/wp-login.php") || url.contains("/administrator/") {
                PageFetch::default()
            } else {
                PageFetch::status_headers_body(200, &[], "<html><body>Welcome</body></html>")
            }
        });
        let result = run_fingerprint(&f, "https://example.com").await;
        assert!(find(&result.technologies, "Drupal").is_none());
    }

    #[tokio::test]
    async fn test_run_fingerprint_wordpress_probe_positive() {
        let wp_login_body = r#"<html><head><link rel="stylesheet" href="/wp-content/themes/twentytwenty/style.css"></head><body><form action="https://example.com/wp-login.php" method="post"></form></body></html>"#;
        let f = fn_fetcher(|url, _t| {
            if url.contains("/wp-login.php") {
                PageFetch::status_headers_body(200, &[], wp_login_body)
            } else if url.contains("/sites/default/") || url.contains("/administrator/") {
                PageFetch::default()
            } else {
                PageFetch::status_headers_body(200, &[], "<html><body>Home</body></html>")
            }
        });
        let result = run_fingerprint(&f, "https://example.com").await;
        assert!(find(&result.technologies, "WordPress").is_some());
    }

    #[tokio::test]
    async fn test_run_fingerprint_joomla_not_reported_on_403_alone() {
        let f = fn_fetcher(|url, _t| {
            if url.contains("/administrator/") {
                PageFetch::status_headers_body(403, &[], "Forbidden")
            } else {
                PageFetch::status_headers_body(200, &[], "<html><body>No Joomla here</body></html>")
            }
        });
        let result = run_fingerprint(&f, "https://example.com").await;
        assert!(find(&result.technologies, "Joomla").is_none());
    }

    #[tokio::test]
    async fn test_run_fingerprint_joomla_one_body_plus_admin_200() {
        let one_indicator = r#"<script src="/media/system/js/core.js"></script>"#;
        let admin_body = "<html><title>Joomla! Administrator</title></html>";
        let f = fn_fetcher(move |url, _t| {
            if url.contains("/administrator/") {
                PageFetch::status_headers_body(200, &[], admin_body)
            } else if url.contains("/wp-login.php") || url.contains("/sites/default/") {
                PageFetch::default()
            } else {
                PageFetch::status_headers_body(200, &[], one_indicator)
            }
        });
        let result = run_fingerprint(&f, "https://example.com").await;
        let j = find(&result.technologies, "Joomla").unwrap();
        assert_eq!(j.confidence, "high");
    }

    #[tokio::test]
    async fn test_run_fingerprint_bitrix_not_joomla() {
        let bitrix_body = r#"<script src="/bitrix/js/main/core.js"></script><script src="/components/com_example/script.js"></script>"#;
        let f = fn_fetcher(move |url, _t| {
            if url.contains("/administrator/") {
                PageFetch::default()
            } else {
                PageFetch::status_headers_body(200, &[], bitrix_body)
            }
        });
        let result = run_fingerprint(&f, "https://bitrix-site.example").await;
        assert!(find(&result.technologies, "Joomla").is_none());
        assert!(find(&result.technologies, "Bitrix").is_some());
    }

    #[tokio::test]
    async fn test_wordpress_not_detected_when_404_echoes_url() {
        let f = fn_fetcher(|url, _t| {
            if url.contains("/wp-login.php") {
                PageFetch::status_headers_body(404, &[], "<html><body><h1>404 Not Found</h1><p>The page /wp-login.php could not be found.</p></body></html>")
            } else if url.contains("/sites/default/") || url.contains("/administrator/") {
                PageFetch::default()
            } else {
                PageFetch::status_headers_body(200, &[], "<html><body>Pinterest home</body></html>")
            }
        });
        let result = run_fingerprint(&f, "https://www.pinterest.com").await;
        assert!(find(&result.technologies, "WordPress").is_none());
    }

    #[tokio::test]
    async fn test_wordpress_not_detected_when_403_contains_word_wordpress() {
        let f = fn_fetcher(|url, _t| {
            if url.contains("/wp-login.php") {
                PageFetch::status_headers_body(403, &[], "<html><body><h1>Access Denied</h1><!-- Powered by WordPress --></body></html>")
            } else if url.contains("/sites/default/") || url.contains("/administrator/") {
                PageFetch::default()
            } else {
                PageFetch::status_headers_body(200, &[], "<html><body>Home</body></html>")
            }
        });
        let result = run_fingerprint(&f, "https://www.canva.com").await;
        assert!(find(&result.technologies, "WordPress").is_none());
    }

    #[tokio::test]
    async fn test_wordpress_detected_via_meta_generator() {
        let f = fn_fetcher(|url, _t| {
            if url.contains("/wp-login.php") {
                PageFetch::status_headers_body(200, &[], r#"<html><head><meta name="generator" content="WordPress 6.5.2"></head><body>Login</body></html>"#)
            } else if url.contains("/sites/default/") || url.contains("/administrator/") {
                PageFetch::default()
            } else {
                PageFetch::status_headers_body(200, &[], "<html><body>Home</body></html>")
            }
        });
        let result = run_fingerprint(&f, "https://example.com").await;
        assert!(find(&result.technologies, "WordPress").is_some());
    }

    #[tokio::test]
    async fn test_drupal_not_detected_when_403_echoes_path() {
        let f = fn_fetcher(|url, _t| {
            if url.contains("/sites/default/") {
                PageFetch::status_headers_body(403, &[], "<html><body><h1>403 Forbidden</h1><p>Access to /sites/default/ is denied.</p></body></html>")
            } else if url.contains("/wp-login.php") || url.contains("/administrator/") {
                PageFetch::default()
            } else {
                PageFetch::status_headers_body(200, &[], "<html><body>Canva home</body></html>")
            }
        });
        let result = run_fingerprint(&f, "https://www.canva.com").await;
        assert!(find(&result.technologies, "Drupal").is_none());
    }

    #[tokio::test]
    async fn test_drupal_detected_when_body_has_drupal_settings() {
        let f = fn_fetcher(|url, _t| {
            if url.contains("/sites/default/") {
                PageFetch::status_headers_body(403, &[], "<html><body><script>var drupalSettings = {};</script></body></html>")
            } else if url.contains("/wp-login.php") || url.contains("/administrator/") {
                PageFetch::default()
            } else {
                PageFetch::status_headers_body(200, &[], "<html><body>Welcome</body></html>")
            }
        });
        let result = run_fingerprint(&f, "https://example.com").await;
        assert!(find(&result.technologies, "Drupal").is_some());
    }
}
