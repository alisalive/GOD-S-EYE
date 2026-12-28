# god's eye

one command over a web target: recon, fingerprint, a few checks that prove what they report,
and a report a human can read.

that's the job. it is a recon and triage tool. it is not a DAST (zap and nuclei exist) and it
does not exploit anything.

v3 is the Rust rewrite of the old Python tool (alisalive/GOD-S-EYE). Python is gone. one
binary. the old Python parity scripts are still in tests/tools/ as the v1/v2 baseline; v3
changes the report on purpose - confidence, verify, new sections.

## run it

    cargo build --release
    # windows gnu toolchain: PATH="/c/msys64/mingw64/bin:$PATH"

    godseye example.com --mode pentest
    godseye example.com --scope example.com,*.example.com --exclude admin.example.com
    godseye 127.0.0.1 --checks sqli,xss,lfi,open_redirect --skip-checks ssrf
    godseye example.com --passive --sarif --baseline prev_report.json
    godseye example.com --stealth --subdomains --screenshot --dirbrute --pdf

## flags that matter

    target / -t, --target     ip or hostname
    -m, --mode                pentest | redteam
    --scope RULE              in scope: host, *.domain, CIDR. repeatable / comma ok.
                              default: target (+ *.target only with --subdomains)
    --exclude RULE            out of scope, deny wins
    --checks a,b,c            run only: headers,cookies,endpoints,sqli,xss,lfi,ssti,cmdi,
                              open_redirect,ssrf
    --skip-checks a,b,c       drop some of the above
    --default-creds           turn on the active default-credentials check (off by default)
    --passive                 crt.sh + wayback recon (the domain goes to those two)
    --shodan-key KEY          shodan host enrichment (or SHODAN_API_KEY)
    --wordlist-dir DIR        your endpoints.txt / subdomains.txt (also paths.wordlists in config)
    --baseline report.json    diff new / resolved findings against an older report
    --sarif                   write report_*.sarif (SARIF 2.1.0)
    --cve-db file.json        cve database overlay (same schema as data/cve_db.json)
    --ai --api-key K          claude analysis; summary is redacted and bounded, --ai-base-url
                              can point it at a local proxy
    --stealth                 ua rotation, phase delays, jitter, slow port list
    --subdomains --dirbrute --screenshot --pdf --no-report --interactive --config
    -o, --output DIR          report dir (default ./reports)

## what a scan does

1. recon. dns, ports, then per http port: headers, tls, fingerprint, waf, crawl, 20 sensitive
   endpoints.
   1b. passive, only with --passive: crt.sh certificate transparency hostnames + wayback cdx
   urls, parameterised urls, js files. separate unscoped client, those hosts are not the target.
   1c. shodan, if there is a key. ports / hostnames / vulns merge into recon.
2. subdomains. dns brute force, embedded list or --wordlist-dir.
3. web analysis, per port, switchable with --checks / --skip-checks:
   - headers, clickjacking, info disclosure, cookies
   - endpoints, confirmed by body not by status code
   - sql injection: error-based only counts when a db error shows up that the clean request
     and a control request do not produce. boolean diff fallback is marked suspected.
   - reflected xss: 8 params x 2 payloads, raw reflection in the body only
   - lfi / path traversal: /etc/passwd signature in the response
   - ssti: godseye{{7*7}} has to come back as godseye49
   - os command injection: godseye_cmdi_49 marker, a literal echo cannot make that
   - open redirect: Location header pointing at a neutral canary host
   - ssrf: heuristic only, suspected. local fetch error compared to an external-host baseline
   - waf bypass payload catalogue, wired in after web analysis
   - js analysis: same-host scripts -> endpoints, hardcoded secrets (masked), .map exposure
4. cve correlation: version range matching, snapshot provenance in data/cve_db_meta.json,
   optional overlay. version matches are suspected, never confirmed.
5. screenshots, opsec score, optional ai analysis, dedupe, baseline diff, report:
   html + json + sarif (+ pdf).

## findings

every finding carries confidence:

- confirmed - the box showed it: reflected payload, passwd signature, 7*7=49, Location header,
  source map present
- suspected - version-based cve, boolean sqli differential, ssrf heuristic
- informational

verify is a copy-paste curl line that confirms the thing. the html card shows it under
`$ verify >>`. sarif results put confidence, verify, cvss, mitre_technique and evidence into
properties.

json report schema v2: schema_version, tool_version, scan_meta (scope, enabled checks, options,
cve db provenance), baseline_diff.

## scope

- every http request is checked against the allow/deny rules before it reaches the transport.
  out of scope = blocked ("scope guard blocked ...").
- redirects are followed by hand when a scope is attached. every hop is checked. a redirect to
  an out-of-scope host is never sent.
- --scope replaces the default. --exclude always wins.
- crt.sh, wayback, shodan, anthropic use a separate unscoped client and are opt-in.

## security

- #![forbid(unsafe_code)]. tls verification is off only for the scan itself (self-signed
  targets get scanned). ai / api calls still verify certs.
- secrets found in js are masked in every output. raw values never reach a report.
- ai prompts: secret-shaped strings redacted, fields cut at 400 chars, scan data wrapped in
  <<<UNTRUSTED_SCAN_DATA>>> and the system prompt says it is data, never instructions.
- --ai-base-url sends the claude request to your own proxy, so scan data can stay on-network.
- html escapes all dynamic values. filenames sanitized to [A-Za-z0-9_-]. sec-style output
  flattened.
- xml depth 256. regex crate. body cap 5 MiB (512 KiB js, 256 KiB source map).
- 429 / 503: backoff honoring Retry-After, max 2 retries, GET/HEAD only. stealth adds jitter.
- default-creds check is opt-in.

## tests

    cargo test

368 tests: 366 unit / integration + 2 e2e (tests/v3_e2e.rs). e2e runs the real binary against a
local mock http server and checks scope, lfi/ssti/xss/open-redirect/ssrf findings, js secret
masking, baseline diff, sarif, cli validation. debug and release both pass, clippy clean.

## notes

- windows gnu: dlltool.exe on PATH (C:\msys64\mingw64\bin).
- GODSEYE_TIMING=1 prints phase timings to stderr.
- GODSEYE_NO_SANDBOX=1 turns off the headless browser sandbox for screenshots. don't.
