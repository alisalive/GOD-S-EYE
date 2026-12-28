#!/usr/bin/env python3
"""
HTML report parity check: renders the same JSON state fixture with the Python
original (output/report.py) and the Rust rewrite (examples/render_fixture.rs)
and compares the generated HTML (timestamps / duration normalised).

Usage:
  python tests/tools/html_parity.py <fixture.json> <rust_renderer.exe> <out_dir>
"""
import json
import os
import re
import subprocess
import sys
import time

PY_REPO = r"C:\goalis5k\gh-audit\GOD-S-EYE"
sys.path.insert(0, PY_REPO)

from core.orchestrator import EngagementState, Mode, Finding, Severity  # noqa: E402
from output.report import generate_html_report  # noqa: E402


def build_state(v):
    state = EngagementState(target=v["target"], mode=Mode(v["mode"]), scope=[v["target"]])
    for f in v["findings"]:
        fnd = Finding(
            title=f["title"],
            severity=Severity(f["severity"]),
            description=f["description"],
            evidence=f.get("evidence", ""),
            mitre_tactic=f.get("mitre_tactic", ""),
            mitre_technique=f.get("mitre_technique", ""),
            remediation=f.get("remediation", ""),
            cvss=f.get("cvss", 0.0),
            phase=f.get("phase", ""),
            timestamp=f.get("timestamp", "2026-01-01T00:00:00"),
        )
        fnd.msf_module = f.get("msf_module", "")
        state.add_finding(fnd)
    rd = v.get("recon_data", {})
    state.recon_data = {
        "open_ports": {int(p): info for p, info in rd.get("open_ports", [])},
        "web": {int(p): w for p, w in rd.get("web", [])},
        "stealth": rd.get("stealth", False),
        "emails": rd.get("emails", []),
        "technologies": rd.get("technologies", []),
        "screenshots": {p: s for p, s in rd.get("screenshots", [])},
        "subdomains": rd.get("subdomains", {}),
        "gods_eye_used": rd.get("gods_eye_used", False),
        "real_ips": rd.get("real_ips", []),
    }
    state.cve_data = v.get("cve_data", {})
    state.opsec_tracker_data = v.get("opsec_tracker_data", {})
    state.opsec_score = state.opsec_tracker_data.get("score", 100)
    state.default_creds_data = v.get("default_creds_data", {})
    d = v.get("dirbrute_data", {})
    state.dirbrute_data = {
        "results": {p: e for p, e in d.get("results", [])},
        "total": d.get("total", 0),
        "wordlist_size": d.get("wordlist_size", 0),
    }
    m = v.get("msf_data", {})
    state.msf_data = {"modules": {mod: t for mod, t in m.get("modules", [])}, "total": m.get("total", 0)}
    state.notes = v.get("notes", [])
    state.start_time = time.time() - v.get("elapsed_secs", 0)
    return state


def normalise(html: str) -> str:
    html = re.sub(r"generated :: \d{4}-\d\d-\d\d \d\d:\d\d:\d\d", "generated :: TS", html)
    html = re.sub(r"duration :: \d+m \d+s", "duration :: DUR", html)
    return html


def main():
    if len(sys.argv) < 4:
        print(__doc__)
        sys.exit(2)
    fixture, rust_exe, out_dir = sys.argv[1], sys.argv[2], sys.argv[3]
    os.makedirs(out_dir, exist_ok=True)
    v = json.load(open(fixture, encoding="utf-8"))
    ai = v.get("ai")

    py_html = generate_html_report(build_state(v), ai)
    py_path = os.path.join(out_dir, "python.html")
    open(py_path, "w", encoding="utf-8").write(py_html)

    rs_path = os.path.join(out_dir, "rust.html")
    subprocess.run([rust_exe, fixture, rs_path], check=True)
    rs_html = open(rs_path, encoding="utf-8").read()

    a, b = normalise(py_html), normalise(rs_html)
    if a == b:
        print(f"HTML PARITY OK ({len(a)} bytes)")
        sys.exit(0)
    import difflib
    diff = list(difflib.unified_diff(a.splitlines(), b.splitlines(), "python", "rust", lineterm="", n=1))
    print(f"HTML PARITY MISMATCH: python {len(a)} bytes vs rust {len(b)} bytes, {len(diff)} diff lines")
    for line in diff[:120]:
        print(line[:240])
    sys.exit(1)


if __name__ == "__main__":
    main()
