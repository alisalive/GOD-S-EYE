#!/usr/bin/env python3
"""
Compare two GOD-S-EYE JSON reports (Python original vs Rust rewrite).

Usage: python compare_reports.py <python_report.json> <rust_report.json>

Reports findings present in only one side, field-level differences for common
findings (description/evidence/remediation/mitre/cvss) and summary fields.
"""
import json
import sys


def key(f):
    return (f["severity"], f["title"], f["phase"])


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(2)
    py = json.load(open(sys.argv[1], encoding="utf-8"))
    rs = json.load(open(sys.argv[2], encoding="utf-8"))

    pymap = {key(f): f for f in py["findings"]}
    rsmap = {key(f): f for f in rs["findings"]}
    pset, rset = set(pymap), set(rsmap)

    print(f"python findings: {len(py['findings'])}  rust findings: {len(rs['findings'])}  common: {len(pset & rset)}")
    print("only in python:")
    for k in sorted(pset - rset):
        print("  ", k)
    print("only in rust:")
    for k in sorted(rset - pset):
        print("  ", k)

    field_diffs = 0
    for k in sorted(pset & rset):
        a, b = pymap[k], rsmap[k]
        for fld in ("description", "evidence", "remediation", "mitre_tactic", "mitre_technique", "cvss"):
            if a.get(fld) != b.get(fld):
                field_diffs += 1
                print(f"field diff [{k[1][:50]}] {fld}:\n   py: {str(a.get(fld))[:150]!r}\n   rs: {str(b.get(fld))[:150]!r}")
    print(f"field diffs on common findings: {field_diffs}")

    for fld in ("finding_counts", "recon_summary", "emails", "technologies", "ad_detected",
                "opsec_score", "opsec_rating", "msf_modules"):
        same = py.get(fld) == rs.get(fld)
        print(f"{fld}: {'EQUAL' if same else 'DIFF'}  (py={py.get(fld)!r}  rs={rs.get(fld)!r})" if not same else f"{fld}: EQUAL")
    print(f"cve_total: py={py.get('cve_total')} rs={rs.get('cve_total')}")


if __name__ == "__main__":
    main()
