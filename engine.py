from collections import Counter
from scanner import scan, sbom, sarif, evaluate_policy, finding, ScanInputError
from advisory import lookup, AdvisoryError

def report(files,mode="offline",minimum="high",exceptions=None,request=None,extra_incomplete=()):
    if mode not in ("offline","fixture","osv"):raise ScanInputError("Unknown advisory mode.")
    r=scan(files); deps=r["dependencies"]
    incomplete=set(r["incomplete_reasons"])|set(extra_incomplete)
    status={"offline":"not_queried","fixture":"synthetic_fixture","osv":"queried"}[mode]
    try:matches=lookup(deps,mode,request)
    except AdvisoryError:
        matches=[];status="unavailable";incomplete.add("Live advisory lookup did not complete.")
    by_purl={d["purl"]:d for d in deps}
    findings=r["findings"][:]
    for match in matches:
        p=by_purl[match["purl"]];loc=p["locations"][0]
        for ident in match["ids"]:
            f=finding("advisory-match",loc["path"],loc["line"],p["purl"]+"|"+ident,ident)
            f["package"]=p["purl"];findings.append(f)
    findings,warnings=evaluate_policy(findings,minimum,exceptions)
    blocking=sum(f["blocking"] for f in findings)
    gate="FAIL" if blocking else "INCOMPLETE" if incomplete else {"offline":"PASS_LOCAL_ONLY","fixture":"PASS_FIXTURE_ONLY","osv":"PASS_SCOPED"}[mode]
    return {**r,"findings":findings,"incomplete_reasons":sorted(incomplete),"advisory_mode":mode,"advisory_status":status,"advisories":matches,"severity_counts":dict(Counter(f["severity"] for f in findings)),"blocking_findings":blocking,"waived_findings":sum("waived_until" in f for f in findings),"policy":{"minimum_blocking_severity":minimum,"warnings":warnings},"quality_gate":gate,"exit_code":1 if blocking else 2 if incomplete else 0,"sbom":sbom(deps),"sarif":sarif(findings)}

def compare(current,baseline):
    if not isinstance(baseline,dict) or not isinstance(baseline.get("findings"),list):raise ScanInputError("Invalid baseline report.")
    old={f.get("fingerprint") for f in baseline["findings"] if isinstance(f,dict) and isinstance(f.get("fingerprint"),str)}
    now={f["fingerprint"] for f in current["findings"]}
    return {"new":sorted(now-old),"resolved":sorted(old-now),"unchanged":sorted(now&old)}
