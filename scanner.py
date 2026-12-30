"""Bounded, non-executing source review. Findings never include matched text."""
from __future__ import annotations
import hashlib
import json
import re
from datetime import date
from pathlib import PurePosixPath
from urllib.parse import quote
from packaging.requirements import Requirement, InvalidRequirement
from packaging.utils import canonicalize_name
from packaging.version import Version, InvalidVersion

MAX_FILES=200
MAX_FILE_BYTES=512_000
MAX_TOTAL_BYTES=4_000_000
MAX_LINES=20_000
MAX_FINDINGS=2500
MAX_COMPONENTS=1000
SEVERITIES=("critical","high","medium","low")
RULES={
 "private-key":("critical","Remove private key material and rotate affected credentials."),
 "github-token":("critical","Revoke the token and use an approved secret store."),
 "cloud-key":("high","Verify and rotate the cloud credential; use workload identity."),
 "generic-secret":("high","Verify the credential and inject secrets at runtime."),
 "dependency-not-pinned":("medium","Provide an exact, reviewed version; dynamic constraints remain unassessed."),
 "dependency-unresolved":("medium","Review included, editable, direct-URL, or unsupported requirements."),
 "lockfile-unsupported":("medium","Provide a valid supported npm lockfile v2/v3."),
 "floating-container-image":("medium","Pin a reviewed immutable digest; avoid floating image references."),
 "container-user-unspecified":("medium","Declare a known non-root final-stage USER and verify inherited settings."),
 "docker-remote-add":("medium","Prefer verified downloads and COPY from a trusted build context."),
 "docker-secret-env":("high","Do not set secret values in ARG or ENV; use build-time secret mounts."),
 "workflow-write-all":("high","Restrict workflow token permissions to the minimum required."),
 "workflow-unpinned-action":("medium","Pin third-party action references to reviewed full commit SHAs."),
 "workflow-privileged-trigger":("medium","Review pull_request_target for untrusted code checkout and token access."),
 "advisory-match":("high","Review the advisory, applicability and available patched version.")
}
PATTERNS=[
 ("private-key",re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----")),
 ("github-token",re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b")),
 ("cloud-key",re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
 ("generic-secret",re.compile(r"""(?i)\b(?:api[_-]?key|secret|password|token|access[_-]?key)\s*[:=]\s*["']([A-Za-z0-9_!@$./+=-]{12,})["']""")),
 ("generic-secret",re.compile(r"""(?i)^\s*(?:export\s+)?[A-Z0-9_]*(?:API_KEY|SECRET|PASSWORD|TOKEN)\s*=\s*([A-Za-z0-9_!@$./+=-]{12,})\s*(?:#.*)?$""")),
]
SAFE_PATH=re.compile(r"^[A-Za-z0-9_./@+() -]{1,240}$")
NPM_NAME=re.compile(r"^(?:@[a-zA-Z0-9_.-]+/)?[a-zA-Z0-9_.-]+$")
NPM_VERSION=re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
class ScanInputError(ValueError): pass
def validate_files(files):
    if not isinstance(files,dict) or not 1<=len(files)<=MAX_FILES:
        raise ScanInputError("Provide 1–200 text files.")
    total=0; clean={}
    for path,source in files.items():
        if not isinstance(path,str) or not SAFE_PATH.fullmatch(path) or path.startswith("/") or any(s in ("",".","..") for s in path.split("/")):
            raise ScanInputError("Use normalized relative paths with safe filename characters.")
        if not isinstance(source,str):raise ScanInputError("Every source must be UTF-8 text.")
        try:size=len(source.encode("utf-8"))
        except UnicodeError:raise ScanInputError("Source has invalid Unicode.") from None
        if size>MAX_FILE_BYTES or source.count("\n")>=MAX_LINES:raise ScanInputError("A source file exceeds the size or line limit.")
        total+=size
        if total>MAX_TOTAL_BYTES:raise ScanInputError("Total source exceeds 4 MB.")
        clean[path]=source
    return dict(sorted(clean.items()))
def fingerprint(rule,path,line,subject=""):
    return hashlib.sha256(json.dumps([rule,path,line,subject],separators=(",",":")).encode()).hexdigest()
def finding(rule,path,line,subject="", advisory_id=None):
    severity,recommendation=RULES[rule]
    f={"rule":rule,"severity":severity,"path":path,"line":line,"recommendation":recommendation,"fingerprint":fingerprint(rule,path,line,subject)}
    if advisory_id:f["advisory_id"]=advisory_id;f["package"]=subject
    return f
def placeholder(value):
    return value.lower().startswith(("example","placeholder","changeme","replace_me","your_","your-","dummy","<"))
def package(ecosystem,name,version,path,line):
    purl=f"pkg:{'pypi' if ecosystem=='PyPI' else 'npm'}/{quote(name,safe='/')}@{quote(version,safe='')}"
    return {"ecosystem":ecosystem,"name":name,"version":version,"purl":purl,"locations":[{"path":path,"line":line}]}
def scan(files):
    files=validate_files(files); issues={}; components={}; incomplete=set()
    def add(rule,path,n):
        f=finding(rule,path,n)
        if len(issues)<MAX_FINDINGS:issues[f["fingerprint"]]=f
        else:incomplete.add("Finding limit reached.")
    def add_package(p):
        key=p["purl"]
        if key in components:
            if p["locations"][0] not in components[key]["locations"]:components[key]["locations"]+=p["locations"]
        elif len(components)<MAX_COMPONENTS:components[key]=p
        else:incomplete.add("Component limit reached.")
    for path,source in files.items():
        basename=PurePosixPath(path).name.lower()
        lines=source.splitlines()
        for n,line in enumerate(lines,1):
            for rule,pattern in PATTERNS:
                m=pattern.search(line)
                if m and not (rule=="generic-secret" and placeholder(m.group(1))):add(rule,path,n)
        if basename.startswith("requirements") and basename.endswith(".txt"):
            for n,raw in enumerate(lines,1):
                line=re.split(r"\s+#",raw.strip(),maxsplit=1)[0]
                if not line or line.startswith("#"):continue
                if line.startswith("-") or "\\" in line:
                    add("dependency-unresolved",path,n);incomplete.add("Some requirement directives were not resolved.");continue
                try:
                    r=Requirement(line)
                    specs=list(r.specifier)
                    if r.url:
                        add("dependency-unresolved",path,n);incomplete.add("Direct URL requirements were not resolved.");continue
                    if len(specs)!=1 or specs[0].operator!="==" or "*" in specs[0].version:
                        add("dependency-not-pinned",path,n);incomplete.add("Some Python versions were not exact.");continue
                    version=str(Version(specs[0].version))
                    add_package(package("PyPI",canonicalize_name(r.name),version,path,n))
                except (InvalidRequirement,InvalidVersion):
                    add("dependency-unresolved",path,n);incomplete.add("Some requirement records could not be parsed.")
        elif basename=="package-lock.json":
            try:
                lock=json.loads(source); pkgs=lock["packages"]
                if lock.get("lockfileVersion") not in (2,3) or not isinstance(pkgs,dict):raise ValueError
                for rel,item in pkgs.items():
                    if not rel:continue
                    if not isinstance(item,dict) or item.get("link") or "node_modules/" not in rel:
                        incomplete.add("Some npm workspace/link entries were not resolved.");continue
                    name=item.get("name") or rel.rsplit("node_modules/",1)[-1]
                    version=item.get("version")
                    if not isinstance(name,str) or not NPM_NAME.fullmatch(name) or not isinstance(version,str) or not NPM_VERSION.fullmatch(version):
                        incomplete.add("Some npm lockfile entries were not resolved.");continue
                    add_package(package("npm",name,version,path,1))
            except (ValueError,KeyError,TypeError,AttributeError,RecursionError):
                add("lockfile-unsupported",path,1);incomplete.add("An npm lockfile could not be parsed.")
        elif basename.startswith("dockerfile") or basename.endswith(".dockerfile"):
            stages=[]; current=None
            for n,raw in enumerate(lines,1):
                line=raw.strip()
                if not line or line.startswith("#"):continue
                parts=line.split(maxsplit=1)
                if len(parts)<2:continue
                op,arg=parts[0].upper(),parts[1]
                if op=="FROM":
                    image=next((x for x in arg.split() if not x.startswith("--")),"")
                    alias=re.search(r"\s+AS\s+(\S+)$",arg,re.I)
                    known_stages={s["alias"] for s in stages if s["alias"]}
                    current={"line":n,"nonroot":False,"alias":alias.group(1).lower() if alias else None}
                    stages.append(current)
                    if image.lower() not in known_stages and image!="scratch" and not re.search(r"@sha256:[a-fA-F0-9]{64}$",image):add("floating-container-image",path,n)
                elif op=="USER" and current:
                    user=arg.split()[0].split(":")[0].lower()
                    current["nonroot"]=user not in ("root","0") and "$" not in user and not (user.isdigit() and int(user)==0)
                elif op=="ADD" and re.search(r"https?://",arg):add("docker-remote-add",path,n)
                elif op in ("ARG","ENV") and re.search(r"(?i)\b\w*(?:secret|password|token|api_key)\s*=\s*[^\s$]+",arg):add("docker-secret-env",path,n)
            if stages and not stages[-1]["nonroot"]:add("container-user-unspecified",path,stages[-1]["line"])
        if path.startswith(".github/workflows/") and basename.endswith((".yml",".yaml")):
            for n,line in enumerate(lines,1):
                s=line.split("#",1)[0].strip()
                if re.search(r"\bpermissions\s*:\s*['\"]?write-all\b",s):add("workflow-write-all",path,n)
                if re.search(r"\bpull_request_target\b",s):add("workflow-privileged-trigger",path,n)
                match=re.search(r"\buses\s*:\s*['\"]?([^\s'\"]+)",s)
                if match:
                    ref=match.group(1)
                    if not ref.startswith(("./","docker://")) and ("@" not in ref or not re.fullmatch(r"[a-fA-F0-9]{40}",ref.rsplit("@",1)[-1])):add("workflow-unpinned-action",path,n)
    return {"files_scanned":len(files),"source_bytes":sum(len(t.encode("utf-8")) for t in files.values()),"findings":sorted(issues.values(),key=lambda f:(SEVERITIES.index(f["severity"]),f["path"],f["line"],f["rule"])),"dependencies":sorted(components.values(),key=lambda p:p["purl"]),"incomplete_reasons":sorted(incomplete)}
def sbom(dependencies):
    return {"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{"type":"library","bom-ref":p["purl"],"name":p["name"],"version":p["version"],"purl":p["purl"]} for p in dependencies]}
def evaluate_policy(findings,minimum="high",exceptions=None,today=None):
    if minimum not in SEVERITIES:raise ScanInputError("Unknown blocking severity.")
    today=today or date.today(); exceptions=exceptions or []
    if not isinstance(exceptions,list) or len(exceptions)>100:raise ScanInputError("Provide at most 100 exceptions.")
    valid={}; warnings=[]
    for item in exceptions:
        if not isinstance(item,dict) or not isinstance(item.get("fingerprint"),str) or not re.fullmatch(r"[a-f0-9]{64}",item["fingerprint"]) or not isinstance(item.get("reason"),str) or not 5<=len(item["reason"].strip())<=250:
            raise ScanInputError("Each exception needs an exact fingerprint and review reason (5–250 characters).")
        try:expiry=date.fromisoformat(item["expires"])
        except (KeyError,ValueError,TypeError):raise ScanInputError("Exception expires must be YYYY-MM-DD.") from None
        if expiry<today:warnings.append("Expired exception: "+item["fingerprint"])
        else:valid[item["fingerprint"]]=expiry.isoformat()
    result=[]; hits=set()
    for f in findings:
        f=dict(f); key=f["fingerprint"]
        if key in valid and f["severity"]!="critical" and f["rule"]!="advisory-match":
            f["waived_until"]=valid[key];hits.add(key)
        f["blocking"]=SEVERITIES.index(f["severity"])<=SEVERITIES.index(minimum) and "waived_until" not in f
        result.append(f)
    for key in sorted(set(valid)-hits):warnings.append("Unused or non-waivable exception: "+key)
    return result,warnings
def sarif(findings):
    rules=[{"id":k,"shortDescription":{"text":v[1]},"defaultConfiguration":{"level":"error" if v[0] in ("critical","high") else "warning"}} for k,v in RULES.items()]
    results=[]
    for f in findings:
        entry={"ruleId":f["rule"],"level":"error" if f["severity"] in ("critical","high") else "warning","message":{"text":f["recommendation"]},"locations":[{"physicalLocation":{"artifactLocation":{"uri":quote(f["path"],safe="/")},"region":{"startLine":f["line"]}}}],"partialFingerprints":{"secureBuildFingerprint":f["fingerprint"]}}
        if "waived_until" in f:entry["suppressions"]=[{"kind":"external","status":"accepted"}]
        results.append(entry)
    return {"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[{"tool":{"driver":{"name":"SecureBuild","version":"2.0.0","rules":rules}},"results":results}]}
