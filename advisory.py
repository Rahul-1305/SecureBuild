"""Explicit offline, synthetic and opt-in public OSV advisory modes."""
import json,re
import httpx

ENDPOINT="https://api.osv.dev/v1/querybatch"
ID=re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
SYNTHETIC={("PyPI","example-insecure-lib","1.0.0"):["DEMO-ADVISORY-001"],("npm","example-insecure-widget","1.0.0"):["DEMO-ADVISORY-002"]}
class AdvisoryError(RuntimeError):pass

def _request(queries):
    try:
        with httpx.Client(timeout=httpx.Timeout(8.0),follow_redirects=False,trust_env=False) as client:
            with client.stream("POST",ENDPOINT,json={"queries":queries}) as response:
                response.raise_for_status()
                parts=[];size=0
                for chunk in response.iter_bytes():
                    size+=len(chunk)
                    if size>2_000_000:raise AdvisoryError("OSV response exceeded size limit.")
                    parts.append(chunk)
        return json.loads(b"".join(parts))
    except (httpx.HTTPError,ValueError,RecursionError) as exc:raise AdvisoryError("OSV request failed or returned invalid JSON.") from exc

def lookup(deps,mode,request=None):
    if mode=="offline":return []
    if mode=="fixture":
        return [{"purl":p["purl"],"ids":SYNTHETIC[(p["ecosystem"],p["name"],p["version"])]} for p in deps if (p["ecosystem"],p["name"],p["version"]) in SYNTHETIC]
    if mode!="osv":raise AdvisoryError("Unsupported advisory mode.")
    request=request or _request
    if len(deps)>100:raise AdvisoryError("Live OSV supports a maximum of 100 coordinates per scan.")
    ids={p["purl"]:set() for p in deps}
    pending=[(p,{"package":{"name":p["name"],"ecosystem":p["ecosystem"]},"version":p["version"]}) for p in deps]
    try:
        for _ in range(4):
            if not pending:break
            previous=pending;pending=[]
            data=request([q for p,q in previous]);rows=data["results"]
            if not isinstance(rows,list) or len(rows)!=len(previous):raise ValueError
            for (p,q),row in zip(previous,rows):
                if not isinstance(row,dict) or not isinstance(row.get("vulns",[]),list):raise ValueError
                for v in row.get("vulns",[]):
                    advisory=v["id"]
                    if not isinstance(advisory,str) or not ID.fullmatch(advisory):raise ValueError
                    ids[p["purl"]].add(advisory)
                    if len(ids[p["purl"]])>100:raise ValueError
                token=row.get("next_page_token")
                if token:
                    if not isinstance(token,str) or len(token)>2048 or token==q.get("page_token"):raise ValueError
                    pending.append((p,{**q,"page_token":token}))
        if pending:raise AdvisoryError("OSV pagination limit reached; results incomplete.")
    except (ValueError,KeyError,TypeError,AttributeError,RecursionError) as exc:raise AdvisoryError("OSV response could not be validated.") from exc
    return [{"purl":k,"ids":sorted(v)} for k,v in ids.items() if v]
