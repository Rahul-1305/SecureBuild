"""Run a real ephemeral-port Uvicorn server and verify its HTTP workflow."""
import json,os,socket,subprocess,sys,time,urllib.request
from pathlib import Path
ROOT=Path(__file__).resolve().parent
def run(verify=None):
    with socket.socket() as s:s.bind(("127.0.0.1",0));port=s.getsockname()[1]
    base=f"http://127.0.0.1:{port}"
    proc=subprocess.Popen([sys.executable,"-m","uvicorn","app:app","--host","127.0.0.1","--port",str(port)],cwd=ROOT,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        for i in range(100):
            try:
                with urllib.request.urlopen(base+"/health",timeout=.5) as res:assert json.load(res)["status"]=="ok";break
            except OSError:
                if proc.poll() is not None:raise RuntimeError("Server exited.")
                time.sleep(.1)
        else:raise RuntimeError("Server not ready.")
        def request(path,data=None):
            req=urllib.request.Request(base+path,data=json.dumps(data).encode() if data is not None else None,headers={"Content-Type":"application/json"} if data is not None else {})
            with urllib.request.urlopen(req,timeout=10) as res:return res.read()
        assert b"Security review" in request("/")
        assert b"Run security review" in request("/dashboard.js")
        for kind,gate in [("risky","FAIL"),("clean","PASS_FIXTURE_ONLY")]:
            body=json.loads(request("/api/demo/"+kind));result=json.loads(request("/api/scan",body))
            assert result["quality_gate"]==gate
            assert result["sbom"]["bomFormat"]=="CycloneDX"
            assert result["sarif"]["version"]=="2.1.0"
            assert "DEMO-ONLY-NOT-A-REAL-KEY" not in json.dumps(result)
        if verify:verify(base)
        print("HTTP smoke passed: health, dashboard, demos, scan gates, redaction and exports.")
    finally:
        proc.terminate()
        try:proc.wait(timeout=5)
        except subprocess.TimeoutExpired:proc.kill();proc.wait()
if __name__=="__main__":run()
