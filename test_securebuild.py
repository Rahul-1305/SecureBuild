import contextlib,io,json,tempfile,unittest
from datetime import date
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient
from scanner import scan,ScanInputError,sbom,sarif,evaluate_policy,MAX_FILE_BYTES,MAX_FILES
from engine import report,compare
from advisory import lookup,AdvisoryError
from demos import RISKY,CLEAN
from app import app
from cli import collect,main

def one(source,path="config.py"):return scan({path:source})
def rules(r):return {f["rule"] for f in r["findings"]}
class ScannerTests(unittest.TestCase):
    def test_risky(self):self.assertEqual(report(RISKY,"fixture")["quality_gate"],"FAIL")
    def test_clean(self):self.assertEqual(report(CLEAN,"fixture")["quality_gate"],"PASS_FIXTURE_ONLY")
    def test_offline_pass(self):self.assertEqual(report(CLEAN)["quality_gate"],"PASS_LOCAL_ONLY")
    def test_redaction(self):
        secret="DEMO-NOT-REAL-0123456789";r=report({"config.py":f'api_key = "{secret}"'})
        self.assertNotIn(secret,json.dumps(r));self.assertIn("generic-secret",rules(r))
    def test_environment_secret(self):self.assertIn("generic-secret",rules(one("APP_TOKEN=DEMO-NOT-REAL-0123456789",".env")))
    def test_placeholder(self):self.assertNotIn("generic-secret",rules(one('api_key="your_placeholder_value"')))
    def test_runtime_env(self):self.assertFalse(one('api_key=os.environ["APP_KEY"]')["findings"])
    def test_private_key_header(self):self.assertIn("private-key",rules(one("-----BEGIN PRIVATE KEY-----")))
    def test_token(self):
        fake="ghp_"+"z"*36;self.assertIn("github-token",rules(one(fake)));self.assertNotIn(fake,json.dumps(one(fake)))
    def test_cloud_key(self):self.assertIn("cloud-key",rules(one("AKIA"+"Z"*16)))
    def test_python_normalization(self):
        d=one("Example_Pkg[dev]==1.2.0 ; python_version > '3.10'\n","requirements.txt")["dependencies"][0]
        self.assertEqual(d["purl"],"pkg:pypi/example-pkg@1.2.0")
    def test_python_comment(self):self.assertEqual(len(one("# comment\nfoo==1.2 # checked\n","requirements.txt")["dependencies"]),1)
    def test_unpinned(self):
        r=report({"requirements.txt":"foo>=1"});self.assertEqual(r["quality_gate"],"INCOMPLETE");self.assertEqual(r["exit_code"],2)
    def test_wildcard(self):self.assertIn("dependency-not-pinned",rules(one("foo==1.*","requirements.txt")))
    def test_direct_url(self):self.assertIn("dependency-unresolved",rules(one("foo @ https://example.invalid/file","requirements.txt")))
    def test_include(self):self.assertIn("dependency-unresolved",rules(one("-r extra.txt","requirements.txt")))
    def test_component_dedup(self):
        r=scan({"requirements.txt":"FOO==1","requirements-dev.txt":"foo==1"})
        self.assertEqual(len(r["dependencies"]),1);self.assertEqual(len(r["dependencies"][0]["locations"]),2)
    def test_multiple_versions(self):self.assertEqual(len(scan({"requirements.txt":"foo==1\nfoo==2"})["dependencies"]),2)
    def test_npm_scoped(self):
        r=one(json.dumps({"lockfileVersion":3,"packages":{"":{},"node_modules/@scope/foo":{"version":"1.2.3"}}}),"package-lock.json")
        self.assertEqual(r["dependencies"][0]["purl"],"pkg:npm/%40scope/foo@1.2.3")
    def test_npm_nested(self):
        r=one(json.dumps({"lockfileVersion":2,"packages":{"node_modules/a/node_modules/b":{"version":"1.2.3"}}}),"package-lock.json")
        self.assertEqual(r["dependencies"][0]["name"],"b")
    def test_npm_invalid(self):self.assertIn("lockfile-unsupported",rules(one("{","package-lock.json")))
    def test_npm_unsupported(self):self.assertIn("lockfile-unsupported",rules(one('{"lockfileVersion":1,"packages":{}}',"package-lock.json")))
    def test_npm_link(self):
        r=report({"package-lock.json":'{"lockfileVersion":3,"packages":{"node_modules/foo":{"link":true}}}'})
        self.assertEqual(r["quality_gate"],"INCOMPLETE")
    def test_docker_floating(self):self.assertIn("floating-container-image",rules(one("FROM python:3.12","Dockerfile")))
    def test_docker_pinned(self):self.assertNotIn("floating-container-image",rules(one("FROM python@sha256:"+"a"*64,"Dockerfile")))
    def test_docker_port(self):self.assertIn("floating-container-image",rules(one("FROM registry:5000/python","Dockerfile")))
    def test_docker_user(self):self.assertNotIn("container-user-unspecified",rules(one("FROM scratch\nUSER 1001:1001","Dockerfile")))
    def test_docker_root(self):self.assertIn("container-user-unspecified",rules(one("FROM scratch\nUSER 0:0","Dockerfile")))
    def test_multistage(self):self.assertIn("container-user-unspecified",rules(one("FROM scratch AS builder\nUSER 1001\nFROM builder","Dockerfile")))
    def test_remote_add(self):self.assertIn("docker-remote-add",rules(one("FROM scratch\nADD https://example.invalid/file /x","Dockerfile")))
    def test_docker_secret(self):self.assertIn("docker-secret-env",rules(one("FROM scratch\nARG API_KEY=DEMO-ONLY","Dockerfile")))
    def test_workflow_permission(self):self.assertIn("workflow-write-all",rules(one("permissions: write-all",".github/workflows/test.yml")))
    def test_workflow_unpinned(self):self.assertIn("workflow-unpinned-action",rules(one("- uses: actions/checkout@v4",".github/workflows/test.yml")))
    def test_workflow_pinned(self):self.assertNotIn("workflow-unpinned-action",rules(one("- uses: actions/checkout@"+"a"*40,".github/workflows/test.yml")))
    def test_workflow_target(self):self.assertIn("workflow-privileged-trigger",rules(one("on: pull_request_target",".github/workflows/test.yml")))
    def test_traversal(self):
        for p in ("../file.py","/etc/file.py","a/../b.py","a//b.py","C:/foo.py","a\\b.py"):
            with self.subTest(path=p),self.assertRaises(ScanInputError):scan({p:""})
    def test_limits(self):
        with self.assertRaises(ScanInputError):scan({"a.txt":"x"*(MAX_FILE_BYTES+1)})
        with self.assertRaises(ScanInputError):scan({str(n):"" for n in range(MAX_FILES+1)})
    def test_order_deterministic(self):
        a={"b.py":"# text","a.py":'password="DEMO-NOT-REAL-PASS-123"'}
        self.assertEqual(scan(a),scan(dict(reversed(list(a.items())))))
    def test_empty(self):
        with self.assertRaises(ScanInputError):scan({})
class PolicyTests(unittest.TestCase):
    def setUp(self):self.f=one('password="DEMO-NOT-REAL-PASS-123"')["findings"][0];self.today=date(2026,1,1)
    def test_strict_threshold(self):self.assertEqual(report({"Dockerfile":"FROM scratch"},"offline","medium")["quality_gate"],"FAIL")
    def test_exception_valid(self):
        f,w=evaluate_policy([self.f],exceptions=[{"fingerprint":self.f["fingerprint"],"expires":"2026-02-01","reason":"Reviewed fixture"}],today=self.today)
        self.assertFalse(f[0]["blocking"]);self.assertEqual(f[0]["waived_until"],"2026-02-01");self.assertEqual(w,[])
    def test_expired(self):
        f,w=evaluate_policy([self.f],exceptions=[{"fingerprint":self.f["fingerprint"],"expires":"2025-12-31","reason":"Reviewed fixture"}],today=self.today)
        self.assertTrue(f[0]["blocking"]);self.assertTrue(w)
    def test_critical_cannot_waive(self):
        critical=one("-----BEGIN PRIVATE KEY-----")["findings"][0]
        f,w=evaluate_policy([critical],exceptions=[{"fingerprint":critical["fingerprint"],"expires":"2026-02-01","reason":"Reviewed fixture"}],today=self.today)
        self.assertTrue(f[0]["blocking"]);self.assertTrue(w)
    def test_advisory_cannot_waive(self):
        f=next(f for f in report(RISKY,"fixture")["findings"] if f["rule"]=="advisory-match")
        rows,w=evaluate_policy([f],exceptions=[{"fingerprint":f["fingerprint"],"expires":"2026-02-01","reason":"Reviewed fixture"}],today=self.today)
        self.assertTrue(rows[0]["blocking"]);self.assertTrue(w)
    def test_invalid_exception(self):
        with self.assertRaises(ScanInputError):evaluate_policy([self.f],exceptions=[{"fingerprint":"wrong"}])
    def test_diff(self):
        a=report({"a.py":'password="DEMO-NOT-REAL-PASS-123"'});b=report({"b.py":'password="DEMO-NOT-REAL-PASS-123"'})
        delta=compare(b,a);self.assertEqual(len(delta["new"]),1);self.assertEqual(len(delta["resolved"]),1)
    def test_sbom(self):
        b=report(CLEAN)["sbom"];self.assertEqual(b["bomFormat"],"CycloneDX");self.assertEqual(b["specVersion"],"1.5");self.assertEqual(len(b["components"]),2)
    def test_sarif(self):
        r=report(RISKY,"fixture");self.assertEqual(r["sarif"]["version"],"2.1.0");self.assertEqual(len(r["sarif"]["runs"][0]["results"]),len(r["findings"]))
class AdvisoryTests(unittest.TestCase):
    def setUp(self):self.deps=scan({"requirements.txt":"example-insecure-lib==1.0.0"})["dependencies"]
    def test_fixture(self):self.assertEqual(lookup(self.deps,"fixture")[0]["ids"],["DEMO-ADVISORY-001"])
    def test_offline_no_network(self):
        self.assertEqual(lookup(self.deps,"offline",lambda _:self.fail("network")),[])
    def test_query_contract(self):
        def req(q):
            self.assertEqual(q,[{"package":{"name":"example-insecure-lib","ecosystem":"PyPI"},"version":"1.0.0"}])
            return {"results":[{"vulns":[{"id":"TEST-ID-1"}]}]}
        self.assertEqual(lookup(self.deps,"osv",req)[0]["ids"],["TEST-ID-1"])
    def test_pagination(self):
        def req(q):return {"results":[{"vulns":[{"id":"TEST-2"}]} if "page_token" in q[0] else {"vulns":[{"id":"TEST-1"}],"next_page_token":"page"}]}
        self.assertEqual(lookup(self.deps,"osv",req)[0]["ids"],["TEST-1","TEST-2"])
    def test_malformed(self):
        with self.assertRaises(AdvisoryError):lookup(self.deps,"osv",lambda _:{"results":[]})
    def test_repeating_token(self):
        with self.assertRaises(AdvisoryError):lookup(self.deps,"osv",lambda _:{"results":[{"next_page_token":"token"}]})
    def test_failure_incomplete(self):
        r=report({"requirements.txt":"foo==1"},"osv",request=lambda _:{"results":[]})
        self.assertEqual(r["quality_gate"],"INCOMPLETE");self.assertEqual(r["advisory_status"],"unavailable")
    def test_fail_precedence(self):
        r=report(RISKY,"osv",request=lambda _:{"results":[]})
        self.assertEqual(r["quality_gate"],"FAIL");self.assertTrue(r["incomplete_reasons"])
    def test_live_contract_pass(self):
        r=report({"requirements.txt":"foo==1"},"osv",request=lambda _:{"results":[{}]})
        self.assertEqual(r["quality_gate"],"PASS_SCOPED")
class WebAndCliTests(unittest.TestCase):
    def setUp(self):self.client=TestClient(app)
    def test_health(self):self.assertEqual(self.client.get("/health").json()["status"],"ok")
    def test_assets(self):
        for path in ("/","/dashboard.js","/dashboard.css","/openapi.json"):self.assertEqual(self.client.get(path).status_code,200)
    def test_headers(self):self.assertIn("frame-ancestors 'none'",self.client.get("/").headers["content-security-policy"])
    def test_web_demo(self):self.assertEqual(self.client.get("/api/demo/risky").json()["mode"],"fixture")
    def test_web_scan(self):self.assertEqual(self.client.post("/api/scan",json={"files":CLEAN,"mode":"fixture"}).json()["quality_gate"],"PASS_FIXTURE_ONLY")
    def test_web_validation_redacts(self):
        secret="UNIQUE-SECRET-EXAMPLE";r=self.client.post("/api/scan",json={"files":{"../"+secret:secret}})
        self.assertEqual(r.status_code,422);self.assertNotIn(secret,r.text)
    def test_web_invalid_json(self):self.assertEqual(self.client.post("/api/scan",content="{").status_code,422)
    def test_web_body_limit(self):
        with patch("app.MAX_BODY",20):self.assertEqual(self.client.post("/api/scan",content="a"*21).status_code,413)
    def test_cli_exits(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--demo","risky","--mode","fixture"]),1);self.assertEqual(main(["--demo","clean","--mode","fixture"]),0)
    def test_cli_exports(self):
        with tempfile.TemporaryDirectory() as d,contextlib.redirect_stdout(io.StringIO()):
            p=Path(d);self.assertEqual(main(["--demo","clean","--sbom",str(p/"sbom.json"),"--sarif",str(p/"report.sarif")]),0)
            self.assertEqual(json.loads((p/"sbom.json").read_text())["bomFormat"],"CycloneDX")
            self.assertEqual(json.loads((p/"report.sarif").read_text())["version"],"2.1.0")
    def test_cli_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/"a.py").write_text("# benign")
            try:(p/"link.py").symlink_to(p/"a.py")
            except OSError:self.skipTest("Symlinks unavailable")
            files,skipped=collect(p);self.assertEqual(list(files),["a.py"]);self.assertEqual(skipped,1)
    def test_cli_excluded_dirs(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);(p/"a.py").write_text("# benign");(p/".venv").mkdir();(p/".venv"/"secret.py").write_text("example");self.assertEqual(list(collect(p)[0]),["a.py"])
    def test_cli_skip_incomplete(self):
        with tempfile.TemporaryDirectory() as d,contextlib.redirect_stdout(io.StringIO()):
            p=Path(d);(p/"a.py").write_text("# benign");(p/"huge.py").write_text("x"*(MAX_FILE_BYTES+1))
            self.assertEqual(main([str(p)]),2)
    def test_cli_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d,contextlib.redirect_stderr(io.StringIO()):
            p=Path(d)/"report.json";p.write_text("keep");self.assertEqual(main(["--demo","clean","--report",str(p)]),2);self.assertEqual(p.read_text(),"keep")
if __name__=="__main__":unittest.main()
