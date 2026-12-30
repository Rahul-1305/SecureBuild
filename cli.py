"""Scan an authorized local source directory; never follow symlinks or run source."""
import argparse,json,os,sys
from pathlib import Path
from scanner import MAX_FILES,MAX_FILE_BYTES,MAX_TOTAL_BYTES,MAX_LINES,ScanInputError
from engine import report, compare
from demos import RISKY,CLEAN

EXCLUDED={".git","node_modules",".venv","venv","__pycache__","dist","build",".pytest_cache"}
SUFFIXES={".py",".js",".jsx",".ts",".tsx",".java",".go",".rs",".cs",".cpp",".c",".h",".rb",".php",".txt",".json",".yaml",".yml",".toml",".ini",".cfg",".html",".sh",".ps1",".env",".xml",".tf",".properties",".dockerfile"}
def selected(name):
    p=Path(name);lower=name.lower()
    return lower.startswith(("dockerfile",".env")) or lower in ("package-lock.json","pipfile.lock") or p.suffix.lower() in SUFFIXES
def collect(root,outputs=()):
    if not root.is_dir() or root.is_symlink():raise ScanInputError("Choose an existing non-symlink directory.")
    files={};skipped=0;total=0
    def error(_):nonlocal skipped;skipped+=1
    for folder,dirs,names in os.walk(root,followlinks=False,onerror=error):
        dirs[:]=sorted(d for d in dirs if d not in EXCLUDED and not (Path(folder)/d).is_symlink())
        for name in sorted(names):
            p=Path(folder)/name
            if not selected(name) or p.absolute() in outputs:continue
            if p.is_symlink() or not p.is_file():skipped+=1;continue
            try:
                if len(files)>=MAX_FILES or p.stat().st_size>MAX_FILE_BYTES:skipped+=1;continue
                with p.open("rb") as file:raw=file.read(MAX_FILE_BYTES+1)
                if len(raw)>MAX_FILE_BYTES or total+len(raw)>MAX_TOTAL_BYTES or raw.count(b"\n")>=MAX_LINES:skipped+=1;continue
                source=raw.decode("utf-8")
                if "\x00" in source:skipped+=1;continue
                rel=p.relative_to(root).as_posix();files[rel]=source;total+=len(raw)
            except (OSError,UnicodeError):skipped+=1
    if not files:raise ScanInputError("No eligible readable source files found.")
    return files,skipped
def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    src=p.add_mutually_exclusive_group(required=True);src.add_argument("root",nargs="?",type=Path);src.add_argument("--demo",choices=("risky","clean"))
    p.add_argument("--mode",choices=("offline","fixture","osv"),default="offline")
    p.add_argument("--minimum",choices=("critical","high","medium","low"),default="high")
    p.add_argument("--policy",type=Path);p.add_argument("--baseline",type=Path)
    for flag in ("report","sbom","sarif"):p.add_argument("--"+flag,type=Path)
    a=p.parse_args(argv)
    try:
        outputs=[x.absolute() for x in (a.report,a.sbom,a.sarif) if x]
        if len(outputs)!=len(set(outputs)):raise ScanInputError("Output paths must differ.")
        if any(x.exists() for x in outputs):raise ScanInputError("Output files already exist; choose fresh paths (no overwrite).")
        files,skipped=(RISKY if a.demo=="risky" else CLEAN,0) if a.demo else collect(a.root,outputs)
        policy=json.loads(a.policy.read_text(encoding="utf-8")) if a.policy else {}
        if not isinstance(policy,dict):raise ScanInputError("Policy must be an object.")
        result=report(files,a.mode,policy.get("minimum",a.minimum),policy.get("exceptions",[]),extra_incomplete=[f"{skipped} eligible files skipped."] if skipped else [])
        result["skipped_files"]=skipped
        if a.baseline:result["baseline_diff"]=compare(result,json.loads(a.baseline.read_text(encoding="utf-8")))
        for name,data in (("report",result),("sbom",result["sbom"]),("sarif",result["sarif"])):
            path=getattr(a,name)
            if path:
                with path.open("x",encoding="utf-8") as f:json.dump(data,f,indent=2);f.write("\n")
        print(json.dumps({k:v for k,v in result.items() if k not in ("sbom","sarif")},indent=2))
        return result["exit_code"]
    except (OSError,ValueError,RecursionError) as e:
        print(str(e) if isinstance(e,ScanInputError) else "Input/output or JSON error.",file=sys.stderr);return 2
if __name__=="__main__":sys.exit(main())
