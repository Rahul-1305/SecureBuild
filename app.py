from pathlib import Path
from typing import Literal
import json
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field, ValidationError
from starlette.concurrency import run_in_threadpool
from scanner import ScanInputError
from engine import report
from demos import RISKY,CLEAN

ROOT=Path(__file__).resolve().parent
MAX_BODY=8_500_000
app=FastAPI(docs_url=None,redoc_url=None,title="SecureBuild",version="2.0.0",description="Local development-time software supply-chain review. No source execution or upload in offline/fixture modes.")
class Scan(BaseModel):
    files:dict[str,str]=Field(min_length=1,max_length=200)
    mode:Literal["offline","fixture","osv"]="offline"
    minimum:Literal["critical","high","medium","low"]="high"
    exceptions:list[dict]=Field(default_factory=list,max_length=100)
@app.middleware("http")
async def headers(request,call_next):
    response=await call_next(request)
    response.headers["X-Content-Type-Options"]="nosniff"
    response.headers["Referrer-Policy"]="no-referrer"
    response.headers["Content-Security-Policy"]="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
    response.headers["Cache-Control"]="no-store"
    return response
@app.get("/")
def home():return FileResponse(ROOT/"dashboard.html")
@app.get("/dashboard.css")
def css():return FileResponse(ROOT/"dashboard.css",media_type="text/css")
@app.get("/dashboard.js")
def js():return FileResponse(ROOT/"dashboard.js",media_type="application/javascript")
@app.get("/health")
def health():return {"status":"ok","version":"2.0.0"}
@app.get("/api/demo/{kind}")
def demo(kind:Literal["risky","clean"]):return {"files":RISKY if kind=="risky" else CLEAN,"mode":"fixture"}
@app.post("/api/scan",openapi_extra={"requestBody":{"required":True,"content":{"application/json":{"schema":Scan.model_json_schema()}}}})
async def scan_endpoint(request:Request):
    chunks=[];size=0
    async for chunk in request.stream():
        size+=len(chunk)
        if size>MAX_BODY:raise HTTPException(413,"Request exceeds size limit.")
        chunks.append(chunk)
    try:
        body=Scan.model_validate_json(b"".join(chunks))
    except (ValidationError,ValueError,RecursionError):
        raise HTTPException(422,"Invalid scan request; check file and policy fields.") from None
    try:return await run_in_threadpool(report,body.files,body.mode,body.minimum,body.exceptions)
    except ScanInputError as exc:raise HTTPException(422,str(exc)) from None
