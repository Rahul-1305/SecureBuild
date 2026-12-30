import json
RISKY={
 "Dockerfile":"FROM python:latest\nWORKDIR /app\nADD https://example.invalid/archive /app/\nCMD [\"python\", \"app.py\"]\n",
 "requirements.txt":"example-insecure-lib==1.0.0\nfastapi>=0.100\n",
 "config.py":'api_key = "DEMO-ONLY-NOT-A-REAL-KEY-123456789"\n',
 ".github/workflows/build.yml":"on: pull_request_target\npermissions: write-all\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n",
 "package-lock.json":json.dumps({"name":"example-app","lockfileVersion":3,"packages":{"":{},"node_modules/example-insecure-widget":{"version":"1.0.0"}}},indent=2)}
CLEAN={
 "Dockerfile":"FROM python@sha256:"+"a"*64+"\nWORKDIR /app\nCOPY . .\nUSER 10001:10001\nCMD [\"python\", \"app.py\"]\n",
 "requirements.txt":"example-insecure-lib==2.0.0\n",
 "config.py":'import os\napi_key = os.environ.get("APP_API_KEY")\n',
 "package-lock.json":json.dumps({"name":"example-app","lockfileVersion":3,"packages":{"":{},"node_modules/example-insecure-widget":{"version":"2.0.0"}}},indent=2)}
