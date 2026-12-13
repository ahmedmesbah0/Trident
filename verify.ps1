$ErrorActionPreference='Stop'
$env:EVIDENCE='evidence'
$env:RUN_ID=(Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$env:REV=git rev-parse HEAD
.venv/Scripts/python -m unittest discover -s tests -v
if ($LASTEXITCODE) { throw "Verification failed" }
.venv/Scripts/python benchmark.py | Set-Content "evidence/T-0018/$env:RUN_ID/overhead.json" -Encoding ascii
if ($LASTEXITCODE) { throw "Benchmark failed" }

