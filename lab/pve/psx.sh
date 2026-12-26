#!/bin/bash
# psx VMID SCRIPT [KEY=ENVNAME ...]: run a PowerShell file in a lab VM. Secrets go over stdin as $secret, never as arguments.
id=$1; f=$2; shift 2; set -a; . /root/trident-dc01.env; set +a
python3 - "$f" "$@" <<"Y" | GXT=${GXT:-600} /root/gx $id powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "[Console]::In.ReadToEnd() | Invoke-Expression"
import json,os,sys
s={k:os.environ[v] for k,v in (a.split("=") for a in sys.argv[2:])}
print("$secret = \x27"+json.dumps(s)+"\x27 | ConvertFrom-Json")
print(open(sys.argv[1],encoding="utf-8-sig").read())
Y
