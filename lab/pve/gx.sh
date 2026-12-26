#!/bin/bash
# gx VMID [args]: run a guest command, stdin passed, print decoded output
id=$1; shift
qm guest exec $id --timeout ${GXT:-60} --pass-stdin 1 -- "$@" | python3 -c "
import json,sys
d=json.load(sys.stdin)
print(d.get(\"out-data\",\"\"),end=\"\")
e=d.get(\"err-data\",\"\")
if e: print(\"STDERR:\",e[:3000])
if d.get(\"exitcode\")!=0: print(\"exit\",d.get(\"exitcode\"),{k:v for k,v in d.items() if k not in (\"out-data\",\"err-data\")})"
