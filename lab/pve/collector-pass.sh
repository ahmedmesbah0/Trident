#!/bin/bash
# prints the ingest password of one lab host, for piping into that host only
pct exec 4110 -- sh -c ". /opt/trident/config.env; export BLUE_SECRET; /opt/trident/runtime/bin/python3 -c \"import hmac,os,sys;print(hmac.digest(os.environ[\\\"BLUE_SECRET\\\"].encode(),sys.argv[1].encode(),\\\"sha256\\\").hex()[:24])\" $1"
