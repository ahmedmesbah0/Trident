# Two-CT bootstrap · T-0003, T-0012, T-0015

From the project root in Windows PowerShell, transfer only the prepared folder. The archives stay outside Git.

```powershell
scp -r .\local\trident-ct root@172.16.1.10:/root/
```

On r730xd run `bash /root/trident-ct/deploy.sh`. Review deploy.sh and install.sh first. It checks hashes, guest names, unprivileged flags, IPv4 addresses, bridge membership and default routes. It uses the two new lab CTs only. No host network edits, Docker daemon, nesting or external package downloads on PVE. Lab-only synthetic storage is enabled for these CTs. Secrets and a 90-day pinned TLS certificate are generated on blue-soc. The collector receives only its scoped credential and the public certificate. Existing named services are restarted on rerun.

This first deployment uses SQLite in /opt/trident/state and the local lab review console on 127.0.0.1:18041. The HTTPS ingest service listens at 10.41.20.20:18042. LIN01 forwards only subsequent local su PAM session records plus up to one minute on first start. Only use these CTs for synthetic identities. No auditd, external AI, Postgres, device integration or containment is activated. A real run of `su -s /bin/sh nobody -c 'id -un'` on LIN01 must produce a new session ID in SQLite and a visible LIN01 feed before PASS. This check does not verify the full detection requirements.

Diagnostics on PVE

```bash
pct exec 4110 -- journalctl -u trident-web -u trident-ingest -n 25 --no-pager
pct exec 4113 -- journalctl -u trident-auth -n 25 --no-pager
pct exec 4113 -- journalctl -t su -n 5 --no-pager
```

To stop the services without removing evidence

```bash
pct exec 4113 -- systemctl disable --now trident-auth
pct exec 4110 -- systemctl disable --now trident-ingest trident-web
```

## Rebuild from the project root in PowerShell

```powershell
New-Item -ItemType Directory -Force local/ct
docker build -t trident-lab-blue .
docker run --rm -u 0 -v "${PWD}/local/ct:/out" trident-lab-blue sh -ec 'pip install -q uv; uv python install 3.14.11 --install-dir /tmp/p --no-bin; cp -a /tmp/p/cpython-3.14.*-linux-x86_64-gnu /tmp/runtime; tar -C /tmp -czf /out/python.tgz runtime'
docker run --rm --network none -u 0 -v "${PWD}/local/ct:/out" -v "${PWD}/lab/ct:/src:ro" trident-lab-blue sh /src/pack.sh
docker run --rm --network none -u 65532 -v "${PWD}/local/ct:/pkg:ro" -v "${PWD}/lab/ct:/src:ro" ubuntu:24.04 bash /src/offline-check.sh
.\lab\ct\package.ps1
```

Local result on Ubuntu 24.04 with Docker networking disabled and UID 65532: the agent imported TLS and HTTP dependencies, both SOC processes started, the unauthenticated console returned 401 and the ingest-only service returned 404 on /telemetry. The test did not run Proxmox, systemd, journald or the CT TLS exchange.
