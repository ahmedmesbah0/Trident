#!/bin/bash
# On the Proxmox host: tools.sh FOLDER. Builds the TOOLS disc that setup-endpoint.ps1 reads.
# FOLDER holds sysmon64.exe and config.xml (fetched and hash-checked in a temporary container), soc.crt and collector.ps1.
set -euo pipefail
iso=/var/lib/vz/template/iso/trident-tools.iso
for f in sysmon64.exe config.xml soc.crt collector.ps1; do [[ -s $1/$f ]] || { echo "missing $f"; exit 1; }; done
genisoimage -quiet -J -r -V TOOLS -o "$iso.new" "$1"
mv "$iso.new" "$iso"
ls -l "$iso"
