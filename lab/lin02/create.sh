#!/bin/bash
# On the Proxmox host. create.sh FOLDER: noble image, debs/, agent.tgz, user-data, setup.sh, blue.rules.
set -euo pipefail
umask 077
cd "${1:?folder}"; id=4115
if qm status $id >/dev/null 2>&1; then echo "$id exists"; exit 1; fi
seed=$(mktemp -d); trap 'rm -rf "$seed"' EXIT
cp -r debs agent.tgz user-data setup.sh blue.rules "$seed/"
echo 'instance-id: lin02-1' > "$seed/meta-data"
printf 'version: 2\nethernets:\n  lab: {match: {name: "en*"}, dhcp4: false, addresses: [10.41.20.42/24]}\n' > "$seed/network-config"
genisoimage -quiet -J -r -V cidata -o /var/lib/vz/template/iso/trident-lin02-seed.iso "$seed"
qm create $id --name lin02 --ostype l26 --cores 2 --memory 1024 --balloon 0 --onboot 0 --agent 1 --cpu host --serial0 socket \
    --scsihw virtio-scsi-pci --net0 virtio,bridge=vmbr411 --ide2 local:iso/trident-lin02-seed.iso,media=cdrom --tags trident \
    --description "TRIDENT lab lin02 10.41.20.42. auditd host. Isolated bridge only."
qm set $id --scsi0 "local-lvm:0,import-from=$PWD/noble-server-cloudimg-amd64.img,discard=on" --boot order=scsi0 >/dev/null
qm disk resize $id scsi0 12G >/dev/null
qm start $id; echo "lin02 started as VM $id"
