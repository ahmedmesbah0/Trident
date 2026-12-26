#!/bin/bash
# On the Proxmox host: create.sh dc01|ws01, from the folder that holds autounattend.xml and firstboot.ps1.
# Uses only install images already on the host. The VM gets one NIC, on the isolated lab bridge.
set -euo pipefail
umask 077
iso=/var/lib/vz/template/iso
case ${1:?dc01 or ws01} in
dc01) id=4112 ip=10.41.20.10 ram=3072 os=win11 media=windows-server-2022.iso image='Windows Server 2022 SERVERSTANDARDCORE' key=VDYBN-27WPP-V4HQT-9VMD4-VMK7H ;;
ws01) id=4116 ip=10.41.20.31 ram=3072 os=win10 media=Win10_22H2_English_x64v1.iso image='Windows 10 Pro' key=W269N-WFGWX-YVC9B-4J6C9-T83GX ;;
*) exit 1 ;;
esac   # The keys are the client setup keys Microsoft publishes. They select the edition and do not activate it.
name=$1
if qm status $id >/dev/null 2>&1 || pct status $id >/dev/null 2>&1; then echo "$id exists"; exit 1; fi
free=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo)
(( free > ram + 6144 )) || { echo "only $free MB free on the host"; exit 1; }
secret=/root/trident-$name.env
[[ -f $secret ]] || echo "ADMIN_PASSWORD=Tr1-$(openssl rand -hex 14)" > "$secret"
. "$secret"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sed -e "s/@NAME@/${name^^}/;s/@IMAGE@/$image/;s/@KEY@/$key/;s/@PASSWORD@/$ADMIN_PASSWORD/g" autounattend.xml > "$work/autounattend.xml"
printf '{"ip":"%s","dns":"10.41.20.10"}' $ip > "$work/network.json"
cp firstboot.ps1 "$work/"
genisoimage -quiet -J -r -V TRIDENT -o "$iso/trident-$name-setup.iso" "$work"
chmod 600 "$iso/trident-$name-setup.iso"
qm create $id --name $name --ostype $os --cores 4 --memory $ram --balloon 0 --onboot 0 --agent 1 --localtime 0 --vga std \
    --net0 e1000e,bridge=vmbr411 --sata0 local-lvm:40,discard=on,ssd=1 --ide0 local:iso/$media,media=cdrom \
    --ide2 local:iso/trident-$name-setup.iso,media=cdrom --sata1 local:iso/virtio-win-0.1.285.iso,media=cdrom \
    --boot 'order=sata0;ide0' --tags trident --description "TRIDENT lab $name $ip. Isolated bridge only. Not activated."
qm start $id
echo "$name installing as VM $id"
