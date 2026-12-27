"""Drive the OPNsense serial console from the Proxmox host over the VM's serial socket. Python stdlib only, nothing installed.
Usage: python3 - VMID < opn-console.py, with steps as JSON on argv[2]: [[regex_to_wait_for, text_to_send, timeout_s], ...].
A step with an empty regex sends at once. Output is streamed to stdout with control codes stripped."""
import json, re, socket, sys, time
vmid, steps = sys.argv[1], json.loads(sys.argv[2])
s = socket.socket(socket.AF_UNIX); s.connect(f"/var/run/qemu-server/{vmid}.serial0"); s.settimeout(0.5)
buf = ""
def pump():
    # pump(): console output — بيشيل رموز التحكم وبيعرض النص وبيحتفظ بآخر جزء منه
    global buf
    try:
        d = s.recv(65536).decode("utf-8", "replace")
    except socket.timeout:
        return
    clean = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Z0-9]|\r", "", d)
    sys.stdout.write(clean); sys.stdout.flush(); buf = (buf + clean)[-20000:]
for pattern, text, timeout in steps:
    end = time.time() + timeout
    if pattern:
        while not (m := re.search(pattern, buf, re.S)):
            if time.time() > end:
                print(f"\n<<TIMEOUT waiting for {pattern!r}>>"); sys.exit(2)
            pump()
        buf = buf[m.end():]
    if text is not None:
        for ch in text:
            s.send(ch.encode()); time.sleep(0.004)
    t = time.time() + 0.3
    while time.time() < t:
        pump()
print("\n<<STEPS DONE>>")
