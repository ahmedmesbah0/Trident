"""LIN01, as root. arp-test.py replace|spoof. Blue self-test for T1557.002. Every packet goes to the lab firewall only.

replace  An address nobody uses answers from one hardware address and then, once, from another. That is what a replaced machine looks like.
spoof    LIN01 claims the address of LIN02 four times in twelve seconds. LIN02 keeps talking to the firewall and takes its address back.
Nothing is forwarded or read. The firewall entry repairs itself with the next packet of LIN02."""
import socket
import subprocess
import sys
import time

NIC, FIREWALL = "eth0", "10.41.20.1"
subprocess.run(["ping", "-c1", "-W1", FIREWALL], stdout=subprocess.DEVNULL)
mac = lambda text: bytes.fromhex(text.replace(":", ""))
gateway = mac(next(l.split()[3] for l in open("/proc/net/arp") if l.startswith(FIREWALL + " ")))
mine = mac(open(f"/sys/class/net/{NIC}/address").read().strip())


def ask(address, owner):
    """An ARP request for the firewall. The firewall notes who asked."""
    # ask(): ARP request — بيجهّز طلب تجريبي لجدار الحماية
    return gateway + mine + b"\x08\x06" + b"\x00\x01\x08\x00\x06\x04\x00\x01" + owner + socket.inet_aton(address) + bytes(6) + socket.inet_aton(FIREWALL)


with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806)) as s:
    s.bind((NIC, 0))
    if sys.argv[1] == "replace":
        packets = [ask("10.41.20.99", mac("02:00:00:00:00:01")), ask("10.41.20.99", mine)]
    elif sys.argv[1] == "spoof":
        packets = [ask("10.41.20.42", mine)] * 4
    else:
        raise SystemExit("replace or spoof")
    for p in packets:
        s.send(p)
        time.sleep(3)
