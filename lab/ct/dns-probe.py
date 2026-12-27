"""Control probe for the response worker: can this host still use the firewall it needs? Standard library only."""
import secrets
import socket


def ask(server, name="openrouter.ai", timeout=3):
    # ask(): DNS check — بيتأكد إن خادم الأسماء بيرد قبل انتهاء المهلة
    ident = secrets.token_bytes(2)
    query = ident + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    query += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0\0\x01\0\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.connect((server, 53))
        for _ in range(2):
            try:
                s.send(query)
                if s.recv(512)[:2] == ident:
                    return True
            except OSError:
                pass
    return False
