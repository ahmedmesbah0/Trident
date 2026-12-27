"""Temporary SSH stream-local destination inside CT 4114 (GRC) network namespace."""
import os
import select
import socket
import socketserver
import sys
import time


class Console(socketserver.BaseRequestHandler):
    def handle(self):
        # handle(): GRC relay — بينقل البيانات في الاتجاهين بين العميل وخدمة الحوكمة
        with socket.create_connection(("10.41.20.30", 8443), timeout=10) as web:
            self.request.settimeout(10)
            peers = {web: self.request, self.request: web}
            while True:
                ready, _, _ = select.select(list(peers), [], [], 60)
                if not ready:
                    return
                for stream in ready:
                    data = stream.recv(65536)
                    if not data:
                        return
                    peers[stream].sendall(data)


class Relay(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True


if __name__ == "__main__":
    path = sys.argv[1]
    local_port = int(sys.argv[2]) if len(sys.argv) > 2 else 8443
    parent = os.getppid()
    os.umask(0o077)
    with socket.create_connection(("10.41.20.30", 8443), timeout=5):
        pass
    with Relay(path, Console) as server:
        server.timeout = 2
        try:
            print(f"GRC ready: https://localhost:{local_port}/", flush=True)
            end = time.monotonic() + 3600
            while os.getppid() == parent and time.monotonic() < end:
                server.handle_request()
        finally:
            os.unlink(path)
