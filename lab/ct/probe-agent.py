"""lin01 and lin02. Answers one question for the SOC: can this host reach the lab firewall right now?

Runs `ping` against one fixed address. No parameter reaches the command. The reply is signed with the host's
collector credential and bound to the caller's nonce."""
import hmac, json, os, re, socket, subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

ADDRESS = {"lin01": "10.41.20.41", "lin02": "10.41.20.42"}[socket.gethostname().split(".")[0].lower()]
KEY = os.environ["BLUE_COLLECTOR_PASSWORD"].encode()


class Probe(BaseHTTPRequestHandler):
    def do_GET(self):
        # do_GET(): reachability result — بيتحقق من الطلب وبيرجّع نتيجة اتصال موقّعة
        url = urlparse(self.path)
        nonce = (parse_qs(url.query).get("nonce") or [""])[0]
        if self.client_address[0] != "10.41.20.20" or url.path != "/probe" or not re.fullmatch("[a-f0-9]{32}", nonce):
            return self.send_error(404)
        code = subprocess.call(["ping", "-n", "-q", "-c", "2", "-i", "0.3", "-W", "2", "10.41.20.1"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if code not in (0, 1):  # 2 = ping itself failed, which proves nothing
            return self.send_error(503)
        mac = hmac.digest(KEY, json.dumps([nonce, code == 0]).encode(), "sha256").hex()
        body = json.dumps(dict(reachable=code == 0, mac=mac)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        # log_message(): quiet handler — بيتجاهل رسائل التسجيل الافتراضية للطلبات
        pass


if __name__ == "__main__":
    HTTPServer((ADDRESS, 18050), Probe).serve_forever()
