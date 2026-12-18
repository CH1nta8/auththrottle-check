"""Stdlib demo login endpoint. 'protected' profile locks out after 3 failed attempts in a
window; 'vulnerable' profile never pushes back."""
import http.server, json, socketserver, sys, time

FAIL_LIMIT = 3

class State:
    fails = 0
    locked_until = 0

def make_handler(profile):
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(length)
            try:
                body = json.loads(raw)
            except json.JSONDecodeError:
                body = {}
            ok = body.get("password") == "correct-horse-battery-staple"
            if profile == "protected":
                now = time.time()
                if now < State.locked_until:
                    return self._reply(429, {"error": "too many attempts"})
                if ok:
                    State.fails = 0
                    return self._reply(200, {"token": "session-abc"})
                State.fails += 1
                if State.fails >= FAIL_LIMIT:
                    State.locked_until = now + 30
                return self._reply(401, {"error": "invalid credentials"})
            else:  # vulnerable: never locks out
                if ok:
                    return self._reply(200, {"token": "session-abc"})
                return self._reply(401, {"error": "invalid credentials"})

        def _reply(self, status, payload):
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    return H

if __name__ == "__main__":
    port = int(sys.argv[1]); profile = sys.argv[2] if len(sys.argv) > 2 else "vulnerable"
    with socketserver.TCPServer(("127.0.0.1", port), make_handler(profile)) as httpd:
        print(f"demo login server ({profile}) on 127.0.0.1:{port}", file=sys.stderr)
        httpd.serve_forever()
