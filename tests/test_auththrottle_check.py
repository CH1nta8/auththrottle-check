import os, socket, sys, tempfile, threading, time, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT); sys.path.insert(0, os.path.join(ROOT, "samples"))
from auththrottle_check.checker import ScopeError, load_config, run
from auththrottle_check.cli import main
import demo_login_server

def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); return s.getsockname()[1]

class WithLoginServer(unittest.TestCase):
    profile = "vulnerable"
    @classmethod
    def setUpClass(cls):
        cls.port = free_port()
        cls.httpd = __import__("socketserver").TCPServer(
            ("127.0.0.1", cls.port), demo_login_server.make_handler(cls.profile))
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start(); time.sleep(0.2)
    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown(); cls.httpd.server_close()

    def cfg_file(self, **overrides):
        cfg = {"url": f"http://127.0.0.1:{self.port}/login", "allowed_hosts": ["127.0.0.1"],
              "method": "POST", "content_type": "json", "body_template": {},
              "username_field": "username", "password_field": "password", "username": "tester",
              "failing_value": "wrong-pass", "attempts": 6}
        cfg.update(overrides)
        import json
        d = tempfile.mkdtemp(); self.addCleanup(__import__("shutil").rmtree, d)
        p = os.path.join(d, "c.json")
        with open(p, "w") as fh:
            json.dump(cfg, fh)
        return p

class VulnerableProfile(WithLoginServer):
    profile = "vulnerable"
    def test_reports_not_throttled(self):
        result = run(load_config(self.cfg_file()), delay_seconds=0.01)
        self.assertEqual(result["verdict"], "not_throttled")
        self.assertIsNone(result["throttled_at_attempt"])
        self.assertEqual(len(result["log"]), 6)
        self.assertTrue(all(a["status"] == 401 for a in result["log"]))

class ProtectedProfile(WithLoginServer):
    profile = "protected"
    def test_reports_throttled(self):
        result = run(load_config(self.cfg_file(attempts=8)), delay_seconds=0.01)
        self.assertEqual(result["verdict"], "throttled")
        self.assertIsNotNone(result["throttled_at_attempt"])
        self.assertTrue(any(a["status"] == 429 for a in result["log"]))

class ScopeTests(unittest.TestCase):
    def write(self, obj):
        import json
        d = tempfile.mkdtemp(); self.addCleanup(__import__("shutil").rmtree, d)
        p = os.path.join(d, "c.json")
        with open(p, "w") as fh:
            json.dump(obj, fh)
        return p

    def base(self):
        return {"url": "https://good.example/login", "allowed_hosts": ["good.example"],
                "body_template": {}, "username_field": "u", "failing_value": "x"}

    def test_host_outside_scope_rejected(self):
        cfg = self.base(); cfg["url"] = "https://evil.example/login"
        with self.assertRaises(ScopeError):
            load_config(self.write(cfg))

    def test_attempt_budget_capped(self):
        cfg = self.base(); cfg["attempts"] = 500
        with self.assertRaises(ScopeError):
            load_config(self.write(cfg))

    def test_missing_field_rejected(self):
        cfg = self.base(); del cfg["failing_value"]
        with self.assertRaises(ScopeError):
            load_config(self.write(cfg))

class CliTests(WithLoginServer):
    profile = "vulnerable"
    def test_fail_on_not_throttled_exit_code(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "r.json")
            code = main(["--config", self.cfg_file(), "--i-have-authorization", "--delay", "0.01",
                        "--format", "json", "-o", out, "--fail-on-not-throttled"])
            self.assertEqual(code, 1)

    def test_requires_authorization_flag(self):
        with self.assertRaises(SystemExit):
            main(["--config", self.cfg_file()])

if __name__ == "__main__":
    unittest.main()
