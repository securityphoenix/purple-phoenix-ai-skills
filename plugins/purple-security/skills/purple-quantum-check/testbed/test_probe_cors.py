"""Tests for the CORS same-origin check in scripts/pq_probe_check.py, with no Docker.
A local http.server answers as the probe API. Run: python3 -I test_probe_cors.py"""
import http.server
import json
import os
import subprocess
import sys
import threading
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "scripts", "pq_probe_check.py")
sys.path.insert(0, os.path.join(HERE, "..", "scripts"))
import pq_probe_check  # noqa: E402

BODY = json.dumps({
    "grade": "A", "score": 95,
    "protocols": [{"name": "TLS 1.3", "accepted": True}],
    "key_exchange": [{"name": "X25519MLKEM768", "accepted": True}],
    "chain": {"p256_ca": False}, "edge": {"edge": []}, "legacy_ciphers": [],
}).encode()
assert all(k in json.loads(BODY) for k in pq_probe_check.KEYS)


class Handler(http.server.BaseHTTPRequestHandler):
    acao = None  # set per test on the server object

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        if self.server.acao:
            self.send_header("Access-Control-Allow-Origin", self.server.acao)
        self.end_headers()
        self.wfile.write(BODY)

    def log_message(self, *args):
        pass


class ProbeCorsTest(unittest.TestCase):
    def setUp(self):
        self.srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.srv.acao = None
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()
        self.base = "http://127.0.0.1:%d" % self.srv.server_address[1]
        self.api = self.base + "/api/pq-scan"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.thread.join(5)

    def run_probe(self, origin, *extra):
        p = subprocess.run(
            [sys.executable, "-I", SCRIPT, "--api", self.api, "--host", "example.com",
             "--origin", origin, "--timeout", "5"] + list(extra),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=30)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return p.stdout

    def test_same_origin_text_and_json(self):
        out = self.run_probe(self.base)
        self.assertIn("same-origin, ok", out)
        data = json.loads(self.run_probe(self.base, "--json"))
        self.assertIs(data["cors_same_origin"], True)
        self.assertIs(data["cors_ok"], True)
        self.assertIsNone(data["cors"])

    def test_same_origin_with_trailing_slash(self):
        self.assertIn("same-origin, ok", self.run_probe(self.base + "/"))

    def test_cross_origin_without_acao_is_blocked(self):
        out = self.run_probe("https://other.example")
        self.assertIn("BLOCKED", out)
        self.assertNotIn("same-origin", out)
        data = json.loads(self.run_probe("https://other.example", "--json"))
        self.assertIs(data["cors_same_origin"], False)
        self.assertIs(data["cors_ok"], False)

    def test_cross_origin_with_matching_acao_is_ok(self):
        self.srv.acao = "https://other.example"
        out = self.run_probe("https://other.example")
        self.assertIn("(origin https://other.example: ok)", out)
        self.assertNotIn("same-origin", out)


if __name__ == "__main__":
    unittest.main()
