"""Tests for the CORS same-origin check in scripts/pq_probe_check.py, with no Docker.
A local http.server answers as the probe API. Run: python3 -I test_probe_cors.py"""
import contextlib
import http.server
import io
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


API = "http://127.0.0.1:1/api/pq-scan"


def run_main(argv, body=None, final_url=API, acao=None):
    """Run main() in-process with fetch() stubbed. Returns (exit code, stdout, fetch calls)."""
    calls = []

    def fake_fetch(url, timeout):
        calls.append(url)
        h = {"content-type": "application/json"}
        if acao:
            h["access-control-allow-origin"] = acao
        return 200, h, json.dumps(body or json.loads(BODY)), 0.0, final_url

    real, old_argv = pq_probe_check.fetch, sys.argv
    pq_probe_check.fetch, sys.argv = fake_fetch, ["pq_probe_check.py"] + argv
    out, err = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                pq_probe_check.main()
                code = 0
            except SystemExit as e:
                code = e.code
    finally:
        pq_probe_check.fetch, sys.argv = real, old_argv
    return code, out.getvalue(), calls


class ProbeEdgeTest(unittest.TestCase):
    def test_invalid_origin_port_exits_2_before_any_request(self):  # 4845369051 / PRR-011
        code, out, calls = run_main(["--api", API, "--host", "example.com", "--origin", "https://page.example:abc", "--json"])
        self.assertEqual(code, 2)
        self.assertEqual(calls, [])

    def test_invalid_api_port_exits_2_before_any_request(self):
        code, out, calls = run_main(["--api", "http://127.0.0.1:abc/api", "--host", "example.com"])
        self.assertEqual(code, 2)
        self.assertEqual(calls, [])

    def test_cross_origin_redirect_is_not_same_origin(self):  # 4845369068
        code, out, calls = run_main(["--api", API, "--host", "example.com", "--origin", "http://127.0.0.1:1", "--json"],
                                    final_url="https://elsewhere.example/api/pq-scan")
        data = json.loads(out)
        self.assertIs(data["cors_same_origin"], False)
        self.assertIs(data["cors_ok"], False)
        code, out, _ = run_main(["--api", API, "--host", "example.com", "--origin", "http://127.0.0.1:1"],
                                final_url="https://elsewhere.example/api/pq-scan")
        self.assertIn("BLOCKED", out)
        self.assertNotIn("same-origin", out)

    def test_direct_same_origin_still_ok(self):
        code, out, _ = run_main(["--api", API, "--host", "example.com", "--origin", "http://127.0.0.1:1"])
        self.assertIn("same-origin, ok", out)

    def test_unknown_mlkem_is_not_a_failed_gate(self):  # 4845368769 code half
        body = json.loads(BODY)
        body["key_exchange"] = [{"name": "X25519MLKEM768", "accepted": None, "status": "unknown"}]
        body["probe"] = {"mlkem": False}
        code, out, _ = run_main(["--api", API, "--host", "example.com"], body=body)
        self.assertEqual(code, 4, out)  # inconclusive fails closed
        self.assertIn("UNKNOWN", out)
        self.assertNotIn("NONE", out)
        self.assertLess(out.index("UNKNOWN"), out.index("TLS 1.0/1.1"))  # warning near the top
        code, out, _ = run_main(["--api", API, "--host", "example.com", "--json"], body=body)
        r = json.loads(out)
        self.assertIsNone(r["gates"]["no_hybrid_pq"])
        self.assertIs(r["inconclusive"], True)
        self.assertEqual(code, 4)

    def test_failed_gate_wins_over_unknown(self):
        body = json.loads(BODY)
        body["key_exchange"] = [{"name": "X25519MLKEM768", "accepted": None, "status": "unknown"}]
        body["probe"] = {"mlkem": False}
        body["chain"] = {"p256_ca": True}
        code, out, _ = run_main(["--api", API, "--host", "example.com", "--json"], body=body)
        self.assertEqual(code, 3)
        self.assertIs(json.loads(out)["inconclusive"], True)

    def test_all_known_passing_exits_zero(self):
        code, out, _ = run_main(["--api", API, "--host", "example.com", "--json"])
        self.assertEqual(code, 0, out)
        self.assertIs(json.loads(out)["inconclusive"], False)

    def test_confirmed_absence_still_fails_gate(self):
        body = json.loads(BODY)
        body["key_exchange"] = [{"name": "X25519MLKEM768", "accepted": False}]
        code, out, _ = run_main(["--api", API, "--host", "example.com"], body=body)
        self.assertEqual(code, 3)
        self.assertIn("NONE", out)


if __name__ == "__main__":
    unittest.main()
