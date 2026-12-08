"""Unit tests for scripts/pq_misconfig.py. Run: python3 -I test_misconfig.py"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))
import pq_misconfig  # noqa: E402
from pq_misconfig import scan_text  # noqa: E402


def rules(text, rel="x.conf"):
    return sorted(f["rule"] for f in scan_text(rel, text)[0])


class GroupLists(unittest.TestCase):
    def test_nginx_classical_only(self):
        self.assertEqual(rules("ssl_ecdh_curve X25519:prime256v1;\n", "nginx.conf"), ["PQ-GROUPS-NO-HYBRID"])
    def test_nginx_hybrid_first_is_clean(self):
        self.assertEqual(rules("ssl_ecdh_curve X25519MLKEM768:X25519;\n", "nginx.conf"), [])
    def test_openssl_cnf_groups(self):
        self.assertEqual(rules("Groups = X25519:P-256\n", "openssl.cnf"), ["PQ-GROUPS-NO-HYBRID"])
    def test_node_python_java(self):
        self.assertEqual(rules("tls.createServer({ ecdhCurve: 'X25519:P-256' })\n", "s.js"), ["PQ-GROUPS-NO-HYBRID"])
        self.assertEqual(rules("ctx.set_ecdh_curve('prime256v1')\n", "s.py"), ["PQ-GROUPS-NO-HYBRID"])
        self.assertEqual(rules("jdk.tls.namedGroups=x25519,secp256r1\n", "java.security"), ["PQ-GROUPS-NO-HYBRID"])
    def test_go_multiline_block(self):
        go = "cfg := &tls.Config{\n  CurvePreferences: []tls.CurveID{\n    tls.X25519,\n    tls.CurveP256,\n  },\n}\n"
        found, owned = scan_text("s.go", go)
        self.assertEqual([f["rule"] for f in found], ["PQ-GROUPS-NO-HYBRID"])
        self.assertEqual(found[0]["line"], 2)
        self.assertTrue({2, 3, 4, 5} <= owned)
    def test_yaml_list_envoy_istio_traefik(self):
        self.assertEqual(rules("ecdhCurves:\n  - X25519\n  - P-256\n", "gw.yaml"), ["PQ-GROUPS-NO-HYBRID"])
        self.assertEqual(rules("ecdh_curves: [X25519MLKEM768, X25519]\n", "envoy.yaml"), [])
        self.assertEqual(rules('curvePreferences = ["CurveP521", "CurveP384"]\n', "traefik.toml"), ["PQ-GROUPS-NO-HYBRID"])
    def test_owned_lines_for_single_line_directive(self):
        self.assertEqual(scan_text("nginx.conf", "ssl_ecdh_curve X25519MLKEM768:X25519;\n")[1], {1})
    def test_unknown_values_are_skipped(self):
        for v in ("auto", "$curves", "${var.curves}", "{{ .Values.curves }}"):
            self.assertEqual(rules(f"ssl_ecdh_curve {v};\n", "nginx.conf"), [], v)
    def test_commented_lines_are_skipped(self):
        self.assertEqual(rules("# ssl_ecdh_curve X25519;\n", "nginx.conf"), [])
        self.assertEqual(rules("; Groups = X25519\n", "openssl.cnf"), [])
        self.assertEqual(rules("// CurvePreferences: []tls.CurveID{tls.X25519},\n", "s.go"), [])
    def test_group_names_are_case_insensitive(self):
        self.assertEqual(rules("ecdhCurve: 'x25519mlkem768:x25519'\n", "s.js"), [])
    def test_crlf_line_endings(self):
        self.assertEqual(rules("ssl_ecdh_curve X25519:prime256v1;\r\n", "nginx.conf"), ["PQ-GROUPS-NO-HYBRID"])
    def test_unclosed_go_block_does_not_crash(self):
        scan_text("s.go", "CurvePreferences: []tls.CurveID{\n  tls.X25519,\n")

    def test_openssl_star_question_prefixes(self):
        self.assertEqual(rules("Groups = *X25519MLKEM768:X25519\n", "openssl.cnf"), [])
        self.assertEqual(rules("Groups = ?X25519MLKEM768:X25519\n", "openssl.cnf"), [])
        self.assertEqual(rules("Groups = *X25519:P-256\n", "openssl.cnf"), ["PQ-GROUPS-NO-HYBRID"])
    def test_removed_token_is_not_present(self):
        self.assertEqual(rules("Groups = -X25519MLKEM768:X25519\n", "openssl.cnf"), ["PQ-GROUPS-NO-HYBRID"])
    def test_go_non_literal_lists_are_unknown(self):
        for body in ("myCurves...", "tls.CurveID(0x11ec), tls.X25519"):
            found, owned = scan_text("s.go", "CurvePreferences: []tls.CurveID{%s}\n" % body)
            self.assertEqual(found, [], body)
            self.assertEqual(owned, {1}, body)
    def test_non_group_value_in_code_is_unknown(self):
        self.assertEqual(rules("Curves = load()\n", "s.py"), [])


class OffSwitches(unittest.TestCase):
    def test_godebug_kill_switch(self):
        for t in ("GODEBUG=tlsmlkem=0\n", 'ENV GODEBUG="http2client=0,tlsmlkem=0"\n', "GODEBUG: tlskyber=0\n"):
            self.assertEqual(rules(t, "Dockerfile"), ["PQ-MLKEM-DISABLED"], t)
        self.assertEqual(rules("GODEBUG=tlsmlkem=1\n", ".env"), [])
    def test_tls13_off(self):
        cases = {"nginx.conf": "ssl_protocols TLSv1.2;\n", "s.go": "MaxVersion: tls.VersionTLS12,\n",
                 "s.js": "maxVersion: 'TLSv1.2'\n", "s.py": "ctx.maximum_version = ssl.TLSVersion.TLSv1_2\n",
                 "haproxy.cfg": "ssl-default-bind-options ssl-max-ver TLSv1.2\n", "gw.yaml": "tlsMaxProtocolVersion: TLSV1_2\n",
                 "envoy.yaml": "tls_maximum_protocol_version: TLSv1_2\n", "cf.tf": 'tls_1_3 = "off"\n',
                 "httpd.conf": "SSLProtocol -all +TLSv1.2\n", "start.sh": "node --tls-max-v1.2 server.js\n"}
        for rel, t in cases.items():
            self.assertIn("PQ-TLS13-OFF", rules(t, rel), rel)
    def test_tls13_value_is_clean(self):
        cases = {"s.go": "MaxVersion: tls.VersionTLS13,\n", "s.js": "maxVersion: 'TLSv1.3'\n",
                 "s.py": "ctx.maximum_version = ssl.TLSVersion.TLSv1_3\n",
                 "haproxy.cfg": "ssl-default-bind-options ssl-max-ver TLSv1.3\n", "gw.yaml": "tlsMaxProtocolVersion: TLSV1_3\n",
                 "envoy.yaml": "tls_maximum_protocol_version: TLSv1_3\n", "start.sh": "node --tls-max-v1.3 server.js\n"}
        for rel, t in cases.items():
            self.assertEqual(rules(t, rel), [], rel)
    def test_tls13_on_is_clean(self):
        self.assertEqual(rules("ssl_protocols TLSv1.2 TLSv1.3;\n", "nginx.conf"), [])
        self.assertEqual(rules("SSLProtocol -all +TLSv1.2 +TLSv1.3\n", "httpd.conf"), [])
        self.assertEqual(rules('tls_1_3 = "on"\n', "cf.tf"), [])


class WrongConfig(unittest.TestCase):
    def test_draft_names_anywhere(self):
        for t in ("ecdhCurve: 'x25519_kyber768'\n", "Groups = X25519Kyber768Draft00:X25519\n",
                  "curves p256_kyber768\n", "key: dilithium3\n"):
            self.assertIn("PQ-DRAFT-NAME", rules(t, "x.conf"), t)
        self.assertEqual(rules("ecdhCurve: 'x25519_kyber768'\n", "s.js"), ["PQ-DRAFT-NAME"])
    def test_pure_mlkem(self):
        self.assertEqual(rules("bind :443 ssl crt site.pem curves MLKEM768\n", "haproxy.cfg"), ["PQ-MLKEM-ALONE"])
        f = scan_text("x.cnf", "Groups = MLKEM1024\n")[0][0]
        self.assertIn("CNSA 2.0", f["message"])
    def test_hybrid_not_first(self):
        self.assertEqual(rules("ssl_ecdh_curve X25519:X25519MLKEM768;\n", "nginx.conf"), ["PQ-HYBRID-NOT-FIRST"])
    def test_mldsa_on_public_tls(self):
        self.assertEqual(rules("ssl_certificate /etc/ssl/mldsa65-cert.pem;\n", "nginx.conf"), ["PQ-MLDSA-PUBLIC"])
        self.assertEqual(rules("openssl req -x509 -newkey ML-DSA-65 -keyout k.pem -out c.pem\n", "mk.sh"), ["PQ-MLDSA-PUBLIC"])
        self.assertEqual(rules("ssl_certificate /etc/ssl/ecdsa-p384.pem;\n", "nginx.conf"), [])


class Runtime(unittest.TestCase):
    def test_go_versions(self):
        self.assertEqual(rules("module x\n\ngo 1.22\n", "go.mod"), ["PQ-RUNTIME-OLD"])
        self.assertEqual(rules("go 1.24.3\n", "go.mod"), [])
        self.assertEqual(rules("go 1.100\n", "go.mod"), [])  # integers, not strings
        self.assertEqual(rules("FROM golang:1.23-alpine AS build\n", "Dockerfile"), ["PQ-RUNTIME-OLD"])
    def test_node_versions(self):
        self.assertEqual(rules("18\n", ".nvmrc"), ["PQ-RUNTIME-OLD"])
        self.assertEqual(rules("v20.11.0\n", ".node-version"), ["PQ-RUNTIME-OLD"])
        self.assertEqual(rules("FROM node:20-slim\n", "Dockerfile"), ["PQ-RUNTIME-OLD"])
        self.assertEqual(rules("FROM node:24-bookworm\n", "Dockerfile"), [])   # Node bundles its own OpenSSL
        self.assertEqual(rules('"engines": { "node": ">=18" }\n', "package.json"), ["PQ-RUNTIME-OLD"])
        self.assertEqual(rules('"engines": { "node": ">=22" }\n', "package.json"), [])
    def test_node22_minor(self):
        self.assertEqual(rules("22.19.0\n", ".nvmrc"), ["PQ-RUNTIME-OLD"])
        self.assertEqual(rules("22.9.0\n", ".nvmrc"), ["PQ-RUNTIME-OLD"])
        self.assertEqual(rules("22.20.0\n", ".nvmrc"), [])
        self.assertEqual(rules("22\n", ".nvmrc"), [])  # minor unknown
        self.assertEqual(rules("FROM node:22.12-slim\n", "Dockerfile"), ["PQ-RUNTIME-OLD"])
    def test_openssl_pins(self):
        for t in ("RUN apt-get install -y libssl1.1\n", "brew install openssl@1.1\n", "ENV OPENSSL_VERSION=3.0.13\n"):
            self.assertEqual(rules(t, "Dockerfile"), ["PQ-RUNTIME-OLD"], t)
        self.assertEqual(rules("ENV OPENSSL_VERSION=3.5.1\n", "Dockerfile"), [])
        self.assertEqual(rules("ENV OPENSSL_VERSION=3.10.0\n", "Dockerfile"), [])
    def test_distro_openssl_with_tls_server(self):
        d = "FROM debian:bookworm\nRUN apt-get update && apt-get install -y nginx\n"
        found = scan_text("Dockerfile", d)[0]
        self.assertEqual([(f["rule"], f["severity"]) for f in found], [("PQ-RUNTIME-OLD", "low")])
        self.assertEqual(rules("FROM ubuntu:22.04\nRUN apt-get install -y haproxy\n", "Dockerfile.prod"), ["PQ-RUNTIME-OLD"])
        self.assertEqual(rules("FROM debian:12-slim\nRUN apk add stunnel4 openssl\n", "app.Dockerfile"), ["PQ-RUNTIME-OLD"])
        self.assertEqual(rules("FROM debian:bookworm\nRUN apt-get install -y curl\n", "Dockerfile"), [])
        self.assertEqual(rules("FROM debian:trixie\nRUN apt-get install -y nginx\n", "Dockerfile"), [])
        self.assertEqual(rules("FROM ubuntu:26.04\nRUN apt-get install -y nginx\n", "Dockerfile"), [])
        self.assertEqual(rules("FROM node:24-bookworm\nRUN apt-get install -y nginx\n", "Dockerfile"), [])
        self.assertEqual(rules("FROM mystery:1\nRUN apt-get install -y nginx\n", "Dockerfile"), [])
    def test_commented_runtime_lines(self):
        self.assertEqual(rules("# FROM node:18\n", "Dockerfile"), [])
    def test_origin_leg(self):
        tf = 'resource "aws_lb_target_group" "app" {\n  protocol = "HTTPS"\n}\n'
        self.assertEqual(rules(tf, "edge.tf"), ["PQ-ORIGIN-LEG"])
        self.assertEqual(rules('origin_protocol_policy = "https-only"\n', "cdn.tf"), ["PQ-ORIGIN-LEG"])
        self.assertEqual(rules("OriginProtocolPolicy: https-only\n", "stack.yaml"), ["PQ-ORIGIN-LEG"])
        self.assertEqual(rules('"OriginProtocolPolicy": "https-only"\n', "stack.json"), ["PQ-ORIGIN-LEG"])
        cf = "Type: AWS::ElasticLoadBalancingV2::TargetGroup\nProperties:\n  Protocol: HTTPS\n"
        self.assertEqual(rules(cf, "tg.yaml"), ["PQ-ORIGIN-LEG"])
        self.assertEqual(rules("Protocol: HTTPS\n", "other.yaml"), [])
        self.assertEqual(rules('resource "aws_lb_target_group" "a" {\n  protocol = "HTTP"\n}\n', "edge.tf"), [])
        hc = 'resource "aws_lb_target_group" "a" {\n  protocol = "HTTP"\n  health_check {\n    protocol = "HTTPS"\n  }\n}\n'
        self.assertEqual(rules(hc, "edge.tf"), [])  # nested health check is not the origin protocol
        hc2 = 'resource "aws_lb_target_group" "a" {\n  health_check {\n    protocol = "HTTP"\n  }\n  protocol = "HTTPS"\n}\n'
        self.assertEqual(rules(hc2, "edge.tf"), ["PQ-ORIGIN-LEG"])
        lst = ("Resources:\n  TG:\n    Type: AWS::ElasticLoadBalancingV2::TargetGroup\n    Properties:\n      Protocol: HTTP\n"
               "  L:\n    Type: AWS::ElasticLoadBalancingV2::Listener\n    Properties:\n      Protocol: HTTPS\n")
        self.assertEqual(rules(lst, "tg.yaml"), [])  # Listener HTTPS is not a target group
        js = '{"TG": {"Type": "AWS::ElasticLoadBalancingV2::TargetGroup", "Properties": {\n"Protocol": "HTTPS"}}}\n'
        self.assertEqual(rules(js, "tg.json"), ["PQ-ORIGIN-LEG"])
        both = tf + 'origin_protocol_policy = "https-only"\n'
        self.assertEqual(rules(both, "edge.tf"), ["PQ-ORIGIN-LEG"])  # one per file


class Claims(unittest.TestCase):
    def test_false_claims(self):
        for t in ("We use Ed25519 keys, which are quantum-safe.\n", "RSA-4096 makes this quantum resistant\n",
                  "// ECDSA P-384: quantum-proof\n", "AES-256 + X25519 = quantum secure\n"):
            self.assertEqual(rules(t, "SECURITY.md"), ["PQ-FALSE-CLAIM"], t)
    def test_negation_in_another_sentence_does_not_hide_claim(self):
        self.assertEqual(rules("Ed25519 is quantum-safe. Not all vendors agree.\n", "SECURITY.md"), ["PQ-FALSE-CLAIM"])
        self.assertEqual(rules("Not all vendors agree; RSA-4096 is quantum resistant!\n", "SECURITY.md"), ["PQ-FALSE-CLAIM"])
        self.assertEqual(rules("Ed25519 is quantum-safe. RSA is quantum-proof.\n", "SECURITY.md"), ["PQ-FALSE-CLAIM"])
    def test_negated_claims_are_skipped(self):
        for t in ("Ed25519 is not quantum-safe.\n", "Do not call RSA quantum-proof.\n", "X25519 alone isn't quantum resistant\n"):
            self.assertEqual(rules(t, "SECURITY.md"), [], t)
    def test_true_claims_are_skipped(self):
        self.assertEqual(rules("Key exchange uses X25519MLKEM768, which is quantum-resistant.\n", "SECURITY.md"), [])
        self.assertEqual(rules("ML-DSA signatures are quantum-safe.\n", "SECURITY.md"), [])


class Helpers(unittest.TestCase):
    def test_classify(self):
        c = pq_misconfig.classify
        self.assertEqual(c(["X25519MLKEM768", "X25519"]), "hybrid-first")
        self.assertEqual(c(["X25519", "X25519MLKEM768"]), "hybrid-later")
        self.assertEqual(c(["MLKEM768"]), "pure-mlkem")
        self.assertEqual(c(["X25519Kyber768Draft00", "X25519MLKEM768"]), "draft")
        self.assertEqual(c(["X25519", "P-256"]), "classical")


if __name__ == "__main__":
    unittest.main()
