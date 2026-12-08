"""Unit tests for scripts/pq_misconfig.py. Run: python3 -I test_misconfig.py"""
import os
import sys
import unittest

sys.dont_write_bytecode = True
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
    def test_nginx_secp384_mlkem1024_hybrid_is_clean(self):
        self.assertEqual(rules("ssl_ecdh_curve SecP384r1MLKEM1024:secp384r1;\n", "nginx.conf"), [])
    def test_openssl_cnf_groups(self):
        self.assertEqual(rules("Groups = X25519:P-256\n", "openssl.cnf"), ["PQ-GROUPS-NO-HYBRID"])
    def test_node_python_java(self):
        self.assertEqual(rules("tls.createServer({ ecdhCurve: 'X25519:P-256' })\n", "s.js"), ["PQ-GROUPS-NO-HYBRID"])
        self.assertEqual(rules("ctx.set_ecdh_curve('prime256v1')\n", "s.py"), ["PQ-GROUPS-NO-HYBRID"])
        self.assertEqual(rules("jdk.tls.namedGroups=x25519,secp256r1\n", "java.security"), ["PQ-GROUPS-NO-HYBRID"])
    def test_java_system_property_in_jvm_options(self):
        bad = ["PQ-GROUPS-NO-HYBRID"]
        self.assertEqual(rules('JAVA_OPTS="-Djdk.tls.namedGroups=x25519,secp256r1"\n', "jvm.sh"), bad)
        self.assertEqual(rules('ENV JAVA_TOOL_OPTIONS="-Djdk.tls.namedGroups=x25519,secp256r1"\n', "Dockerfile"), bad)
        self.assertEqual(rules('value: "-Djdk.tls.namedGroups=x25519,secp256r1"\n', "deploy.yaml"), bad)
        self.assertEqual(rules("-Djdk.tls.namedGroups=X25519MLKEM768,x25519\n", "jvm.options"), [])
        self.assertEqual(rules("-Djdk.tls.namedGroups=$GROUPS\n", "jvm.options"), [])
    def test_java_property_after_equals_or_gt(self):
        bad = ["PQ-GROUPS-NO-HYBRID"]
        v = "-Djdk.tls.namedGroups=x25519,secp256r1"
        self.assertEqual(rules("JAVA_TOOL_OPTIONS=" + v + "\n", "runtime.env"), bad)
        self.assertEqual(rules("JAVA_OPTS=" + v + "\n", ".env"), bad)
        self.assertEqual(rules("ENV JAVA_OPTS=" + v + "\n", "Dockerfile"), bad)
        self.assertEqual(rules("    - JAVA_OPTS=" + v + "\n", "docker-compose.yml"), bad)
        self.assertEqual(rules('Environment="JAVA_OPTS=' + v + '"\n', "app.service"), bad)
        self.assertEqual(rules("<argLine>" + v + "</argLine>\n", "pom.xml"), bad)
        self.assertEqual(rules("jdk.tls.namedGroups = x25519, secp256r1\n", "java.security"), bad)
        self.assertEqual(rules('System.setProperty("jdk.tls.namedGroups", "x25519,secp256r1");\n', "App.java"), bad)

    def test_java_property_after_equals_clean_cases(self):
        h = "-Djdk.tls.namedGroups=X25519MLKEM768,x25519"
        self.assertEqual(rules("JAVA_OPTS=" + h + "\n", ".env"), [])
        self.assertEqual(rules("<argLine>" + h + "</argLine>\n", "pom.xml"), [])
        self.assertEqual(rules("JAVA_OPTS=-Djdk.tls.namedGroups=$GROUPS\n", ".env"), [])
        self.assertEqual(rules("JAVA_OPTS=-Djdk.tls.namedGroups=${GROUPS}\n", ".env"), [])
        self.assertEqual(rules("#JAVA_OPTS=-Djdk.tls.namedGroups=x25519,secp256r1\n", ".env"), [])
        self.assertEqual(rules("Set JAVA_OPTS=-Djdk.tls.namedGroups=<your groups> to pin groups.\nThe `-Djdk.tls.namedGroups` flag sets them.\n", "README.md"), [])
        self.assertEqual(rules("JAVA_OPTS=-Djdk.tls.NamedGroups=x25519,secp256r1\n", ".env"), [])
        self.assertEqual(rules('System.setProperty("jdk.tls.namedGroups", "X25519MLKEM768,x25519");\n', "App.java"), [])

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
        self.assertEqual(rules("FROM node:24-bookworm\nRUN apt-get install -y nginx\n", "Dockerfile"), ["PQ-RUNTIME-OLD"])  # 4845369220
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


def no_high(text, rel):
    return [f for f in scan_text(rel, text)[0] if f["severity"] in ("high", "critical", "deadline")]


class FalsePositives(unittest.TestCase):
    def test_kyber_prose_and_packages_are_not_high(self):
        cases = [("README.md", "ML-KEM (formerly CRYSTALS-Kyber)\n"), ("README.md", "set `GODEBUG=tlsmlkem=0` as a last resort\n"),
                 ("docs/n.md", "Kyber was standardised as ML-KEM.\n"), ("requirements.txt", "kyber-py==0.4\n"),
                 ("package.json", '"crystals-kyber": "^1.0"\n'), ("Cargo.toml", 'pqc_kyber = "0.7"\n'),
                 ("x.rs", "use pqc_kyber::*;\n"), ("x.go", 'import "github.com/cloudflare/circl/kem/kyber/kyber768"\n'),
                 ("x.c", "/* kyber */\n"), ("CHANGELOG.md", "- Removed X25519Kyber768Draft00 support\n"),
                 ("README.md", "Signatures: Dilithium3 (now ML-DSA-65).\n")]
        for rel, t in cases:
            self.assertEqual(no_high(t, rel), [], (rel, t))
    def test_doc_text_and_doc_comments_are_not_high(self):
        d, g = "Removed X25519Kyber768Draft00.", "set GODEBUG=tlsmlkem=0 here"
        cases = [("docs/tls.mdx", d + "\n" + g + "\n"), ("site/faq.html", "<p>" + d + "</p>\n<p>" + g + "</p>\n"),
                 ("NOTES.markdown", d + "\n"), ("x.ipynb", '"GODEBUG=tlsmlkem=0"\n'),
                 ("locales/en.json", '{"a": "Remove X25519Kyber768Draft00 from your config"}\n'),
                 ("a/i18n/de.json", '{"a": "GODEBUG=tlsmlkem=0"}\n'), ("p.tex", d + "\n"), ("p.org", g + "\n"),
                 ("src/tls.js", "/**\n * Older peers used X25519Kyber768Draft00; we dropped it.\n */\n"),
                 ("x.java", " * Removed X25519Kyber768Draft00 support.\n"),
                 ("tls.py", '"""Old servers needed GODEBUG=tlsmlkem=0 in their env."""\n'),
                 ("tls.py", 'def f():\n    """\n    Needed GODEBUG=tlsmlkem=0 once.\n    """\n'),
                 ("x.go", "/*\nGODEBUG=tlsmlkem=0 was needed\n*/\n"), ("x.html", "<!-- GODEBUG=tlsmlkem=0 -->\n")]
        for rel, t in cases:
            self.assertEqual(no_high(t, rel), [], (rel, t))
    def test_doc_comment_claim_still_runs(self):
        self.assertEqual(rules("/*\n * Ed25519 is quantum-safe.\n */\n", "x.go"), ["PQ-FALSE-CLAIM"])
    def test_real_config_after_comment_lines_stays_high(self):
        g = "GODEBUG=tlsmlkem=0\n"
        cases = [("Dockerfile", "/* x */\nENV " + g), ("runtime.env", "/* x */\n" + g), ("runtime.env", 'A="a/*b"\n' + g),
                 ("Dockerfile", "/*\nENV " + g), ("d.yaml", "# note /* x\n/* open\nenv:\n  - name: GODEBUG\n    value: tlsmlkem=0\n"),
                 ("k.yaml", 'p: "a/*b"\nenv:\n  - name: GODEBUG\n    value: "tlsmlkem=0"\n'),
                 ("x.go", "/* x */\nos.Setenv(\"GODEBUG\", \"tlsmlkem=0\")\n"), ("x.go", 'a := "a/*b"\n' + g),
                 ("x.go", "f() /* x */\n" + g), ("x.go", "/* a */ /* b */\n" + g),
                 ("tls.py", '"""one line"""\nos.environ["GODEBUG"] = "tlsmlkem=0"\n'),
                 ("x.go", '/* c */\nvar x = "X25519Kyber768Draft00"\n')]
        for rel, t in cases:
            self.assertTrue([f for f in no_high(t, rel)], (rel, t))
    def test_fake_openers_and_same_line_code_stay_high(self):
        g, o = "GODEBUG=tlsmlkem=0\n", 'os.Setenv("GODEBUG","tlsmlkem=0")\n'
        cases = [("x.go", "// see /* foo\n" + g), ("x.go", "x := 1 // glob /*\n" + g), ("x.go", "p := `/*`\n" + o),
                 ("x.js", "const r = /a\\/*b/\n" + o), ("x.go", "/* open\n" + g), ("x.js", "/* open\n" + o),
                 ("x.go", "/* x */ " + g), ("x.go", "/* x */ " + o), ("x.go", "/* a */ /* b */ " + g),
                 ("x.go", "/* a\n b */ " + g), ("x.go", "/*\n */ " + g), ("x.sh", "* " + g), ("x.yaml", "* " + g),
                 ("Dockerfile", "RUN a \\\n  * ; " + g)]
        for rel, t in cases:
            self.assertTrue(no_high(t, rel), (rel, t))
    def test_mid_line_triple_quote_keeps_parity(self):
        g = 'os.environ["GODEBUG"] = "tlsmlkem=0"\n'
        for q in ('Q = """\nSELECT 1\n"""\n', "Q = f'''\n{x}\n'''\n", 'run(\n    """\n    SELECT 1\n    """)\n'):
            self.assertEqual([x["line"] for x in no_high(q + g, "run.py")], [q.count("\n") + 1], q)
        t = 'Q = """\nSELECT 1\n"""\ndef f():\n    """\n    doc GODEBUG=tlsmlkem=0\n    """\n' + g
        self.assertEqual([x["line"] for x in no_high(t, "run.py")], [8])
        t = 'Q = """\nSELECT 1\n"""\ndef f():\n    """\n    Removed X25519Kyber768Draft00.\n    """\n'
        self.assertEqual(no_high(t, "run.py"), [])
        self.assertTrue(no_high('S = "x" """\nGODEBUG=tlsmlkem=0\n"""\n', "run.py"))
        self.assertTrue(no_high('"""a""" ; ' + g, "run.py"))
        self.assertEqual(no_high('x = 1  # """\ndef f():\n    """GODEBUG=tlsmlkem=0"""\n', "run.py"), [])
    def test_jsdoc_in_more_c_like_files(self):
        t = "/**\n * Older peers used X25519Kyber768Draft00.\n * Set GODEBUG=tlsmlkem=0 once.\n */\n"
        for ext in ("tsx", "jsx", "mjs", "cjs", "mts", "cts", "kts", "dart", "m", "mm", "scss", "less", "groovy", "vue", "svelte"):
            self.assertEqual(no_high(t, "src/a." + ext), [], ext)
            self.assertTrue(no_high(t + 'x = "X25519Kyber768Draft00"\n', "src/a." + ext), ext)
        self.assertTrue(no_high('process.env.GODEBUG = "tlsmlkem=0";\n', "a.mjs"))
    def test_html_comments_in_markup_files(self):
        for ext in ("xml", "vue", "svelte", "jsx", "tsx", "xhtml", "svg"):
            for t in ("<!-- X25519Kyber768Draft00 -->\n", "  <!-- GODEBUG=tlsmlkem=0 -->  <!-- b -->\n",
                      "<!--\n  Removed X25519Kyber768Draft00.\n  GODEBUG=tlsmlkem=0\n-->\n"):
                self.assertEqual(no_high(t, "a." + ext), [], (ext, t))
            for t in ("<!-- x -->\n<env>GODEBUG=tlsmlkem=0</env>\n", "<!-- x --> <env>GODEBUG=tlsmlkem=0</env>\n",
                      "<!--\nx\n-->\n<curve>X25519Kyber768Draft00</curve>\n", "<!-- open\n<env>GODEBUG=tlsmlkem=0</env>\n"):
                self.assertTrue(no_high(t, "a." + ext), (ext, t))
        self.assertTrue(no_high("<!-- GODEBUG=tlsmlkem=0 -->\n", "a.yaml"))
    def test_path_glob_does_not_open_a_block(self):
        cases = [("vars/deploy.groovy", 'def call() {\n  sh """\n    rm -rf build/*\n    export GODEBUG=tlsmlkem=0\n  """\n}\n/** helper */\n', 4),
                 ("build.gradle.kts", 'val s = """\n  cp out/* /dst\n  GODEBUG=tlsmlkem=0\n"""\n/** x */\n', 3),
                 ("App.vue", '<template>\n<p>Routes like /api/* are proxied</p>\n</template>\n<script>\nprocess.env.GODEBUG = "tlsmlkem=0"\n'
                  '</script>\n<style>\n/* c */\n</style>\n', 5),
                 ("a.js", 'const s = `\n rm build/*\n`;\nprocess.env.GODEBUG = "tlsmlkem=0";\n/** x */\n', 4),
                 ("b.gradle.kts", 'val s = """\n  src/**/*.kt\n  GODEBUG=tlsmlkem=0\n"""\n/** x */\n', 3)]
        for rel, t, n in cases:
            self.assertEqual([x["line"] for x in no_high(t, rel)], [n], rel)
        for o in ("/**", "  /*", "x = 1; /*", "x = 1;/*", "foo(/*", "f(a,/*", "{/*", "a =/*", "  /* a */ /*"):
            t = o + "\nRemoved X25519Kyber768Draft00.\nGODEBUG=tlsmlkem=0\n*/\n"
            self.assertEqual(no_high(t, "a.js"), [], o)
    def test_unclosed_block_ends_after_200_lines(self):
        t = "/* open\n" + "x\n" * 205 + "GODEBUG=tlsmlkem=0\n/* y */\n"
        self.assertTrue(no_high(t, "x.go"))
    def test_json_outside_locale_dirs_stays_code(self):
        self.assertTrue(no_high('{"a": "X25519Kyber768Draft00"}\n', "package.json"))
        self.assertTrue(no_high('GODEBUG=tlsmlkem=0\n', "config/app.json"))
    def test_library_reference_is_one_info(self):
        f = scan_text("x.py", "from pqcrypto.kem import kyber512\n")[0]
        self.assertEqual([(x["rule"], x["severity"]) for x in f], [("PQ-DRAFT-NAME", "info")])
    def test_group_list_draft_stays_high(self):
        for t, rel in (("ecdhCurve: 'x25519_kyber768'\n", "s.js"), ("Groups = X25519Kyber768Draft00:X25519\n", "openssl.cnf"),
                       ("ssl_ecdh_curve kyber768:X25519;\n", "nginx.conf"), ("curves SecP256r1Kyber768Draft00\n", "x.conf")):
            f = [x for x in scan_text(rel, t)[0] if x["rule"] == "PQ-DRAFT-NAME"]
            self.assertEqual([x["severity"] for x in f], ["high"], t)
    def test_off_switches_skip_prose(self):
        self.assertEqual(rules("ssl_protocols TLSv1.2;\n", "NOTES.txt"), [])
    def test_generic_groups_key_needs_a_group_name(self):
        for t, rel in (("Groups = admins,developers\n", "app.ini"), ("Groups = wheel\n", "sssd.conf"),
                       ('Groups = ["admin", "ops"]\n', "c.toml"), ("Groups = 5\n", "settings.py")):
            self.assertEqual(rules(t, rel), [], t)
        self.assertEqual(rules("Groups = x25519,wheel\n", "a.conf"), ["PQ-GROUPS-NO-HYBRID"])
    def test_aes_alone_is_not_a_false_claim(self):
        self.assertEqual(rules("AES-256 is quantum-safe.\n", "SECURITY.md"), [])
    def test_split_lines_matches_audit(self):
        self.assertEqual(pq_misconfig.split_lines("a\x0cb\r\nc\rd"), ["a\x0cb", "c", "d"])
        t = "\x0cssl_ecdh_curve X25519MLKEM768:prime256v1;\n"
        self.assertEqual(scan_text("nginx.conf", t)[1], {1})


class MoreRuntime(unittest.TestCase):
    def test_node_23_and_24_floor(self):
        for rel, t in (("Dockerfile", "FROM node:23-slim\n"), ("Dockerfile", "FROM node:24.1-alpine\n"), (".nvmrc", "24.4.0\n")):
            self.assertEqual(rules(t, rel), ["PQ-RUNTIME-OLD"], t)
        for rel, t in (("Dockerfile", "FROM node:24.5\n"), ("Dockerfile", "FROM node:24\n"), (".nvmrc", "25\n"), (".nvmrc", "24.5.0\n")):
            self.assertEqual(rules(t, rel), [], t)
    def test_go_debug_forms(self):
        for rel, t in (("x.go", "//go:debug tlsmlkem=0\n"), ("x.go", "//go:debug tlskyber=0\n"), ("go.mod", "godebug tlsmlkem=0\n"),
                       ("go.mod", "godebug (\n\tdefault=go1.21\n\ttlsmlkem=0\n)\n"),
                       ("k8s.yaml", "- name: GODEBUG\n  value: \"tlsmlkem=0\"\n")):
            self.assertEqual(rules(t, rel), ["PQ-MLKEM-DISABLED"], t)
        for rel, t in (("x.go", "//go:debug tlsmlkem=1\n"), ("go.mod", "godebug (\n\ttlsmlkem=1\n)\ntlsmlkem=0\n"),
                       ("k8s.yaml", "- name: GODEBUG\n  value: \"tlsmlkem=1\"\n")):
            self.assertEqual(rules(t, rel), [], t)
    def test_distro_lead_continuations_and_noise(self):
        cont = "FROM debian:bookworm\nRUN apt-get install -y \\\n    curl \\\n    nginx\n"
        f = scan_text("Dockerfile", cont)[0]
        self.assertEqual([(x["rule"], x["severity"]) for x in f], [("PQ-RUNTIME-OLD", "low")])
        for t in ("RUN pip install nginx-config\n", "RUN echo openssl\n", "RUN apt-get install -y curl && pip install openssl\n"):
            self.assertEqual(rules("FROM debian:bookworm\n" + t, "Dockerfile"), [], t)


class PinnedSeverities(unittest.TestCase):
    """Severity decides the default --fail-on high gate, so pin (rule, severity), not just the rule id."""
    def sev(self, rel, text):
        return sorted((f["rule"], f["severity"]) for f in scan_text(rel, text)[0])

    def test_mlkem_disabled_is_high_on_every_form(self):
        cases = [("Dockerfile", "GODEBUG=tlsmlkem=0\n"), ("Dockerfile", 'ENV GODEBUG="http2client=0,tlsmlkem=0"\n'),
                 ("Dockerfile", "GODEBUG: tlskyber=0\n"), ("x.go", "//go:debug tlsmlkem=0\n"),
                 ("x.go", "//go:debug tlskyber=0\n"), ("go.mod", "godebug tlsmlkem=0\n"),
                 ("go.mod", "godebug (\n\tdefault=go1.21\n\ttlsmlkem=0\n)\n"),
                 ("k8s.yaml", "- name: GODEBUG\n  value: \"tlsmlkem=0\"\n")]
        for rel, t in cases:
            self.assertEqual(self.sev(rel, t), [("PQ-MLKEM-DISABLED", "high")], (rel, t))
    def test_tls13_off_is_medium(self):
        for rel, t in (("nginx.conf", "ssl_protocols TLSv1.2;\n"), ("s.go", "MaxVersion: tls.VersionTLS12,\n"),
                       ("cf.tf", 'tls_1_3 = "off"\n')):
            self.assertEqual(self.sev(rel, t), [("PQ-TLS13-OFF", "medium")], rel)
    def test_groups_no_hybrid_is_medium(self):
        self.assertEqual(self.sev("nginx.conf", "ssl_ecdh_curve X25519:prime256v1;\n"), [("PQ-GROUPS-NO-HYBRID", "medium")])
    def test_mlkem_alone_is_medium(self):
        self.assertEqual(self.sev("haproxy.cfg", "bind :443 ssl crt site.pem curves MLKEM768\n"), [("PQ-MLKEM-ALONE", "medium")])
    def test_hybrid_not_first_is_low(self):
        self.assertEqual(self.sev("nginx.conf", "ssl_ecdh_curve X25519:X25519MLKEM768;\n"), [("PQ-HYBRID-NOT-FIRST", "low")])
    def test_mldsa_public_is_medium(self):
        self.assertEqual(self.sev("nginx.conf", "ssl_certificate /etc/ssl/mldsa65-cert.pem;\n"), [("PQ-MLDSA-PUBLIC", "medium")])
    def test_runtime_old_is_medium_except_distro_lead(self):
        for rel, t in (("go.mod", "go 1.22\n"), (".nvmrc", "18\n"), ("Dockerfile", "ENV OPENSSL_VERSION=3.0.13\n")):
            self.assertEqual(self.sev(rel, t), [("PQ-RUNTIME-OLD", "medium")], rel)
    def test_origin_leg_is_info(self):
        self.assertEqual(self.sev("cdn.tf", 'origin_protocol_policy = "https-only"\n'), [("PQ-ORIGIN-LEG", "info")])
    def test_false_claim_is_low(self):
        self.assertEqual(self.sev("SECURITY.md", "We use Ed25519 keys, which are quantum-safe.\n"), [("PQ-FALSE-CLAIM", "low")])
    def test_draft_name_is_high_in_config(self):
        self.assertEqual(self.sev("s.js", "ecdhCurve: 'x25519_kyber768'\n"), [("PQ-DRAFT-NAME", "high")])


class Helpers(unittest.TestCase):
    def test_classify(self):
        c = pq_misconfig.classify
        self.assertEqual(c(["X25519MLKEM768", "X25519"]), "hybrid-first")
        self.assertEqual(c(["X25519", "X25519MLKEM768"]), "hybrid-later")
        self.assertEqual(c(["MLKEM768"]), "pure-mlkem")
        self.assertEqual(c(["X25519Kyber768Draft00", "X25519MLKEM768"]), "draft")
        self.assertEqual(c(["X25519", "P-256"]), "classical")
        self.assertEqual(c(["SecP256r1MLKEM768", "X25519"]), "hybrid-first")
        self.assertEqual(c(["secp384r1mlkem1024"]), "hybrid-first")
        self.assertEqual(c(["X25519", "SecP384r1MLKEM1024"]), "hybrid-later")


class PR4Parsing(unittest.TestCase):
    """PR #4 review: one test per comment (ids in the names' docstrings)."""
    def sev(self, rel, text):
        return [(f["rule"], f["severity"], f["line"]) for f in scan_text(rel, text)[0]]
    def test_inline_comment_after_group_list(self):
        """4845286650"""
        self.assertEqual(rules("Groups = X25519:P-256 # compat\n", "openssl.cnf"), ["PQ-GROUPS-NO-HYBRID"])
        self.assertEqual(rules("curves x25519 secp256r1 # c\n", "Caddyfile"), ["PQ-GROUPS-NO-HYBRID"])
        self.assertEqual(rules("Groups = X25519MLKEM768:X25519 # c\n", "openssl.cnf"), [])
        self.assertEqual(rules("jdk.tls.namedGroups=x25519,secp256r1 # c\n", "java.security"), ["PQ-GROUPS-NO-HYBRID"])
    def test_yaml_items_at_key_indent(self):
        """4845286725"""
        found, owned = scan_text("gw.yaml", "ecdh_curves:\n- X25519\n- P-256\n")
        self.assertEqual([f["rule"] for f in found], ["PQ-GROUPS-NO-HYBRID"])
        self.assertEqual(owned, {1, 2, 3})
        found, owned = scan_text("gw.yaml", "ecdh_curves:\n- X25519MLKEM768\nother: 1\n")
        self.assertEqual(found, [])
        self.assertNotIn(3, owned)
        found, owned = scan_text("gw.yaml", "a:\n  ecdhCurves:\n    - X25519MLKEM768\n  - b\n")
        self.assertEqual((found, owned), ([], {2, 3}))  # deeper items: a later item at the key indent is not ours
    def test_protocol_lists_signed_and_commented(self):
        """4845286813, 4845368998, PRR-012 (protocol part)"""
        for t in ("SSLProtocol -all +TLSv1.2 -TLSv1.3\n", "SSLProtocol all -TLSv1.3\n", "SSLProtocol -all +tlsv1.2\n",
                  "ssl_protocols TLSv1.2; # enable TLSv1.3 later\n", "ssl_protocols tlsv1.2;\n"):
            self.assertEqual(rules(t, "httpd.conf"), ["PQ-TLS13-OFF"], t)
        for t in ("SSLProtocol -all +TLSv1.2 +TLSv1.3\n", "SSLProtocol all -SSLv3\n", "ssl_protocols TLSv1.2 TLSv1.3;\n",
                  "SSLProtocol -all +TLSv1.3\n", "ssl_protocols $protos;\n"):
            self.assertEqual(rules(t, "httpd.conf"), [], t)
    def test_default_inside_group_list(self):
        """4845368960"""
        for t in ("Groups = DEFAULT:X25519\n", "Groups = X25519:DEFAULT\n", "Groups = *DEFAULT:-X25519\n"):
            self.assertNotIn("PQ-GROUPS-NO-HYBRID", rules(t, "openssl.cnf"), t)
        self.assertEqual(rules("Groups = X25519:P-256\n", "openssl.cnf"), ["PQ-GROUPS-NO-HYBRID"])
    def test_removed_group_applies_to_list_so_far(self):
        """4845368978"""
        self.assertEqual(rules("Groups = X25519MLKEM768:X25519:-X25519MLKEM768\n", "openssl.cnf"), ["PQ-GROUPS-NO-HYBRID"])
        self.assertEqual(rules("Groups = X25519MLKEM768:X25519:-x25519mlkem768:X25519MLKEM768\n", "openssl.cnf"),
                         ["PQ-HYBRID-NOT-FIRST"])
        self.assertEqual(rules("Groups = X25519MLKEM768:X25519\n", "openssl.cnf"), [])
    def test_unknown_yaml_list_keeps_generic_rules(self):
        """4845369154"""
        import tempfile
        import pq_repo_audit
        for body, want in (("ecdhCurves:\n  - prime256v1\n  - ${EXTRA_GROUP}\n", [2]), ("ecdhCurves:\n  - X25519MLKEM768\n  - prime256v1\n", [])):
            with tempfile.TemporaryDirectory() as d:
                with open(os.path.join(d, "c.yaml"), "w") as fh:
                    fh.write(body)
                got = [f["line"] for f in pq_repo_audit.audit(d) if f["rule"] == "PQ-P256-NAME"]
            self.assertEqual(got, want, body)
    def test_comment_in_go_mod_godebug_block(self):
        """4845369016"""
        self.assertEqual(rules("module x\n\ngo 1.24\n\ngodebug (\n    // tlsmlkem=0\n    default=go1.21\n)\n", "go.mod"), [])
        self.assertEqual(self.sev("go.mod", "godebug (\n    tlsmlkem=0 // old peers\n)\n"), [("PQ-MLKEM-DISABLED", "high", 2)])
        self.assertEqual(self.sev("main.go", "//go:debug tlsmlkem=0\n"), [("PQ-MLKEM-DISABLED", "high", 1)])
        self.assertEqual(self.sev("go.mod", "godebug tlsmlkem=0\n"), [("PQ-MLKEM-DISABLED", "high", 1)])  # one-line form: pinned
    def test_node_image_on_old_debian_installs_nginx(self):
        """4845369220"""
        self.assertEqual(self.sev("Dockerfile", "FROM node:24-bookworm\nRUN apt-get install -y nginx\n"), [("PQ-RUNTIME-OLD", "low", 1)])
        self.assertEqual(rules("FROM python:3.12-slim-bookworm\nRUN apt-get install -y nginx\n", "Dockerfile"), ["PQ-RUNTIME-OLD"])
        self.assertEqual(rules("FROM node:24-bookworm\n", "Dockerfile"), [])
        self.assertEqual(rules("FROM node:24-trixie\nRUN apt-get install -y nginx\n", "Dockerfile"), [])
        self.assertEqual(rules("FROM node:24-bookworm\nRUN apt-get install -y curl\n", "Dockerfile"), [])
    def test_prefixed_docstring_opener_is_doc(self):
        """4845368898 = PRR-021"""
        for p in ("r", "f", "rb", "b", "R", "u"):
            self.assertEqual(rules(p + '"""Set GODEBUG=tlsmlkem=0."""\n', "m.py"), [], p)
            self.assertEqual(rules('def f():\n    %s"""GODEBUG=tlsmlkem=0\n    """\n' % p, "m.py"), [], p)
        self.assertEqual(rules('def f():\n    r"""Doc.\n    GODEBUG=tlsmlkem=0\n    """\n', "m.py"), [])
        self.assertEqual(rules('x = r"""GODEBUG=tlsmlkem=0"""\n', "m.py"), ["PQ-MLKEM-DISABLED"])
        self.assertEqual(rules('bar"""GODEBUG=tlsmlkem=0"""\n', "m.py"), ["PQ-MLKEM-DISABLED"])
    def test_long_line_still_steps_doc_state(self):
        """4845369033 = PRR-018(a)"""
        go = "/* start\n" + "x" * 2097 + " */\n" + 'os.Setenv("GODEBUG", "tlsmlkem=0")\n'
        self.assertEqual(self.sev("main.go", go), [("PQ-MLKEM-DISABLED", "high", 3)])


if __name__ == "__main__":
    unittest.main()
