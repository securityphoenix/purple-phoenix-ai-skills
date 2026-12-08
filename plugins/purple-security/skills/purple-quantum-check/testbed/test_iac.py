"""Tests for the AWS IaC checks in scripts/pq_iac.py (via pq_repo_audit). Run: python3 -I test_iac.py"""
import os
import shutil
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "scripts"))
import pq_repo_audit  # noqa: E402
import pq_iac  # noqa: E402

TF_REDIRECT = '''resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.web.arn
  port              = 80
  protocol          = "HTTP"
  default_action {
    type = "redirect"
    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}
'''
TF_HTTPS = '''resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.web.arn
  port              = 443
  protocol          = "HTTPS"
  default_action {
    type = "forward"
  }
}
'''
CFN_REDIRECT = '''Resources:
  HttpListener:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      Port: 80
      Protocol: HTTP
      DefaultActions:
        - Type: redirect
          RedirectConfig:
            Protocol: HTTPS
            Port: "443"
            StatusCode: HTTP_301
'''
CFN_HTTPS = '''Resources:
  HttpsListener:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      Port: 443
      Protocol: HTTPS
      DefaultActions:
        - Type: forward
'''


def rules(rel, text):
    return [f["rule"] for f in pq_repo_audit.iac_default_listeners(rel, text)]


class Listeners(unittest.TestCase):
    def test_terraform_redirect_is_clean(self):
        self.assertEqual(rules("main.tf", TF_REDIRECT), [])

    def test_cfn_yaml_redirect_is_clean(self):
        self.assertEqual(rules("stack.yaml", CFN_REDIRECT), [])

    def test_terraform_https_without_policy_fires(self):
        f = pq_repo_audit.iac_default_listeners("main.tf", TF_HTTPS)
        self.assertEqual([(x["rule"], x["severity"]) for x in f], [("PQ-IAC-DEFAULT-POLICY", "high")])

    def test_cfn_yaml_https_without_policy_fires(self):
        f = pq_repo_audit.iac_default_listeners("stack.yaml", CFN_HTTPS)
        self.assertEqual([(x["rule"], x["severity"]) for x in f], [("PQ-IAC-DEFAULT-POLICY", "high")])

    def test_https_with_policy_is_clean(self):
        self.assertEqual(rules("main.tf", TF_HTTPS.replace('"HTTPS"\n', '"HTTPS"\n  ssl_policy = "x"\n')), [])
        self.assertEqual(rules("stack.yaml", CFN_HTTPS.replace("Protocol: HTTPS\n", "Protocol: HTTPS\n      SslPolicy: x\n")), [])

    def test_clean_fixtures_have_redirects(self):
        d = os.path.join(HERE, "iac-clean")
        for name in ("main.tf", "redirect.yaml"):
            with open(os.path.join(d, name)) as fh:
                text = fh.read()
            self.assertIn("redirect", text.lower(), name)
            self.assertEqual(rules(name, text), [], name)

    def test_cfn_flow_and_commented_styles_still_fire(self):
        hdr = "Resources:\n  L:\n    Type: AWS::ElasticLoadBalancingV2::Listener\n"
        cases = {
            "flow props": hdr + "    Properties: {Protocol: HTTPS, Port: 443}\n",
            "flow resource": 'Resources:\n  L: {Type: "AWS::ElasticLoadBalancingV2::Listener", Properties: {Protocol: HTTPS, Port: 443}}\n',
            "commented header": hdr + "    Properties: # listener\n      Protocol: HTTPS\n      Port: 443\n",
        }
        for name, text in cases.items():
            f = pq_repo_audit.iac_default_listeners("stack.yaml", text)
            self.assertEqual([(x["rule"], x["severity"]) for x in f], [("PQ-IAC-DEFAULT-POLICY", "high")], name)

    def test_cfn_block_props_flow_redirect_action(self):
        hdr = "Resources:\n  L:\n    Type: AWS::ElasticLoadBalancingV2::Listener\n    Properties:\n"
        redir = "      DefaultActions: [{Type: redirect, RedirectConfig: {Protocol: HTTPS, Port: 443, StatusCode: HTTP_301}}]\n"
        self.assertEqual(rules("stack.yaml", hdr + "      Port: 80\n      Protocol: HTTP\n" + redir), [])
        self.assertEqual(rules("stack.yaml", hdr + "      Port: 80\n" + redir), [])
        flow = "Resources:\n  L: {Type: AWS::ElasticLoadBalancingV2::Listener, Properties: {Port: 80, Protocol: HTTP, DefaultActions: [{Type: redirect, RedirectConfig: {Protocol: HTTPS}}]}}\n"
        self.assertEqual(rules("stack.yaml", flow), [])
        # a real HTTPS listener with the same flow-style actions still fires
        real = hdr + "      Port: 443\n      Protocol: HTTPS\n      DefaultActions: [{Type: forward, TargetGroupArn: x}]\n"
        for text in (real, hdr + "      DefaultActions: [{Type: forward}]\n      Protocol: 'TLS'\n      Port: 443\n"):
            f = pq_repo_audit.iac_default_listeners("stack.yaml", text)
            self.assertEqual([(x["rule"], x["severity"]) for x in f], [("PQ-IAC-DEFAULT-POLICY", "high")])

    def test_cfn_flow_with_policy_is_clean(self):
        text = ("Resources:\n  L:\n    Type: AWS::ElasticLoadBalancingV2::Listener\n"
                "    Properties: {Protocol: HTTPS, Port: 443, SslPolicy: ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09}\n")
        self.assertEqual(rules("stack.yaml", text), [])


HIGH = [("PQ-IAC-DEFAULT-POLICY", "high")]


def hits(rel, text):
    return [(x["rule"], x["severity"], x["line"]) for x in pq_repo_audit.iac_default_listeners(rel, text)]


def sevs(rel, text):
    return [(x["rule"], x["severity"]) for x in pq_repo_audit.iac_default_listeners(rel, text)]


class ReviewPR4(unittest.TestCase):
    def test_tf_json_listeners(self):  # 4845286887, 4845369102
        web = '{"resource":{"aws_lb_listener":{"web":{"protocol":"HTTPS","port":443}}}}'
        self.assertEqual(sevs("main.tf.json", web), HIGH)
        self.assertEqual(sevs("cdk.tf.json", web.replace('"port"', '"ssl_policy": "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09", "port"')), [])
        redir = ('{"resource":{"aws_lb_listener":{"h":{"protocol":"HTTP","default_action":[{"type":"redirect",'
                 '"redirect":[{"protocol":"HTTPS","port":"443","status_code":"HTTP_301"}]}]}}}}')
        self.assertEqual(sevs("main.tf.json", redir), [])
        self.assertEqual(sevs("main.tf.json", '{"resource":[{"aws_lb_listener":{"w":[{"protocol":"TLS"}]}}]}'), HIGH)
        multi = '{\n  "resource": {\n    "aws_alb_listener": {\n      "api": {\n        "protocol": "HTTPS"\n      }\n    }\n  }\n}\n'
        self.assertEqual(hits("main.tf.json", multi), [("PQ-IAC-DEFAULT-POLICY", "high", 4)])
        self.assertEqual(sevs("main.tf.json", '{"resource": {"aws_lb_listener": '), [])  # broken JSON: nothing, no HCL fallback

    def test_hcl_comments(self):  # 4845286949, TF half of 4845369118
        self.assertEqual(sevs("main.tf", TF_HTTPS.replace('"HTTPS"\n', '"HTTPS"\n  # ssl_policy intentionally omitted\n')), HIGH)
        self.assertEqual(sevs("main.tf", TF_HTTPS.replace('"HTTPS"\n', '"HTTPS"\n  // TODO: set ssl_policy\n')), HIGH)
        self.assertEqual(sevs("main.tf", "".join("# " + l + "\n" for l in TF_HTTPS.splitlines())), [])
        self.assertEqual(sevs("main.tf", "/*\n" + TF_HTTPS + "*/\n"), [])
        self.assertEqual(sevs("main.tf", TF_HTTPS.replace('  protocol          = "HTTPS"', '  # protocol = "HTTPS"\n  protocol = "HTTP"')), [])
        # a comment marker inside a string is not a comment; a real policy still counts
        self.assertEqual(sevs("main.tf", TF_HTTPS.replace('"HTTPS"\n', '"HTTPS"\n  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09" # ok\n')), [])
        self.assertEqual(hits("main.tf", 'locals { a = "x # y" }\n' + TF_HTTPS), [("PQ-IAC-DEFAULT-POLICY", "high", 2)])

    def test_cfn_yaml_comment_is_not_a_policy(self):  # 4845287118, YAML half of 4845369118
        self.assertEqual(sevs("stack.yaml", CFN_HTTPS.replace("Protocol: HTTPS\n", "Protocol: HTTPS # SslPolicy intentionally omitted\n")), HIGH)
        self.assertEqual(sevs("stack.yaml", CFN_HTTPS.replace("Protocol: HTTPS\n", "Protocol: HTTPS\n      # SslPolicy: TODO\n")), HIGH)
        self.assertEqual(sevs("stack.yaml", CFN_HTTPS + "      Tags:\n        - Key: SslPolicy\n          Value: none\n"), HIGH)
        self.assertEqual(sevs("stack.yaml", CFN_HTTPS.replace("Protocol: HTTPS\n", "Protocol: HTTPS\n      SslPolicy: ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\n")), [])
        # PRR-017: a comment line at or below the Properties indent no longer ends the child scan
        hdr = "Resources:\n  L:\n    Type: AWS::ElasticLoadBalancingV2::Listener\n    Properties:\n"
        for c in ("    # https listener\n", "          # note\n"):
            self.assertEqual(sevs("stack.yaml", hdr + c + "      Protocol: HTTPS\n"), HIGH, c)

    def test_cfn_flow_resources_are_scoped(self):  # 4845287036
        t = "AWS::ElasticLoadBalancingV2::Listener"
        L = "  L: {Type: %s, Properties: {Protocol: HTTPS, Port: 443}}\n" % t
        M = "  M: {Type: %s, Properties: {Protocol: HTTPS, Port: 443, SslPolicy: %s}}\n" % (t, pq_iac.GOOD_ELB)
        self.assertEqual(hits("stack.yaml", "Resources:\n" + L + M), [("PQ-IAC-DEFAULT-POLICY", "high", 2)])
        self.assertEqual(hits("stack.yaml", "Resources:\n" + M + L), [("PQ-IAC-DEFAULT-POLICY", "high", 3)])
        http_l = L.replace("HTTPS, Port: 443", "HTTP, Port: 80")
        self.assertEqual(hits("stack.yaml", "Resources:\n" + http_l + M.replace(", SslPolicy: " + pq_iac.GOOD_ELB, "")),
                         [("PQ-IAC-DEFAULT-POLICY", "high", 3)])
        # a policy name that is a value, not a Properties key, does not count
        self.assertEqual(sevs("stack.yaml", "Resources:\n  L: {Type: %s, Properties: {Protocol: TLS, Tags: [{Key: SslPolicy}]}}\n" % t), HIGH)
        # multi-line flow resource
        self.assertEqual(hits("stack.yaml", "Resources:\n  L: {Type: %s,\n      Properties: {Protocol: HTTPS}}\n  M: {Type: %s}\n" % (t, t)),
                         [("PQ-IAC-DEFAULT-POLICY", "high", 2)])

    def test_prose_gives_no_iac_policy_finding(self):  # 4845287182, 4845369137
        d = tempfile.mkdtemp()
        try:
            os.makedirs(os.path.join(d, "docs"))
            with open(os.path.join(d, "README.md"), "w") as fh:
                fh.write("Removed ELBSecurityPolicy-2016-08.\nDo not use ELBSecurityPolicy-2016-08.\n")
            with open(os.path.join(d, "docs", "x.md"), "w") as fh:
                fh.write("Do not set MinimumProtocolVersion: TLSv1 anymore.\nUse ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09.\n")
            res = pq_repo_audit.audit(d)
            self.assertEqual([f for f in res if f["rule"].startswith(("PQ-IAC", "PQ-TLS-OLD"))], [])
            self.assertFalse(any(f["severity"] == "high" for f in res))
            os.makedirs(os.path.join(d, "infra"))
            with open(os.path.join(d, "infra", "main.tf"), "w") as fh:
                fh.write('ssl_policy = "ELBSecurityPolicy-2016-08"\n')
            res = pq_repo_audit.audit(d)
            self.assertEqual([(f["rule"], f["severity"], f["file"]) for f in res if f["severity"] == "high"],
                             [("PQ-TLS-OLD", "high", os.path.join("infra", "main.tf"))])
        finally:
            shutil.rmtree(d)

    def test_cloudfront_policies(self):  # 4845369086
        def cf(v):
            return [(x["rule"], x["severity"]) for x in pq_iac.iac_policy_findings("m.tf", 1, 'minimum_protocol_version = "%s"' % v)]
        self.assertEqual(cf("TLSv1.2_2018"), [("PQ-IAC-OLD-POLICY", "low")])
        self.assertEqual(cf("TLSv1.2_2019"), [("PQ-IAC-OLD-POLICY", "low")])
        self.assertEqual(cf("TLSv1_2016"), [("PQ-TLS-OLD", "high")])
        self.assertEqual(cf("TLSv1.2_2021"), [("PQ-IAC-PQ-POLICY", "info")])
        # ELB and API Gateway policies without PQ are still PQ-IAC-NO-PQ
        self.assertEqual([x["rule"] for x in pq_iac.iac_policy_findings("m.tf", 1, 'ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"')], ["PQ-IAC-NO-PQ"])
        self.assertEqual([x["rule"] for x in pq_iac.iac_policy_findings("m.tf", 1, 'security_policy = "TLS_1_2"')], ["PQ-IAC-NO-PQ"])

    def test_comments_do_not_feed_policy_classifier(self):  # review round 1: comment lines
        old = "ELBSecurityPolicy-2016-08"
        pq = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"

        def aud(name, text):
            d = tempfile.mkdtemp()
            try:
                with open(os.path.join(d, name), "w") as fh:
                    fh.write(text)
                return pq_repo_audit.audit(d)
            finally:
                shutil.rmtree(d)

        def olds(name, text):
            return [(f["rule"], f["line"]) for f in aud(name, text) if f["rule"].startswith(("PQ-TLS-OLD", "PQ-IAC"))]
        for t in ('# was ssl_policy = "%s"\n', '// was ssl_policy = "%s"\n', '/* was ssl_policy = "%s" */\n',
                  '/*\nssl_policy = "%s"\n*/\n'):
            self.assertEqual(olds("main.tf", t % old), [], t)
        self.assertEqual(olds("stack.yaml", "# old: SslPolicy: %s\n" % old), [])
        self.assertEqual(olds("stack.yaml", "A: 1 # SslPolicy: %s\n" % old), [])
        # a real setting still fires, on its own line, even after a comment block
        self.assertEqual(olds("main.tf", '/* x\ny */\n# c\nssl_policy = "%s"\n' % old), [("PQ-TLS-OLD", 4)])
        self.assertEqual(olds("stack.yaml", "# c\nSslPolicy: %s\n" % old), [("PQ-TLS-OLD", 2)])
        self.assertEqual(olds("x.tf.json", '{"ssl_policy": "%s"}\n' % old), [("PQ-TLS-OLD", 1)])
        # a commented PQ policy does not count as hybrid evidence next to a classical nginx config
        conf = "ssl_protocols TLSv1.2 TLSv1.3;\n"
        d = tempfile.mkdtemp()
        try:
            with open(os.path.join(d, "nginx.conf"), "w") as fh:
                fh.write(conf)
            with open(os.path.join(d, "main.tf"), "w") as fh:
                fh.write('# ssl_policy = "%s"\n' % pq)
            self.assertIn("PQ-NO-HYBRID", [f["rule"] for f in pq_repo_audit.audit(d)])
            with open(os.path.join(d, "main.tf"), "w") as fh:
                fh.write('ssl_policy = "%s"\n' % pq)
            self.assertNotIn("PQ-NO-HYBRID", [f["rule"] for f in pq_repo_audit.audit(d)])
        finally:
            shutil.rmtree(d)

    def test_cloudfront_2025_policy_is_current(self):
        v = [(x["rule"], x["severity"]) for x in pq_iac.iac_policy_findings("m.tf", 1, 'minimum_protocol_version = "TLSv1.2_2025"')]
        self.assertEqual(v, [("PQ-IAC-PQ-POLICY", "info")])
        self.assertIn("TLSv1.2_2025", pq_iac.TLS_POLICY_FIX["cf"])


if __name__ == "__main__":
    unittest.main()
