"""Tests for the load balancer listener rule in scripts/pq_repo_audit.py. Run: python3 -I test_iac.py"""
import os
import sys
import unittest

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "scripts"))
import pq_repo_audit  # noqa: E402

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


if __name__ == "__main__":
    unittest.main()
