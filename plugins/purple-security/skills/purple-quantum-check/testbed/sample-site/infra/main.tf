# Deliberately weak AWS TLS settings for the purple-quantum-check test bed.
resource "aws_lb_listener" "legacy" {
  load_balancer_arn = aws_lb.web.arn
  protocol          = "HTTPS"
  port              = 443
  ssl_policy        = "ELBSecurityPolicy-2016-08"
  certificate_arn   = aws_acm_certificate.web.arn
}

resource "aws_lb_listener" "no_policy" {
  load_balancer_arn = aws_lb.web.arn
  protocol          = "HTTPS"
  port              = 8443
  certificate_arn   = aws_acm_certificate.web.arn
}

resource "aws_cloudfront_distribution" "cdn" {
  viewer_certificate {
    acm_certificate_arn      = aws_acm_certificate.web.arn
    minimum_protocol_version = "TLSv1.2_2019"
    ssl_support_method       = "sni-only"
  }
}

resource "aws_acm_certificate" "web" {
  domain_name   = "www.example.com"
  key_algorithm = "EC_prime256v1"
}
