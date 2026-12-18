resource "aws_acm_certificate" "api" {
  domain_name       = "api.acme.example"
  validation_method = "DNS"
  key_algorithm     = "EC_prime256v1"  # expect: ECDSA
}

resource "aws_acm_certificate" "legacy" {
  domain_name       = "legacy.acme.example"
  validation_method = "DNS"
  key_algorithm     = "RSA_2048"  # expect: RSA
}

resource "aws_lb_listener" "api" {
  load_balancer_arn = aws_lb.api.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"
  certificate_arn   = aws_acm_certificate.api.arn
}
