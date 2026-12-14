resource "tls_private_key" "bastion" {
  algorithm   = "ECDSA" # expect: ECDSA
  ecdsa_curve = "P384"  # expect: ECDSA
}

resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.main.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
}

resource "aws_kms_key" "signing" {
  customer_master_key_spec = "RSA_4096" # expect: RSA
  key_usage                = "SIGN_VERIFY"
}
