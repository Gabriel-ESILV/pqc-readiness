resource "aws_kms_key" "signing" {
  description              = "Invoice signing key"
  customer_master_key_spec = "RSA_3072"  # expect: RSA
  key_usage                = "SIGN_VERIFY"
}

resource "aws_kms_key" "device" {
  description              = "Device attestation"
  customer_master_key_spec = "ECC_NIST_P256"  # expect: ECDSA
  key_usage                = "SIGN_VERIFY"
}

resource "aws_kms_key" "data" {
  description = "Data at rest"
  key_usage   = "ENCRYPT_DECRYPT"
}

resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.front.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = aws_acm_certificate.front.arn
}

resource "tls_private_key" "bastion" {
  algorithm = "RSA"  # expect: RSA
  rsa_bits  = 4096  # expect: RSA
}
