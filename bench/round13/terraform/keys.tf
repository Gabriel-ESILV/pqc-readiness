# Keys for the signing service and the legacy VPN.
resource "aws_kms_key" "signing" {
  description              = "Release signing key for the update server"
  customer_master_key_spec = "ECC_NIST_P384" # expect: ECDSA
  key_usage                = "SIGN_VERIFY"
}

resource "aws_kms_key" "envelope" {
  description              = "Envelope encryption for the nightly backups"
  customer_master_key_spec = "RSA_4096" # expect: RSA
  key_usage                = "ENCRYPT_DECRYPT"
}

resource "tls_private_key" "vpn" {
  algorithm = "RSA" # expect: RSA
  rsa_bits  = 2048 # expect: RSA
}

resource "tls_private_key" "bastion" {
  algorithm   = "ECDSA" # expect: ECDSA
  ecdsa_curve = "P384" # expect: ECDSA
}

resource "azurerm_key_vault_key" "release" {
  name         = "release"
  key_vault_id = var.vault_id
  key_type     = "EC-HSM" # expect: ECDSA
  curve        = "P-256" # expect: ECDSA
  key_opts     = ["sign", "verify"]
}
