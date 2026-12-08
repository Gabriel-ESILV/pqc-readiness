/* Signing and encryption keys for the three clouds */

resource "azurerm_key_vault_key" "release" {
  name         = "release-signing"
  key_vault_id = azurerm_key_vault.main.id
  key_type     = "RSA-HSM"  # expect: RSA
  key_size     = 3072
  key_opts     = ["sign", "verify"]
}

resource "google_kms_crypto_key" "tokens" {
  name     = "token-signing"
  key_ring = google_kms_key_ring.main.id
  purpose  = "ASYMMETRIC_SIGN"

  version_template {
    algorithm = "EC_SIGN_P256_SHA256"  # expect: ECDSA
  }
}

resource "google_kms_crypto_key" "pq" {
  name     = "pq-signing"
  key_ring = google_kms_key_ring.main.id
  purpose  = "ASYMMETRIC_SIGN"

  version_template {
    algorithm = "PQ_SIGN_ML_DSA_65"  # expect: PQC
  }
}

resource "aws_kms_key" "data" {
  description = "Customer data"  // symmetric, AES-256-GCM inside KMS
  key_usage   = "ENCRYPT_DECRYPT"
}

resource "tls_private_key" "legacy_vpn" {
  algorithm = "RSA"  # expect: RSA
  rsa_bits  = 2048  # expect: RSA
}

output "vpn_public_key" {
  value = tls_private_key.legacy_vpn.public_key_openssh
}
