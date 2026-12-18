listener "tcp" {
  address           = "0.0.0.0:8200"
  tls_cert_file     = "/vault/tls/vault.crt"
  tls_key_file      = "/vault/tls/vault.key"
  tls_min_version   = "tls12"
  tls_cipher_suites = "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"  # expect: ECDH, AES128
}

seal "transit" {
  address    = "https://vault-hsm.acme.example:8200"
  key_name   = "autounseal"
  mount_path = "transit/"
}

resource "vault_transit_secret_backend_key" "signing" {
  backend = "transit"
  name    = "invoices"
  type    = "ecdsa-p256"  # expect: ECDSA
}

resource "vault_transit_secret_backend_key" "legacy" {
  backend = "transit"
  name    = "partners-legacy"
  type    = "rsa-2048"  # expect: RSA
}

resource "vault_transit_secret_backend_key" "data" {
  backend = "transit"
  name    = "records"
  type    = "aes128-gcm96"  # expect: AES128
}
