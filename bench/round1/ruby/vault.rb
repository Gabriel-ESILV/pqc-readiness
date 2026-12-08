require "openssl"
require "digest"

# Secrets vault client: wraps data keys with the vault's public key.
class VaultClient
  def initialize(pem)
    @public_key = OpenSSL::PKey::RSA.new(pem) # expect: RSA
  end

  def wrap(data_key)
    @public_key.public_encrypt(data_key, OpenSSL::PKey::RSA::PKCS1_OAEP_PADDING) # expect: RSA
  end

  def fingerprint(blob)
    Digest::SHA1.hexdigest(blob) # expect: SHA1
  end

  def etag(blob)
    Digest::MD5.hexdigest(blob) # expect: MD5
  end

  def digest(blob)
    Digest::SHA256.hexdigest(blob)
  end

  def ec_key
    OpenSSL::PKey::EC.generate("prime256v1") # expect: ECDSA
  end

  def legacy_cipher
    OpenSSL::Cipher.new("des-ede3-cbc") # expect: DES
  end

  def describe
    "data keys are wrapped before they leave the process"
  end
end
