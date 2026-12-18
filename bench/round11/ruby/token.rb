require "openssl"
require "base64"

module Token
  CURVE = "prime256v1"  # expect: ECDSA
  SIGNING_KEY = OpenSSL::PKey::EC.generate(CURVE)  # expect: ECDSA
  HELP_URL = "https://docs.acme.example/tokens/ecdsa-to-ml-dsa"

  def self.sign(payload)
    digest = OpenSSL::Digest.new("SHA1")  # expect: SHA1
    Base64.strict_encode64(SIGNING_KEY.sign(digest, payload))
  end

  def self.legacy_cipher
    OpenSSL::Cipher.new("des-ede3-cbc")  # expect: DES
  end
end
