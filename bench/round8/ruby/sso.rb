require "openssl"
require "jwt"

module Sso
  ISSUER_KEY = OpenSSL::PKey::RSA.new(File.read(ENV.fetch("SSO_KEY_PATH")))  # expect: RSA

  def self.token(user)
    JWT.encode({ sub: user.id, exp: Time.now.to_i + 600 }, ISSUER_KEY, "RS256")  # expect: RSA
  end

  def self.session_cipher
    OpenSSL::Cipher.new("aes-128-gcm").encrypt  # expect: AES128
  end

  def self.avatar_key(email)
    Digest::MD5.hexdigest(email.strip.downcase)  # expect: MD5
  end

  # Partners on the new API sign with Ed25519; nothing to do here.
  def self.describe
    "Signed with RS256 until the migration to ML-DSA"
  end
end
