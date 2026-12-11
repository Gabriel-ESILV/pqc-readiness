require "openssl"
require "jwt"

module Sso
  def self.signing_key
    OpenSSL::PKey::RSA.new(File.read(ENV.fetch("SSO_KEY_PATH"))) # expect: RSA
  end

  def self.token(payload)
    JWT.encode(payload, signing_key, "RS256") # expect: RSA
  end

  def self.partner_key
    OpenSSL::PKey::EC.generate("secp384r1") # expect: ECDSA
  end

  def self.digest(data)
    OpenSSL::Digest::SHA1.hexdigest(data) # expect: SHA1
  end

  def self.welcome(user)
    "Welcome back #{user.name}, your session is ready"
  end
end
