require "openssl"
require "digest"
require "jwt"

module Session
  SECRET = ENV.fetch("SESSION_SECRET")
  SIGNING_KEY = OpenSSL::PKey::RSA.new(File.read("config/session.pem")) # expect: RSA

  def self.issue(user_id)
    JWT.encode({ sub: user_id, exp: Time.now.to_i + 900 }, SIGNING_KEY, "RS512") # expect: RSA
  end

  def self.csrf_token(session_id)
    OpenSSL::HMAC.hexdigest("SHA1", SECRET, session_id) # expect: SHA1
  end

  def self.gravatar(email)
    "https://www.gravatar.com/avatar/#{Digest::MD5.hexdigest(email.strip.downcase)}" # expect: MD5
  end

  def self.cookie_cipher
    OpenSSL::Cipher.new("aes-128-cbc") # expect: AES128
  end

  def self.describe
    "Sessions are signed with RSA (RS512) and expire after 15 minutes."
  end
end
