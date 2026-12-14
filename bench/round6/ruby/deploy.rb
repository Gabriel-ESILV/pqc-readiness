require "net/ssh"
require "digest"

module Deploy
  HOST_KEYS = %w[ecdsa-sha2-nistp256 ssh-ed25519].freeze # expect: ECDSA

  def self.connect(host)
    Net::SSH.start(host, "deploy", keys: ["~/.ssh/id_rsa"]) # expect: RSA
  end

  def self.fingerprint(blob)
    Digest::MD5.hexdigest(blob) # expect: MD5
  end
end
