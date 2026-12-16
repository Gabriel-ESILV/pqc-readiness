const crypto = require("node:crypto");

function etag(buf) {
  return crypto.createHash("md5").update(buf).digest("hex");  // expect: MD5
}

function newDeviceKey() {
  return crypto.generateKeyPairSync("ec", { namedCurve: "P-384" });  // expect: ECDSA
}

function exchange(peerPublic) {
  const ecdh = crypto.createECDH("prime256v1");  // expect: ECDH
  ecdh.generateKeys();  // expect: ECDH
  return ecdh.computeSecret(peerPublic);  // expect: ECDH
}

function wrap(key, data) {
  const c = crypto.createCipheriv("des-ede3-cbc", key, Buffer.alloc(8));  // expect: DES
  return Buffer.concat([c.update(data), c.final()]);
}

module.exports = { etag, newDeviceKey, exchange, wrap, DOC: "Uploads: checksums used to be MD5, now SHA-256" };
