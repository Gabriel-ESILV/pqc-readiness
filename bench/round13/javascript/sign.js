const crypto = require("node:crypto");
const { readFileSync } = require("node:fs");

const privateKey = crypto.createPrivateKey(readFileSync(process.env.SIGNING_KEY_PATH));
const designTokens = { cursor: "pointer", description: "invoice" };

function signInvoice(buffer) {
  return crypto.sign("sha1", buffer, privateKey); // expect: SHA1
}

function newKeys() {
  return crypto.generateKeyPairSync("ed25519"); // expect: ECDSA
}

function derive(password, salt) {
  return crypto.pbkdf2Sync(password, salt, 100000, 16, "md5"); // expect: MD5
}

function encryptLegacy(key, iv, data) {
  const cipher = crypto.createCipheriv("des-ede3-cbc", key, iv); // expect: DES
  return Buffer.concat([cipher.update(data), cipher.final()]);
}

module.exports = { signInvoice, newKeys, derive, encryptLegacy, designTokens };
