const crypto = require("node:crypto");
const { SignJWT, importPKCS8 } = require("jose");

async function issue(claims, pem) {
  const key = await importPKCS8(pem, "ES384"); // expect: ECDSA
  return new SignJWT(claims).setProtectedHeader({ alg: "ES384" }).sign(key); // expect: ECDSA
}

function sessionSecret() {
  return crypto.createECDH("secp521r1"); // expect: ECDH
}

function legacyHash(s) {
  return crypto.createHash("sha1").update(s).digest("hex"); // expect: SHA1
}

function encryptLegacy(key, iv, data) {
  const c = crypto.createCipheriv("des-ede3-cbc", key, iv); // expect: DES
  return Buffer.concat([c.update(data), c.final()]);
}

function newPair() {
  return crypto.generateKeyPairSync("rsa", { modulusLength: 2048 }); // expect: RSA
}

module.exports = { issue, sessionSecret, legacyHash, encryptLegacy, newPair };
