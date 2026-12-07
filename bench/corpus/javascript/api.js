const crypto = require("crypto");
const jwt = require("jsonwebtoken");
const { createHash } = require("crypto");

// Tokens: RS256 for partners, HS256 internally.
const PARTNER_ALG = "RS256"; // expect: RSA

function partnerToken(payload, privateKey) {
  return jwt.sign(payload, privateKey, { algorithm: PARTNER_ALG });
}

function internalToken(payload, secret) {
  return jwt.sign(payload, secret, { algorithm: "HS256" });
}

function newKeyPair() {
  return crypto.generateKeyPairSync("rsa", { modulusLength: 2048 }); // expect: RSA
}

function newSigningPair() {
  return crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" }); // expect: ECDSA
}

function sharedSecret(peerPublic) {
  const ecdh = crypto.createECDH("prime256v1"); // expect: ECDH
  ecdh.generateKeys(); // expect: ECDH
  return ecdh.computeSecret(peerPublic); // expect: ECDH
}

function legacyDh() {
  const dh = crypto.createDiffieHellman(2048); // expect: DH
  return dh.generateKeys(); // expect: DH
}

function etag(body) {
  return createHash("md5").update(body).digest("hex"); // expect: MD5
}

function gravatar(email) {
  return crypto.createHash("md5").update(email.trim().toLowerCase()).digest("hex"); // expect: MD5
}

function fingerprint(buf) {
  return crypto.createHash("sha1").update(buf).digest("hex"); // expect: SHA1
}

function digest(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function encrypt(key, iv, data) {
  const c = crypto.createCipheriv("aes-128-gcm", key, iv); // expect: AES128
  return Buffer.concat([c.update(data), c.final()]);
}

function encryptStrong(key, iv, data) {
  const c = crypto.createCipheriv("aes-256-gcm", key, iv);
  return Buffer.concat([c.update(data), c.final()]);
}

function legacyEncrypt(key, iv, data) {
  const c = crypto.createCipheriv("des-ede3-cbc", key, iv); // expect: DES
  return Buffer.concat([c.update(data), c.final()]);
}

function warn() {
  console.warn("SHA1 and MD5 hashes are deprecated, please migrate");
}

const desktopLayout = { columns: 3 };
module.exports = { partnerToken, internalToken, newKeyPair, sharedSecret, etag, encrypt, desktopLayout };
