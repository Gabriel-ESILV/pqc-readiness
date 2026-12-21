const jwt = require("jsonwebtoken");
const bcrypt = require("bcrypt");
const crypto = require("node:crypto");

const PUBLIC_KEYS = { current: process.env.JWT_PUBLIC_ES, legacy: process.env.JWT_PUBLIC_RS };

function verify(token) {
  return jwt.verify(token, PUBLIC_KEYS.current, { algorithms: ["ES256"] }); // expect: ECDSA
}

function verifyLegacy(token) {
  return jwt.verify(token, PUBLIC_KEYS.legacy, { algorithms: ["RS256", "RS384"] }); // expect: RSA
}

async function hashPassword(password) {
  return bcrypt.hash(password, 12);
}

function resetToken() {
  return crypto.randomBytes(32).toString("hex");
}

function gravatarId(email) {
  return crypto.createHash("md5").update(email.trim().toLowerCase()).digest("hex"); // expect: MD5
}

function apiSignature(secret, body) {
  return crypto.createHmac("sha1", secret).update(body).digest("base64"); // expect: SHA1
}

module.exports = { verify, verifyLegacy, hashPassword, resetToken, gravatarId, apiSignature };
