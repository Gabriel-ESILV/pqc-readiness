import forge from "node-forge";
import nacl from "tweetnacl";
import { createSign, createVerify, publicEncrypt, constants } from "node:crypto";

export function newKeys() {
  return forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 }); // expect: RSA
}

export function sha1Hex(text) {
  const md = forge.md.sha1.create(); // expect: SHA1
  md.update(text, "utf8");
  return md.digest().toHex();
}

export function md5Hex(text) {
  return forge.md.md5.create().update(text).digest().toHex(); // expect: MD5
}

export function boxKeys() {
  return nacl.box.keyPair(); // NaCl's generic name for an X25519 key pair, expect: ECDH
}

export function signRelease(privatePem, data) {
  const signer = createSign("RSA-SHA256"); // expect: RSA
  signer.update(data);
  return signer.sign(privatePem);
}

export function verifyEc(publicPem, data, sig) {
  const v = createVerify("SHA256");
  v.update(data);
  return v.verify({ key: publicPem, dsaEncoding: "ieee-p1363" }, sig);
}

export function seal(publicPem, secret) {
  return publicEncrypt({ key: publicPem, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" }, secret); // expect: RSA
}

export const messages = {
  rotated: "Your signing key was rotated successfully",
  failed: "Could not verify the release signature",
};
