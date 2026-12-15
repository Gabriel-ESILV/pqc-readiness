import { createHash, generateKeyPairSync, createCipheriv, randomBytes } from "node:crypto";
import * as jose from "jose";

export function etag(body: Buffer): string {
  return createHash("sha1").update(body).digest("base64url");  // expect: SHA1
}

export function newIssuerKeys() {
  return generateKeyPairSync("ed25519");  // expect: ECDSA
}

export async function signSession(payload: jose.JWTPayload, key: jose.KeyLike) {
  return new jose.SignJWT(payload).setProtectedHeader({ alg: "PS256" }).sign(key);  // expect: RSA
}

export function encryptBackup(data: Buffer, key: Buffer) {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv);
  return Buffer.concat([iv, c.update(data), c.final(), c.getAuthTag()]);
}

export const MESSAGES = {
  weakHash: "This file was uploaded with an MD5 checksum, please upload it again",
  rsaDone: "Key rotation done",
};
