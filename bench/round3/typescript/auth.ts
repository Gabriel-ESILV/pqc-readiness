import { createHash, createHmac, generateKeyPairSync, sign } from "node:crypto";

// WebAuthn: accept ES256 (-7) and RS256 (-257) authenticators.
export const PUB_KEY_CRED_PARAMS = [
  { type: "public-key", alg: -7 },
  { type: "public-key", alg: -257 },
];

export const md5 = (s: string) => createHash("md5").update(s).digest("hex"); // expect: MD5

export function legacySignature(secret: string, body: string): string {
  return createHmac("sha1", secret).update(body).digest("hex"); // expect: SHA1
}

export function rsaPssPair() {
  return generateKeyPairSync("rsa-pss", { modulusLength: 3072 }); // expect: RSA
}

export function signEd(privateKey: any, data: Buffer): Buffer {
  return sign(null, data, privateKey);
}

export const errors = { badSignature: "The signature does not match the payload" };
