import { SignJWT, importPKCS8, importSPKI, jwtVerify } from "jose";
import { createHash, generateKeyPairSync, diffieHellman } from "node:crypto";

export async function issue(claims: Record<string, unknown>, pkcs8: string) {
  const key = await importPKCS8(pkcs8, "PS256"); // expect: RSA
  return new SignJWT(claims).setProtectedHeader({ alg: "PS256" }).setIssuedAt().sign(key); // expect: RSA
}

export async function verify(token: string, spki: string) {
  const key = await importSPKI(spki, "ES256"); // expect: ECDSA
  return jwtVerify(token, key);
}

export function edPair() {
  return generateKeyPairSync("ed25519"); // expect: ECDSA
}

export function x25519Secret(privateKey: any, publicKey: any) {
  const pair = generateKeyPairSync("x25519"); // expect: ECDH
  return diffieHellman({ privateKey: pair.privateKey, publicKey }); // expect: DH
}

export const cacheKey = (url: string) => createHash("sha1").update(url).digest("base64url"); // expect: SHA1

export const contentHash = (body: string) => createHash("sha256").update(body).digest("hex");

export const ui = { expired: "Your session has expired, please sign in again" };
