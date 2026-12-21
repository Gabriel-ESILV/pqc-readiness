import { SignJWT, jwtVerify, importPKCS8, importSPKI } from "jose";

const LEGACY_ALG = "RS256"; // expect: RSA
const CURRENT_ALG = "ES384"; // expect: ECDSA

export async function signSession(userId: string, pem: string): Promise<string> {
  const key = await importPKCS8(pem, CURRENT_ALG);
  return new SignJWT({ sub: userId })
    .setProtectedHeader({ alg: CURRENT_ALG })
    .setExpirationTime("15m")
    .sign(key);
}

export async function verifyLegacy(token: string, spki: string) {
  const key = await importSPKI(spki, "RS256"); // expect: RSA
  return jwtVerify(token, key, { algorithms: [LEGACY_ALG, "PS256"] }); // expect: RSA
}

export const supportedAlgorithms = ["EdDSA", "ES256", "ES384"]; // expect: ECDSA

export function message(alg: string): string {
  return `token signed with ${alg}, please sign in again`;
}

export const shareDescription = "Share this note with your team";
