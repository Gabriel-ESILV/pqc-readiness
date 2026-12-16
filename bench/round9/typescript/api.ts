import { createHmac, createSign, createVerify } from "node:crypto";

export const config = { matcher: ["/api/keys/rsa/:path*", "/api/hash/sha1"] };

export function signReceipt(body: string, pem: string): string {
  return createSign("RSA-SHA256").update(body).sign(pem, "base64");  // expect: RSA
}

export function verifyLegacy(body: string, sig: string, pem: string): boolean {
  return createVerify("sha1WithRSAEncryption").update(body).verify(pem, sig, "base64");  // expect: RSA, SHA1
}

export function webhookTag(body: string, secret: string): string {
  return createHmac("sha256", secret).update(body).digest("hex");
}

export const KEX = ["X25519MLKEM768", "X25519"] as const;  // expect: PQC, ECDH
