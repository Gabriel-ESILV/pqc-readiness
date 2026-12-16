import { webcrypto } from "node:crypto";

const { subtle } = webcrypto;

export const ROUTES = {
  rotateRsa: "/admin/keys/rsa/rotate",
  md5Audit: "/admin/audit/md5-usage",
};

export async function deviceKey() {
  return subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);  // expect: ECDSA
}

export async function wrapKey() {
  return subtle.generateKey({ name: "RSA-OAEP", modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["wrapKey", "unwrapKey"]);  // expect: RSA
}

export async function sessionKey() {
  return subtle.generateKey({ name: "AES-GCM", length: 128 }, true, ["encrypt", "decrypt"]);  // expect: AES128
}
