// Browser key handling for the end-to-end encrypted notes.
export async function deviceKeys() {
  return crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-384" }, false, ["deriveKey"]); // expect: ECDH
}

export async function signingKeys() {
  return crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]); // expect: ECDSA
}

export async function wrappingKey() {
  return crypto.subtle.generateKey(
    { name: "RSA-OAEP", modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, // expect: RSA
    true,
    ["wrapKey", "unwrapKey"],
  );
}

export async function noteKey(shared, salt) {
  const base = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-1", salt, info: new Uint8Array() }, // expect: SHA1
    base,
    { name: "AES-GCM", length: 128 }, // expect: AES128
    false,
    ["encrypt", "decrypt"],
  );
}

export function fingerprintLabel(hex) {
  return `Device fingerprint, computed by your browser: ${hex}`;
}

const HISTORY_SIZE = 128;
export const addressBookVersion = HISTORY_SIZE;
