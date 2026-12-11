// Browser-side cryptography for the notes app (WebCrypto).
export const ALGORITHM_HELP = "Pick the algorithm in the settings, then save the key";

export async function newWrappingKey(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey(
    { name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, // expect: RSA
    true,
    ["wrapKey", "unwrapKey"],
  );
}

export async function newSigningKey() {
  return crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, false, ["sign", "verify"]); // expect: ECDSA
}

export async function agree(priv: CryptoKey, pub: CryptoKey) {
  return crypto.subtle.deriveBits({ name: "ECDH", public: pub }, priv, 256); // expect: ECDH
}

export async function legacyDigest(data: ArrayBuffer) {
  return crypto.subtle.digest("SHA-1", data); // expect: SHA1
}

export async function sessionKey() {
  return crypto.subtle.generateKey({ name: "AES-GCM", length: 128 }, true, ["encrypt", "decrypt"]); // expect: AES128
}

export function isDesktop(ua: string): boolean {
  return /Windows|Macintosh/.test(ua);
}
