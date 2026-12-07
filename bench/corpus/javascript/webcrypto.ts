// Browser-side crypto with the Web Crypto API.
export async function newSigningKey(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]); // expect: ECDSA
}

export async function newWrappingKey(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey(
    { name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, // expect: RSA
    true,
    ["wrapKey", "unwrapKey"],
  );
}

export async function deriveShared(priv: CryptoKey, pub: CryptoKey): Promise<CryptoKey> {
  return crypto.subtle.deriveKey(
    { name: "ECDH", public: pub }, // expect: ECDH
    priv,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

export async function sessionKey(): Promise<CryptoKey> {
  return crypto.subtle.generateKey({ name: "AES-GCM", length: 128 }, true, ["encrypt"]); // expect: AES128
}

export async function hash(data: ArrayBuffer): Promise<ArrayBuffer> {
  return crypto.subtle.digest("SHA-1", data); // expect: SHA1
}

export async function hashStrong(data: ArrayBuffer): Promise<ArrayBuffer> {
  return crypto.subtle.digest("SHA-256", data);
}

export const labels = { rsaHelp: "Your key was generated in the browser." };
