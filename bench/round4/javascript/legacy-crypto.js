import CryptoJS from "crypto-js";
import { KJUR, KEYUTIL } from "jsrsasign";

export function storageKey(user) {
  return CryptoJS.MD5(user.email).toString(); // expect: MD5
}

export function encryptNote(text, passphrase) {
  return CryptoJS.TripleDES.encrypt(text, passphrase).toString(); // expect: DES
}

export function encryptNoteV2(text, key, iv) {
  return CryptoJS.AES.encrypt(text, key, { iv, mode: CryptoJS.mode.GCM }).toString();
}

export function fingerprint(text) {
  return CryptoJS.SHA1(text).toString(CryptoJS.enc.Hex); // expect: SHA1
}

export function signLegacy(pem, data) {
  const sig = new KJUR.crypto.Signature({ alg: "SHA256withRSA" }); // expect: RSA
  sig.init(KEYUTIL.getKey(pem));
  sig.updateString(data);
  return sig.sign();
}

export const strings = {
  saved: "Your note is encrypted before it leaves this browser",
};
