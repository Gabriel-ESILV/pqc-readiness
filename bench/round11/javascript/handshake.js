// Browser side of the hybrid handshake (WebCrypto has no ML-KEM yet: the KEM half comes from a WASM build).
import { MlKem768 } from "mlkem";

export async function handshake(serverKeys) {
  const kem = new MlKem768();  // expect: PQC
  const [ct, kemSecret] = await kem.encap(serverKeys.mlkem);  // expect: PQC
  const ecdh = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);  // expect: ECDH
  const peer = await crypto.subtle.importKey("raw", serverKeys.ecdh, { name: "ECDH", namedCurve: "P-256" }, false, []);  // expect: ECDH
  const ecdhSecret = await crypto.subtle.deriveBits({ name: "ECDH", public: peer }, ecdh.privateKey, 256);  // expect: ECDH
  return { ct, kemSecret, ecdhSecret };  // expect: ECDH
}
