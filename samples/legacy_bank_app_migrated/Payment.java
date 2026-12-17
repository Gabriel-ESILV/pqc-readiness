import javax.crypto.*;
import java.security.*;

public class Payment {
    // Wire transfer orders: AES-256-GCM replaces 3DES
    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
    // Payment receipts: ML-DSA-65 signature (BouncyCastle 1.79+)
    Signature s = Signature.getInstance("ML-DSA-65", "BC");
    // Key agreement with the bank switch: ML-KEM-768 (Java 24 KEM API)
    KEM kem = KEM.getInstance("ML-KEM-768");
    MessageDigest md = MessageDigest.getInstance("SHA-256");
}
