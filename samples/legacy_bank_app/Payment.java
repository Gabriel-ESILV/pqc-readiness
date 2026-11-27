import javax.crypto.*;
import java.security.*;

public class Payment {
    Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");
    Signature s = Signature.getInstance("SHA1withRSA");
    KeyAgreement ka = KeyAgreement.getInstance("ECDH");
    MessageDigest md = MessageDigest.getInstance("SHA-256");
}
