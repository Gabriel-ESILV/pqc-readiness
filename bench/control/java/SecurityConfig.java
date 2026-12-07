package com.example.api.config;

import io.jsonwebtoken.SignatureAlgorithm;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.password.MessageDigestPasswordEncoder;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import java.security.interfaces.RSAPublicKey;

@Configuration
public class SecurityConfig {

    static final SignatureAlgorithm TOKEN_ALG = SignatureAlgorithm.RS256; // expect: RSA

    @Bean
    public JwtDecoder jwtDecoder(byte[] der) throws Exception {
        KeyFactory kf = KeyFactory.getInstance("RSA"); // expect: RSA
        PublicKey key = kf.generatePublic(new X509EncodedKeySpec(der));
        return NimbusJwtDecoder.withPublicKey((RSAPublicKey) key).build(); // expect: RSA
    }

    @Bean
    public MessageDigestPasswordEncoder legacyEncoder() {
        return new MessageDigestPasswordEncoder("MD5"); // expect: MD5
    }

    public byte[] derive(char[] password, byte[] salt) throws Exception {
        SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1"); // expect: SHA1
        return f.generateSecret(new PBEKeySpec(password, salt, 310000, 256)).getEncoded();
    }

    public byte[] deriveStrong(char[] password, byte[] salt) throws Exception {
        SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512");
        return f.generateSecret(new PBEKeySpec(password, salt, 210000, 256)).getEncoded();
    }

    public String banner() {
        return "Tokens are verified with the public key published by the identity provider";
    }
}
