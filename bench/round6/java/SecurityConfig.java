package com.example.api.config;

import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.KeyGenerator;
import org.springframework.context.annotation.Bean;
import org.springframework.security.crypto.password.MessageDigestPasswordEncoder;

public class SecurityConfig {
    @Bean
    public MessageDigestPasswordEncoder legacyPasswords() {
        return new MessageDigestPasswordEncoder("MD5"); // expect: MD5
    }

    public KeyPairGenerator signingKeys() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC"); // expect: ECDSA
        g.initialize(new ECGenParameterSpec("secp256r1")); // expect: ECDSA
        return g;
    }

    public KeyGenerator sessionKeys() throws Exception {
        KeyGenerator g = KeyGenerator.getInstance("AES");
        g.init(256);
        return g;
    }
}
