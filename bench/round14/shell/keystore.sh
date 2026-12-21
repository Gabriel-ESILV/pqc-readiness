#!/bin/sh
# Java keystores for the integration environment.
set -eu
STORE=${STORE:-integration.p12}
PASS=${STORE_PASS:?set STORE_PASS}

keytool -genkeypair -alias api -keyalg EC -groupname secp384r1 -sigalg SHA384withECDSA -dname "CN=api.integration" -keystore "$STORE" -storepass "$PASS" -storetype PKCS12 # expect: ECDSA
keytool -genkeypair -alias legacy -keyalg RSA -keysize 2048 -sigalg SHA1withRSA -dname "CN=legacy.integration" -keystore "$STORE" -storepass "$PASS" # expect: RSA, SHA1
keytool -genseckey -alias batch -keyalg DESede -keystore "$STORE" -storepass "$PASS" # expect: DES
keytool -list -v -keystore "$STORE" -storepass "$PASS" | grep -i "signature algorithm"
