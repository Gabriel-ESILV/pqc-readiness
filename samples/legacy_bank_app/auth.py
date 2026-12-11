import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
from cryptography.hazmat.primitives.asymmetric import rsa, ec
import jwt

private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
signing_key = ec.generate_private_key(ec.SECP256R1())  # ECDSA pour les reçus

def hash_password(pwd):

def make_token(user):
    return jwt.encode({"sub": user}, private_key, algorithm="RS256")
