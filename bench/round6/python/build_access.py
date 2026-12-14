"""SSH access to the build machines and signing of release archives."""
import paramiko
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh, rsa


def connect(host, user, key_path):
    key = paramiko.RSAKey.from_private_key_file(key_path)  # expect: RSA
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    client.connect(host, username=user, pkey=key)
    return client


def legacy_params():
    return dh.generate_parameters(generator=2, key_size=2048)  # expect: DH


def release_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=4096)  # expect: RSA


def archive_digest(path):
    h = hashes.Hash(hashes.SHA1())  # expect: SHA1
    with open(path, "rb") as f:
        h.update(f.read())
    return h.finalize()


def describe(release):
    return f"Release {release} signed with the team key, see the wiki for the RSA rotation"
