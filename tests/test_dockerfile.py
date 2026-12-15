"""Dockerfiles are read (round 7): names, comments, image and build-stage names masked."""
from pqc.scanner import file_kind, scan_file


def test_dockerfile_names():
    for n in ("Dockerfile", "dockerfile", "Dockerfile.prod", "docker/Dockerfile.dev", "api.Dockerfile", "Containerfile", "web.containerfile"):
        assert file_kind(n) == ".dockerfile", n
    for n in ("Dockerfile.md", "Dockerfile.txt", "Dockerfile.orig", ".dockerignore", "docker-compose.yml", "dockerfiles.py"):
        assert file_kind(n) != ".dockerfile", n


def test_dockerfile_uses_and_masks(tmp_path):
    (tmp_path / "Dockerfile").write_text(
        "# build with RSA keys? no: comments are not code\n"
        "FROM ghcr.io/acme/rsa-signer:1.2 AS ecdsa-build\n"
        "COPY --from=ecdsa-build /out /app\n"
        "RUN openssl genrsa -out /etc/app/jwt.key 2048 \\\n"
        "    && openssl dgst -sha1 -sign /etc/app/jwt.key /app/manifest\n"
        "ENV TLS_CIPHERS=\"ECDHE-RSA-AES128-GCM-SHA256\"\n"
        "RUN ssh-keygen -t ed25519 -f /etc/ssh/host_key -N ''  # pqc: ignore\n"
        "CMD [\"gunicorn\", \"app:app\"]\n")
    got = sorted((f["line"], f["rule"]) for f in scan_file(str(tmp_path / "Dockerfile"), str(tmp_path)))
    assert got == [(4, "RSA"), (5, "SHA1"), (6, "AES128"), (6, "RSA")]
