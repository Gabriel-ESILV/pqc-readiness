FROM registry.access.redhat.com/ubi9/python-311:latest
# Worker image. MD5 is only mentioned in this comment, never used.
ENV PIP_NO_CACHE_DIR=1
ENV CACHE_KEY_HASH=md5  # expect: MD5
ENV SSH_KEY_TYPE ed25519  # expect: ECDSA
COPY requirements.txt .
RUN pip install -r requirements.txt
RUN ssh-keygen -t rsa -b 4096 -N "" -f /opt/app-root/.ssh/id_rsa  # expect: RSA
COPY --chown=1001:0 . .
LABEL description="Queue worker that signs exports, with no DES anywhere"
CMD ["python", "-m", "worker"]
