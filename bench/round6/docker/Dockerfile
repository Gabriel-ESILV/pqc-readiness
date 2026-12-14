FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssl
RUN openssl genrsa -out /etc/app/jwt.key 2048  # expect: RSA
ENV TLS_CIPHERS="ECDHE-RSA-AES128-GCM-SHA256"  # expect: ECDH, AES128
CMD ["gunicorn", "app:app"]
