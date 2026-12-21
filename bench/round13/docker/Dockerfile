# Development image: self-signed certificate and a deploy key generated at build time.
FROM debian:bookworm-slim AS keys
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client openssl && rm -rf /var/lib/apt/lists/*
RUN mkdir /keys && ssh-keygen -t rsa -b 4096 -N "" -f /keys/deploy_key  # expect: RSA
RUN openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=dev" -keyout /keys/dev.key -out /keys/dev.crt  # expect: ECDSA

FROM nginx:1.27-alpine
COPY --from=keys /keys/dev.crt /etc/nginx/dev.crt
COPY --from=keys /keys/dev.key /etc/nginx/dev.key
# expect-next: PQC, ECDH
ENV TLS_GROUPS=X25519MLKEM768:X25519
EXPOSE 443
