# syntax=docker/dockerfile:1.7
# Build stage: compiles the signer; the final image only keeps the binary.
FROM golang:1.22 AS ecdsa-builder
WORKDIR /src
COPY . .
RUN go build -o /out/signer ./cmd/signer

FROM debian:bookworm-slim
ARG JWT_ALG=RS256  # expect: RSA
ENV OPENSSL_CONF=/etc/ssl/openssl.cnf
COPY --from=ecdsa-builder /out/signer /usr/local/bin/signer
RUN apt-get update && apt-get install -y --no-install-recommends openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /etc/signer \
    && openssl ecparam -name prime256v1 -genkey -noout -out /etc/signer/ec.key  # expect: ECDSA
RUN openssl req -x509 -nodes -days 365 -subj "/CN=signer.internal" \
      -keyout /etc/signer/tls.key -out /etc/signer/tls.crt -newkey rsa:3072 -sha256  # expect: RSA
RUN echo "${ARCHIVE_SHA1}  /tmp/plugin.tar.gz" | sha1sum -c -  # expect: SHA1
HEALTHCHECK CMD curl -fsk https://localhost:8443/healthz || exit 1
USER 10001
ENTRYPOINT ["signer", "--key", "/etc/signer/ec.key"]
