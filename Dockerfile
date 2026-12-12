# syntax=docker/dockerfile:1
FROM node:22-alpine AS web
WORKDIR /web
COPY web/admin/package.json web/admin/package-lock.json ./
RUN npm ci
COPY web/admin/ ./
RUN npm run build

# Alpine's target is musl, so the binary is static and needs nothing else.
FROM rust:1-alpine AS build
RUN apk add --no-cache build-base cmake linux-headers perl
WORKDIR /src
COPY . .
COPY --from=web /web/dist web/admin/dist
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --bin rexmail \
    && install -D target/release/rexmail /out/rexmail
# New volumes take their owner from these folders.
RUN install -d -m 700 /volumes/data && install -d -m 755 /volumes/certs

# Root certificates, time zones, a nonroot user (65532) and nothing else:
# no shell, no package manager, no C library.
FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.title="rexmail" \
      org.opencontainers.image.description="A fast, secure, self-hosted mail server" \
      org.opencontainers.image.source="https://github.com/rexsystems/rexmail" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
COPY --from=build /out/rexmail /usr/local/bin/rexmail
COPY --from=build --chown=65532:65532 /volumes/ /
# /data: config, database, mail and automatic certificates.
# /certs: your own certificate, when you don't use automatic ones.
VOLUME ["/data", "/certs"]
ENV REXMAIL_CONFIG=/data/rexmail.toml \
    REXMAIL_DATA_DIR=/data
USER 65532:65532
EXPOSE 25 465 587 143 993 4190 443 80
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD ["/usr/local/bin/rexmail", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/rexmail"]
CMD ["serve"]
