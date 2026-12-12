# syntax=docker/dockerfile:1
FROM node:22-bookworm-slim AS web
WORKDIR /web
COPY web/admin/package.json web/admin/package-lock.json ./
RUN npm ci
COPY web/admin/ ./
RUN npm run build

FROM rust:1-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
COPY --from=web /web/dist web/admin/dist
RUN cargo build --release --locked --bin rexmail

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/rexmail /usr/local/bin/rexmail
VOLUME ["/data"]
ENV REXMAIL_CONFIG=/data/rexmail.toml \
    REXMAIL_DATA_DIR=/data
EXPOSE 25 465 587 143 993 4190 443 80
ENTRYPOINT ["/usr/local/bin/rexmail"]
CMD ["serve"]
