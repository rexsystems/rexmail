# syntax=docker/dockerfile:1
FROM rust:1-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release --locked --bin rexmail

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/rexmail /usr/local/bin/rexmail
VOLUME ["/data"]
ENV REXMAIL_CONFIG=/data/rexmail.toml \
    REXMAIL_DATA_DIR=/data
EXPOSE 25 465 587 143 993
ENTRYPOINT ["/usr/local/bin/rexmail"]
CMD ["serve"]
