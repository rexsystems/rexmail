#!/usr/bin/env bash
# Builds the Docker image and checks it the way people run it: with the
# example compose file, set up for example.com, on this machine only.
#
#   tests/docker.sh            build the image, then test it
#   tests/docker.sh IMAGE      test an image that's already built
set -euo pipefail
cd "$(dirname "$0")/.."

image=${1:-}
if [ -z "$image" ]; then
    image=rexmail:test
    docker build -t "$image" .
fi
# The binary with the panel inside plus about 2 MB of base files.
max_mb=70

work=$(mktemp -d)
project=rexmail-test-$$
own=$project-own-cert
compose=(docker compose -p "$project" --project-directory "$work"
    -f docker-compose.example.yml -f "$work/override.yml")

cleanup() {
    status=$?
    if [ "$status" -ne 0 ]; then
        "${compose[@]}" logs --tail 50 || true
        docker logs --tail 50 "$own" 2>/dev/null || true
    fi
    "${compose[@]}" down --volumes --timeout 5 >/dev/null 2>&1 || true
    docker rm -f -v "$own" >/dev/null 2>&1 || true
    rm -rf "$work"
    exit "$status"
}
trap cleanup EXIT

fail() {
    echo "FAILED: $*" >&2
    exit 1
}
ok() { echo "ok: $*"; }
has() { grep -qF -- "$2" <<<"$1" || fail "no \"$2\" in: $1"; }

wait_healthy() {
    for _ in $(seq 60); do
        case $(docker inspect -f '{{.State.Health.Status}}' "$1") in
        healthy) return ;;
        unhealthy) break ;;
        esac
        sleep 1
    done
    docker inspect -f '{{json .State.Health.Log}}' "$1" >&2
    fail "$1 isn't healthy"
}

# The image itself.
size=$(docker image inspect -f '{{.Size}}' "$image")
[ "$size" -lt $((max_mb * 1000 * 1000)) ] || fail "the image has $size bytes, more than $max_mb MB"
ok "size: $((size / 1000 / 1000)) MB"
[ "$(docker image inspect -f '{{.Config.User}}' "$image")" = 65532:65532 ] || fail "runs as root"
docker run --rm --entrypoint /bin/sh "$image" -c true 2>/dev/null && fail "has a shell"
ok "not root, no shell"

# Same settings as the example, with free ports on loopback, short health
# checks and no outside network needed.
mkdir "$work/certs"
cat >"$work/override.yml" <<EOF
services:
  rexmail:
    image: $image
    pull_policy: never
    restart: "no"
    ports: !override
      - "127.0.0.1::25"
      - "127.0.0.1::443"
      - "127.0.0.1::80"
    healthcheck:
      interval: 2s
EOF

"${compose[@]}" run --rm -T rexmail setup --non-interactive --yes \
    --domain example.com --skip-checks --dns manual \
    --ipv4 203.0.113.5 --no-ipv6 --no-certificate >"$work/setup.txt"
has "$(cat "$work/setup.txt")" "_imaps._tcp.example.com"
has "$(cat "$work/setup.txt")" "autoconfig.example.com"
ok "setup writes to a new volume"

"${compose[@]}" up -d --no-build
id=$("${compose[@]}" ps -q rexmail)
wait_healthy "$id"
ok "healthy with a read-only root, no capabilities and ports below 1024"

https=$("${compose[@]}" port rexmail 443)
http=$("${compose[@]}" port rexmail 80)
smtp=$("${compose[@]}" port rexmail 25)
exec 3<>"/dev/tcp/${smtp%:*}/${smtp#*:}"
read -r -t 10 greeting <&3
exec 3>&-
has "$greeting" "220 mail.example.com"
has "$(curl -fsSk "https://$https/")" "<div id=\"root\">"
xml=$(curl -fsSk -H 'Host: autoconfig.example.com' "https://$https/mail/config-v1.1.xml")
has "$xml" "<hostname>mail.example.com</hostname>"
has "$(curl -sS -o /dev/null -w '%{redirect_url}' "http://$http/mail/config-v1.1.xml")" \
    "https://mail.example.com/mail/config-v1.1.xml"
request='<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006"><Request><EMailAddress>admin@example.com</EMailAddress></Request></Autodiscover>'
xml=$(curl -fsSk --data "$request" "https://$https/Autodiscover/Autodiscover.xml")
has "$xml" "<LoginName>admin@example.com</LoginName>"
ok "SMTP, the panel and the settings for mail apps answer"

docker stop -t 20 "$id" >/dev/null
code=$(docker inspect -f '{{.State.ExitCode}}' "$id")
[ "$code" = 0 ] || fail "stopped with code $code"
"${compose[@]}" up -d --no-build --force-recreate
id=$("${compose[@]}" ps -q rexmail)
wait_healthy "$id"
has "$(docker exec "$id" /usr/local/bin/rexmail user list)" "admin@example.com"
ok "stops cleanly and keeps its data"

# A certificate of one's own from /certs.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
    -subj /CN=mail.example.com -addext subjectAltName=DNS:mail.example.com \
    -keyout "$work/certs/privkey.pem" -out "$work/certs/fullchain.pem" 2>/dev/null
# A throwaway key, readable by the container's user.
chmod 755 "$work" "$work/certs"
chmod 644 "$work/certs/"*
cat >"$work/own.toml" <<EOF
[server]
hostname = "mail.example.com"
data_dir = "/data"
[tls]
cert = "/certs/fullchain.pem"
key = "/certs/privkey.pem"
EOF
chmod 644 "$work/own.toml"
docker run -d --name "$own" --read-only --cap-drop ALL \
    --sysctl net.ipv4.ip_unprivileged_port_start=0 --health-interval 2s \
    -p 127.0.0.1::993 -v "$work/certs:/certs:ro" \
    -v "$work/own.toml:/own.toml:ro" -e REXMAIL_CONFIG=/own.toml "$image" >/dev/null
wait_healthy "$own"
want=$(openssl x509 -in "$work/certs/fullchain.pem" -noout -fingerprint -sha256)
got=$(openssl s_client -connect "$(docker port "$own" 993 | head -1)" </dev/null 2>/dev/null |
    openssl x509 -noout -fingerprint -sha256)
[ "$want" = "$got" ] || fail "doesn't use the certificate from /certs"
ok "uses a certificate from /certs"
