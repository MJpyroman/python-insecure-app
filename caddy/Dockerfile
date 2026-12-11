ARG CADDY_VERSION=2.11.3

FROM caddy:${CADDY_VERSION}-builder AS builder

RUN go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest
RUN xcaddy build \
    --with github.com/corazawaf/coraza-caddy \
    --replace github.com/go-jose/go-jose/v3=github.com/go-jose/go-jose/v3@v3.0.5

FROM caddy:${CADDY_VERSION}

COPY --from=builder /usr/bin/caddy /usr/bin/caddy

# Même sonde que dans docker-compose.yaml, portée dans l'image (busybox wget est fourni par l'image caddy).
HEALTHCHECK --interval=15s --timeout=5s --start-period=5s --retries=5 \
    CMD ["wget", "--spider", "-q", "http://localhost/health"]

# checkov:skip=CKV_DOCKER_3:Reverse proxy exposé sur 80/443 et propriétaire du volume caddy_data ; le passage non-root exige setcap cap_net_bind_service sur le binaire xcaddy et la migration des droits du volume. Exception acceptée par AppSec, propriétaire : équipe Plateforme, expiration : 2027-03-31.
