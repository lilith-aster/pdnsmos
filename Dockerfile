FROM docker.io/library/rust:slim@sha256:3b199fd6db7d709274df56565b8f4003f9e30d7bfcff9d53148c86053b7855e2 AS builder-rs
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libmnl-dev libnftnl-dev && rm -rf /var/lib/apt/lists/*
COPY src /work/src
COPY Cargo.toml Cargo.lock /work/
WORKDIR /work
RUN cargo build --locked --release --target-dir .

FROM ghcr.io/sagernet/sing-box:1.14.5@sha256:8bf984a2c4e2ee61b0cb4097560ba72dac3406d2827a3b554b07ab80a3507e63 AS sing-box
RUN apk add --no-cache wget jq && mkdir -p /work
WORKDIR /work

FROM sing-box AS downloader
ARG GEOIP_VERSION=20261112
ARG GEOIP_SHA256=0da32148f688ba65c0c6b2e2e0b1e6261802534819545d6fd2e3c8e71322825e
ARG GEOSITE_VERSION=20261202092231
ARG GEOSITE_SHA256=c53126e09c0184cd1f1b03ec0415a11f9015e3a4e5d8e5372eb0e5c30e1a55db
RUN wget "https://github.com/SagerNet/sing-geoip/releases/download/${GEOIP_VERSION}/geoip.db" && \
    wget "https://github.com/SagerNet/sing-geosite/releases/download/${GEOSITE_VERSION}/geosite.db" && \
    printf '%s  %s\n' "$GEOIP_SHA256" geoip.db "$GEOSITE_SHA256" geosite.db | sha256sum -c -

FROM sing-box AS exporter
COPY --from=downloader /work/*.db /work/
RUN set -eo pipefail; mkdir -p /geoip; \
    tags=$(sing-box geoip list); \
    for tag in $tags; do \
        sing-box geoip export "$tag" -o /dev/stdout | \
            jq -r '.rules[]? | [.ip_cidr] | flatten | .[] | strings | select(length > 0)' >"/geoip/$tag.txt"; \
    done; test -s /geoip/cn.txt
RUN set -eo pipefail; mkdir -p /geosite; \
    tags=$(sing-box geosite list | cut -d '(' -f 1); \
    for tag in $tags; do \
        sing-box geosite export "$tag" -o /dev/stdout | \
            jq -r 'def lines($prefix): [.] | flatten | .[] | strings | select(length > 0) | $prefix + .; \
                .rules[]? | (.domain | lines("full:")), (.domain_suffix | lines("domain:")), \
                (.domain_regex | lines("regexp:"))' >"/geosite/$tag.txt"; \
    done; \
    for tag in steam@cn binance google google@cn geolocation-cn geolocation-!cn; do \
        test -s "/geosite/$tag.txt"; \
    done

FROM docker.io/powerdns/dnsdist-21@sha256:ec1347acec79e331b70516ca34a97f19f9f7e193fdd0010431278a9c21817d23
USER root
RUN apt-get update && apt-get install -y --no-install-recommends libnftnl11 ca-certificates util-linux && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /app/c /app/lua
WORKDIR /app
COPY --from=exporter /geoip /geoip
COPY --from=exporter /geosite /geosite

COPY --from=builder-rs /work/release/*.so /app/c/
COPY lua/*.lua /app/lua/

COPY entry.sh /entry.sh
VOLUME ["/work"]
ENTRYPOINT [ "/entry.sh" ]
