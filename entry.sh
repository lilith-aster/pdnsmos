#!/bin/sh
set -eu
if [ -d /firewall ]; then
    set +e
    (
        set -e
        geoip_source=/geoip/cn.txt
        geoip_target=/firewall/R_geoip-cn.txt
        if [ ! -s "$geoip_source" ]; then
            echo "Missing or empty GeoIP list: $geoip_source" >&2
            exit 1
        fi
        if ! cmp -s "$geoip_source" "$geoip_target"; then
            geoip_tmp=$(mktemp /firewall/.R_geoip-cn.txt.XXXXXX)
            trap 'rm -f "$geoip_tmp"' EXIT
            cat "$geoip_source" > "$geoip_tmp"
            if [ -f "$geoip_target" ]; then
                chown --reference="$geoip_target" "$geoip_tmp"
                chmod --reference="$geoip_target" "$geoip_tmp"
            else
                chmod 0644 "$geoip_tmp"
            fi
            mv -fT "$geoip_tmp" "$geoip_target"
            trap - EXIT
        fi
    )
    export_status=$?
    set -e
    if [ "$export_status" -ne 0 ]; then
        echo "Warning: could not export optional GeoIP list to /firewall" >&2
    fi
fi

export LUA_PATH="/app/lua/?.lua;${LUA_PATH:-;}"
set -- dnsdist --supervised --disable-syslog --config /data/config.lua "$@"
if [ "$(id -u)" -eq 0 ]; then
    # Apply capabilities made available by the container runtime. No root
    # privileges or other capabilities are retained by dnsdist.
    caps=-all
    bound=$(awk '/^CapBnd:/ { print "0x" $2 }' /proc/self/status)
    if [ "$((bound & (1 << 10)))" -ne 0 ]; then
        caps=$caps,+net_bind_service
    fi
    if [ "$((bound & (1 << 12)))" -ne 0 ]; then
        caps=$caps,+net_admin
    fi
    exec setpriv --reuid=pdns --regid=pdns --init-groups \
        --bounding-set="$caps" --inh-caps="$caps" --ambient-caps="$caps" \
        --no-new-privs "$@"
fi
exec "$@"
