#!/bin/bash
# Entrypoint script for ShakerScan
# Result directories are setgid to the API's runtime group by the released
# storage init service. Keep newly created worker directories group-writable so
# the non-root API can read, expire, and remove durable artifacts.
umask 0002
# Configure DNS resolution
configure_dns() {
echo "Configuring DNS resolvers..."
if [ "${SHK_DNS_OVERRIDE:-}" = "1" ]; then
# Skip if resolv.conf not writable
if [ ! -w /etc/resolv.conf ]; then
echo "Skipping resolv.conf override: /etc/resolv.conf not writable"
else
# Ensure Docker's internal DNS (127.0.0.11) is FIRST for container name resolution
# Then add external DNS as fallback for scanning external targets
# Don't touch options line - Docker's defaults work fine
if ! grep -q "^nameserver 127.0.0.11" /etc/resolv.conf; then
# Prepend Docker DNS as first resolver (avoid sed -i on bind-mounted resolv.conf)
tmp_resolv="$(mktemp)"
                {
echo "nameserver 127.0.0.11"
cat /etc/resolv.conf
                } > "$tmp_resolv"
if ! cat "$tmp_resolv" > /etc/resolv.conf; then
echo "Warning: unable to update /etc/resolv.conf"
fi
rm -f "$tmp_resolv"
fi
# Add external DNS as fallback (idempotent)
grep -q "^nameserver 1.1.1.1" /etc/resolv.conf || echo "nameserver 1.1.1.1" >> /etc/resolv.conf
grep -q "^nameserver 8.8.8.8" /etc/resolv.conf || echo "nameserver 8.8.8.8" >> /etc/resolv.conf
fi
else
echo "Skipping resolv.conf override (set SHK_DNS_OVERRIDE=1 to enable)"
fi
# Configure subfinder to use specific resolvers
mkdir -p /tmp/.config/subfinder
cat > /tmp/.config/subfinder/config.yaml <<EOF
resolvers:
  - 1.1.1.1
  - 8.8.8.8
  - 8.8.4.4
sources:
  - crtsh
  - hackertarget
  - anubis
  - urlscan
  - waybackarchive
exclude-sources:
  - securitytrails
  - passivetotal
  - censys
timeout: 30
rate-limit: 2
EOF
export DNSCACHE_DISABLE=1
export RES_OPTIONS="timeout:2 attempts:3 rotate"
}
# Configure DNS
configure_dns
# Set Playwright environment variables
export PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
export PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1

# Verify the image-layer identity before any development bind mounts are synced.
# Runtime environment variables may declare what a deployment expects, but they
# cannot rewrite the version/revision baked into the release manifest.
python3 /app/release_identity.py --verify || exit 1

# Dev source consistency: when the host source trees are bind-mounted as
# DIRECTORIES (/app/_src/{scanner,api}), COPY their files over the baked /app
# copies so the running code uses the live host source. We COPY (not symlink)
# because Python resolves a symlinked entrypoint's path, putting sys.path[0] in the
# wrong tree (ModuleNotFoundError); real files at /app keep imports native for both
# worker.py and the scanner subprocess. Directory mounts avoid the macOS single-file
# bind-mount inode-pinning that served stale/truncated files (silent "no output,
# exit 0" scans). No-op in baked/prod mode (no _src). Edit + restart the container
# to pick up changes.
sync_dev_sources() {
    for d in /app/_src/scanner /app/_src/api; do
        [ -d "$d" ] || continue
        echo "[entrypoint] syncing live source from $d"
        cp -f "$d"/*.py /app/ 2>/dev/null || true
    done
    [ -d /app/_src/scanner/scanner_tools ] && cp -rf /app/_src/scanner/scanner_tools/. /app/scanner_tools/ 2>/dev/null || true
    [ -d /app/_src/scanner/wordlists ] && cp -rf /app/_src/scanner/wordlists/. /app/wordlists/ 2>/dev/null || true
    [ -d /app/_src/scanner/payloads ] && cp -rf /app/_src/scanner/payloads/. /app/payloads/ 2>/dev/null || true
    [ -d /app/_src/api/ai_gate ] && cp -rf /app/_src/api/ai_gate/. /app/ai_gate/ 2>/dev/null || true
    # Sync EVERY importable api subpackage, not a hardcoded list: the api module
    # is being decomposed into api/<domain>/ packages, and a hardcoded list means
    # each new package silently fails to reach /app until this baked file is
    # rebuilt (the container runs the image's copy of this script, not the host's).
    for package_dir in /app/_src/api/*/; do
        [ -d "$package_dir" ] || continue
        [ -f "$package_dir/__init__.py" ] || continue
        package="$(basename "$package_dir")"
        mkdir -p "/app/$package"
        # Mirror the clean worker's Python-only capabilities copy on every
        # restart. Only the full image ships the NSE asset to be refreshed.
        if [ "$package" = capabilities ] && [ ! -f /app/capabilities/nse_http.nse ]; then
            cp -f "$package_dir"*.py "/app/$package/" || exit 1
            continue
        fi
        cp -rf "$package_dir." "/app/$package/"
    done
}
sync_dev_sources

# Execute command passed to container
exec "$@"
