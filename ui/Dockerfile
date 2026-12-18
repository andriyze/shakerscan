# ShakerScan UI
FROM node:26-alpine@sha256:40cd011b55415bc894e45b02fdd5a5dfde056921b7d23a64c74f80497af48797 AS builder

WORKDIR /app

# The immutable Node image can lag Alpine's security repository by a few days.
# Pin the small security delta so a candidate cannot silently resolve different
# package revisions, and retry only this network-bound repository operation.
ARG TARGETARCH
ARG APK_TOOLS_VERSION=3.0.8-r0
# Alpine v3.24/main serves 1.37.0-r35 on x86_64 (dropping r32) while aarch64 still serves r32.
ARG BUSYBOX_VERSION_AMD64=1.37.0-r35
ARG BUSYBOX_VERSION_ARM64=1.37.0-r32
ARG OPENSSL_VERSION=3.5.10-r0
RUN set -eu; \
    if [ "${TARGETARCH:-amd64}" = "arm64" ]; then \
      BUSYBOX_VERSION="${BUSYBOX_VERSION_ARM64}"; \
    else \
      BUSYBOX_VERSION="${BUSYBOX_VERSION_AMD64}"; \
    fi; \
    attempt=1; \
    until apk add --no-cache --upgrade \
      "apk-tools=${APK_TOOLS_VERSION}" \
      "libapk=${APK_TOOLS_VERSION}" \
      "busybox=${BUSYBOX_VERSION}" \
      "busybox-binsh=${BUSYBOX_VERSION}" \
      "ssl_client=${BUSYBOX_VERSION}" \
      "libcrypto3=${OPENSSL_VERSION}" \
      "libssl3=${OPENSSL_VERSION}"; do \
      if [ "$attempt" -ge 4 ]; then \
        echo "Pinned Alpine security update failed after 4 attempts" >&2; \
        exit 1; \
      fi; \
      sleep $((attempt * 3)); \
      attempt=$((attempt + 1)); \
    done

# Install pinned dependencies from the lockfile
COPY package.json package-lock.json ./
RUN npm ci

# Copy source
COPY . .

# Build-time app version (exposed to client)
ARG NEXT_PUBLIC_APP_VERSION=dev
ARG NEXT_PUBLIC_EXPECTED_API_BUILD_FINGERPRINT=unknown
ENV NEXT_PUBLIC_APP_VERSION=$NEXT_PUBLIC_APP_VERSION
ENV NEXT_PUBLIC_EXPECTED_API_BUILD_FINGERPRINT=$NEXT_PUBLIC_EXPECTED_API_BUILD_FINGERPRINT
RUN printf '%s\n' "$NEXT_PUBLIC_APP_VERSION" > /app/UI_BUILD_VERSION
RUN printf '%s\n' "$NEXT_PUBLIC_EXPECTED_API_BUILD_FINGERPRINT" > /app/UI_EXPECTED_API_BUILD_FINGERPRINT

# Build
RUN npm run build

# Production image
FROM node:26-alpine@sha256:40cd011b55415bc894e45b02fdd5a5dfde056921b7d23a64c74f80497af48797 AS runner

WORKDIR /app

ENV NODE_ENV=production

ARG TARGETARCH
ARG APK_TOOLS_VERSION=3.0.8-r0
# Alpine v3.24/main serves 1.37.0-r35 on x86_64 (dropping r32) while aarch64 still serves r32.
ARG BUSYBOX_VERSION_AMD64=1.37.0-r35
ARG BUSYBOX_VERSION_ARM64=1.37.0-r32
ARG OPENSSL_VERSION=3.5.10-r0
RUN set -eu; \
    if [ "${TARGETARCH:-amd64}" = "arm64" ]; then \
      BUSYBOX_VERSION="${BUSYBOX_VERSION_ARM64}"; \
    else \
      BUSYBOX_VERSION="${BUSYBOX_VERSION_AMD64}"; \
    fi; \
    attempt=1; \
    until apk add --no-cache --upgrade \
      "apk-tools=${APK_TOOLS_VERSION}" \
      "libapk=${APK_TOOLS_VERSION}" \
      "busybox=${BUSYBOX_VERSION}" \
      "busybox-binsh=${BUSYBOX_VERSION}" \
      "ssl_client=${BUSYBOX_VERSION}" \
      "libcrypto3=${OPENSSL_VERSION}" \
      "libssl3=${OPENSSL_VERSION}"; do \
      if [ "$attempt" -ge 4 ]; then \
        echo "Pinned Alpine security update failed after 4 attempts" >&2; \
        exit 1; \
      fi; \
      sleep $((attempt * 3)); \
      attempt=$((attempt + 1)); \
    done; \
    rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx

# Copy built assets. The server runs as the image's unprivileged `node` user; only the Next.js
# cache directory needs to be writable by it.
COPY --from=builder /app/.next/standalone ./
COPY --from=builder /app/.next/static ./.next/static
COPY --from=builder /app/public ./public
COPY --from=builder /app/UI_BUILD_VERSION ./UI_BUILD_VERSION
COPY --from=builder /app/UI_EXPECTED_API_BUILD_FINGERPRINT ./UI_EXPECTED_API_BUILD_FINGERPRINT

# Serve as the image's unprivileged `node` user. The application files stay root-owned and
# read-only to the server; only Next.js's runtime cache directory is writable.
RUN mkdir -p .next/cache && chown -R node:node .next/cache

# The commit this image was built from, as the LAST layer. Declared here and not in the builder:
# an ARG in scope is part of every later RUN's cache key, so a new commit used to rebuild
# `npm run build` (a new Next.js build id) even when no UI input changed.
ARG UI_SOURCE_REVISION=unknown
RUN printf '%s\n' "$UI_SOURCE_REVISION" > ./UI_SOURCE_REVISION
USER node

EXPOSE 3000

CMD ["node", "server.js"]
