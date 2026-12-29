# ShakerScan - Open Source Edition
# Multi-stage build for comprehensive security scanning

# --- Stage 1: Build Go tools ---
# Pin Go to a stable major/minor while meeting current ProjectDiscovery tool requirements.
#
# This stage builds NATIVELY for the current platform. The release workflow
# builds each arch (amd64, arm64) on its own native GitHub runner and merges the
# results into one multi-arch manifest, so there is no QEMU emulation (which is
# what blew past GitHub's 6h job limit on the v0.5.4 build) and katana's CGO
# dependency (go-tree-sitter) compiles cleanly.
FROM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS go-builder

# Naabu supports both SYN and CONNECT discovery, and its Go packet-capture
# dependency is compiled even though ShakerScan deliberately invokes CONNECT
# mode for unprivileged, portable connected-device scans.
RUN --mount=type=bind,source=scanner/apt_install.sh,target=/tmp/apt_install.sh,ro \
    sh /tmp/apt_install.sh libpcap-dev

# Install ProjectDiscovery tools + Gungnir (CT log scanner). Versions remain
# immutable, while bounded retries tolerate transient DNS/module-proxy outages.
# Each command is built from a small wrapper module so minimum-version
# selection can lift security-sensitive transitive dependencies above the
# versions still pinned by otherwise-current upstream releases. This keeps the
# scanner versions stable while lifting compatible network parsers used on
# attacker-controlled responses above their known-vulnerable dependency floors.
# Cache mounts preserve completed downloads and compilations across retries and
# subsequent builds. Compose builds the API, worker, and intake sandbox from
# this Dockerfile concurrently, so the shared Go caches must be locked; an
# unlocked mount can disappear underneath another build during cache cleanup.
# Separate installs are required because Go expects packages in one `go install`
# invocation to share a module version. Extra `module@version` arguments after the
# tool version are per-tool lifts: katana v1.7.0 pins its JavaScript parser
# (Mzack9999/jsluice) to a March 2026 snapshot of the pure-Go tree-sitter port whose
# string-literal lexing is super-linear; one inline script with a few thousand
# escaped quotes (every Next.js page carries one) took the crawler past 6 GiB in
# 20 s and got it killed. gotreesitter v0.52.0 parses the same input in 40 MiB.
# nuclei v3.11.1 is built with go-jose v4.1.4 (CVE-2026-116587, fixed in v4.1.6).
# Every tool is built with klauspost/compress v1.20.2 (CVE-2026-116591, fixed in v1.20.2).
# `go get` of a lift below a version some dependency requires would downgrade that
# dependency, the tool included, so the build stops when a tool no longer resolves to
# its pinned version.
ARG GO_INSTALL_ATTEMPTS=4
RUN --mount=type=cache,target=/go/pkg/mod,sharing=locked \
    --mount=type=cache,target=/root/.cache/go-build,sharing=locked \
    set -eu; \
    mkdir -p /go/pkg/mod/cache /root/.cache/go-build; \
    build_tool() { \
      tool_name="$1"; \
      tool_package="$2"; \
      tool_version="$3"; \
      shift 3; \
      tool_dir="/tmp/build-${tool_name}"; \
      rm -rf "${tool_dir}"; \
      mkdir -p "${tool_dir}"; \
      cd "${tool_dir}"; \
      go mod init "shakerscan.local/${tool_name}" >/dev/null || return 1; \
      go get "${tool_package}@${tool_version}" || return 1; \
      go get \
        github.com/getkin/kin-openapi@v0.149.0 \
        github.com/go-git/go-git/v5@v5.19.2 \
        github.com/klauspost/compress@v1.20.2 \
        github.com/labstack/echo/v4@v4.16.1 \
        golang.org/x/crypto@v0.60.0 \
        golang.org/x/mod@v0.42.0 \
        golang.org/x/net@v0.64.0 \
        golang.org/x/text@v0.44.0 \
        github.com/jackc/pgx/v5@v5.9.0 \
        google.golang.org/grpc@v1.83.2 || return 1; \
      if [ "$#" -gt 0 ]; then go get "$@" || return 1; fi; \
      resolved_version="$(go list -mod=mod -f '{{.Module.Version}}' "${tool_package}")" || return 1; \
      if [ "${resolved_version}" != "${tool_version}" ]; then \
        echo "${tool_name}: the dependency lifts moved it from ${tool_version} to ${resolved_version}" >&2; \
        exit 1; \
      fi; \
      go build -mod=mod -trimpath -o "/go/bin/${tool_name}" "${tool_package}" || return 1; \
      cd /; \
      rm -rf "${tool_dir}"; \
    }; \
    install_tools() { \
      build_tool tlsx github.com/projectdiscovery/tlsx/cmd/tlsx v1.3.0 && \
      build_tool httpx github.com/projectdiscovery/httpx/cmd/httpx v1.8.1 && \
      build_tool katana github.com/projectdiscovery/katana/cmd/katana v1.7.0 \
        github.com/odvcencio/gotreesitter@v0.52.0 && \
      build_tool subfinder github.com/projectdiscovery/subfinder/v2/cmd/subfinder v2.15.0 && \
      build_tool naabu github.com/projectdiscovery/naabu/v2/cmd/naabu v2.3.7 && \
      build_tool nuclei github.com/projectdiscovery/nuclei/v3/cmd/nuclei v3.11.1 \
        github.com/go-jose/go-jose/v4@v4.1.6 && \
      build_tool dalfox github.com/hahwul/dalfox/v2 v2.13.0 && \
      build_tool ffuf github.com/ffuf/ffuf/v2 v2.2.1 && \
      build_tool meg github.com/tomnomnom/meg v0.3.0 && \
      build_tool gungnir github.com/g0ldencybersec/gungnir/cmd/gungnir v1.4.0; \
    }; \
    attempt=1; \
    until install_tools; do \
      if [ "$attempt" -ge "$GO_INSTALL_ATTEMPTS" ]; then \
        echo "Go tool installation failed after ${GO_INSTALL_ATTEMPTS} attempts" >&2; \
        exit 1; \
      fi; \
      delay=$((attempt * 5)); \
      echo "Go module download failed (attempt ${attempt}/${GO_INSTALL_ATTEMPTS}); retrying in ${delay}s" >&2; \
      sleep "$delay"; \
      attempt=$((attempt + 1)); \
    done

# --- Stage 2: Runtime with Playwright (Chromium) ---
FROM mcr.microsoft.com/playwright/python:v1.65.2-noble@sha256:38dd67fc654b56b3cba611e4c8eb71cd33750e1cd29eea2a5dc00b484817a75f AS worker-base

# System deps for network tooling and additional scanners. Retry with fresh signed
# indexes when a mirror rotates between update and install; omit no packages.
# libbrotli1 is named so the base's 1.1.0-2build2 (libcurl decodes scanned targets' responses
# with it; FreeType, libwoff1, libjxl and libsoup load it too) is upgraded to the noble-security
# build that fixes CVE-2026-111497, the Brotli decoder's out-of-bounds write (1.1.0-2ubuntu0.1).
# apt and libapt-pkg6.0t64 likewise, from the base's 2.8.3 to the build that fixes CVE-2026-109518
# (2.8.4ubuntu0.1).
# dbus/libdbus-1-3 and libc6/libc-bin likewise, to pick up noble-security fixes for
# CVE-2026-143951 (1.14.10-4ubuntu4.2) and CVE-2026-136270 (2.39-0ubuntu8.13).
# login and passwd likewise for CVE-2026-150246 (1:4.13+dfsg1-4ubuntu3.4).
RUN --mount=type=bind,source=scanner/apt_install.sh,target=/tmp/apt_install.sh,ro \
    sh /tmp/apt_install.sh \
    ca-certificates curl openssl libbrotli1 apt libapt-pkg6.0t64 \
    dbus dbus-bin dbus-daemon dbus-session-bus-common dbus-system-bus-common dbus-user-session libdbus-1-3 \
    libc6 libc-bin login passwd \
    bind9-dnsutils jq git bash make gcc libpcap0.8 \
    iputils-ping dnsutils procps coreutils \
    nikto masscan \
    whois netcat-openbsd traceroute \
    dirb gobuster hydra medusa \
    dnsrecon \
    libcurl4-openssl-dev libssl-dev python3-dev python3-venv \
    bsdmainutils

# Copy Go binaries to /opt/tools
COPY --from=go-builder /go/bin/tlsx /opt/tools/tlsx
COPY --from=go-builder /go/bin/httpx /opt/tools/httpx
COPY --from=go-builder /go/bin/katana /opt/tools/katana
COPY --from=go-builder /go/bin/subfinder /opt/tools/subfinder
COPY --from=go-builder /go/bin/naabu /opt/tools/naabu
COPY --from=go-builder /go/bin/nuclei /opt/tools/nuclei
COPY --from=go-builder /go/bin/dalfox /opt/tools/dalfox
COPY --from=go-builder /go/bin/ffuf /opt/tools/ffuf
COPY --from=go-builder /go/bin/meg /opt/tools/meg
COPY --from=go-builder /go/bin/gungnir /opt/tools/gungnir

# Make all tools executable
RUN chmod +x /opt/tools/*

# ============================================================
# NUCLEI TEMPLATES
# ============================================================
ENV NUCLEI_CONFIG_DIR=/opt/nuclei-config
ENV NUCLEI_TEMPLATES=/opt/nuclei-templates
ARG NUCLEI_TEMPLATES_COMMIT=2935d63aebd1f5f4a3c8e87c6e7f5c47f689b115
ARG NUCLEI_TEMPLATES_SHA256=20aff7085b5c1771a8f7a28624009359a1cedab924c9ad7836078ca07e28de39

RUN set -e && \
    mkdir -p /opt/nuclei-templates /opt/nuclei-config && \
    curl -fsSL \
        "https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/${NUCLEI_TEMPLATES_COMMIT}" \
        -o /tmp/nuclei-templates.tar.gz && \
    echo "${NUCLEI_TEMPLATES_SHA256}  /tmp/nuclei-templates.tar.gz" | sha256sum -c - && \
    tar -xzf /tmp/nuclei-templates.tar.gz -C /opt/nuclei-templates --strip-components=1 && \
    printf '%s\n' \
        'bd8bdfa0b5ed5bf4d3712edb793adfd0987d9282e51c6f7d673bf14b9e4dd524  /opt/nuclei-templates/http/exposures/configs/git-config.yaml' \
        'cd11b069ef6cddca723a38d44b932b9042d5f22a34a5d1bd8bb2423e9b85a9a4  /opt/nuclei-templates/http/exposures/configs/git-credentials-disclosure.yaml' \
        '7f45803f73ac6810b9b302df6be2c472a82d9164a7807328614efa83e6eac275  /opt/nuclei-templates/http/misconfiguration/http-missing-security-headers.yaml' \
        '1a5541ec8f60d5a5fe56cc15a20b95e7609ebec177ec0ac910b99df8d114981b  /opt/nuclei-templates/http/exposures/apis/openapi.yaml' \
        '540d4cc923eb76f1291b5f2e33a4aabda9c2c1f44ad2c58576bcbd4cfe755950  /opt/nuclei-templates/http/misconfiguration/server-status.yaml' \
        '5c1080c77d065d3eb5eeffeaad9ada85c619a15011f2da6c8f00c787aa7316b0  /opt/nuclei-templates/http/exposures/configs/web-config.yaml' \
        | sha256sum -c - && \
    rm /tmp/nuclei-templates.tar.gz && \
    TEMPLATE_COUNT=$(find /opt/nuclei-templates -name "*.yaml" -type f 2>/dev/null | wc -l) && \
    echo "Templates found: $TEMPLATE_COUNT" && \
    echo '{"nuclei-templates-directory":"/opt/nuclei-templates"}' > /opt/nuclei-config/.templates-config.json && \
    if [ -f /opt/nuclei-templates/.nuclei-ignore ]; then \
        cp /opt/nuclei-templates/.nuclei-ignore /opt/nuclei-config/.nuclei-ignore; \
    fi && \
    chmod -R 755 /opt/nuclei-config /opt/nuclei-templates

# Download immutable, checksum-verified wordlists for deep discovery. common.txt is from SecLists
# (MIT); directory-list-2.3-small.txt is the OWASP DirBuster list (CC BY-SA 3.0). Attribution for
# both is in THIRD_PARTY_NOTICES.md, which ships in /usr/share/doc/shakerscan.
ARG SECLISTS_COMMIT=f0e9596052a4e27c073cfb452c94a0d955cb29be
ARG SECLISTS_COMMON_SHA256=47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a
ARG SECLISTS_DIRECTORY_SMALL_SHA256=77f7aba81570b24c30965bfc4652cf6c99ee4e5ed38f1eab96f2e102981a6d90
RUN mkdir -p /usr/share/wordlists && \
    cd /usr/share/wordlists && \
    curl -fsSL \
        "https://raw.githubusercontent.com/danielmiessler/SecLists/${SECLISTS_COMMIT}/Discovery/Web-Content/common.txt" \
        -o common.txt && \
    echo "${SECLISTS_COMMON_SHA256}  common.txt" | sha256sum -c - && \
    curl -fsSL \
        "https://raw.githubusercontent.com/danielmiessler/SecLists/${SECLISTS_COMMIT}/Discovery/Web-Content/DirBuster-2007_directory-list-2.3-small.txt" \
        -o directory-list-small.txt && \
    echo "${SECLISTS_DIRECTORY_SMALL_SHA256}  directory-list-small.txt" | sha256sum -c -

# Download an immutable, checksum-verified Retire.js vulnerability database.
ARG RETIREJS_COMMIT=24fe8f48b93998bfc78c5c0567877fe689cce44d
ARG RETIREJS_REPOSITORY_SHA256=5fdf3cc5707264de891f3844becea5fbc17377e8a684aecf8d2fca7936afb6da
RUN mkdir -p /app/data && \
    curl -fsSL \
        "https://raw.githubusercontent.com/RetireJS/retire.js/${RETIREJS_COMMIT}/repository/jsrepository.json" \
        -o /app/data/jsrepository.json && \
    echo "${RETIREJS_REPOSITORY_SHA256}  /app/data/jsrepository.json" | sha256sum -c -

# Install an immutable, checksum-verified testssl.sh snapshot.
ARG TESTSSL_COMMIT=5296954a701dd00240bec32feadffaa7eacb2bba
ARG TESTSSL_SHA256=8e650af4f83f8fbe7baed0287db906d885f955141b93b5cbe46421d050703a82
RUN mkdir -p /opt/testssl.sh && \
    curl -fsSL \
        "https://codeload.github.com/testssl/testssl.sh/tar.gz/${TESTSSL_COMMIT}" \
        -o /tmp/testssl.tar.gz && \
    echo "${TESTSSL_SHA256}  /tmp/testssl.tar.gz" | sha256sum -c - && \
    tar -xzf /tmp/testssl.tar.gz -C /opt/testssl.sh --strip-components=1 && \
    rm /tmp/testssl.tar.gz && \
    chmod +x /opt/testssl.sh/testssl.sh
ENV TESTSSL_BIN=/opt/testssl.sh/testssl.sh

# App directory
WORKDIR /app

# The Playwright base image pip-installs virtualenv and its dependencies (python-discovery,
# distlib, platformdirs, filelock). Nothing in the runtime imports them (the Model Intake overlay
# builds its venvs with the stdlib venv module), and they go before the locked install below:
# virtualenv requires filelock<4, and --ignore-installed would leave the base's older filelock
# metadata beside the locked version, where image scanners report it.
RUN python3 -m pip uninstall -y --break-system-packages virtualenv python-discovery distlib platformdirs filelock && \
    rm -rf /root/.cache/virtualenv /usr/local/bin/virtualenv && \
    python3 -c 'import importlib.util; assert importlib.util.find_spec("virtualenv") is None'

# Python deps for scanner. requirements.txt is the human-maintained input;
# requirements.lock is the reviewed, reproducible release resolution. The last check fails the
# build when any distribution is still installed twice under /usr/local.
COPY scanner/requirements.txt /app/requirements.txt
COPY scanner/requirements.lock /app/requirements.lock
# The Playwright base image ships its own packaging distribution; installing the locked one over it
# with --ignore-installed would leave two, which the duplicate check below rejects.
RUN pip uninstall -y --break-system-packages packaging
RUN pip install --no-cache-dir --break-system-packages --ignore-installed --require-hashes \
    -r /app/requirements.lock && \
    pip uninstall -y --break-system-packages msgpack setuptools && \
    rm -f /usr/lib/python3/dist-packages/distutils-precedence.pth && \
    pip check && \
    test -z "$(python -c 'pass' 2>&1)" && \
    python3 -c 'import collections, importlib.metadata as md, re; names = collections.Counter(re.sub(r"[-_.]+", "-", d.name).lower() for d in md.distributions(path=["/usr/local/lib/python3.12/dist-packages"])); twice = sorted(n for n, k in names.items() if k > 1); assert not twice, twice'

# Compiler headers are build-only. Keeping them in the scanner runtime both
# enlarges the release image and exposes kernel-header packages that no scan
# path executes.
RUN apt-get purge -y --auto-remove \
      make gcc libcurl4-openssl-dev libssl-dev python3-dev \
      python3-venv python3.12-venv python3-pip-whl python3-setuptools-whl && \
    rm -rf /var/lib/apt/lists/*

# Playwright browser path
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
ENV PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1

# Create symlink for nuclei's headless mode
RUN CHROME_PATH=$(find /ms-playwright -name "chrome" -type f 2>/dev/null | head -1) && \
    if [ -n "$CHROME_PATH" ]; then \
        ln -sf "$CHROME_PATH" /usr/bin/chromium && \
        ln -sf "$CHROME_PATH" /usr/bin/google-chrome; \
    fi

# Copy scanner application files.
# Glob all top-level scanner modules instead of listing them individually: the
# explicit list silently drifted from the real module set (target_context.py is
# imported by grading/reporting but was never copied, so prebuilt images run
# without the dev source bind-mount crashed with ModuleNotFoundError). The glob
# keeps the image in sync with the package automatically.
# (.dockerignore strips __pycache__ / *.pyc so no build cruft is copied.)
COPY scanner/*.py /app/
COPY scanner/scanner_tools /app/scanner_tools
COPY scanner/wordlists /app/wordlists
COPY scanner/payloads /app/payloads
COPY scanner/data /app/data
COPY LICENSE NOTICE THIRD_PARTY_NOTICES.md /usr/share/doc/shakerscan/
# DEVICE_INTEL_DB_PATH/DEVICE_INTEL_DB_SHA256 are deliberately unset: the loader falls back to the
# built-in snapshot (digest pinned in scanner_tools/device_advisories.py) or a verified signed bundle,
# and an operator who sets them pins and freezes the intelligence.

# Copy API/worker files used by prebuilt images.
# Globbed (like the scanner modules above) so the image can't drift from the
# package as new api modules are imported. This COPY runs AFTER scanner/*.py,
# so for the gungnir_worker.py / __init__.py names that exist in both trees the
# api/ version wins — matching the dev bind-mount, where api/gungnir_worker.py
# is the one mounted at /app/gungnir_worker.py.
COPY api/*.py /app/
COPY api/ai_gate /app/ai_gate
COPY api/ai_targets /app/ai_targets
COPY api/arsenal_routes /app/arsenal_routes
COPY api/evidence_routes /app/evidence_routes
COPY api/local_agent_routes /app/local_agent_routes
COPY api/agent_routes /app/agent_routes
COPY api/investigation_routes /app/investigation_routes
COPY api/retest_routes /app/retest_routes
# Only the Python modules are shared. The default target adds the NSE asset.
COPY api/capabilities/*.py /app/capabilities/
COPY api/capture /app/capture
COPY api/devices /app/devices
COPY api/data_lifecycle /app/data_lifecycle
COPY api/exposure /app/exposure
COPY api/finding_exceptions /app/finding_exceptions
COPY api/finding_routes /app/finding_routes
COPY api/finding_detail /app/finding_detail
COPY api/fleet_routes /app/fleet_routes
COPY api/hunt /app/hunt
COPY api/operations /app/operations
COPY api/interactive /app/interactive
COPY api/policy_profiles /app/policy_profiles
COPY api/runtime /app/runtime
COPY api/authenticated_assurance /app/authenticated_assurance
COPY api/schedules /app/schedules
COPY api/settings_routes /app/settings_routes
COPY api/targets /app/targets
COPY api/scan /app/scan
COPY api/scope /app/scope
COPY api/worker_handlers /app/worker_handlers
# Hunt methodology is runtime input, not host-only documentation. Prebuilt
# API images must serve and bind the same catalog as a source checkout even
# when /workspace contains only the minimal curl installation.
COPY skills/web /app/skills/web

# Verify the deletion API is present in the installed layout, not only in source tests.
RUN PYTHONPATH=/app python3 -c "from data_lifecycle.router import router; assert len(router.routes) == 2"

# Ensure scanner files are readable
RUN chmod -R 755 /app/scanner_tools /app/wordlists /app/payloads /app/skills/web

# The adapter harness always drops tool subprocesses to this account, including
# during the image's functional self-test.
RUN useradd --uid 10001 --user-group --create-home scanner

# Fail image builds where the scanner/import graph is inconsistent.
RUN python3 -c "from findings import apply_dast_precision_policy; from constants import resolve_scan_budget"

# Add tools to PATH
ENV PATH="/opt/tools:/usr/local/bin:${PATH}"

# Symlink sslyze
RUN SSLYZE_PATH=$(python3 -c "import shutil; print(shutil.which('sslyze') or '')") && \
    if [ -n "$SSLYZE_PATH" ]; then \
        ln -sf "$SSLYZE_PATH" /opt/tools/sslyze; \
    fi

# ============================================================
# TOOL VERIFICATION
# ============================================================
RUN set -e && \
    echo "========================================" && \
    echo "VERIFYING ALL TOOLS" && \
    echo "========================================" && \
    /opt/tools/httpx -version && \
    /opt/tools/katana -version && \
    /opt/tools/subfinder -version && \
    /opt/tools/naabu -version && \
    /opt/tools/nuclei -version && \
    /opt/tools/dalfox version && \
    /opt/tools/gungnir -h | head -1 && \
    echo "ALL TOOLS VERIFIED OK"

# pip is a build tool, not a scanner runtime capability. Keeping it would also
# ship pip's vendor SBOM, which describes packages such as msgpack and
# setuptools that are not installed as runtime modules. Image scanners then
# report those build-only components as deployed vulnerabilities.
# The Playwright base image also ships virtualenv, whose embedded pip wheels and wheel cache vendor
# msgpack and setuptools: the exact two findings the vulnerability gate kept reporting on the scanner
# and API images even after the Model Intake toolchain moved out. It and its caches are removed
# before the locked dependency install above; the find below proves no copy is left.
RUN python3 -m pip uninstall -y --break-system-packages pip && \
    rm -f /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.12 && \
    python3 -c 'import importlib.util; assert importlib.util.find_spec("pip") is None' && \
    test -z "$(find / -path /proc -prune -o \( -iname 'msgpack*' -o -iname 'setuptools-*.dist-info' \) -print 2>/dev/null | grep -v /opt/model-intake-tools)"

# Keep the exact Dockerfile in the runtime fingerprint without placing this
# self-referential copy ahead of expensive, otherwise cacheable tool layers.
COPY scanner/Dockerfile /opt/build-inputs/scanner.Dockerfile
COPY scanner/apt_install.sh /opt/build-inputs/apt_install.sh

# Create config directories
RUN mkdir -p /tmp/.config/subfinder && \
    touch /tmp/.config/subfinder/config.yaml && \
    mkdir -p /tmp/.config/nuclei && \
    cp /opt/nuclei-config/.templates-config.json /tmp/.config/nuclei/ && \
    chmod -R 777 /tmp/.config

ENV HOME=/tmp

# nuclei parses the whole pinned template bundle (~13k files) on its first run and writes
# its metadata index to $HOME/.cache/nuclei/index.gob, even when a scan selects a few
# templates by -id. Unbaked, the first nuclei process after every container start paid that
# inside the passive action's 30 s wall and timed out. Build the index offline here, under
# the runtime HOME, and keep it ahead of the release identity so source changes reuse it.
RUN --network=none /opt/tools/nuclei -duc -silent -no-color -tl >/dev/null && \
    test -s /tmp/.cache/nuclei/index.gob && \
    chmod -R a+rX /tmp/.cache

# Entry point
COPY scanner/entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh
ENTRYPOINT ["/app/entrypoint.sh"]

# Opt-in source build. The default target consumes this target's manifest, so
# every full build checks the clean filesystem and saved-evidence path too.
FROM worker-base AS worker-no-nmap
LABEL org.shakerscan.worker.nmap="absent"
RUN --network=none --mount=type=bind,source=scripts/verify_worker_image.py,target=/tmp/verify_worker_image.py,ro \
    PYTHONPATH=/app python3 -B /tmp/verify_worker_image.py absent

# Bake the human release/build identity into the image itself. Keep this the
# LAST layer: a new source revision must not invalidate OS packages, Python
# dependencies, scanner tools, vulnerability databases or the entry point, so a
# commit that changes no image input leaves every earlier layer's content as it
# was and only release-manifest.json differs between two builds. Standalone
# Compose overrides this at runtime, while broker-fleet workers deliberately
# receive no operator-authored environment file; without the baked default a
# released remote worker stamped every scan as "dev".
ARG SCANNER_VERSION=dev
ARG SCANNER_SOURCE_REVISION=unknown
ENV SCANNER_VERSION=${SCANNER_VERSION}
ENV SHAKERSCAN_BUILD_VERSION=${SCANNER_VERSION}
ENV SHAKERSCAN_SOURCE_REVISION=${SCANNER_SOURCE_REVISION}
RUN mkdir -p /opt/shakerscan && \
    python3 -c 'import json, os, pathlib; p=pathlib.Path("/opt/shakerscan/release-manifest.json"); p.write_text(json.dumps({"schema_version":"shakerscan-release-identity/v1","version":os.environ["SHAKERSCAN_BUILD_VERSION"],"source_revision":os.environ["SHAKERSCAN_SOURCE_REVISION"]},sort_keys=True)+"\n")' && \
    chmod 0444 /opt/shakerscan/release-manifest.json

# Default worker. Keep the package install independent of the commit-bearing
# manifest. No layer containing Nmap is an ancestor of worker-no-nmap.
FROM worker-base AS worker
LABEL org.shakerscan.worker.nmap="present"
RUN --mount=type=bind,source=scanner/apt_install.sh,target=/tmp/apt_install.sh,ro \
    sh /tmp/apt_install.sh nmap
COPY api/capabilities /app/capabilities
RUN --network=none --mount=type=bind,source=scripts/verify_worker_image.py,target=/tmp/verify_worker_image.py,ro \
    PYTHONPATH=/app python3 -B /tmp/verify_worker_image.py present
ARG SCANNER_VERSION=dev
ARG SCANNER_SOURCE_REVISION=unknown
ENV SCANNER_VERSION=${SCANNER_VERSION}
ENV SHAKERSCAN_BUILD_VERSION=${SCANNER_VERSION}
ENV SHAKERSCAN_SOURCE_REVISION=${SCANNER_SOURCE_REVISION}
COPY --from=worker-no-nmap /opt/shakerscan/release-manifest.json /opt/shakerscan/release-manifest.json
