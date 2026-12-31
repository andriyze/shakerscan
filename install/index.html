#!/bin/sh
# Hosted bootstrap for https://install.shakerscan.com
# Usage: curl -fsSL https://install.shakerscan.com | sh

set -eu

INSTALL_URL="https://install.shakerscan.com"
CHANNEL_RAW_BASE="https://raw.githubusercontent.com/andriyze/shakerscan/main"
RELEASE_ASSET_ROOT="${SHAKERSCAN_RELEASE_ASSET_ROOT:-https://github.com/andriyze/shakerscan/releases/download}"
REPO_RAW_BASE="${SHAKERSCAN_RAW_BASE:-}"
# Files this installer owns, so an upgrade can remove what the new version retired.
OWNED_MANIFEST_NAME=".shakerscan-installed-files"
INSTALL_VERSION="${SHAKERSCAN_INSTALL_VERSION:-}"
INSTALL_DIR="${SHAKERSCAN_HOME:-$HOME/.shakerscan}"
BIN_DIR="${SHAKERSCAN_BIN_DIR:-$HOME/.local/bin}"
START_AFTER_INSTALL="${SHAKERSCAN_START:-1}"
REMOTE_ACCESS="${SHAKERSCAN_REMOTE:-0}"
INSTALL_STAGE=""
INSTALL_BACKUP=""
# Release manifest the staged downloads are verified against (empty until fetched).
INSTALL_MANIFEST_FILE=""
RUNTIME_MANIFEST_NAME=".shakerscan-runtime-manifest.sha256"

IS_TTY=0
if [ -t 1 ]; then
    IS_TTY=1
fi
if [ "$IS_TTY" = "1" ] && [ -z "${NO_COLOR:-}" ]; then
    C_BLUE="$(printf '\033[0;34m')"
    C_GREEN="$(printf '\033[0;32m')"
    C_YELLOW="$(printf '\033[1;33m')"
    C_RED="$(printf '\033[0;31m')"
    C_BOLD="$(printf '\033[1m')"
    C_DIM="$(printf '\033[2m')"
    C_NC="$(printf '\033[0m')"
else
    C_BLUE=""
    C_GREEN=""
    C_YELLOW=""
    C_RED=""
    C_BOLD=""
    C_DIM=""
    C_NC=""
fi

say() {
    printf '%s\n' "$*"
}

print_box() {
    title="$1"
    color="${2:-$C_BLUE}"
    inner_width=42
    title_len="${#title}"
    if [ "$title_len" -ge "$inner_width" ]; then
        left_pad=0
        right_pad=0
    else
        pad_total=$((inner_width - title_len))
        left_pad=$((pad_total / 2))
        right_pad=$((pad_total - left_pad))
    fi
    printf '%s╔══════════════════════════════════════════╗%s\n' "$color" "$C_NC"
    printf '%s║%*s%s%*s║%s\n' "$color" "$left_pad" "" "$title" "$right_pad" "" "$C_NC"
    printf '%s╚══════════════════════════════════════════╝%s\n' "$color" "$C_NC"
}

fail() {
    if [ "${IS_TTY:-0}" = "1" ] && [ "${download_progress_active:-0}" = "1" ]; then
        printf '\n'
        download_progress_active=0
    fi
    printf '%sError:%s %s\n' "${C_RED:-}" "${C_NC:-}" "$*" >&2
    exit 1
}

have() {
    command -v "$1" >/dev/null 2>&1
}

sha256_of() {
    if have sha256sum; then
        sha256sum "$1" | awk '{print $1}'
    elif have shasum; then
        shasum -a 256 "$1" | awk '{print $1}'
    elif have openssl; then
        openssl dgst -sha256 "$1" | awk '{print $NF}'
    else
        fail "no SHA-256 tool found (need sha256sum, shasum, or openssl)"
    fi
}

# Every runtime file must match the digest the release candidate was certified with. A file the
# manifest does not list is refused outright: a moved tag or a CDN serving another revision must
# never produce a mixed install.
verify_manifest_entry() {
    entry_path="$1"
    entry_file="$2"
    expected="$(awk -v p="$entry_path" '$2 == p {print $1; exit}' "$INSTALL_MANIFEST_FILE")"
    [ -n "$expected" ] || fail "release manifest does not list $entry_path; refusing an unverified file"
    actual="$(sha256_of "$entry_file")"
    [ "$actual" = "$expected" ] || \
        fail "$entry_path does not match the release manifest (expected $expected, got $actual)"
}

run_sudo() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
    elif have sudo; then
        sudo "$@"
    else
        return 1
    fi
}

detect_package_manager() {
    if have apt-get; then
        echo apt
    elif have dnf; then
        echo dnf
    elif have yum; then
        echo yum
    elif have pacman; then
        echo pacman
    elif have zypper; then
        echo zypper
    elif have apk; then
        echo apk
    else
        echo ""
    fi
}

install_bootstrap_deps() {
    missing=""
    for dep in bash curl; do
        if ! have "$dep"; then
            missing="$missing $dep"
        fi
    done

    if [ -z "$missing" ]; then
        return 0
    fi

    manager="$(detect_package_manager)"
    [ -n "$manager" ] || fail "missing required tools:$missing. Install bash and curl, then re-run $INSTALL_URL"

    say "Installing bootstrap tools:$missing"
    case "$manager" in
        apt)
            run_sudo apt-get update
            run_sudo apt-get install -y bash curl ca-certificates
            ;;
        dnf|yum)
            run_sudo "$manager" -y install bash curl ca-certificates
            ;;
        pacman)
            run_sudo pacman -Sy --needed --noconfirm bash curl ca-certificates
            ;;
        zypper)
            run_sudo zypper --non-interactive install bash curl ca-certificates
            ;;
        apk)
            run_sudo apk add bash curl ca-certificates
            ;;
        *)
            fail "unsupported package manager for bootstrap tools: $manager"
            ;;
    esac
}

download_count=0
download_total=0
download_progress_active=0
download() {
    src="$1"
    dst="$2"
    case "$dst" in
        "$INSTALL_DIR"/*)
            [ -n "$INSTALL_STAGE" ] || fail "installer staging directory is unavailable"
            relative="${dst#"$INSTALL_DIR"/}"
            staged_dst="$INSTALL_STAGE/$relative"
            mkdir -p "$(dirname "$staged_dst")"
            ;;
        *)
            fail "refusing to download outside the installation directory"
            ;;
    esac
    tmp="${staged_dst}.tmp"
    if ! curl -fsSL --proto '=https,file' --proto-redir '=https' --tlsv1.2 "$src" -o "$tmp"; then
        rm -f "$tmp"
        fail "failed to download $src"
    fi
    if [ -n "${INSTALL_MANIFEST_FILE:-}" ]; then
        case "$src" in
            "$REPO_RAW_BASE"/*) verify_manifest_entry "${src#"$REPO_RAW_BASE"/}" "$tmp" ;;
        esac
    fi
    mv "$tmp" "$staged_dst"
    # Record what this version owns. Committing with an overlaying copy left files behind that a
    # later release no longer ships -- an upgrade kept retired command files that then looked
    # installed and supported. Only paths a previous installer wrote are ever removed, so operator
    # data in the same tree (results, .env, backups) is never touched.
    printf '%s\n' "$relative" >> "$INSTALL_STAGE/$OWNED_MANIFEST_NAME"
    download_count=$((${download_count:-0} + 1))
    if [ "${IS_TTY:-0}" = "1" ]; then
        download_progress_active=1
        if [ "${download_total:-0}" -gt 0 ]; then
            printf '\r  Downloading & verifying runtime files... %d/%d\033[K' "$download_count" "$download_total"
        else
            printf '\r  Downloading & verifying runtime files... %d\033[K' "$download_count"
        fi
    fi
}

finish_download_progress() {
    if [ "${IS_TTY:-0}" = "1" ] && [ "${download_progress_active:-0}" = "1" ]; then
        printf '\r  %sVerified %d runtime files against the release manifest.%s\033[K\n' "${C_GREEN:-}" "${download_count:-0}" "${C_NC:-}"
        download_progress_active=0
    else
        say "  Verified ${download_count:-0} runtime files against the release manifest."
    fi
}

cleanup_install_stage() {
    if [ -n "$INSTALL_STAGE" ] && [ -d "$INSTALL_STAGE" ]; then
        rm -rf -- "$INSTALL_STAGE"
    fi
    if [ -n "$INSTALL_BACKUP" ] && [ -d "$INSTALL_BACKUP" ] && [ ! -d "$INSTALL_DIR" ]; then
        mv -- "$INSTALL_BACKUP" "$INSTALL_DIR"
    fi
}

prune_retired_files() {
    # The previous manifest must be read from the copy taken BEFORE the commit: `cp -R` overwrites
    # it with the new one, after which previous and staged are identical and nothing is ever pruned.
    previous="$1"
    staged="$INSTALL_STAGE/$OWNED_MANIFEST_NAME"
    [ -f "$staged" ] || return 0
    # Also migrate pre-manifest installs and agent-workspace leftovers. A stale
    # CLAUDE.md can shadow the current AGENTS.md or retain an old instance note.
    # Retire only this top-level instruction file, in the candidate tree; keep
    # its bytes (or symlink) under a non-loaded name so local edits are not lost.
    if ! grep -Fxq -- 'CLAUDE.md' "$staged"; then
        legacy_guide="$INSTALL_STAGE/CLAUDE.md"
        if [ -f "$legacy_guide" ] || [ -L "$legacy_guide" ]; then
            retired_guide="$(mktemp "$INSTALL_STAGE/.shakerscan-retired-CLAUDE.XXXXXX")"
            mv -f -- "$legacy_guide" "$retired_guide"
        fi
    fi
    [ -f "$previous" ] || return 0
    while IFS= read -r retired_relative; do
        [ -n "$retired_relative" ] || continue
        # Refuse anything that could escape the installation directory, whatever a previous
        # manifest happens to contain.
        case "$retired_relative" in
            /*|*..*) continue ;;
        esac
        if ! grep -Fxq -- "$retired_relative" "$staged"; then
            rm -f -- "$INSTALL_STAGE/$retired_relative"
        fi
    done < "$previous"
}

cleanup_activated_rollback() {
    # Only the backup made by this activation, and only after the new tree exists.
    # Never run privileged cleanup on an operator-supplied directory or symlink.
    [ "$INSTALL_BACKUP" = "${INSTALL_DIR}.shakerscan-rollback.$$" ] || return 0
    [ -d "$INSTALL_DIR" ] && [ ! -L "$INSTALL_DIR" ] || return 0
    [ -d "$INSTALL_BACKUP" ] && [ ! -L "$INSTALL_BACKUP" ] || return 0
    cleanup_image=""
    # Capture a local immutable image before rm removes the old lock file. No pull,
    # registry access, shell sourcing of .env, or Docker socket in the container.
    if command -v docker >/dev/null 2>&1; then
        for cleanup_lock in "$INSTALL_BACKUP/release-image-lock.env" "$INSTALL_DIR/release-image-lock.env"; do
            [ -f "$cleanup_lock" ] && [ ! -L "$cleanup_lock" ] || continue
            cleanup_candidate="$(sed -n 's/^API_IMAGE=//p' "$cleanup_lock")"
            if printf '%s\n' "$cleanup_candidate" | grep -Eq '^[a-z0-9][a-z0-9./:_-]*@sha256:[0-9a-f]{64}$' && \
                [ "$(printf '%s\n' "$cleanup_candidate" | wc -l | tr -d ' ')" = 1 ] && \
                docker image inspect "$cleanup_candidate" >/dev/null 2>&1; then
                cleanup_image="$cleanup_candidate"
                break
            fi
        done
    fi
    if rm -rf -- "$INSTALL_BACKUP" 2>/dev/null; then
        return 0
    fi
    # Containers can leave root-owned result directories in the previous tree.
    # Bind only that obsolete tree; do not chown/delete the activated installation.
    case "$INSTALL_BACKUP" in *,*) cleanup_image="" ;; esac
    if [ -n "$cleanup_image" ] && [ ! -L "$INSTALL_BACKUP" ] && \
        docker run --rm --pull=never --network none --user 0:0 --read-only \
            --cap-drop ALL --cap-add DAC_OVERRIDE --security-opt no-new-privileges \
            --mount "type=bind,src=$INSTALL_BACKUP,dst=/rollback" \
            --entrypoint /bin/sh "$cleanup_image" \
            -c 'find /rollback -xdev -depth -mindepth 1 -delete' >/dev/null 2>&1 && \
        rmdir -- "$INSTALL_BACKUP" 2>/dev/null; then
        return 0
    fi
    # Activation succeeded. Keep an explicit recovery path rather than failing
    # the upgrade or printing dozens of per-file Permission denied messages.
    printf 'Warning: installation updated; old rollback files remain at %s (cleanup needs a local pinned API image and Docker permission).\n' "$INSTALL_BACKUP" >&2
}

commit_staged_downloads() {
    [ -n "$INSTALL_STAGE" ] && [ -d "$INSTALL_STAGE" ] || \
        fail "installer staging directory is unavailable"
    previous_manifest="$INSTALL_STAGE/.previous-owned-files"
    if [ -f "$INSTALL_DIR/$OWNED_MANIFEST_NAME" ]; then
        cp "$INSTALL_DIR/$OWNED_MANIFEST_NAME" "$previous_manifest"
    fi
    # Retired installer-owned files are removed from the candidate tree. Operator-owned state was
    # copied into that tree before downloads began and is never named by this manifest.
    prune_retired_files "$previous_manifest"
    rm -f -- "$previous_manifest"

    # Activate one complete tree. The previous installation remains available as a rollback tree
    # until the candidate rename succeeds, so a failed activation never leaves a mixed release.
    INSTALL_BACKUP="${INSTALL_DIR}.shakerscan-rollback.$$"
    [ ! -e "$INSTALL_BACKUP" ] || fail "installer rollback path already exists"
    if [ -d "$INSTALL_DIR" ]; then
        mv -- "$INSTALL_DIR" "$INSTALL_BACKUP"
    else
        INSTALL_BACKUP=""
    fi
    if ! mv -- "$INSTALL_STAGE" "$INSTALL_DIR"; then
        if [ -n "$INSTALL_BACKUP" ] && [ -d "$INSTALL_BACKUP" ]; then
            mv -- "$INSTALL_BACKUP" "$INSTALL_DIR"
        fi
        fail "failed to activate the staged installation"
    fi
    INSTALL_STAGE=""
    if [ -n "$INSTALL_BACKUP" ] && [ -d "$INSTALL_BACKUP" ]; then
        cleanup_activated_rollback
    fi
    INSTALL_BACKUP=""
}

add_path_to_profile() {
    profile="$1"
    [ -n "$profile" ] || return 0

    if [ -f "$profile" ] && grep -F "# >>> shakerscan path >>>" "$profile" >/dev/null 2>&1 && grep -F "$BIN_DIR" "$profile" >/dev/null 2>&1; then
        return 0
    fi

    mkdir -p "$(dirname "$profile")"
    touch "$profile"
    {
        printf '\n'
        printf '%s\n' '# >>> shakerscan path >>>'
        printf '%s\n' 'case ":$PATH:" in'
        printf '  *":%s:"*) ;;\n' "$BIN_DIR"
        printf '  *) export PATH="%s:$PATH" ;;\n' "$BIN_DIR"
        printf '%s\n' 'esac'
        printf '%s\n' '# <<< shakerscan path <<<'
    } >> "$profile"
    say "Added $BIN_DIR to PATH in $profile"
}

install_path_profiles() {
    shell_name=""
    if [ -n "${SHELL:-}" ]; then
        shell_name="$(basename "$SHELL")"
    fi

    add_path_to_profile "$HOME/.profile"

    case "$shell_name" in
        bash)
            add_path_to_profile "$HOME/.bashrc"
            ;;
        zsh)
            add_path_to_profile "$HOME/.zshrc"
            ;;
        fish)
            fish_profile="$HOME/.config/fish/config.fish"
            if [ ! -f "$fish_profile" ] || ! grep -F "# >>> shakerscan path >>>" "$fish_profile" >/dev/null 2>&1 || ! grep -F "$BIN_DIR" "$fish_profile" >/dev/null 2>&1; then
                mkdir -p "$(dirname "$fish_profile")"
                touch "$fish_profile"
                {
                    printf '\n'
                    printf '%s\n' '# >>> shakerscan path >>>'
                    printf 'fish_add_path "%s"\n' "$BIN_DIR"
                    printf '%s\n' '# <<< shakerscan path <<<'
                } >> "$fish_profile"
                say "Added $BIN_DIR to PATH in $fish_profile"
            fi
            ;;
    esac

    if [ -f "$HOME/.bashrc" ] && [ "$shell_name" != "bash" ]; then
        add_path_to_profile "$HOME/.bashrc"
    fi

    if [ -f "$HOME/.zshrc" ] && [ "$shell_name" != "zsh" ]; then
        add_path_to_profile "$HOME/.zshrc"
    fi
}

PATH_NEEDS_ACTIVATION=0

install_command() {
    release_image_tag="$(tr -d '[:space:]' < "$INSTALL_DIR/VERSION")"
    case "$release_image_tag" in
        ""|*[!A-Za-z0-9._-]*)
            fail "downloaded VERSION is not a safe Docker image tag"
            ;;
    esac
    mkdir -p "$BIN_DIR"
    launcher="$BIN_DIR/shakerscan"
    if [ -f "$launcher" ] && ! grep -q 'scanner.sh" "\$@"' "$launcher" 2>/dev/null; then
        # A client build of the shakerscan command (pipx, uv, or Homebrew) already owns this
        # path. It hands engine subcommands to this install (SHAKERSCAN_HOME, default
        # ~/.shakerscan), so keep it rather than replace it with the launcher shim.
        say "Kept the existing shakerscan client at $launcher; it runs engine commands from $INSTALL_DIR"
    else
    cat > "$launcher" <<EOF
#!/bin/sh
: "\${SCANNER_IMAGE_TAG:=$release_image_tag}"
export SCANNER_IMAGE_TAG
use_release_image_lock=1
for arg in "\$@"; do
    case "\$arg" in
        --image-tag|--image-tag=*) use_release_image_lock=0 ;;
    esac
done
if [ "\$use_release_image_lock" = "1" ] && [ "\${SHAKERSCAN_DISABLE_IMAGE_LOCK:-0}" != "1" ] && [ -f "$INSTALL_DIR/release-image-lock.env" ]; then
    while IFS='=' read -r key value; do
        case "\$key" in
            SCANNER_IMAGE|API_IMAGE|UI_IMAGE)
                case "\$value" in
                    *@sha256:????????????????????????????????????????????????????????????????) export "\$key=\$value" ;;
                    *) printf 'Invalid release image lock for %s\n' "\$key" >&2; exit 1 ;;
                esac
                ;;
            SIGNER_IMAGE|MODEL_INTAKE_IMAGE|RUNTIME_MANIFEST_SHA256|''|'#'*) ;;
            *) printf 'Unsupported release image lock key: %s\n' "\$key" >&2; exit 1 ;;
        esac
    done < "$INSTALL_DIR/release-image-lock.env"
fi
exec "$INSTALL_DIR/scanner.sh" "\$@"
EOF
    chmod +x "$launcher"
    fi

    case ":$PATH:" in
        *":$BIN_DIR:"*) ;;
        *)
            PATH_NEEDS_ACTIVATION=1
            install_path_profiles
            ;;
    esac
}

# Prefer the bare shakerscan command only when it resolves to this install's
# launcher; otherwise fall back to the absolute path so copied commands work.
sk() {
    resolved="$(command -v shakerscan 2>/dev/null || true)"
    if [ "$resolved" = "$BIN_DIR/shakerscan" ]; then
        printf 'shakerscan'
    else
        printf '%s' "$BIN_DIR/shakerscan"
    fi
}

print_path_activation() {
    [ "$PATH_NEEDS_ACTIVATION" = "1" ] || return 0
    say "Activate the 'shakerscan' command in THIS terminal (new shells already have it):"
    say "  export PATH=\"$BIN_DIR:\$PATH\""
    say ""
}

# Resolve numeric Compose port settings without sourcing .env. Skip quoted
# multiline values as a unit so their contents cannot override a port.
dotenv_port() {
    [ -f "$1" ] && [ -r "$1" ] || return 0
    LC_ALL=C awk -v key="$2" '
        function closing(s, q,    i) {
            for (i = 1; i <= length(s); i++) {
                if (q == "\"" && substr(s, i, 1) == "\\") i++
                else if (substr(s, i, 1) == q) return i
            }
            return 0
        }
        # Keep at most six digits. A sixth (zero) digit preserves the
        # width of padded fragments: 1 followed by 000001 must not become 11.
        function digits(v) {
            if (v !~ /^[0-9]*$/) return "invalid"
            if (length(v) <= 5) return v
            if (substr(v, 1, length(v) - 5) !~ /^0+$/) return "invalid"
            return substr(v, length(v) - 5)
        }
        # Walk the selected branches in place, without recursion. Skip
        # unselected arguments as balanced text. Never reparse variable data.
        function expand(s,    out, i, c, depth, skip, braced, start, name, missing, v, op) {
            i = 1
            while (i <= length(s)) {
                c = substr(s, i++, 1)
                if (skip) {
                    if (c == "$" && substr(s, i, 1) == "{") { skip++; i++ }
                    else if (c == "}") skip--
                    continue
                }
                if (c == "}" && depth) {
                    depth--
                    continue
                }
                if (c != "$") {
                    out = digits(out c)
                    if (out == "invalid") return out
                    continue
                }
                braced = substr(s, i, 1) == "{"
                if (braced) i++
                start = i
                if (substr(s, i, 1) !~ /[A-Za-z_]/) return "invalid"
                while (substr(s, i, 1) ~ /[A-Za-z_0-9]/) i++
                name = substr(s, start, i - start)
                missing = !(name in ENVIRON) && !(name in values)
                v = missing ? "" : ((name in ENVIRON) ? ENVIRON[name] : values[name])
                if (braced) {
                    op = substr(s, i++, 1)
                    if (op == ":") {
                        if (v == "") missing = 1
                        op = substr(s, i++, 1)
                        if (op == "}") return "invalid"
                    }
                    if (op != "}") {
                        if (op !~ /^[-+?]$/ || (op == "?" && missing)) return "invalid"
                        if ((op == "-" && missing) || (op == "+" && !missing)) {
                            depth++
                            continue
                        }
                        if (op == "+") v = ""
                        skip = 1
                    }
                }
                out = digits(out v)
                if (out == "invalid") return out
            }
            return (depth || skip) ? "invalid" : out
        }
        NR == 1 { sub(/^\357\273\277/, "") }
        multiline != "" {
            if (closing($0, multiline)) multiline = ""
            next
        }
        {
            sub(/^[[:space:]]*/, "")
            sub(/^export[[:space:]]+/, "")
            # Unrelated keys (including Unicode and bracketed keys) can
            # introduce quoted blocks. Only exact names are used for ports.
            if (!match($0, /^[^[:space:]#:=]+[[:space:]]*[:=][[:space:]]*/)) next
            value = substr($0, RLENGTH + 1)
            name = substr($0, 1, RLENGTH)
            sub(/[[:space:]:=].*$/, "", name)
            quote = substr(value, 1, 1)
            if (quote == "\"" || quote == "\047") {
                value = substr(value, 2)
                endpos = closing(value, quote)
                if (!endpos) {
                    # A multiline value contains at least the newline.
                    multiline = quote
                    values[name] = "invalid"
                    next
                }
                value = substr(value, 1, endpos - 1)
            } else {
                if (value ~ /^#/) value = ""
                else sub(/[[:space:]]+#.*$/, "", value)
                sub(/[[:space:]]+$/, "", value)
            }
            values[name] = quote == "\047" ? digits(value) : expand(value)
        }
        END {
            v = values[key]
            if (v ~ /^[0-9]+$/ && v + 0 > 0 && v + 0 <= 65535) print v + 0
        }
    ' "$1"
}

dotenv_host() {
    [ -f "$1" ] && [ -r "$1" ] || return 0
    LC_ALL=C awk -v key="$2" '
        function closing(s, q,    i) {
            for (i = 1; i <= length(s); i++) {
                if (q == "\"" && substr(s, i, 1) == "\\") i++
                else if (substr(s, i, 1) == q) return i
            }
            return 0
        }
        NR == 1 { sub(/^\357\273\277/, "") }
        { sub(/\r$/, "") }
        multiline != "" {
            if (closing($0, multiline)) multiline = ""
            next
        }
        {
            sub(/^[[:space:]]*/, "")
            sub(/^export[[:space:]]+/, "")
            if (!match($0, /^[^[:space:]#:=]+[[:space:]]*[:=][[:space:]]*/)) next
            name = substr($0, 1, RLENGTH)
            sub(/[[:space:]:=].*$/, "", name)
            value = substr($0, RLENGTH + 1)
            q = substr(value, 1, 1)
            if (q == "\"" || q == "\047") {
                rest = substr(value, 2)
                endpos = closing(rest, q)
                if (!endpos) {
                    multiline = q
                    next
                }
                value = substr(rest, 1, endpos - 1)
            } else {
                if (value ~ /^#/) value = ""
                else sub(/[[:space:]]+#.*$/, "", value)
                sub(/[[:space:]]+$/, "", value)
            }
            if (name == key) found = value
        }
        END { if (found != "") print found }
    ' "$1"
}

print_next_steps() {
    started="${1:-1}"
    SHAKERSCAN_UI_PORT="${SHAKERSCAN_UI_PORT:-$(dotenv_port "$INSTALL_DIR/.env" SHAKERSCAN_UI_PORT)}"
    SHAKERSCAN_API_PORT="${SHAKERSCAN_API_PORT:-$(dotenv_port "$INSTALL_DIR/.env" SHAKERSCAN_API_PORT)}"
    persisted_host="${SHAKERSCAN_PUBLIC_HOST:-$(dotenv_host "$INSTALL_DIR/.env" SHAKERSCAN_PUBLIC_HOST)}"
    if [ -z "$persisted_host" ]; then
        persisted_host="${SHAKERSCAN_BIND_HOST:-$(dotenv_host "$INSTALL_DIR/.env" SHAKERSCAN_BIND_HOST)}"
    fi
    display_host="localhost"
    if [ -n "$persisted_host" ] && [ "$persisted_host" != "127.0.0.1" ] && [ "$persisted_host" != "localhost" ] && [ "$persisted_host" != "::1" ] && [ "$persisted_host" != "0.0.0.0" ]; then
        display_host="$persisted_host"
    fi
    say ""
    if [ "$started" != "1" ]; then
        if [ "$IS_UPDATE" = "1" ]; then
            print_box "ShakerScan Updated" "$C_GREEN"
        else
            print_box "ShakerScan Installed" "$C_GREEN"
        fi
        say ""
        print_path_activation
        say "Start ShakerScan when ready:"
        say "  $(sk) start            # local (UI on http://${display_host}:${SHAKERSCAN_UI_PORT:-3000})"
        say "  $(sk) start --remote   # VPS access over Tailscale"
        say ""
        say "Once running, drive it with an AI agent or the CLI:"
        say "  $(sk) agent            # auto-detects codex, claude, opencode, pi, omp, or agy"
        say "  $(sk) opencode         # shorthand for '$(sk) agent opencode' (works for any agent)"
        say "  $(sk) scan https://example.com"
        say "  $(sk) status"
        say ""
        say "Docs & environment:  $(sk) env   |   $INSTALL_DIR/README.md"
        say ""
        return 0
    fi

    if [ "$IS_UPDATE" = "1" ]; then
        print_box "ShakerScan Updated" "$C_GREEN"
        say ""
        print_path_activation
        if [ -n "$EXISTING_VERSION" ] && [ "$EXISTING_VERSION" != "$release_version" ]; then
            say "Updated from v${EXISTING_VERSION} to v${release_version} in $INSTALL_DIR."
        else
            say "Running ShakerScan v${release_version} from $INSTALL_DIR."
        fi
        say ""
        if [ "$REMOTE_ACCESS" = "1" ]; then
            say "  UI:     open the remote URL printed above"
        else
            say "  UI:     http://${display_host}:${SHAKERSCAN_UI_PORT:-3000}"
            say "  API:    http://${display_host}:${SHAKERSCAN_API_PORT:-8080}"
        fi
        say "  Agent:  $(sk) agent        # codex, claude, opencode, pi, omp, or agy"
        say "  Check:  $(sk) status       # service health & worker fleet"
        say ""
        return 0
    fi

    print_box "ShakerScan is Ready" "$C_GREEN"
    say ""
    print_path_activation
    say "1) Drive it with an AI agent (recommended) - ask in plain English:"
    say "     $(sk) agent        # auto-detects codex, claude, opencode, pi, omp, or agy"
    say "     $(sk) opencode     # or: codex, claude, pi, omp, agy"
    say ""
    say "   Try asking:"
    say "     \"Scan https://example.com and summarize the findings\""
    say "     \"Show me active critical and high findings\""
    say "     \"Run a Hunt on my authorized staging target\""
    say "     \"Red team my chatbot API with AI Gate smoke tests\""
    say ""
    say "2) Or run it yourself from the CLI & Web UI:"
    say "     $(sk) scan https://example.com   # default passive Scan"
    say "     $(sk) status                     # health, workers & URLs"
    say "     $(sk) stop                       # stop all services"
    say ""
    if [ "$REMOTE_ACCESS" = "1" ]; then
        say "   Remote mode is on - open the UI from your laptop using the URL printed above."
    else
        say "   Web UI:  http://${display_host}:${SHAKERSCAN_UI_PORT:-3000}"
        say "   (On a remote server? Run:  $(sk) start --remote)"
    fi
    say ""
    say "Optional: add AI_API_KEY to $INSTALL_DIR/.env for AI-assisted analysis"
    say "Docs & environment:  $(sk) env   |   $INSTALL_DIR/README.md"
    say ""
}

install_bootstrap_deps

# Installer sources must be HTTPS (or a local file:// tree for development). A plain-HTTP base
# would let anyone on the network path replace the files this installer verifies and runs.
for base in "$REPO_RAW_BASE" "$RELEASE_ASSET_ROOT"; do
    case "$base" in
        ""|https://*|file://*) ;;
        *) fail "installer source must be an https:// or file:// URL: $base" ;;
    esac
done

# The stable install channel advances only after every release image exists.
# Runtime files are then downloaded from the matching immutable tag, avoiding
# both unpublished-image windows and main-vs-image source skew. A custom raw
# base remains an explicit development/testing escape hatch.
if [ -z "$REPO_RAW_BASE" ]; then
    if [ -n "$INSTALL_VERSION" ]; then
        if ! printf '%s' "$INSTALL_VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.-]+)?$'; then
            fail "SHAKERSCAN_INSTALL_VERSION must be a release version such as 0.8.18"
        fi
        selected_version="$INSTALL_VERSION"
    else
        stable_raw="$(curl -fsSL --proto '=https,file' --proto-redir '=https' --tlsv1.2 "$CHANNEL_RAW_BASE/install/STABLE_VERSION")" || \
            fail "failed to resolve the stable ShakerScan release channel"
        selected_version="$(printf '%s' "$stable_raw" | tr -d '[:space:]')"
        case "$selected_version" in
            ""|*[!0-9A-Za-z._-]*) fail "stable release channel returned an unsafe version" ;;
        esac
    fi
    REPO_RAW_BASE="https://raw.githubusercontent.com/andriyze/shakerscan/v${selected_version}"
    # This file carries THIS revision's file manifest, which does not describe another release's
    # tree: pointing it at another tag makes it request files that do not exist there. Whether the
    # stable channel or SHAKERSCAN_INSTALL_VERSION selected the version, hand over to that version's
    # own installer -- the same handover install/bootstrap.sh performs -- so the manifest and the
    # tree always come from one revision. A pinned rollback served from the hosted (current)
    # installer used to install the current manifest from the old tag and fail on every file the
    # old release does not have. SHAKERSCAN_RAW_BASE is the recursion guard: the delegated
    # installer sees it set and installs instead of resolving again.
    delegate="$(mktemp "${TMPDIR:-/tmp}/shakerscan-installer.XXXXXX")" || \
        fail "failed to create a temporary file for the release installer"
    if ! curl -fsSL --proto '=https,file' --proto-redir '=https' --tlsv1.2 "$REPO_RAW_BASE/install/index.sh" -o "$delegate"; then
        rm -f -- "$delegate"
        fail "failed to download the v${selected_version} installer"
    fi
    SHAKERSCAN_INSTALL_VERSION="$selected_version" \
    SHAKERSCAN_RAW_BASE="$REPO_RAW_BASE" \
        sh "$delegate" "$@"
    delegate_status=$?
    rm -f -- "$delegate"
    exit "$delegate_status"
fi

EXISTING_VERSION=""
IS_UPDATE=0
if [ -f "$INSTALL_DIR/VERSION" ]; then
    EXISTING_VERSION="$(tr -d '[:space:]' < "$INSTALL_DIR/VERSION" 2>/dev/null || true)"
    IS_UPDATE=1
elif [ -f "$INSTALL_DIR/$OWNED_MANIFEST_NAME" ]; then
    IS_UPDATE=1
fi

TARGET_VERSION="$INSTALL_VERSION"
if [ -z "$TARGET_VERSION" ]; then
    case "$REPO_RAW_BASE" in
        https://raw.githubusercontent.com/andriyze/shakerscan/v*)
            TARGET_VERSION="${REPO_RAW_BASE#https://raw.githubusercontent.com/andriyze/shakerscan/v}"
            ;;
    esac
fi

print_box "ShakerScan - Open Source Edition" "$C_BLUE"
say ""
if [ "$IS_UPDATE" = "1" ]; then
    if [ -n "$EXISTING_VERSION" ] && [ -n "$TARGET_VERSION" ] && [ "$EXISTING_VERSION" != "$TARGET_VERSION" ]; then
        printf '%sUpdating ShakerScan%s (v%s -> v%s)\n' "$C_BOLD" "$C_NC" "$EXISTING_VERSION" "$TARGET_VERSION"
    elif [ -n "$TARGET_VERSION" ]; then
        printf '%sUpdating ShakerScan%s (v%s)\n' "$C_BOLD" "$C_NC" "$TARGET_VERSION"
    else
        printf '%sUpdating ShakerScan%s\n' "$C_BOLD" "$C_NC"
    fi
else
    if [ -n "$TARGET_VERSION" ]; then
        printf '%sInstalling ShakerScan%s v%s\n' "$C_BOLD" "$C_NC" "$TARGET_VERSION"
    else
        printf '%sInstalling ShakerScan%s\n' "$C_BOLD" "$C_NC"
    fi
fi
say "  Directory:  $INSTALL_DIR"
say "  Command:    $BIN_DIR/shakerscan"
case "$REPO_RAW_BASE" in
    https://raw.githubusercontent.com/andriyze/shakerscan/v*) ;;
    *) say "  Source:     $REPO_RAW_BASE" ;;
esac
say ""

# An install directory is where .env secrets, results/ evidence, and the Docker volumes' recorded
# password live together. Installing into a NEW directory while another directory already owns
# this Compose project's containers or data volume would adopt those volumes, rotate the database
# password out from under the other install, and hide its results/ evidence. Refuse unless the
# operator named the directory (SHAKERSCAN_HOME) or asked to adopt the data explicitly.
refuse_foreign_install() {
    [ -z "${SHAKERSCAN_HOME:-}" ] || return 0
    [ "${SHAKERSCAN_ADOPT_EXISTING_DATA:-0}" != "1" ] || return 0
    [ ! -f "$INSTALL_DIR/$OWNED_MANIFEST_NAME" ] || return 0
    have docker || return 0
    project="${COMPOSE_PROJECT_NAME:-shakerscan}"
    working_dirs="$(docker ps -a --filter "label=com.docker.compose.project=$project" \
        --format '{{.Label "com.docker.compose.project.working_dir"}}' 2>/dev/null \
        | grep -v '^$' | sort -u || true)"
    # Releases before the installer-owned manifest existed can still prove ownership through
    # Compose's recorded working directory. Treat that as an in-place upgrade instead of rejecting
    # the install merely because its data volume already exists.
    if printf '%s\n' "$working_dirs" | grep -Fxq "$INSTALL_DIR"; then
        return 0
    fi
    other_dir="$(printf '%s\n' "$working_dirs" | head -n 1)"
    if [ -n "$other_dir" ]; then
        say "Error: a ShakerScan install already exists in $other_dir (Compose project '$project')." >&2
        say "Installing into $INSTALL_DIR as well would take over that install's Docker volumes and rotate its database password." >&2
        say "Upgrade the existing install in place instead:" >&2
        say "  SHAKERSCAN_HOME=$other_dir sh -c 'curl -fsSL $INSTALL_URL | sh'" >&2
        say "To adopt the data volumes from $INSTALL_DIR anyway (that install's results/ evidence will not be visible here), set SHAKERSCAN_ADOPT_EXISTING_DATA=1." >&2
        exit 1
    fi
    # postgres-data: a release before 2.6 (PostgreSQL 16 data, which this release does not migrate).
    if docker volume inspect "${project}_postgres-cluster" >/dev/null 2>&1 || \
       docker volume inspect "${project}_postgres-data" >/dev/null 2>&1; then
        say "Error: a PostgreSQL data volume for Compose project '$project' already exists, but $INSTALL_DIR is not the install that created it." >&2
        say "If that install lives in another directory, upgrade it in place: SHAKERSCAN_HOME=<that directory> sh -c 'curl -fsSL $INSTALL_URL | sh'" >&2
        say "To adopt the volume from $INSTALL_DIR (its database password will be rotated), set SHAKERSCAN_ADOPT_EXISTING_DATA=1." >&2
        exit 1
    fi
}
refuse_foreign_install

install_parent="$(dirname "$INSTALL_DIR")"
install_name="$(basename "$INSTALL_DIR")"
mkdir -p "$install_parent"
# The candidate and live tree are siblings on one filesystem, which makes activation a rename.
INSTALL_STAGE="$(mktemp -d "$install_parent/.${install_name}.install.XXXXXX")"
trap cleanup_install_stage EXIT HUP INT TERM
if [ -d "$INSTALL_DIR" ]; then
    cp -a "$INSTALL_DIR/." "$INSTALL_STAGE/"
fi
mkdir -p "$INSTALL_STAGE/db" "$INSTALL_STAGE/results" "$INSTALL_STAGE/scripts" "$INSTALL_STAGE/api/scan" "$INSTALL_STAGE/api/runtime"
mkdir -p "$INSTALL_STAGE/scanner/scanner_tools"
mkdir -p "$INSTALL_STAGE/skills/ai-security-session/agents" "$INSTALL_STAGE/skills/ai-security-session/references"
mkdir -p "$INSTALL_STAGE/skills/content-discovery/agents" "$INSTALL_STAGE/skills/content-discovery/references"
mkdir -p "$INSTALL_STAGE/skills/device-hunt/agents" "$INSTALL_STAGE/skills/device-hunt/references"
mkdir -p "$INSTALL_STAGE/skills/device-triage/agents" "$INSTALL_STAGE/skills/hunt/agents"
mkdir -p "$INSTALL_STAGE/skills/js-analyze/agents" "$INSTALL_STAGE/skills/js-analyze/references"
mkdir -p "$INSTALL_STAGE/skills/review-skills/agents" "$INSTALL_STAGE/skills/research-agent/agents"
mkdir -p "$INSTALL_STAGE/skills/shakerscan/agents" "$INSTALL_STAGE/skills/shakerscan/references"
mkdir -p "$INSTALL_STAGE/skills/web/core"
mkdir -p "$INSTALL_STAGE/.claude/agents" "$INSTALL_STAGE/.claude/commands" "$INSTALL_STAGE/.claude/hooks"
touch "$INSTALL_STAGE/.env"
: > "$INSTALL_STAGE/$OWNED_MANIFEST_NAME"

# Docker created this path as a directory on affected 0.8.x installs when the
# bind-mounted signer-role script was absent. Repair the copied candidate before
# downloading the replacement: downloading first would move the file *inside*
# the directory and make the legacy path non-empty and impossible to remove.
if [ -d "$INSTALL_STAGE/db/configure-model-intake-signer-role.sh" ]; then
    rmdir "$INSTALL_STAGE/db/configure-model-intake-signer-role.sh" || \
        fail "cannot replace non-empty signer role script directory from an earlier broken install"
fi

if [ "$IS_TTY" != "1" ]; then
    say "Downloading ShakerScan runtime files..."
fi
# The manifest is fetched first and every later download is verified against it. Its own digest is
# checked against the published image lock below, so the whole tree is bound to the certified release.
download "$REPO_RAW_BASE/install/MANIFEST.sha256" "$INSTALL_DIR/$RUNTIME_MANIFEST_NAME"
INSTALL_MANIFEST_FILE="$INSTALL_STAGE/$RUNTIME_MANIFEST_NAME"
manifest_entry_count="$(awk 'NF { count++ } END { print count + 0 }' "$INSTALL_MANIFEST_FILE")" || \
    fail "cannot read release manifest"
[ "$manifest_entry_count" -gt 0 ] || fail "release manifest is empty"
download_total=$((manifest_entry_count + 2))
download "$REPO_RAW_BASE/scanner.sh" "$INSTALL_DIR/scanner.sh"
download "$REPO_RAW_BASE/scripts/target_upgrade_backup.sh" "$INSTALL_DIR/scripts/target_upgrade_backup.sh"
download "$REPO_RAW_BASE/scripts/upgrade_safety.sh" "$INSTALL_DIR/scripts/upgrade_safety.sh"
download "$REPO_RAW_BASE/docker-compose.release.yml" "$INSTALL_DIR/docker-compose.release.yml"
download "$REPO_RAW_BASE/docker-compose.worker.yml" "$INSTALL_DIR/docker-compose.worker.yml"
download "$REPO_RAW_BASE/docker-compose.broker-worker.yml" "$INSTALL_DIR/docker-compose.broker-worker.yml"
download "$REPO_RAW_BASE/db/init.sql" "$INSTALL_DIR/db/init.sql"
download "$REPO_RAW_BASE/VERSION" "$INSTALL_DIR/VERSION"
release_version="$(tr -d '[:space:]' < "$INSTALL_STAGE/VERSION")"
download "$RELEASE_ASSET_ROOT/v${release_version}/release-image-lock.env" \
    "$INSTALL_DIR/release-image-lock.env"
for binding in \
    "SCANNER_IMAGE=shakerscan/shakerscan-scanner" \
    "API_IMAGE=shakerscan/shakerscan-api" \
    "UI_IMAGE=shakerscan/shakerscan-ui"; do
    key="${binding%%=*}"
    repository="${binding#*=}"
    value="$(sed -n "s/^${key}=//p" "$INSTALL_STAGE/release-image-lock.env")"
    if ! printf '%s' "$value" | grep -Eq "^${repository}@sha256:[0-9a-f]{64}$"; then
        fail "release image lock is missing an exact ${key} digest"
    fi
done
while IFS='=' read -r lock_key lock_value; do
    case "$lock_key" in
        SCANNER_IMAGE|API_IMAGE|UI_IMAGE|RUNTIME_MANIFEST_SHA256|''|'#'*) ;;
        *) fail "release image lock contains an unsupported key: $lock_key" ;;
    esac
done < "$INSTALL_STAGE/release-image-lock.env"
# The lock is published by the promotion workflow from the certified receipt. Binding the manifest to
# it means the runtime files, the images, and the certification all describe one release.
locked_manifest="$(sed -n 's/^RUNTIME_MANIFEST_SHA256=//p' "$INSTALL_STAGE/release-image-lock.env")"
printf '%s' "$locked_manifest" | grep -Eq '^[0-9a-f]{64}$' || \
    fail "release image lock does not record the runtime manifest digest"
[ "$(sha256_of "$INSTALL_MANIFEST_FILE")" = "$locked_manifest" ] || \
    fail "release manifest does not match the digest published for v${release_version}"
download "$REPO_RAW_BASE/README.md" "$INSTALL_DIR/README.md"
download "$REPO_RAW_BASE/AGENTS.md" "$INSTALL_DIR/AGENTS.md"
download "$REPO_RAW_BASE/.dockerignore" "$INSTALL_DIR/.dockerignore"
download "$REPO_RAW_BASE/install/release-images.json" "$INSTALL_DIR/install/release-images.json"
download "$REPO_RAW_BASE/install/release-images.sh" "$INSTALL_DIR/install/release-images.sh"
download "$REPO_RAW_BASE/scripts/shakerscan_mcp.py" "$INSTALL_DIR/scripts/shakerscan_mcp.py"
download "$REPO_RAW_BASE/scripts/api_cli.py" "$INSTALL_DIR/scripts/api_cli.py"
download "$REPO_RAW_BASE/scripts/api_stream.py" "$INSTALL_DIR/scripts/api_stream.py"
download "$REPO_RAW_BASE/scripts/mcp_ssh_stream.py" "$INSTALL_DIR/scripts/mcp_ssh_stream.py"
download "$REPO_RAW_BASE/scripts/mcp_stdio.py" "$INSTALL_DIR/scripts/mcp_stdio.py"
download "$REPO_RAW_BASE/scripts/mcp_events.py" "$INSTALL_DIR/scripts/mcp_events.py"
download "$REPO_RAW_BASE/scripts/mcp_agent_tools.py" "$INSTALL_DIR/scripts/mcp_agent_tools.py"
download "$REPO_RAW_BASE/scripts/agent_catalog.py" "$INSTALL_DIR/scripts/agent_catalog.py"
download "$REPO_RAW_BASE/scripts/catalog_routes.py" "$INSTALL_DIR/scripts/catalog_routes.py"
download "$REPO_RAW_BASE/scripts/local_planner_adapter.py" "$INSTALL_DIR/scripts/local_planner_adapter.py"
download "$REPO_RAW_BASE/scripts/planner_evals.py" "$INSTALL_DIR/scripts/planner_evals.py"
download "$REPO_RAW_BASE/scripts/fleet_cli.py" "$INSTALL_DIR/scripts/fleet_cli.py"
download "$REPO_RAW_BASE/scripts/fleet_acceptance.py" "$INSTALL_DIR/scripts/fleet_acceptance.py"
download "$REPO_RAW_BASE/scripts/scan_cli.py" "$INSTALL_DIR/scripts/scan_cli.py"
download "$REPO_RAW_BASE/scripts/v2_cli.py" "$INSTALL_DIR/scripts/v2_cli.py"
download "$REPO_RAW_BASE/scripts/hunt_approve.py" "$INSTALL_DIR/scripts/hunt_approve.py"
download "$REPO_RAW_BASE/scripts/person_decision.py" "$INSTALL_DIR/scripts/person_decision.py"
download "$REPO_RAW_BASE/scripts/person_decision_routes.py" "$INSTALL_DIR/scripts/person_decision_routes.py"
download "$REPO_RAW_BASE/scripts/redirect_hint.py" "$INSTALL_DIR/scripts/redirect_hint.py"
download "$REPO_RAW_BASE/scripts/rebuild_scan_report.py" "$INSTALL_DIR/scripts/rebuild_scan_report.py"
download "$REPO_RAW_BASE/api/command_arsenal.py" "$INSTALL_DIR/api/command_arsenal.py"
download "$REPO_RAW_BASE/api/scan/__init__.py" "$INSTALL_DIR/api/scan/__init__.py"
download "$REPO_RAW_BASE/api/scan/action_plan.py" "$INSTALL_DIR/api/scan/action_plan.py"
download "$REPO_RAW_BASE/api/scan/capability_execution.py" "$INSTALL_DIR/api/scan/capability_execution.py"
download "$REPO_RAW_BASE/api/scan/negative_control.py" "$INSTALL_DIR/api/scan/negative_control.py"
download "$REPO_RAW_BASE/api/scan/health_plan.py" "$INSTALL_DIR/api/scan/health_plan.py"
download "$REPO_RAW_BASE/api/scan/plan_errors.py" "$INSTALL_DIR/api/scan/plan_errors.py"
download "$REPO_RAW_BASE/api/scan/capability_result.py" "$INSTALL_DIR/api/scan/capability_result.py"
download "$REPO_RAW_BASE/api/scan/continuation.py" "$INSTALL_DIR/api/scan/continuation.py"
download "$REPO_RAW_BASE/api/scan/execution.py" "$INSTALL_DIR/api/scan/execution.py"
download "$REPO_RAW_BASE/api/scan/external_process.py" "$INSTALL_DIR/api/scan/external_process.py"
download "$REPO_RAW_BASE/api/scan/auth_endpoint_probe.py" "$INSTALL_DIR/api/scan/auth_endpoint_probe.py"
download "$REPO_RAW_BASE/api/scan/finalizer.py" "$INSTALL_DIR/api/scan/finalizer.py"
download "$REPO_RAW_BASE/api/scan/finding_evidence.py" "$INSTALL_DIR/api/scan/finding_evidence.py"
download "$REPO_RAW_BASE/api/scan/posture_findings.py" "$INSTALL_DIR/api/scan/posture_findings.py"
download "$REPO_RAW_BASE/api/scan/severity_calibration.py" "$INSTALL_DIR/api/scan/severity_calibration.py"
download "$REPO_RAW_BASE/api/scan/verification_extension.py" "$INSTALL_DIR/api/scan/verification_extension.py"
download "$REPO_RAW_BASE/api/scan/sqli_concurrency.py" "$INSTALL_DIR/api/scan/sqli_concurrency.py"
download "$REPO_RAW_BASE/api/scan/sqli_stages.py" "$INSTALL_DIR/api/scan/sqli_stages.py"
download "$REPO_RAW_BASE/api/scan/verifier_refusal.py" "$INSTALL_DIR/api/scan/verifier_refusal.py"
download "$REPO_RAW_BASE/api/scan/reachability.py" "$INSTALL_DIR/api/scan/reachability.py"
download "$REPO_RAW_BASE/api/scan/assessment.py" "$INSTALL_DIR/api/scan/assessment.py"
download "$REPO_RAW_BASE/api/scan/redirect_evidence.py" "$INSTALL_DIR/api/scan/redirect_evidence.py"
download "$REPO_RAW_BASE/api/scan/origin_selection.py" "$INSTALL_DIR/api/scan/origin_selection.py"
download "$REPO_RAW_BASE/api/authenticated_assurance/__init__.py" "$INSTALL_DIR/api/authenticated_assurance/__init__.py"
download "$REPO_RAW_BASE/api/authenticated_assurance/models.py" "$INSTALL_DIR/api/authenticated_assurance/models.py"
download "$REPO_RAW_BASE/api/authenticated_assurance/evaluation.py" "$INSTALL_DIR/api/authenticated_assurance/evaluation.py"
download "$REPO_RAW_BASE/api/authenticated_assurance/snapshots.py" "$INSTALL_DIR/api/authenticated_assurance/snapshots.py"
download "$REPO_RAW_BASE/api/authenticated_assurance/snapshot_binding.py" "$INSTALL_DIR/api/authenticated_assurance/snapshot_binding.py"
download "$REPO_RAW_BASE/api/authenticated_assurance/store.py" "$INSTALL_DIR/api/authenticated_assurance/store.py"
download "$REPO_RAW_BASE/api/scan/scoring.py" "$INSTALL_DIR/api/scan/scoring.py"
download "$REPO_RAW_BASE/api/scan/report_rebuild.py" "$INSTALL_DIR/api/scan/report_rebuild.py"
download "$REPO_RAW_BASE/api/scan/surface_manifest.py" "$INSTALL_DIR/api/scan/surface_manifest.py"
download "$REPO_RAW_BASE/api/scan/known_endpoints.py" "$INSTALL_DIR/api/scan/known_endpoints.py"
download "$REPO_RAW_BASE/api/scan/work_manifests.py" "$INSTALL_DIR/api/scan/work_manifests.py"
download "$REPO_RAW_BASE/api/scan/nuclei_template_index.py" "$INSTALL_DIR/api/scan/nuclei_template_index.py"
download "$REPO_RAW_BASE/api/scan/verify_templates.py" "$INSTALL_DIR/api/scan/verify_templates.py"
download "$REPO_RAW_BASE/api/scan/contracts.py" "$INSTALL_DIR/api/scan/contracts.py"
download "$REPO_RAW_BASE/api/runtime/__init__.py" "$INSTALL_DIR/api/runtime/__init__.py"
download "$REPO_RAW_BASE/api/runtime/budget_reservations.py" "$INSTALL_DIR/api/runtime/budget_reservations.py"
download "$REPO_RAW_BASE/api/runtime/budgets.py" "$INSTALL_DIR/api/runtime/budgets.py"
download "$REPO_RAW_BASE/api/runtime/capability_registry.py" "$INSTALL_DIR/api/runtime/capability_registry.py"
download "$REPO_RAW_BASE/api/runtime/product_templates.py" "$INSTALL_DIR/api/runtime/product_templates.py"
download "$REPO_RAW_BASE/api/runtime/auth_refusal.py" "$INSTALL_DIR/api/runtime/auth_refusal.py"
download "$REPO_RAW_BASE/api/runtime/asset_capability_specs.py" "$INSTALL_DIR/api/runtime/asset_capability_specs.py"
download "$REPO_RAW_BASE/api/runtime/investigation_specs.py" "$INSTALL_DIR/api/runtime/investigation_specs.py"
download "$REPO_RAW_BASE/api/runtime/ssh_command_contract.py" "$INSTALL_DIR/api/runtime/ssh_command_contract.py"
download "$REPO_RAW_BASE/api/runtime/hunt_http_contract.py" "$INSTALL_DIR/api/runtime/hunt_http_contract.py"
download "$REPO_RAW_BASE/api/runtime/hunt_http_exchange_contract.py" "$INSTALL_DIR/api/runtime/hunt_http_exchange_contract.py"
download "$REPO_RAW_BASE/api/runtime/request_verify_contract.py" "$INSTALL_DIR/api/runtime/request_verify_contract.py"
download "$REPO_RAW_BASE/api/runtime/origin_pace.py" "$INSTALL_DIR/api/runtime/origin_pace.py"
download "$REPO_RAW_BASE/api/runtime/target_backoff.py" "$INSTALL_DIR/api/runtime/target_backoff.py"
download "$REPO_RAW_BASE/api/runtime/target_friction.py" "$INSTALL_DIR/api/runtime/target_friction.py"
download "$REPO_RAW_BASE/api/runtime/form_prefetch.py" "$INSTALL_DIR/api/runtime/form_prefetch.py"
download "$REPO_RAW_BASE/api/runtime/hunt_scanner_contract.py" "$INSTALL_DIR/api/runtime/hunt_scanner_contract.py"
download "$REPO_RAW_BASE/api/runtime/browser_login_contract.py" "$INSTALL_DIR/api/runtime/browser_login_contract.py"
download "$REPO_RAW_BASE/api/runtime/credentials.py" "$INSTALL_DIR/api/runtime/credentials.py"
download "$REPO_RAW_BASE/api/runtime/approval_policy.py" "$INSTALL_DIR/api/runtime/approval_policy.py"
download "$REPO_RAW_BASE/api/runtime/models.py" "$INSTALL_DIR/api/runtime/models.py"
download "$REPO_RAW_BASE/api/runtime/observation_manifests.py" "$INSTALL_DIR/api/runtime/observation_manifests.py"
download "$REPO_RAW_BASE/api/runtime/receipts.py" "$INSTALL_DIR/api/runtime/receipts.py"
download "$REPO_RAW_BASE/api/runtime/request_shape.py" "$INSTALL_DIR/api/runtime/request_shape.py"
download "$REPO_RAW_BASE/api/runtime/json_fields.py" "$INSTALL_DIR/api/runtime/json_fields.py"
download "$REPO_RAW_BASE/api/runtime/archive_body_masking.py" "$INSTALL_DIR/api/runtime/archive_body_masking.py"
download "$REPO_RAW_BASE/api/runtime/html_outline.py" "$INSTALL_DIR/api/runtime/html_outline.py"
download "$REPO_RAW_BASE/api/runtime/string_escapes.py" "$INSTALL_DIR/api/runtime/string_escapes.py"
download "$REPO_RAW_BASE/api/agent_tools.py" "$INSTALL_DIR/api/agent_tools.py"
download "$REPO_RAW_BASE/api/check_registry.py" "$INSTALL_DIR/api/check_registry.py"
download "$REPO_RAW_BASE/api/http_experiment.py" "$INSTALL_DIR/api/http_experiment.py"
download "$REPO_RAW_BASE/api/secret_store.py" "$INSTALL_DIR/api/secret_store.py"
download "$REPO_RAW_BASE/api/target_address_policy.py" "$INSTALL_DIR/api/target_address_policy.py"
download "$REPO_RAW_BASE/api/action_scope.py" "$INSTALL_DIR/api/action_scope.py"
download "$REPO_RAW_BASE/api/deployment_policy.py" "$INSTALL_DIR/api/deployment_policy.py"
download "$REPO_RAW_BASE/api/target_authorization.py" "$INSTALL_DIR/api/target_authorization.py"
download "$REPO_RAW_BASE/api/scope/__init__.py" "$INSTALL_DIR/api/scope/__init__.py"
download "$REPO_RAW_BASE/api/scope/psl.py" "$INSTALL_DIR/api/scope/psl.py"
download "$REPO_RAW_BASE/api/scope/data/public_suffix_list.dat" "$INSTALL_DIR/api/scope/data/public_suffix_list.dat"
download "$REPO_RAW_BASE/api/scope/data/public_suffix_list.sha256" "$INSTALL_DIR/api/scope/data/public_suffix_list.sha256"
download "$REPO_RAW_BASE/api/targets/__init__.py" "$INSTALL_DIR/api/targets/__init__.py"
download "$REPO_RAW_BASE/api/targets/asset_authority.py" "$INSTALL_DIR/api/targets/asset_authority.py"
download "$REPO_RAW_BASE/api/targets/hunt_authority.py" "$INSTALL_DIR/api/targets/hunt_authority.py"
download "$REPO_RAW_BASE/api/capabilities/__init__.py" "$INSTALL_DIR/api/capabilities/__init__.py"
download "$REPO_RAW_BASE/api/capabilities/http.py" "$INSTALL_DIR/api/capabilities/http.py"
download "$REPO_RAW_BASE/api/capabilities/stealth_http.py" "$INSTALL_DIR/api/capabilities/stealth_http.py"
download "$REPO_RAW_BASE/api/capabilities/auth.py" "$INSTALL_DIR/api/capabilities/auth.py"
download "$REPO_RAW_BASE/api/capabilities/authentication_proof.py" "$INSTALL_DIR/api/capabilities/authentication_proof.py"
download "$REPO_RAW_BASE/api/capabilities/browser_login.py" "$INSTALL_DIR/api/capabilities/browser_login.py"
download "$REPO_RAW_BASE/api/capabilities/exposure_probe.py" "$INSTALL_DIR/api/capabilities/exposure_probe.py"
download "$REPO_RAW_BASE/api/capabilities/error_disclosure.py" "$INSTALL_DIR/api/capabilities/error_disclosure.py"
download "$REPO_RAW_BASE/api/capabilities/graphql_probe.py" "$INSTALL_DIR/api/capabilities/graphql_probe.py"
download "$REPO_RAW_BASE/api/capabilities/secret_material.py" "$INSTALL_DIR/api/capabilities/secret_material.py"
download "$REPO_RAW_BASE/api/capabilities/ssh.py" "$INSTALL_DIR/api/capabilities/ssh.py"
download "$REPO_RAW_BASE/api/capabilities/crypto_inventory.py" "$INSTALL_DIR/api/capabilities/crypto_inventory.py"
download "$REPO_RAW_BASE/api/capabilities/crypto_transition.py" "$INSTALL_DIR/api/capabilities/crypto_transition.py"
download "$REPO_RAW_BASE/api/capabilities/tls_metadata.py" "$INSTALL_DIR/api/capabilities/tls_metadata.py"
download "$REPO_RAW_BASE/api/capabilities/network_inputs.py" "$INSTALL_DIR/api/capabilities/network_inputs.py"
download "$REPO_RAW_BASE/api/hunt/capability_executor.py" "$INSTALL_DIR/api/hunt/capability_executor.py"
download "$REPO_RAW_BASE/scanner/scanner_tools/ssh_scanner.py" "$INSTALL_DIR/scanner/scanner_tools/ssh_scanner.py"
download "$REPO_RAW_BASE/scanner/scanner_tools/service_crypto.py" "$INSTALL_DIR/scanner/scanner_tools/service_crypto.py"
download "$REPO_RAW_BASE/scanner/scanner_tools/device_shell.py" "$INSTALL_DIR/scanner/scanner_tools/device_shell.py"
download "$REPO_RAW_BASE/api/runtime/v2_runtime_hardening.py" "$INSTALL_DIR/api/runtime/v2_runtime_hardening.py"
download "$REPO_RAW_BASE/api/runtime/credential_resolver.py" "$INSTALL_DIR/api/runtime/credential_resolver.py"
download "$REPO_RAW_BASE/api/runtime/credential_store.py" "$INSTALL_DIR/api/runtime/credential_store.py"
download "$REPO_RAW_BASE/api/runtime/scan_credentials.py" "$INSTALL_DIR/api/runtime/scan_credentials.py"
download "$REPO_RAW_BASE/api/runtime/request_collection_store.py" "$INSTALL_DIR/api/runtime/request_collection_store.py"
download "$REPO_RAW_BASE/api/runtime/target_bound_socket.py" "$INSTALL_DIR/api/runtime/target_bound_socket.py"
download "$REPO_RAW_BASE/scanner/ai_verdict_policy.py" "$INSTALL_DIR/scanner/ai_verdict_policy.py"
download "$REPO_RAW_BASE/scanner/redaction.py" "$INSTALL_DIR/scanner/redaction.py"
download "$REPO_RAW_BASE/scanner/risk_scoring.py" "$INSTALL_DIR/scanner/risk_scoring.py"
download "$REPO_RAW_BASE/scanner/score_bands.py" "$INSTALL_DIR/scanner/score_bands.py"
download "$REPO_RAW_BASE/scanner/scanner_tools/__init__.py" "$INSTALL_DIR/scanner/scanner_tools/__init__.py"
download "$REPO_RAW_BASE/scanner/scanner_tools/address_classes.py" "$INSTALL_DIR/scanner/scanner_tools/address_classes.py"
download "$REPO_RAW_BASE/scanner/scanner_tools/host_names.py" "$INSTALL_DIR/scanner/scanner_tools/host_names.py"
download "$REPO_RAW_BASE/scanner/scanner_tools/browser_profile.py" "$INSTALL_DIR/scanner/scanner_tools/browser_profile.py"
download "$REPO_RAW_BASE/scanner/scanner_tools/build_fingerprint.py" "$INSTALL_DIR/scanner/scanner_tools/build_fingerprint.py"
download "$REPO_RAW_BASE/scanner/scanner_tools/device_postman.py" "$INSTALL_DIR/scanner/scanner_tools/device_postman.py"
download "$REPO_RAW_BASE/scanner/scanner_tools/request_replay.py" "$INSTALL_DIR/scanner/scanner_tools/request_replay.py"
download "$REPO_RAW_BASE/scanner/scanner_tools/request_collections.py" "$INSTALL_DIR/scanner/scanner_tools/request_collections.py"
download "$REPO_RAW_BASE/scanner/scanner_tools/device_request_formats.py" "$INSTALL_DIR/scanner/scanner_tools/device_request_formats.py"
download "$REPO_RAW_BASE/scanner/scanner_tools/url_redaction.py" "$INSTALL_DIR/scanner/scanner_tools/url_redaction.py"
download "$REPO_RAW_BASE/scanner/scanner_tools/traffic_attribution.py" "$INSTALL_DIR/scanner/scanner_tools/traffic_attribution.py"
download "$REPO_RAW_BASE/scanner/scanner_tools/tool_wire_log.py" "$INSTALL_DIR/scanner/scanner_tools/tool_wire_log.py"
download "$REPO_RAW_BASE/scanner/scanner_tools/unsafe_actions.py" "$INSTALL_DIR/scanner/scanner_tools/unsafe_actions.py"
download "$REPO_RAW_BASE/scanner/scanner_tools/xss_evidence.py" "$INSTALL_DIR/scanner/scanner_tools/xss_evidence.py"
download "$REPO_RAW_BASE/scanner/scanner_tools/corporate_identity.py" "$INSTALL_DIR/scanner/scanner_tools/corporate_identity.py"
download "$REPO_RAW_BASE/scanner/scanner_tools/web_identity.py" "$INSTALL_DIR/scanner/scanner_tools/web_identity.py"
download "$REPO_RAW_BASE/scanner/scanner_tools/discovered_names.py" "$INSTALL_DIR/scanner/scanner_tools/discovered_names.py"
download "$REPO_RAW_BASE/scanner/scanner_tools/registrable.py" "$INSTALL_DIR/scanner/scanner_tools/registrable.py"
download "$REPO_RAW_BASE/scanner/scanner_tools/v2_fingerprint_hardening.py" "$INSTALL_DIR/scanner/scanner_tools/v2_fingerprint_hardening.py"
download "$REPO_RAW_BASE/scanner/scanner_tools/v2_request_replay_hardening.py" "$INSTALL_DIR/scanner/scanner_tools/v2_request_replay_hardening.py"
download "$REPO_RAW_BASE/scanner/manifests.py" "$INSTALL_DIR/scanner/manifests.py"
download "$REPO_RAW_BASE/skills/README.md" "$INSTALL_DIR/skills/README.md"
download "$REPO_RAW_BASE/skills/opencode-bootstrap.md" "$INSTALL_DIR/skills/opencode-bootstrap.md"
download "$REPO_RAW_BASE/skills/scanner-skill.md" "$INSTALL_DIR/skills/scanner-skill.md"
for skill_file in \
    01-scope-authorization-and-agent-safety.md \
    02-attack-surface-and-asset-discovery.md \
    03-stateful-crawling-content-and-parameter-discovery.md \
    04-javascript-source-map-and-client-route-analysis.md \
    05-http-baselining-replay-and-differential-analysis.md \
    06-authentication-and-identity-enumeration-testing.md \
    07-session-cookie-token-and-jwt-testing.md \
    08-account-recovery-mfa-and-lifecycle-testing.md \
    09-authorization-idor-bola-bfla-and-property-level-testing.md \
    10-business-logic-and-insecure-design-testing.md \
    11-api-inventory-openapi-and-contract-testing.md \
    12-graphql-security-testing.md \
    13-websocket-sse-and-realtime-security-testing.md \
    14-sql-nosql-orm-and-ldap-injection-testing.md \
    15-command-ssti-expression-and-deserialization-testing.md \
    16-xss-dom-and-client-side-injection-testing.md \
    17-csrf-cors-clickjacking-and-cross-origin-testing.md \
    18-ssrf-url-fetch-and-cloud-metadata-testing.md \
    19-path-traversal-file-inclusion-and-xxe-testing.md \
    20-file-upload-and-file-processing-testing.md \
    21-oauth-oidc-saml-and-sso-testing.md \
    22-http-request-smuggling-and-desync-testing.md \
    23-cache-poisoning-deception-and-host-routing-testing.md \
    24-race-condition-concurrency-and-idempotency-testing.md \
    25-rate-limit-resource-consumption-and-automation-abuse-testing.md \
    26-cryptography-tls-secrets-and-sensitive-data-testing.md \
    27-software-supply-chain-and-integrity-testing.md \
    28-security-misconfiguration-error-handling-and-logging-testing.md \
    29-web-llm-and-ai-feature-security-testing.md \
    30-scanner-orchestration-evidence-chaining-and-regression.md \
    31-edge-waf-and-origin-exposure-validation.md \
    32-service-protocol-and-device-investigation.md \
    33-network-discovery-and-service-assessment.md \
    34-smart-tv-network-and-application-assessment.md \
    35-camera-network-and-management-assessment.md \
    36-router-network-and-management-assessment.md \
    37-managed-ssh-authentication-and-host-review.md \
    38-advisory-and-cve-seeded-investigation.md \
    39-modern-auth-mfa-passkey-and-federated-identity.md \
    40-data-isolation-derived-views-and-lifecycle.md \
    41-ai-llm-and-mcp-agent-target-testing.md \
    42-framework-security-defaults-and-parser-disagreements.md \
    README.md; do
    download "$REPO_RAW_BASE/skills/web/$skill_file" "$INSTALL_DIR/skills/web/$skill_file"
done
for core_file in \
    00-engagement-scope-policy.md \
    01-agent-trust-boundary.md \
    02-tool-execution-safety.md \
    03-approval-and-risk-gates.md \
    04-evidence-validation-and-finding-promotion.md \
    05-engagement-state-contract.md \
    06-skill-routing-and-composition.md; do
    download "$REPO_RAW_BASE/skills/web/core/$core_file" "$INSTALL_DIR/skills/web/core/$core_file"
done
download "$REPO_RAW_BASE/skills/ai-security-session/SKILL.md" "$INSTALL_DIR/skills/ai-security-session/SKILL.md"
download "$REPO_RAW_BASE/skills/ai-security-session/agents/openai.yaml" "$INSTALL_DIR/skills/ai-security-session/agents/openai.yaml"
download "$REPO_RAW_BASE/skills/ai-security-session/references/api.md" "$INSTALL_DIR/skills/ai-security-session/references/api.md"
download "$REPO_RAW_BASE/skills/content-discovery/SKILL.md" "$INSTALL_DIR/skills/content-discovery/SKILL.md"
download "$REPO_RAW_BASE/skills/content-discovery/agents/openai.yaml" "$INSTALL_DIR/skills/content-discovery/agents/openai.yaml"
download "$REPO_RAW_BASE/skills/content-discovery/references/shakerscan.md" "$INSTALL_DIR/skills/content-discovery/references/shakerscan.md"
download "$REPO_RAW_BASE/skills/device-hunt/SKILL.md" "$INSTALL_DIR/skills/device-hunt/SKILL.md"
download "$REPO_RAW_BASE/skills/device-hunt/agents/openai.yaml" "$INSTALL_DIR/skills/device-hunt/agents/openai.yaml"
download "$REPO_RAW_BASE/skills/device-hunt/references/smart-tv-platforms.md" "$INSTALL_DIR/skills/device-hunt/references/smart-tv-platforms.md"
download "$REPO_RAW_BASE/skills/device-hunt/references/smart-tv-protocol-application.md" "$INSTALL_DIR/skills/device-hunt/references/smart-tv-protocol-application.md"
download "$REPO_RAW_BASE/skills/device-hunt/references/smart-tv-capabilities.md" "$INSTALL_DIR/skills/device-hunt/references/smart-tv-capabilities.md"
download "$REPO_RAW_BASE/skills/device-hunt/references/smart-tv-artifacts-sensors-lab.md" "$INSTALL_DIR/skills/device-hunt/references/smart-tv-artifacts-sensors-lab.md"
download "$REPO_RAW_BASE/skills/device-triage/SKILL.md" "$INSTALL_DIR/skills/device-triage/SKILL.md"
download "$REPO_RAW_BASE/skills/device-triage/agents/openai.yaml" "$INSTALL_DIR/skills/device-triage/agents/openai.yaml"
download "$REPO_RAW_BASE/skills/hunt/SKILL.md" "$INSTALL_DIR/skills/hunt/SKILL.md"
download "$REPO_RAW_BASE/skills/hunt/agents/openai.yaml" "$INSTALL_DIR/skills/hunt/agents/openai.yaml"
download "$REPO_RAW_BASE/skills/js-analyze/SKILL.md" "$INSTALL_DIR/skills/js-analyze/SKILL.md"
download "$REPO_RAW_BASE/skills/js-analyze/agents/openai.yaml" "$INSTALL_DIR/skills/js-analyze/agents/openai.yaml"
download "$REPO_RAW_BASE/skills/js-analyze/references/shakerscan.md" "$INSTALL_DIR/skills/js-analyze/references/shakerscan.md"
download "$REPO_RAW_BASE/skills/review-skills/SKILL.md" "$INSTALL_DIR/skills/review-skills/SKILL.md"
download "$REPO_RAW_BASE/skills/review-skills/agents/openai.yaml" "$INSTALL_DIR/skills/review-skills/agents/openai.yaml"
download "$REPO_RAW_BASE/skills/research-agent/SKILL.md" "$INSTALL_DIR/skills/research-agent/SKILL.md"
download "$REPO_RAW_BASE/skills/research-agent/agents/openai.yaml" "$INSTALL_DIR/skills/research-agent/agents/openai.yaml"
download "$REPO_RAW_BASE/skills/shakerscan/SKILL.md" "$INSTALL_DIR/skills/shakerscan/SKILL.md"
download "$REPO_RAW_BASE/skills/shakerscan/agents/openai.yaml" "$INSTALL_DIR/skills/shakerscan/agents/openai.yaml"
download "$REPO_RAW_BASE/skills/shakerscan/references/follow-a-scan.md" "$INSTALL_DIR/skills/shakerscan/references/follow-a-scan.md"
download "$REPO_RAW_BASE/skills/shakerscan/references/retest.md" "$INSTALL_DIR/skills/shakerscan/references/retest.md"
download "$REPO_RAW_BASE/skills/shakerscan/references/triage.md" "$INSTALL_DIR/skills/shakerscan/references/triage.md"
download "$REPO_RAW_BASE/skills/shakerscan/references/schedules.md" "$INSTALL_DIR/skills/shakerscan/references/schedules.md"
download "$REPO_RAW_BASE/skills/shakerscan/references/export.md" "$INSTALL_DIR/skills/shakerscan/references/export.md"
download "$REPO_RAW_BASE/.claude/agents/content-discovery-agent.md" "$INSTALL_DIR/.claude/agents/content-discovery-agent.md"
download "$REPO_RAW_BASE/.claude/agents/js-analysis-agent.md" "$INSTALL_DIR/.claude/agents/js-analysis-agent.md"
download "$REPO_RAW_BASE/.claude/agents/skills-reviewer.md" "$INSTALL_DIR/.claude/agents/skills-reviewer.md"
download "$REPO_RAW_BASE/.claude/commands/ai-gate.md" "$INSTALL_DIR/.claude/commands/ai-gate.md"
download "$REPO_RAW_BASE/.claude/commands/ai-security-session.md" "$INSTALL_DIR/.claude/commands/ai-security-session.md"
download "$REPO_RAW_BASE/.claude/commands/content-discovery.md" "$INSTALL_DIR/.claude/commands/content-discovery.md"
download "$REPO_RAW_BASE/.claude/commands/deep-hunt.md" "$INSTALL_DIR/.claude/commands/deep-hunt.md"
download "$REPO_RAW_BASE/.claude/commands/delete-target.md" "$INSTALL_DIR/.claude/commands/delete-target.md"
download "$REPO_RAW_BASE/.claude/commands/findings.md" "$INSTALL_DIR/.claude/commands/findings.md"
download "$REPO_RAW_BASE/.claude/commands/js-analyze.md" "$INSTALL_DIR/.claude/commands/js-analyze.md"
download "$REPO_RAW_BASE/.claude/commands/research.md" "$INSTALL_DIR/.claude/commands/research.md"
download "$REPO_RAW_BASE/.claude/commands/review-skills.md" "$INSTALL_DIR/.claude/commands/review-skills.md"
download "$REPO_RAW_BASE/.claude/commands/save-finding.md" "$INSTALL_DIR/.claude/commands/save-finding.md"
download "$REPO_RAW_BASE/.claude/commands/scan.md" "$INSTALL_DIR/.claude/commands/scan.md"
download "$REPO_RAW_BASE/.claude/commands/status.md" "$INSTALL_DIR/.claude/commands/status.md"
download "$REPO_RAW_BASE/.claude/commands/subdomains.md" "$INSTALL_DIR/.claude/commands/subdomains.md"
download "$REPO_RAW_BASE/.claude/commands/workers.md" "$INSTALL_DIR/.claude/commands/workers.md"
download "$REPO_RAW_BASE/.claude/hooks/session-start.sh" "$INSTALL_DIR/.claude/hooks/session-start.sh"
download "$REPO_RAW_BASE/.claude/settings.json" "$INSTALL_DIR/.claude/settings.json"

# Permissions are part of the candidate tree. Set them before activation so the
# one directory rename never exposes a release whose launcher is not executable.
chmod +x "$INSTALL_STAGE/scanner.sh"
chmod +x "$INSTALL_STAGE/.claude/hooks/session-start.sh"

# This runtime is the certified release image set. Record that beside the launcher so a later
# `shakerscan start` from this directory never builds the scanner from a source tree that happens
# to share it (the installer run over a checkout used to keep local-build mode and rebuild the
# 5.7 GB scanner image), and so `./scanner.sh` run directly here resolves the same mode.
printf 'prebuilt\n' > "$INSTALL_STAGE/.shakerscan-local-build"
finish_download_progress
commit_staged_downloads

install_command

say ""
if [ "$IS_UPDATE" = "1" ]; then
    if [ -n "$EXISTING_VERSION" ] && [ "$EXISTING_VERSION" != "$release_version" ]; then
        printf '%sUpdated ShakerScan to v%s%s (was v%s) in %s\n' "$C_GREEN" "$release_version" "$C_NC" "$EXISTING_VERSION" "$INSTALL_DIR"
    else
        printf '%sRefreshed ShakerScan v%s%s in %s\n' "$C_GREEN" "$release_version" "$C_NC" "$INSTALL_DIR"
    fi
else
    printf '%sInstalled ShakerScan v%s%s to %s\n' "$C_GREEN" "$release_version" "$C_NC" "$INSTALL_DIR"
fi

if [ "$START_AFTER_INSTALL" != "1" ]; then
    print_next_steps 0
    say "Upgrade later by re-running:  curl -fsSL https://install.shakerscan.com | sh"
    exit 0
fi

say ""
if [ "$IS_UPDATE" = "1" ]; then
    say "Updating ShakerScan services to v${release_version} (pulling updated images and restarting)..."
else
    say "Starting ShakerScan v${release_version} with release Docker images (the first pull may take several minutes)..."
fi
say ""
cd "$INSTALL_DIR"
start_rc=0
if [ "$REMOTE_ACCESS" = "1" ]; then
    SHAKERSCAN_SKIP_BANNER=1 "$BIN_DIR/shakerscan" start -y --prebuilt --remote || start_rc=$?
else
    SHAKERSCAN_SKIP_BANNER=1 "$BIN_DIR/shakerscan" start -y --prebuilt || start_rc=$?
fi

if [ "$start_rc" -ne 0 ]; then
    say ""
    printf '%sStartup did not finish cleanly (exit %s).%s\n' "$C_RED" "$start_rc" "$C_NC"
    say "Check what happened, then retry:"
    say "  $(sk) status"
    say "  $(sk) logs -f"
    say "  $(sk) start"
    exit "$start_rc"
fi

# scanner.sh prints health + UI/API URLs above; add the final summary last
# so it is the final thing on screen rather than a pull progress bar.
print_next_steps 1
say "Upgrade later by re-running:  curl -fsSL https://install.shakerscan.com | sh"
