#!/bin/bash
# ShakerScan - CLI Management Tool
# Usage: ./scanner.sh [command] [options]

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

if [ ! -f "$SCRIPT_DIR/scripts/upgrade_safety.sh" ]; then
    echo -e "${RED}Error: $SCRIPT_DIR/scripts/upgrade_safety.sh is missing; re-run the installer.${NC}" >&2
    exit 1
fi
# shellcheck source=scripts/upgrade_safety.sh
source "$SCRIPT_DIR/scripts/upgrade_safety.sh"

# Default workers
WORKERS=${WORKERS:-auto}
DEFAULT_PREBUILT_IMAGE_TAG="${DEFAULT_PREBUILT_IMAGE_TAG:-latest}"
ASSUME_YES=0
CONFIRM_ACTIVE=0
REMOTE_ACCESS=0
LAN_ACCESS=0
FOLLOW=""
ARGS=()
DOCKER_COMPOSE_CMD=()
COMPOSE_FILE_ARGS=()
DOCKER_NEEDS_SUDO=0
PLATFORM=""
PLATFORM_VERSION=""
PLATFORM_ID=""
PLATFORM_ID_LIKE=""
PLATFORM_NAME=""
PLATFORM_CODENAME=""
PLATFORM_UBUNTU_CODENAME=""
PLATFORM_WSL=0
USE_PREBUILT=1
PREBUILT_COMPOSE_FILE="docker-compose.release.yml"
IMAGE_TAG_OVERRIDE=""
LOCAL_BUILD_MARKER="$SCRIPT_DIR/.shakerscan-local-build"
BUILD_RECEIPT_FILE="$SCRIPT_DIR/.shakerscan-build-receipt.json"
BUILD_RECEIPT_ACTIVE=0
BUILD_RECEIPT_OPERATION=""
BUILD_RECEIPT_PHASE="not_started"
BUILD_RECEIPT_STARTED_AT=""
BUILD_RECEIPT_SCOPE="all"
BUILD_NETWORK_AUTO_HOST=0
RUNTIME_MODE_EXPLICIT=0

command_exists() {
    command -v "$1" > /dev/null 2>&1
}

first_tailscale_ipv4() {
    if command_exists tailscale; then
        tailscale ip -4 2>/dev/null | head -n 1
    fi
}

# Discover only up, private LAN interfaces. Never probe an external host or select
# loopback, Docker bridges, Tailscale, or common VPN/tunnel interfaces.
lan_ipv4_candidates() {
    local records
    if command_exists ip; then
        records="$(ip -o -4 addr show up 2>/dev/null)" || return 1
        records="$(printf '%s\n' "$records" | awk '{ iface=$2; sub(/@.*/, "", iface); split($4, a, "/"); print iface, a[1] }')"
    elif command_exists ifconfig; then
        records="$(ifconfig -a 2>/dev/null)" || return 1
        records="$(printf '%s\n' "$records" | awk '
            /^[^ \t]/ { iface=$1; sub(/:$/, "", iface); up=($0 ~ /[<,]UP[,>]/) }
            up && $1 == "inet" { print iface, $2 }
        ')"
    else
        echo 'Error: --lan needs ip (Linux) or ifconfig (macOS/BSD).' >&2
        return 1
    fi
    printf '%s\n' "$records" | awk '
        $1 ~ /^(lo[0-9]*|docker.*|br-.*|virbr.*|veth.*|cni.*|flannel.*|tailscale.*|tun[0-9]*|tap[0-9]*|utun[0-9]*|wg.*|zt.*)$/ { next }
        {
            n=split($2, a, "."); valid=(n == 4)
            for (i=1; i<=n; i++) if (a[i] !~ /^[0-9]+$/ || a[i]+0 > 255) valid=0
            if (valid && (a[1]+0 == 10 || (a[1]+0 == 172 && a[2]+0 >= 16 && a[2]+0 <= 31) || (a[1]+0 == 192 && a[2]+0 == 168)))
                print $1, $2
        }
    ' | sort -u
}

lan_default_interface() {
    if command_exists ip; then
        ip -4 route show default 2>/dev/null | awk '{ for (i=1;i<NF;i++) if ($i == "dev") { print $(i+1); exit } }'
    elif command_exists route; then
        route -n get default 2>/dev/null | awk '$1 == "interface:" {print $2; exit}'
    fi
}

select_lan_ipv4() {
    local requested="${1:-}" candidates selected preferred count
    candidates="$(lan_ipv4_candidates)" || return 1
    if [ -n "$requested" ]; then
        selected="$(printf '%s\n' "$candidates" | awk -v ip="$requested" '$2 == ip { print $2; exit }')"
        if [ -z "$selected" ]; then
            echo "Error: --lan bind address must be an assigned RFC1918 IPv4 on an up LAN interface: $requested" >&2
            return 1
        fi
    else
        selected="$(printf '%s\n' "$candidates" | awk 'NF == 2 { print $2 }' | sort -u)"
        count="$(printf '%s\n' "$selected" | awk 'NF {n++} END {print n+0}')"
        if [ "$count" -gt 1 ]; then
            preferred="$(lan_default_interface)"
            selected="$(printf '%s\n' "$candidates" | awk -v iface="$preferred" '$1 == iface { print $2 }' | sort -u)"
            count="$(printf '%s\n' "$selected" | awk 'NF {n++} END {print n+0}')"
        fi
        if [ "$count" -ne 1 ]; then
            echo 'Error: --lan could not select one private LAN IPv4 address.' >&2
            echo 'Use: shakerscan start --lan --bind-host <assigned-LAN-IP>' >&2
            [ -z "$candidates" ] || printf 'Candidates (interface address):\n%s\n' "$candidates" >&2
            return 1
        fi
    fi
    printf '%s\n' "$selected"
}

print_lan_client_help() {
    [ "${LAN_ACCESS:-0}" -eq 1 ] || return 0
    local url="http://${SHAKERSCAN_BIND_HOST}:${SHAKERSCAN_API_PORT:-8080}"
    echo
    echo '[lan] From another trusted machine on this network (client only; no Docker):'
    echo '  pipx install shakerscan'
    printf '  shakerscan doctor --url %s\n' "$url"
    printf '  shakerscan api --url %s GET /health\n' "$url"
    printf '  shakerscan mcp --url %s\n' "$url"
    echo '[lan] Or select this instance for all client commands in this shell:'
    printf '  export SHAKERSCAN_API_URL=%s\n' "$url"
    echo '  export SHAKERSCAN_MCP_ALLOW_REMOTE_API=true'
    echo '  shakerscan api GET /findings'
    echo '  shakerscan mcp'
    printf '[lan] Web UI: http://%s:%s\n' "$SHAKERSCAN_BIND_HOST" "${SHAKERSCAN_UI_PORT:-3000}"
    echo '[lan] Configured client commands do not fall back to pub.shakerscan.com.'
    echo '[lan] To return to localhost: shakerscan restart --bind-host 127.0.0.1 --public-host localhost'
}

format_url_host() {
    local host="$1"
    case "$host" in
        *:*) echo "[$host]" ;;
        *) echo "$host" ;;
    esac
}

public_access_host() {
    local host="${SHAKERSCAN_PUBLIC_HOST:-${SHAKERSCAN_BIND_HOST:-localhost}}"
    case "$host" in
        ""|127.0.0.1|0.0.0.0)
            host="localhost"
            ;;
    esac
    echo "$host"
}

read_dotenv_value() {
    local key="$1"
    [ -f "$SCRIPT_DIR/.env" ] && [ -r "$SCRIPT_DIR/.env" ] || return 0
    LC_ALL=C awk -v key="$key" '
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
            if (!match($0, /^[^[:space:]#:=]+[[:space:]]*=[[:space:]]*/)) next
            name = substr($0, 1, RLENGTH)
            sub(/[[:space:]=].*$/, "", name)
            raw = substr($0, RLENGTH + 1)
            q = substr(raw, 1, 1)
            if (q == "\"" || q == "\047") {
                rest = substr(raw, 2)
                endpos = closing(rest, q)
                if (!endpos) {
                    multiline = q
                    next
                }
                val = substr(rest, 1, endpos - 1)
            } else {
                val = raw
                if (val ~ /^#/) val = ""
                else sub(/[[:space:]]+#.*$/, "", val)
                sub(/[[:space:]]+$/, "", val)
            }
            if (name == key) found = val
        }
        END { print found }
    ' "$SCRIPT_DIR/.env"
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

load_access_env() {
    local value

    SHAKERSCAN_UI_PORT="${SHAKERSCAN_UI_PORT:-$(dotenv_port "$SCRIPT_DIR/.env" SHAKERSCAN_UI_PORT)}"
    SHAKERSCAN_API_PORT="${SHAKERSCAN_API_PORT:-$(dotenv_port "$SCRIPT_DIR/.env" SHAKERSCAN_API_PORT)}"

    value="${SHAKERSCAN_NETWORK_WORKER_ENABLED:-$(read_dotenv_value SHAKERSCAN_NETWORK_WORKER_ENABLED)}"
    case "${value:-true}" in
        1|true|TRUE|yes|YES|on|ON) export SHAKERSCAN_NETWORK_WORKER_ENABLED=true ;;
        0|false|FALSE|no|NO|off|OFF) export SHAKERSCAN_NETWORK_WORKER_ENABLED=false ;;
        *) echo "SHAKERSCAN_NETWORK_WORKER_ENABLED must be true or false" >&2; return 1 ;;
    esac

    # Model Intake is an optional module (2.10): its images are pulled and its services started
    # only when it is on. An install that predates the setting keeps it on (nothing is removed
    # silently); a new install records it off, and `shakerscan model-intake enable` turns it on.
    value="${SHAKERSCAN_MODEL_INTAKE_ENABLED:-$(read_dotenv_value SHAKERSCAN_MODEL_INTAKE_ENABLED)}"
    case "${value:-true}" in
        1|true|TRUE|yes|YES|on|ON) export SHAKERSCAN_MODEL_INTAKE_ENABLED=true ;;
        0|false|FALSE|no|NO|off|OFF) export SHAKERSCAN_MODEL_INTAKE_ENABLED=false ;;
        *) echo "SHAKERSCAN_MODEL_INTAKE_ENABLED must be true or false" >&2; return 1 ;;
    esac

    # Record whether the user set BIND/PUBLIC host in their shell *before* we
    # pull defaults out of .env, so configure_access_mode can distinguish a
    # user override from a cached value that may be stale (e.g. Tailscale IP
    # change after reboot).
    if [ -n "${SHAKERSCAN_BIND_HOST:-}" ]; then
        export SHAKERSCAN_BIND_HOST_EXPLICIT=1
    fi
    if [ -n "${SHAKERSCAN_PUBLIC_HOST:-}" ]; then
        export SHAKERSCAN_PUBLIC_HOST_EXPLICIT=1
    fi

    if [ -z "${SHAKERSCAN_BIND_HOST:-}" ]; then
        value="$(read_dotenv_value SHAKERSCAN_BIND_HOST)"
        if [ -n "$value" ]; then
            export SHAKERSCAN_BIND_HOST="$value"
        fi
    fi

    if [ -z "${SHAKERSCAN_PUBLIC_HOST:-}" ]; then
        value="$(read_dotenv_value SHAKERSCAN_PUBLIC_HOST)"
        if [ -n "$value" ]; then
            export SHAKERSCAN_PUBLIC_HOST="$value"
        fi
    fi
    # The browser may reach a loopback engine through a different SSH port.
    # Read this before configure_access_mode exports its inferred default.
    if [ -z "${SHAKERSCAN_PUBLIC_API_URL:-}" ]; then
        value="$(read_dotenv_value SHAKERSCAN_PUBLIC_API_URL)"
        if [ -n "$value" ]; then
            export SHAKERSCAN_PUBLIC_API_URL="$value"
        fi
    fi
}

write_dotenv_value() {
    local key="$1"
    local value="$2"
    local file="$SCRIPT_DIR/.env"
    local tmp="${file}.tmp.$$"

    touch "$file"
    awk -v key="$key" -v value="$value" '
        BEGIN { done = 0 }
        $0 ~ "^" key "=" {
            print key "=" value
            done = 1
            next
        }
        { print }
        END {
            if (!done) {
                print key "=" value
            }
        }
    ' "$file" > "$tmp"
    chmod 600 "$tmp"
    mv "$tmp" "$file"
}

generate_datastore_secret() {
    if command_exists openssl; then
        openssl rand -hex 32
        return
    fi
    od -An -N32 -tx1 /dev/urandom | tr -d ' \n'
}

postgres_data_volume_exists() {
    local project="${COMPOSE_PROJECT_NAME:-shakerscan}"

    command_exists docker || return 1
    # A release before 2.6 kept the data in postgres-data (PostgreSQL 16, not migrated here).
    docker volume inspect "${project}_postgres-cluster" > /dev/null 2>&1 || \
        docker volume inspect "${project}_postgres-data" > /dev/null 2>&1
}

# Whether a numeric id is unused by host accounts and groups (true when it cannot be checked).
root_api_identity_is_free() {
    command -v getent >/dev/null 2>&1 || return 0
    ! getent passwd "$1" >/dev/null 2>&1 && ! getent group "$1" >/dev/null 2>&1
}

root_api_identity_owner() {
    local user group
    user="$(getent passwd "$1" 2>/dev/null | cut -d: -f1)"
    group="$(getent group "$1" 2>/dev/null | cut -d: -f1)"
    printf 'user %s, group %s' "${user:-none}" "${group:-none}"
}

ensure_runtime_datastore_credentials() {
    local current_postgres current_redis next_postgres next_redis ready_attempt
    local current_minio next_minio
    local persist_postgres=1

    touch "$SCRIPT_DIR/.env"
    chmod 600 "$SCRIPT_DIR/.env"
    current_postgres="${POSTGRES_PASSWORD:-$(read_dotenv_value POSTGRES_PASSWORD)}"
    current_redis="${REDIS_PASSWORD:-$(read_dotenv_value REDIS_PASSWORD)}"
    if { [ "${#current_postgres}" -ge 32 ] && ! [[ "$current_postgres" =~ ^[A-Za-z0-9._~-]+$ ]]; } || \
       { [ "${#current_redis}" -ge 32 ] && ! [[ "$current_redis" =~ ^[A-Za-z0-9._~-]+$ ]]; }; then
        echo -e "${RED}Error: datastore passwords must use URL-safe letters, numbers, dot, underscore, tilde, or hyphen.${NC}" >&2
        return 1
    fi
    next_postgres="$current_postgres"
    next_redis="$current_redis"
    if [ "${#next_postgres}" -lt 32 ]; then
        next_postgres="$(generate_datastore_secret)"
    fi
    if [ "${#next_redis}" -lt 32 ]; then
        next_redis="$(generate_datastore_secret)"
    fi
    if [ "${#next_postgres}" -lt 32 ] || [ "${#next_redis}" -lt 32 ]; then
        echo -e "${RED}Error: could not generate strong datastore credentials.${NC}" >&2
        return 1
    fi

    # Compose files fail closed without these values.
    export POSTGRES_PASSWORD="$next_postgres"
    export REDIS_PASSWORD="$next_redis"

    # Redis keeps no durable copy of its credential: the server reads
    # --requirepass from this value every time it starts, so a freshly
    # generated password is always safe to persist. Persist it independently
    # of the PostgreSQL rotation below, otherwise a build/rebuild on a new
    # install exports a password it never records and leaves .env without
    # REDIS_PASSWORD, which makes a plain `docker compose up` fail closed.
    if [ "$next_redis" != "$current_redis" ]; then
        write_dotenv_value REDIS_PASSWORD "$next_redis"
    fi

    # The optional artifacts profile (MinIO) reads its root credential from the environment on
    # every start, so a generated value can be recorded immediately. Without it the compose
    # files would fall back to a static, publicly known password.
    current_minio="${MINIO_ROOT_PASSWORD:-$(read_dotenv_value MINIO_ROOT_PASSWORD)}"
    if [ "${#current_minio}" -lt 32 ]; then
        next_minio="$(generate_datastore_secret)"
        if [ "${#next_minio}" -lt 32 ]; then
            echo -e "${RED}Error: could not generate a strong artifact-store credential.${NC}" >&2
            return 1
        fi
        write_dotenv_value MINIO_ROOT_PASSWORD "$next_minio"
        current_minio="$next_minio"
    fi
    export MINIO_ROOT_PASSWORD="$current_minio"

    # PostgreSQL does keep a durable role password, so a changed value is only
    # true once the role has been rotated (start/restart) or once the cluster
    # is initialized from it. A brand-new install has no data volume yet, so
    # the value we generated here is exactly what initdb will use and must be
    # recorded now. An existing volume from an older weak-default install
    # keeps the previous fail-closed behavior: export for this command, and
    # persist only after the ALTER ROLE below succeeds.
    if [ "$next_postgres" != "$current_postgres" ]; then
        if postgres_data_volume_exists; then
            case "${COMMAND:-}" in
                start|restart)
                    # No recorded password at all means this directory never owned that volume:
                    # it is another install directory's data, not a weak-default upgrade. Refuse
                    # to rotate it away from that install unless the operator says so.
                    if [ -z "$current_postgres" ] && [ "${SHAKERSCAN_ADOPT_EXISTING_DATA:-0}" != "1" ]; then
                        echo -e "${RED}Error: a PostgreSQL data volume for project '${COMPOSE_PROJECT_NAME:-shakerscan}' already exists, but ${SCRIPT_DIR}/.env has no POSTGRES_PASSWORD.${NC}" >&2
                        echo -e "${RED}That volume belongs to a ShakerScan install in another directory. To upgrade it in place, re-run the installer with SHAKERSCAN_HOME=<that directory>. To take the volume over from here (its password will be rotated and that install's results/ evidence will not be visible), set SHAKERSCAN_ADOPT_EXISTING_DATA=1.${NC}" >&2
                        return 1
                    fi
                    compose up -d postgres > /dev/null || return 1
                    ready_attempt=0
                    until compose exec -T postgres pg_isready -U scanner > /dev/null 2>&1; do
                        ready_attempt=$((ready_attempt + 1))
                        if [ "$ready_attempt" -ge 30 ]; then
                            echo -e "${RED}Error: PostgreSQL did not become ready for credential rotation.${NC}" >&2
                            return 1
                        fi
                        sleep 1
                    done
                    if ! printf "ALTER ROLE scanner PASSWORD '%s';\n" "$next_postgres" | \
                        compose exec -T postgres psql -U scanner -d scanner -v ON_ERROR_STOP=1 > /dev/null; then
                        echo -e "${RED}Error: could not rotate the existing PostgreSQL credential.${NC}" >&2
                        return 1
                    fi
                    ;;
                *)
                    persist_postgres=0
                    ;;
            esac
        fi
    fi

    if [ "$persist_postgres" -eq 1 ]; then
        write_dotenv_value POSTGRES_PASSWORD "$next_postgres"
    fi
    chmod 600 "$SCRIPT_DIR/.env"
}

ensure_model_intake_operator_credential() {
    local current_token next_token

    touch "$SCRIPT_DIR/.env"
    chmod 600 "$SCRIPT_DIR/.env"
    current_token="${MODEL_INTAKE_OPERATOR_TOKEN:-$(read_dotenv_value MODEL_INTAKE_OPERATOR_TOKEN)}"
    next_token="$current_token"
    if [ "${#next_token}" -lt 32 ]; then
        next_token="$(generate_datastore_secret)"
    fi
    if [ "${#next_token}" -lt 32 ]; then
        echo -e "${RED}Error: could not generate a strong Model Intake operator credential.${NC}" >&2
        return 1
    fi

    export MODEL_INTAKE_OPERATOR_TOKEN="$next_token"
    write_dotenv_value MODEL_INTAKE_OPERATOR_TOKEN "$next_token"
    chmod 600 "$SCRIPT_DIR/.env"
}

ensure_model_intake_local_session_secret() {
    local current_secret next_secret

    touch "$SCRIPT_DIR/.env"
    chmod 600 "$SCRIPT_DIR/.env"
    current_secret="${MODEL_INTAKE_LOCAL_SESSION_SECRET:-$(read_dotenv_value MODEL_INTAKE_LOCAL_SESSION_SECRET)}"
    next_secret="$current_secret"
    if [ "${#next_secret}" -lt 32 ]; then
        next_secret="$(generate_datastore_secret)"
    fi
    if [ "${#next_secret}" -lt 32 ]; then
        echo -e "${RED}Error: could not generate a strong local Model Intake session secret.${NC}" >&2
        return 1
    fi

    export MODEL_INTAKE_LOCAL_SESSION_SECRET="$next_secret"
    write_dotenv_value MODEL_INTAKE_LOCAL_SESSION_SECRET "$next_secret"
    chmod 600 "$SCRIPT_DIR/.env"
}

ensure_model_intake_signer_credentials() {
    local current_token current_database_password next_token next_database_password

    touch "$SCRIPT_DIR/.env"
    chmod 600 "$SCRIPT_DIR/.env"
    current_token="${MODEL_INTAKE_SIGNER_INTERNAL_TOKEN:-$(read_dotenv_value MODEL_INTAKE_SIGNER_INTERNAL_TOKEN)}"
    current_database_password="${MODEL_INTAKE_SIGNER_DATABASE_PASSWORD:-$(read_dotenv_value MODEL_INTAKE_SIGNER_DATABASE_PASSWORD)}"
    next_token="$current_token"
    next_database_password="$current_database_password"
    if [ "${#next_token}" -lt 32 ]; then
        next_token="$(generate_datastore_secret)"
    fi
    if [ "${#next_database_password}" -lt 32 ]; then
        next_database_password="$(generate_datastore_secret)"
    fi
    if [ "${#next_token}" -lt 32 ] || [ "${#next_database_password}" -lt 32 ]; then
        echo -e "${RED}Error: could not generate strong Model Intake signer credentials.${NC}" >&2
        return 1
    fi
    if ! [[ "$next_database_password" =~ ^[A-Za-z0-9._~-]+$ ]]; then
        echo -e "${RED}Error: Model Intake signer database password must be URL-safe.${NC}" >&2
        return 1
    fi

    export MODEL_INTAKE_SIGNER_INTERNAL_TOKEN="$next_token"
    export MODEL_INTAKE_SIGNER_DATABASE_PASSWORD="$next_database_password"
    write_dotenv_value MODEL_INTAKE_SIGNER_INTERNAL_TOKEN "$next_token"
    write_dotenv_value MODEL_INTAKE_SIGNER_DATABASE_PASSWORD "$next_database_password"
    chmod 600 "$SCRIPT_DIR/.env"
}

persist_remote_access_env() {
    if [ "$REMOTE_ACCESS" -ne 1 ] && [ "${LAN_ACCESS:-0}" -ne 1 ] && [ "${SHAKERSCAN_BIND_HOST_EXPLICIT:-0}" -ne 1 ]; then
        return 0
    fi

    write_dotenv_value SHAKERSCAN_BIND_HOST "${SHAKERSCAN_BIND_HOST:-}"
    write_dotenv_value SHAKERSCAN_PUBLIC_HOST "${SHAKERSCAN_PUBLIC_HOST:-$(public_access_host)}"
}

configure_access_mode() {
    local tailscale_ip
    local cached_bind="${SHAKERSCAN_BIND_HOST:-}"
    local explicit_shell_bind="${SHAKERSCAN_BIND_HOST_EXPLICIT:-0}"
    local lan_ip requested_bind=""

    if [ "${LAN_ACCESS:-0}" -eq 1 ]; then
        if [ "$explicit_shell_bind" = 1 ]; then
            requested_bind="$cached_bind"
        fi
        lan_ip="$(select_lan_ipv4 "$requested_bind")" || return 1
        export SHAKERSCAN_BIND_HOST="$lan_ip"
        if [ "${SHAKERSCAN_PUBLIC_HOST_EXPLICIT:-0}" != 1 ]; then
            export SHAKERSCAN_PUBLIC_HOST="$lan_ip"
        fi
        # A private subnet is not an authenticated transport. Do not grant the
        # Tailscale-only token-over-HTTP exception to ordinary LAN traffic.
        unset SHAKERSCAN_TRUSTED_REMOTE_TRANSPORT
        export SHAKERSCAN_PUBLIC_API_URL="http://$(format_url_host "$(public_access_host)"):${SHAKERSCAN_API_PORT:-8080}"
        echo "[lan] UI/API will bind only to ${lan_ip}. Datastore bindings are unchanged."
        echo '[lan] WARNING: reachable LAN users can operate this OSS instance. HTTP is unencrypted.' >&2
        echo '[lan] Restrict access with a firewall; do not forward these ports to the Internet.' >&2
    elif [ "$REMOTE_ACCESS" -eq 1 ]; then
        # Always re-resolve the Tailscale IP at start time so a reboot or
        # interface change doesn't leave the persisted .env value pointing at
        # an address that no longer exists. The .env cache is only honored
        # when no live tailscale IPv4 is available (offline fallback).
        tailscale_ip="$(first_tailscale_ipv4)"
        if [ -n "$tailscale_ip" ]; then
            if [ -n "$cached_bind" ] && [ "$cached_bind" != "$tailscale_ip" ] && [ "$explicit_shell_bind" != "1" ]; then
                echo "[remote] Tailscale IP changed: ${cached_bind} → ${tailscale_ip}"
            fi
            export SHAKERSCAN_BIND_HOST="$tailscale_ip"
            # Refresh display/browser URLs when they were tracking BIND_HOST or
            # still contain a local-only sentinel from an earlier start. Keep a
            # real operator-supplied DNS name intact.
            case "${SHAKERSCAN_PUBLIC_HOST:-}" in
                ""|localhost|127.0.0.1|0.0.0.0|"$cached_bind")
                    export SHAKERSCAN_PUBLIC_HOST="$tailscale_ip"
                    ;;
            esac
        elif [ -n "$cached_bind" ]; then
            echo "[remote] No live Tailscale IPv4; reusing ${cached_bind} from environment/.env"
            export SHAKERSCAN_PUBLIC_HOST="${SHAKERSCAN_PUBLIC_HOST:-$cached_bind}"
        else
            echo -e "${RED}Error: --remote could not find a Tailscale IPv4 address.${NC}"
            echo "Start Tailscale on this host, or use:"
            echo "  SHAKERSCAN_BIND_HOST=0.0.0.0 SHAKERSCAN_PUBLIC_HOST=<server-ip-or-dns> ./scanner.sh start --remote"
            return 1
        fi
    else
        export SHAKERSCAN_BIND_HOST="${SHAKERSCAN_BIND_HOST:-127.0.0.1}"
    fi

    # Fleet operator traffic may use token-authenticated HTTP only when the
    # host has positively matched the bind address to its live Tailscale IPv4.
    # Recompute this on every invocation so a stale .env value fails closed.
    if [ -z "$tailscale_ip" ]; then
        tailscale_ip="$(first_tailscale_ipv4)"
    fi
    if [ -n "$tailscale_ip" ] && [ "${SHAKERSCAN_BIND_HOST:-}" = "$tailscale_ip" ]; then
        export SHAKERSCAN_TRUSTED_REMOTE_TRANSPORT=tailscale
    elif [ "${SHAKERSCAN_TRUSTED_REMOTE_TRANSPORT:-}" = "tailscale" ]; then
        unset SHAKERSCAN_TRUSTED_REMOTE_TRANSPORT
    fi

    export SHAKERSCAN_PUBLIC_API_URL="${SHAKERSCAN_PUBLIC_API_URL:-http://$(format_url_host "$(public_access_host)"):${SHAKERSCAN_API_PORT:-8080}}"
}

docker_info_available() {
    local direct_error=""
    DOCKER_NEEDS_SUDO=0
    DOCKER_INFO_ERROR=""

    if direct_error="$(docker info 2>&1 >/dev/null)"; then
        return 0
    fi

    if command_exists sudo && sudo -n docker info > /dev/null 2>&1; then
        DOCKER_NEEDS_SUDO=1
        return 0
    fi

    DOCKER_INFO_ERROR="$direct_error"
    return 1
}

docker_access_denied() {
    case "${DOCKER_INFO_ERROR:-}" in
        *"permission denied"*|*"Permission denied"*|*"access denied"*|*"Access denied"*|*"operation not permitted"*|*"Operation not permitted"*)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

has_docker_compose_v2() {
    command_exists docker && docker compose version > /dev/null 2>&1
}

has_docker_compose_v1() {
    command_exists docker-compose
}

has_docker_compose() {
    has_docker_compose_v2 || has_docker_compose_v1
}

resolve_compose_command() {
    if [ ${#DOCKER_COMPOSE_CMD[@]} -gt 0 ]; then
        return 0
    fi

    if [ "$DOCKER_NEEDS_SUDO" -eq 1 ]; then
        if command_exists sudo && command_exists docker && sudo -n docker compose version > /dev/null 2>&1; then
            DOCKER_COMPOSE_CMD=(sudo docker compose)
            return 0
        fi

        if command_exists sudo && command_exists docker-compose && sudo -n docker-compose version > /dev/null 2>&1; then
            DOCKER_COMPOSE_CMD=(sudo docker-compose)
            return 0
        fi
    fi

    if has_docker_compose_v2; then
        DOCKER_COMPOSE_CMD=(docker compose)
        return 0
    fi

    if has_docker_compose_v1; then
        DOCKER_COMPOSE_CMD=(docker-compose)
        return 0
    fi

    return 1
}

is_truthy() {
    case "${1:-}" in
        1|true|TRUE|yes|YES|on|ON)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

update_compose_file_args() {
    if [ "$USE_PREBUILT" -eq 1 ]; then
        COMPOSE_FILE_ARGS=(-f "$PREBUILT_COMPOSE_FILE")
    else
        COMPOSE_FILE_ARGS=(-f docker-compose.yml)
    fi
}

# The Compose subcommand in an argument list, skipping global options and their values.
compose_subcommand() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --profile|-f|--file|-p|--project-name|--project-directory|--env-file|--ansi|--progress|--parallel)
                shift 2
                ;;
            -*)
                shift
                ;;
            *)
                echo "$1"
                return 0
                ;;
        esac
    done
}

compose() {
    if ! resolve_compose_command; then
        echo -e "${RED}Error: Docker Compose is not installed${NC}"
        return 1
    fi

    # up/run/create can start PostgreSQL directly or as a dependency. Beside PostgreSQL 16 data with
    # no postgres-cluster volume, PostgreSQL 18 would initialize a new, empty database, so they are
    # refused (scripts/upgrade_safety.sh). The refusal goes to stderr: callers often discard
    # Compose's stdout.
    case "$(compose_subcommand "$@")" in
        up|run|create)
            ensure_no_unmigrated_legacy_database || return 1
            ;;
    esac

    "${DOCKER_COMPOSE_CMD[@]}" "${COMPOSE_FILE_ARGS[@]}" "$@"
}

# Commands that change the install (a volume, containers, .env) before their own `compose up` or
# `compose run`. Beside PostgreSQL 16 data with no postgres-cluster volume compose() refuses that
# call, so these are refused first, with nothing changed: `redis reset` would otherwise remove
# Redis's volume, `rebuild` the running workers, `model-intake` its .env setting. start and restart
# check inside start_services and restart_services.
command_changes_then_starts_containers() {
    case "$1 ${2:-}" in
        "scale "*|"rebuild "*|"shell "*|"redis reset"|"devices start"|"devices restart"|\
        "model-intake enable"|"model-intake disable"|"gungnir start")
            return 0
            ;;
    esac
    return 1
}

compose_up() {
    # Both runtime modes resolve their application images before startup:
    # release mode pulls the pinned set, while source mode builds the exact
    # checkout through build_local_images. Never let `up` independently choose
    # to pull or rebuild an application image.
    local status=0
    compose up --no-build "$@" || status=$?
    [ "$status" -eq 0 ] || explain_storage_init_failure
    return "$status"
}

# A release stack starts no service until api-storage-init has prepared results/ and the credential
# encryption key. When that step fails, `compose up` reports only a failed dependency.
explain_storage_init_failure() {
    local container exit_code
    container="$(compose ps -a -q api-storage-init 2>/dev/null | head -1)" || return 0
    [ -n "$container" ] || return 0
    exit_code="$(docker_cli inspect -f '{{.State.ExitCode}}' "$container" 2>/dev/null)" || return 0
    [ -n "$exit_code" ] && [ "$exit_code" != "0" ] || return 0
    echo -e "${RED}Storage preparation (api-storage-init) failed, so no service was started:${NC}"
    compose logs --no-color --tail 20 api-storage-init 2>/dev/null | sed 's/^/  /'
    echo "The credential encryption key $(backup_key_file) must exist, be valid and be readable."
    echo "If it is empty or damaged, restore it from your safe copy or from a backup made with"
    echo "'shakerscan backup --include-key'. Removing it lets the stack start with a new key, but stored"
    echo "credentials, request collections and sessions can then no longer be decrypted."
}

# Compose validates the whole file (interpolation included) before any subcommand runs. Report a
# failure here as the configuration error it is, quoting Compose, since the caller would otherwise
# go on to blame the registry or the network.
compose_config_is_valid() {
    local output status=0
    output="$(compose config --quiet 2>&1)" || status=$?
    [ "$status" -eq 0 ] && return 0
    echo -e "${RED}Error: Docker Compose rejected the ShakerScan configuration (${COMPOSE_FILE_ARGS[*]}):${NC}" >&2
    printf '%s\n' "$output" | sed 's/^/  /' >&2
    echo "This is a configuration problem, not an image download or network problem." >&2
    echo "Check any value it names in .env or your environment; if those are ShakerScan's own, report it at https://github.com/andriyze/shakerscan/issues" >&2
    return 1
}

# The three core release images this install uses.
release_image_refs() {
    printf '%s\n' \
        "${API_IMAGE:-${API_IMAGE_REPO}:${SCANNER_IMAGE_TAG}}" \
        "${SCANNER_IMAGE:-${SCANNER_IMAGE_REPO}:${SCANNER_IMAGE_TAG}}" \
        "${UI_IMAGE:-${UI_IMAGE_REPO}:${SCANNER_IMAGE_TAG}}"
}

release_image_refs_all() {
    release_image_refs
}

pull_prebuilt_images() {
    if [ "$USE_PREBUILT" -ne 1 ]; then
        return 0
    fi

    if ! is_truthy "${SHAKERSCAN_PULL_IMAGES:-1}"; then
        echo "Skipping prebuilt image pull because SHAKERSCAN_PULL_IMAGES=0"
        return 0
    fi

    # `compose pull` fails the same way for an invalid compose file as for an unreachable registry.
    # Validate first, so a configuration error is reported as one, with Compose's own message,
    # instead of as a pull or network problem.
    compose_config_is_valid || return 1
    echo -e "${BLUE}Pulling prebuilt Docker images...${NC}"
    local pull_ok=0
    compose pull api worker ui && pull_ok=1
    if [ "$pull_ok" -ne 1 ]; then
        local image
        for image in $(release_image_refs); do
            if ! docker image inspect "$image" >/dev/null 2>&1; then
                echo -e "${RED}Error: image pull failed and $image is not cached.${NC}" >&2
                echo "Docker Compose's reason is printed above (commonly Docker Hub/network access);" >&2
                echo "fix it and run './scanner.sh start' again." >&2
                return 1
            fi
        done
        echo -e "${YELLOW}Image pull failed; using the complete cached ${SCANNER_IMAGE_TAG} image set.${NC}"
        echo "Startup will still verify the build identity of every running service before reporting ready."
    fi
}

compose_run() {
    compose run "$@"
}

api_base_url() {
    echo "http://$(format_url_host "$(public_access_host)"):${SHAKERSCAN_API_PORT:-8080}"
}

ui_base_url() {
    echo "http://$(format_url_host "$(public_access_host)"):${SHAKERSCAN_UI_PORT:-3000}"
}

probe_access_host() {
    local host="${SHAKERSCAN_BIND_HOST:-127.0.0.1}"
    case "$host" in
        ""|0.0.0.0) host="127.0.0.1" ;;
    esac
    echo "$host"
}

api_probe_url() {
    echo "http://$(format_url_host "$(probe_access_host)"):${SHAKERSCAN_API_PORT:-8080}"
}

ui_probe_url() {
    echo "http://$(format_url_host "$(probe_access_host)"):${SHAKERSCAN_UI_PORT:-3000}"
}

host_port_is_occupied() {
    local host="$1"
    local port="$2"
    python3 -c 'import errno, socket, sys
host, port = sys.argv[1], int(sys.argv[2])
family = socket.AF_INET6 if ":" in host else socket.AF_INET
sock = socket.socket(family, socket.SOCK_STREAM)
try:
    sock.bind((host, port))
except OSError as exc:
    raise SystemExit(0 if exc.errno in {errno.EADDRINUSE, errno.EACCES} else 2)
finally:
    sock.close()
raise SystemExit(1)' "$host" "$port" 2>/dev/null
}

host_docker_socket_gid() {
    local gid
    gid="$(stat -c '%g' /var/run/docker.sock 2>/dev/null || stat -f '%g' /var/run/docker.sock 2>/dev/null || true)"
    if [[ "$gid" =~ ^[0-9]+$ ]]; then
        printf '%s\n' "$gid"
    else
        printf '0\n'
    fi
}

# The non-root API reaches the Docker socket through a supplementary group, and the group that
# owns the socket INSIDE a container is not the host's: Docker Desktop mounts it root:root 0660
# while the macOS host reports gid 1, so the host stat handed the API a useless group and
# /workers and Model Intake staging failed with permission denied. Ask a container what it sees,
# using an image the runtime already holds; fall back to the host view, then to root.
resolve_docker_socket_gid() {
    local image gid
    for image in "${API_IMAGE:-}" "${SCANNER_IMAGE:-}"; do
        [ -n "$image" ] || continue
        docker image inspect "$image" >/dev/null 2>&1 || continue
        gid="$(docker run --rm --entrypoint sh -v /var/run/docker.sock:/var/run/docker.sock "$image" \
            -c 'stat -c %g /var/run/docker.sock' 2>/dev/null | tr -d '[:space:]')"
        if [[ "$gid" =~ ^[0-9]+$ ]]; then
            printf '%s\n' "$gid"
            return 0
        fi
    done
    host_docker_socket_gid
}

# The API needs two supplementary groups: the Docker socket's (to stage the Model Intake runner)
# and the sandbox's (to read the quarantine it stages). They are the same group when the operator's
# PRIMARY group owns the socket (after `newgrp docker` or `sg docker`), and Compose rejects a
# group_add list with two equal entries ("items at 0 and 1 are equal"). Compose cannot drop an
# entry conditionally, so the second entry gets its own key: the sandbox group when it differs from
# the socket's, otherwise a group that grants nothing new -- the API's own primary group, or the
# overflow group nobody owns files as. 65534 is safe because the API already holds the socket group,
# which is the sandbox group in that case; the entry only has to differ from it.
api_sandbox_group_gid() {
    local docker_gid="${1:-0}" sandbox_gid="${2:-10001}" api_gid="${3:-10002}" candidate
    for candidate in "$sandbox_gid" "$api_gid" 65534 65533; do
        if [ "$candidate" != "$docker_gid" ]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
}

# Every Compose call interpolates group_add, so the launcher derives the key from the current values
# (the environment first, then .env) at startup, writes it to .env there when it is missing or
# stale, and derives it again whenever start records a new socket group. Commands that never
# prepare runtime files (scale, reset, stop) therefore see the key in both the environment and
# .env, including on an install upgraded from a release without it.
export_api_sandbox_group() {
    local docker_gid sandbox_gid api_gid
    docker_gid="${SHAKERSCAN_DOCKER_GID:-$(read_dotenv_value SHAKERSCAN_DOCKER_GID | tr -d '\r')}"
    sandbox_gid="${MODEL_INTAKE_SANDBOX_GID:-$(read_dotenv_value MODEL_INTAKE_SANDBOX_GID | tr -d '\r')}"
    api_gid="${SHAKERSCAN_API_GID:-$(read_dotenv_value SHAKERSCAN_API_GID | tr -d '\r')}"
    export SHAKERSCAN_API_SANDBOX_GROUP_GID="$(api_sandbox_group_gid "$docker_gid" "$sandbox_gid" "$api_gid")"
}

record_api_sandbox_group() {
    export_api_sandbox_group
    write_dotenv_value SHAKERSCAN_API_SANDBOX_GROUP_GID "$SHAKERSCAN_API_SANDBOX_GROUP_GID"
}

# At launcher start: export the key, and also write it to an existing .env when it is missing or
# stale. `sudo docker compose` (Docker needing sudo) does not pass the environment through, so
# Compose reads only .env there; an .env from an older release would otherwise give a `reset`
# (down -v, then up) run before any `start` an API without the sandbox group.
sync_api_sandbox_group() {
    export_api_sandbox_group
    [ -f "$SCRIPT_DIR/.env" ] || return 0
    if [ "$(read_dotenv_value SHAKERSCAN_API_SANDBOX_GROUP_GID | tr -d '\r')" != "$SHAKERSCAN_API_SANDBOX_GROUP_GID" ]; then
        write_dotenv_value SHAKERSCAN_API_SANDBOX_GROUP_GID "$SHAKERSCAN_API_SANDBOX_GROUP_GID"
    fi
}

warn_if_ui_port_has_foreign_listener() {
    local host="${SHAKERSCAN_BIND_HOST:-127.0.0.1}"
    local port="${SHAKERSCAN_UI_PORT:-3000}"
    local project="${COMPOSE_PROJECT_NAME:-shakerscan}"
    local owned_ui

    owned_ui="$(docker ps --quiet \
        --filter "label=com.docker.compose.project=$project" \
        --filter "label=com.docker.compose.service=ui" \
        --filter "publish=$port" 2>/dev/null || true)"
    [ -z "$owned_ui" ] || return 0
    if host_port_is_occupied "$host" "$port"; then
        echo -e "${YELLOW}Warning: UI port $host:$port is already held by a process outside Compose project '$project'.${NC}" >&2
        echo "ShakerScan will not stop that process; startup may fail when the UI binds its port." >&2
        echo "Stop the stray process or choose another port with SHAKERSCAN_UI_PORT=<port>." >&2
    fi
}

run_with_sudo() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
        return $?
    fi

    if command_exists sudo; then
        sudo "$@"
        return $?
    fi

    echo -e "${RED}Error: sudo is required to install dependencies${NC}"
    return 1
}

detect_platform() {
    PLATFORM="unsupported"
    PLATFORM_VERSION=""
    PLATFORM_ID=""
    PLATFORM_ID_LIKE=""
    PLATFORM_NAME=""
    PLATFORM_CODENAME=""
    PLATFORM_UBUNTU_CODENAME=""
    PLATFORM_WSL=0

    case "$(uname -s)" in
        Darwin)
            PLATFORM="macos"
            PLATFORM_VERSION="$(sw_vers -productVersion 2>/dev/null || echo "")"
            PLATFORM_ID="macos"
            PLATFORM_NAME="macOS"
            ;;
        Linux)
            PLATFORM="linux"
            if [ -f /etc/os-release ]; then
                # shellcheck disable=SC1091
                source /etc/os-release
                PLATFORM_ID="${ID:-linux}"
                PLATFORM_ID_LIKE="${ID_LIKE:-}"
                PLATFORM_NAME="${NAME:-Linux}"
                PLATFORM_VERSION="${VERSION_ID:-}"
                PLATFORM_CODENAME="${VERSION_CODENAME:-}"
                PLATFORM_UBUNTU_CODENAME="${UBUNTU_CODENAME:-}"
            else
                PLATFORM_ID="linux"
                PLATFORM_NAME="Linux"
                PLATFORM_VERSION="unknown"
            fi
            if [ -n "${WSL_DISTRO_NAME:-}" ] || grep -qi "microsoft" /proc/version 2>/dev/null; then
                PLATFORM_WSL=1
            fi
            ;;
    esac
}

linux_id_matches() {
    local needle="$1"
    local id_like

    [ "$PLATFORM_ID" = "$needle" ] && return 0
    for id_like in $PLATFORM_ID_LIKE; do
        [ "$id_like" = "$needle" ] && return 0
    done

    return 1
}

platform_label() {
    if [ "$PLATFORM" = "macos" ]; then
        echo "macOS ${PLATFORM_VERSION:-}"
    elif [ "$PLATFORM" = "linux" ]; then
        if [ "$PLATFORM_WSL" -eq 1 ]; then
            echo "${PLATFORM_NAME:-Linux} ${PLATFORM_VERSION:-} (WSL)"
        else
            echo "${PLATFORM_NAME:-Linux} ${PLATFORM_VERSION:-}"
        fi
    else
        echo "unsupported"
    fi
}

detect_package_manager() {
    if command_exists apt-get; then
        echo "apt"
    elif command_exists dnf; then
        echo "dnf"
    elif command_exists yum; then
        echo "yum"
    elif command_exists pacman; then
        echo "pacman"
    elif command_exists zypper; then
        echo "zypper"
    elif command_exists apk; then
        echo "apk"
    else
        echo ""
    fi
}

apt_has_package() {
    apt-cache show "$1" > /dev/null 2>&1
}

dnf_has_package() {
    local manager="$1"
    local package="$2"
    "$manager" list --available "$package" > /dev/null 2>&1
}

current_login_user() {
    if [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER:-}" != "root" ]; then
        echo "$SUDO_USER"
    elif [ "$(id -u)" -ne 0 ]; then
        id -un
    else
        echo ""
    fi
}

start_docker_daemon_linux() {
    if ! command_exists docker; then
        return 0
    fi

    if command_exists systemctl; then
        run_with_sudo systemctl enable docker > /dev/null 2>&1 || true
        run_with_sudo systemctl start docker > /dev/null 2>&1 || true
    fi

    if ! docker_info_available && command_exists service; then
        run_with_sudo service docker start > /dev/null 2>&1 || true
    fi

    if ! docker_info_available && command_exists rc-service; then
        run_with_sudo rc-update add docker default > /dev/null 2>&1 || true
        run_with_sudo rc-service docker start > /dev/null 2>&1 || true
    fi
}

add_user_to_docker_group_if_needed() {
    local docker_user

    if ! command_exists getent || ! getent group docker > /dev/null 2>&1; then
        return 0
    fi

    docker_user="$(current_login_user)"
    if [ -z "$docker_user" ]; then
        return 0
    fi

    if ! id -nG "$docker_user" | grep -qw docker; then
        if command_exists usermod && run_with_sudo usermod -aG docker "$docker_user"; then
            echo -e "${YELLOW}$docker_user was added to the docker group. Log out/in or run 'newgrp docker' for permission changes.${NC}"
        elif command_exists addgroup && run_with_sudo addgroup "$docker_user" docker; then
            echo -e "${YELLOW}$docker_user was added to the docker group. Log out/in or run 'newgrp docker' for permission changes.${NC}"
        else
            echo -e "${YELLOW}Could not add $docker_user to the docker group automatically.${NC}"
            echo "You may need to run: sudo usermod -aG docker $docker_user"
        fi
    fi
}

install_packages_if_missing_apt() {
    local packages=()

    command_exists curl || packages+=("curl")
    command_exists jq || packages+=("jq")
    command_exists python3 || packages+=("python3")

    if [ ${#packages[@]} -gt 0 ]; then
        run_with_sudo apt-get update
        echo -e "${GREEN}Installing packages: ${packages[*]}${NC}"
        run_with_sudo apt-get install -y "${packages[@]}"
    fi
}

apt_docker_repo_family() {
    if [ "$PLATFORM_ID" = "ubuntu" ] || linux_id_matches ubuntu || [ -n "$PLATFORM_UBUNTU_CODENAME" ]; then
        echo "ubuntu"
    elif [ "$PLATFORM_ID" = "debian" ] || [ "$PLATFORM_ID" = "raspbian" ]; then
        echo "debian"
    else
        echo ""
    fi
}

apt_docker_repo_codename() {
    local family="$1"

    if [ "$family" = "ubuntu" ]; then
        echo "${PLATFORM_UBUNTU_CODENAME:-${PLATFORM_CODENAME:-}}"
    else
        echo "${PLATFORM_CODENAME:-}"
    fi
}

configure_docker_apt_repository() {
    local family
    local codename
    local repo_url
    local arch
    local temp_sources

    family="$(apt_docker_repo_family)"
    if [ -z "$family" ]; then
        return 1
    fi

    codename="$(apt_docker_repo_codename "$family")"
    if [ -z "$codename" ]; then
        echo -e "${YELLOW}Could not determine the $family codename for Docker's apt repository.${NC}"
        return 1
    fi

    repo_url="https://download.docker.com/linux/$family"
    echo -e "${GREEN}Configuring Docker apt repository for $family ($codename)...${NC}"

    run_with_sudo apt-get update
    run_with_sudo apt-get install -y ca-certificates curl
    run_with_sudo install -m 0755 -d /etc/apt/keyrings
    run_with_sudo curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL "$repo_url/gpg" -o /etc/apt/keyrings/docker.asc
    run_with_sudo chmod a+r /etc/apt/keyrings/docker.asc

    arch="$(dpkg --print-architecture)"
    temp_sources="$(mktemp)"
    {
        echo "Types: deb"
        echo "URIs: $repo_url"
        echo "Suites: $codename"
        echo "Components: stable"
        echo "Architectures: $arch"
        echo "Signed-By: /etc/apt/keyrings/docker.asc"
    } > "$temp_sources"
    run_with_sudo install -m 0644 "$temp_sources" /etc/apt/sources.list.d/docker.sources
    rm -f "$temp_sources"

    if ! run_with_sudo apt-get update; then
        echo -e "${YELLOW}Docker apt repository did not work for this release; removing it and trying distro packages.${NC}"
        run_with_sudo rm -f /etc/apt/sources.list.d/docker.sources || true
        return 1
    fi
}

install_docker_from_apt_repository() {
    local packages=()

    if ! command_exists docker; then
        packages+=("docker-ce" "docker-ce-cli" "containerd.io" "docker-buildx-plugin")
    fi

    if ! has_docker_compose; then
        packages+=("docker-compose-plugin")
    fi

    if [ ${#packages[@]} -eq 0 ]; then
        return 0
    fi

    configure_docker_apt_repository || return 1
    echo -e "${GREEN}Installing Docker packages: ${packages[*]}${NC}"
    run_with_sudo apt-get install -y "${packages[@]}"
}

install_docker_from_apt_distro_packages() {
    local packages=()
    local compose_pkg=""

    run_with_sudo apt-get update

    if ! command_exists docker; then
        if apt_has_package docker.io; then
            packages+=("docker.io")
        elif apt_has_package docker; then
            packages+=("docker")
        else
            echo -e "${RED}Error: Could not find a Docker Engine package in apt repositories.${NC}"
            return 1
        fi
    fi

    if ! has_docker_compose; then
        if apt_has_package docker-compose-v2; then
            compose_pkg="docker-compose-v2"
        elif apt_has_package docker-compose-plugin; then
            compose_pkg="docker-compose-plugin"
        elif apt_has_package docker-compose; then
            compose_pkg="docker-compose"
        fi

        if [ -n "$compose_pkg" ]; then
            packages+=("$compose_pkg")
        else
            echo -e "${RED}Error: Could not find a Docker Compose package in apt repositories.${NC}"
            return 1
        fi
    fi

    if [ ${#packages[@]} -gt 0 ]; then
        echo -e "${GREEN}Installing packages: ${packages[*]}${NC}"
        run_with_sudo apt-get install -y "${packages[@]}"
    fi
}

install_dependencies_apt() {
    install_packages_if_missing_apt

    if ! command_exists docker || ! has_docker_compose; then
        if ! install_docker_from_apt_repository; then
            echo -e "${YELLOW}Falling back to distro Docker packages from apt.${NC}"
            install_docker_from_apt_distro_packages
        fi
    fi
}

dnf_docker_repo_url() {
    if [ "$PLATFORM_ID" = "fedora" ]; then
        echo "https://download.docker.com/linux/fedora/docker-ce.repo"
    elif [ "$PLATFORM_ID" = "rhel" ] || [ "$PLATFORM_ID" = "redhat" ]; then
        echo "https://download.docker.com/linux/rhel/docker-ce.repo"
    elif linux_id_matches rhel || linux_id_matches centos || [ "$PLATFORM_ID" = "rocky" ] || [ "$PLATFORM_ID" = "almalinux" ] || [ "$PLATFORM_ID" = "ol" ]; then
        echo "https://download.docker.com/linux/centos/docker-ce.repo"
    elif linux_id_matches fedora; then
        echo "https://download.docker.com/linux/fedora/docker-ce.repo"
    else
        echo ""
    fi
}

configure_docker_dnf_repository() {
    local manager="$1"
    local repo_url

    repo_url="$(dnf_docker_repo_url)"
    if [ -z "$repo_url" ]; then
        return 1
    fi

    echo -e "${GREEN}Configuring Docker rpm repository...${NC}"
    if [ "$manager" = "dnf" ]; then
        run_with_sudo dnf -y install dnf-plugins-core || true
    elif [ "$manager" = "yum" ]; then
        run_with_sudo yum -y install yum-utils || true
    fi

    run_with_sudo install -m 0755 -d /etc/yum.repos.d
    run_with_sudo curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL "$repo_url" -o /etc/yum.repos.d/docker-ce.repo
}

install_docker_from_dnf_repository() {
    local manager="$1"
    local packages=()

    if ! command_exists docker; then
        packages+=("docker-ce" "docker-ce-cli" "containerd.io" "docker-buildx-plugin")
    fi

    if ! has_docker_compose; then
        packages+=("docker-compose-plugin")
    fi

    if [ ${#packages[@]} -eq 0 ]; then
        return 0
    fi

    configure_docker_dnf_repository "$manager" || return 1
    echo -e "${GREEN}Installing Docker packages: ${packages[*]}${NC}"
    if ! run_with_sudo "$manager" -y install "${packages[@]}"; then
        run_with_sudo rm -f /etc/yum.repos.d/docker-ce.repo || true
        return 1
    fi
}

install_docker_from_dnf_distro_packages() {
    local manager="$1"
    local packages=()
    local compose_pkg=""

    if ! command_exists docker; then
        if dnf_has_package "$manager" moby-engine; then
            packages+=("moby-engine")
        elif dnf_has_package "$manager" docker; then
            packages+=("docker")
        else
            echo -e "${RED}Error: Could not find a Docker Engine package in $manager repositories.${NC}"
            return 1
        fi
    fi

    if ! has_docker_compose; then
        if dnf_has_package "$manager" docker-compose-plugin; then
            compose_pkg="docker-compose-plugin"
        elif dnf_has_package "$manager" docker-compose; then
            compose_pkg="docker-compose"
        fi

        if [ -n "$compose_pkg" ]; then
            packages+=("$compose_pkg")
        else
            echo -e "${RED}Error: Could not find a Docker Compose package in $manager repositories.${NC}"
            return 1
        fi
    fi

    if [ ${#packages[@]} -gt 0 ]; then
        echo -e "${GREEN}Installing packages: ${packages[*]}${NC}"
        run_with_sudo "$manager" -y install "${packages[@]}"
    fi
}

install_dependencies_dnf() {
    local manager="$1"
    local base_packages=()

    command_exists curl || base_packages+=("curl")
    command_exists jq || base_packages+=("jq")
    command_exists python3 || base_packages+=("python3")

    if [ ${#base_packages[@]} -gt 0 ]; then
        echo -e "${GREEN}Installing packages: ${base_packages[*]}${NC}"
        run_with_sudo "$manager" -y install "${base_packages[@]}"
    fi

    if ! command_exists docker || ! has_docker_compose; then
        if ! install_docker_from_dnf_repository "$manager"; then
            echo -e "${YELLOW}Falling back to distro Docker packages from $manager.${NC}"
            install_docker_from_dnf_distro_packages "$manager"
        fi
    fi
}

install_dependencies_pacman() {
    local packages=()

    command_exists docker || packages+=("docker")
    has_docker_compose || packages+=("docker-compose")
    command_exists curl || packages+=("curl")
    command_exists jq || packages+=("jq")
    command_exists python3 || packages+=("python")

    if [ ${#packages[@]} -gt 0 ]; then
        echo -e "${GREEN}Installing packages: ${packages[*]}${NC}"
        run_with_sudo pacman -Sy --needed --noconfirm "${packages[@]}"
    fi
}

install_dependencies_zypper() {
    local packages=()

    command_exists docker || packages+=("docker")
    has_docker_compose || packages+=("docker-compose")
    command_exists curl || packages+=("curl")
    command_exists jq || packages+=("jq")
    command_exists python3 || packages+=("python3")

    if [ ${#packages[@]} -gt 0 ]; then
        echo -e "${GREEN}Installing packages: ${packages[*]}${NC}"
        run_with_sudo zypper --non-interactive install "${packages[@]}"
    fi
}

install_dependencies_apk() {
    local packages=()

    command_exists docker || packages+=("docker")
    has_docker_compose || packages+=("docker-cli-compose")
    command_exists curl || packages+=("curl")
    command_exists jq || packages+=("jq")
    command_exists python3 || packages+=("python3")

    if [ ${#packages[@]} -gt 0 ]; then
        echo -e "${GREEN}Installing packages: ${packages[*]}${NC}"
        run_with_sudo apk add "${packages[@]}"
    fi
}

install_dependencies_linux() {
    local package_manager

    echo "Detected: $(platform_label)"
    package_manager="$(detect_package_manager)"

    if [ "$PLATFORM_WSL" -eq 1 ]; then
        case "$package_manager" in
            apt)
                install_packages_if_missing_apt
                ;;
            dnf|yum)
                local base_packages=()
                command_exists curl || base_packages+=("curl")
                command_exists jq || base_packages+=("jq")
                command_exists python3 || base_packages+=("python3")
                if [ ${#base_packages[@]} -gt 0 ]; then
                    run_with_sudo "$package_manager" -y install "${base_packages[@]}"
                fi
                ;;
        esac

        if command_exists docker && has_docker_compose && docker_info_available; then
            return 0
        fi

        echo -e "${YELLOW}WSL detected. Use Docker Desktop for Windows with WSL integration enabled.${NC}"
        echo "After Docker Desktop is running, re-run: ./scanner.sh start"
        return 1
    fi

    case "$package_manager" in
        apt)
            install_dependencies_apt
            ;;
        dnf|yum)
            install_dependencies_dnf "$package_manager"
            ;;
        pacman)
            install_dependencies_pacman
            ;;
        zypper)
            install_dependencies_zypper
            ;;
        apk)
            install_dependencies_apk
            ;;
        *)
            echo -e "${RED}Automatic install is not supported for this Linux package manager.${NC}"
            echo "Install manually: Docker Engine + Docker Compose + curl + jq + Python 3"
            return 1
            ;;
    esac

    start_docker_daemon_linux
    add_user_to_docker_group_if_needed

    if command_exists docker && ! docker_info_available; then
        echo -e "${YELLOW}Docker installed, but the daemon is not reachable yet.${NC}"
        echo "If you were just added to the docker group, log out/in or run 'newgrp docker'."
    fi
}

ensure_homebrew_in_path() {
    if [ -x /opt/homebrew/bin/brew ]; then
        eval "$(/opt/homebrew/bin/brew shellenv)"
    elif [ -x /usr/local/bin/brew ]; then
        eval "$(/usr/local/bin/brew shellenv)"
    fi
}

install_homebrew_if_missing() {
    if command_exists brew; then
        ensure_homebrew_in_path
        return 0
    fi

    echo -e "${YELLOW}Homebrew not found. Installing Homebrew...${NC}"
    local curl_bin=""
    if [ -x /usr/bin/curl ]; then
        curl_bin="/usr/bin/curl"
    elif command_exists curl; then
        curl_bin="$(command -v curl)"
    else
        echo -e "${RED}Error: curl is required to install Homebrew on macOS${NC}"
        return 1
    fi

    NONINTERACTIVE=1 /bin/bash -c "$("$curl_bin" --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
    ensure_homebrew_in_path

    if ! command_exists brew; then
        echo -e "${RED}Error: Homebrew installation failed${NC}"
        return 1
    fi
}

install_dependencies_macos() {
    install_homebrew_if_missing

    if ! command_exists docker; then
        echo -e "${GREEN}Installing Docker Desktop...${NC}"
        if brew info --cask docker > /dev/null 2>&1; then
            brew install --cask docker
        else
            brew install --cask docker-desktop
        fi
    fi

    if ! has_docker_compose; then
        echo -e "${GREEN}Installing Docker Compose...${NC}"
        # Fallback for environments that do not provide the v2 plugin.
        brew install docker-compose
    fi

    if ! command_exists jq; then
        echo -e "${GREEN}Installing jq...${NC}"
        brew install jq
    fi

    if ! command_exists curl; then
        echo -e "${GREEN}Installing curl...${NC}"
        brew install curl
    fi

    if ! command_exists python3; then
        echo -e "${GREEN}Installing Python 3 for host-side MCP and the local planner adapter...${NC}"
        brew install python
    fi

    if command_exists docker && ! docker info > /dev/null 2>&1; then
        echo -e "${YELLOW}Docker daemon is not running. Launching Docker Desktop...${NC}"
        open -a Docker > /dev/null 2>&1 || true
    fi
}

install_dependencies() {
    detect_platform
    echo -e "${BLUE}Installing missing scanner dependencies...${NC}"

    case "$PLATFORM" in
        linux)
            install_dependencies_linux
            ;;
        macos)
            install_dependencies_macos
            ;;
        *)
            echo -e "${RED}Automatic install is supported on macOS and Linux hosts with apt, dnf/yum, pacman, zypper, or apk.${NC}"
            echo "Install manually: Docker Engine + Docker Compose + curl + jq + Python 3"
            return 1
            ;;
    esac

    # Reset compose command cache in case compose became available after install.
    DOCKER_COMPOSE_CMD=()
}

command_needs_docker_runtime() {
    case "$1" in
        start|stop|restart|status|scale|logs|gungnir|devices|build|rebuild|reset|shell|images|redis|intel)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

command_needs_curl() {
    local cmd="$1"
    local subcmd="$2"

    case "$cmd" in
        start|restart|status)
            return 0
            ;;
        gungnir)
            [ "${subcmd:-status}" = "status" ]
            return $?
            ;;
        devices)
            [ "${subcmd:-status}" = "status" ]
            return $?
            ;;
        model-intake)
            [ "${subcmd:-status}" = "status" ]
            return $?
            ;;
        *)
            return 1
            ;;
    esac
}

command_needs_jq() {
    command_needs_curl "$1" "$2"
}

command_needs_python() {
    case "$1" in
        scan|mcp|report-rebuild)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

collect_missing_dependencies() {
    local cmd="$1"
    local subcmd="$2"
    local missing=()

    if command_needs_docker_runtime "$cmd"; then
        command_exists docker || missing+=("docker")
        has_docker_compose || missing+=("docker-compose")
    fi

    if command_needs_curl "$cmd" "$subcmd"; then
        command_exists curl || missing+=("curl")
    fi

    if command_needs_jq "$cmd" "$subcmd"; then
        command_exists jq || missing+=("jq")
    fi

    if command_needs_python "$cmd"; then
        command_exists python3 || missing+=("python3")
    fi

    echo "${missing[*]}"
}

confirm_install_missing() {
    if [ "$ASSUME_YES" -eq 1 ] || [ "${SCANNER_AUTO_INSTALL_DEPS:-0}" = "1" ]; then
        return 0
    fi

    if [ ! -t 0 ]; then
        return 1
    fi

    read -r -p "Install missing dependencies now? (y/N): " CONFIRM_INSTALL
    case "$CONFIRM_INSTALL" in
        y|Y|yes|YES)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

ensure_command_dependencies() {
    local cmd="$1"
    local subcmd="$2"
    local missing

    missing="$(collect_missing_dependencies "$cmd" "$subcmd")"
    if [ -n "$missing" ]; then
        echo -e "${YELLOW}Missing dependencies: $missing${NC}"

        if ! confirm_install_missing; then
            echo "Run '$(cli_hint) install-deps' to install prerequisites."
            return 1
        fi

        install_dependencies
        missing="$(collect_missing_dependencies "$cmd" "$subcmd")"
        if [ -n "$missing" ]; then
            echo -e "${RED}Error: Missing dependencies after install: $missing${NC}"
            return 1
        fi
    fi

    if command_needs_docker_runtime "$cmd"; then
        if ! docker_info_available; then
            if docker_access_denied; then
                echo -e "${RED}Error: Docker is running, but this user cannot access the Docker daemon.${NC}"
                echo "Details: ${DOCKER_INFO_ERROR}"
                echo "Fix Docker socket access (or Docker group membership on Linux), then retry."
                return 1
            fi
            detect_platform
            if [ "$PLATFORM" = "linux" ] && [ "$PLATFORM_WSL" -ne 1 ]; then
                echo -e "${YELLOW}Docker daemon is not running. Attempting to start Docker...${NC}"
                start_docker_daemon_linux
            elif [ "$PLATFORM" = "macos" ]; then
                echo -e "${YELLOW}Docker daemon is not running. Launching Docker Desktop...${NC}"
                open -a Docker > /dev/null 2>&1 || true
            fi
        fi

        if ! wait_for_docker_daemon 120; then
            echo -e "${RED}Error: Docker daemon is not running${NC}"
            if [ "$PLATFORM" = "macos" ]; then
                echo "Open Docker Desktop and wait until it is ready."
            elif [ "$PLATFORM" = "linux" ] && [ "$PLATFORM_WSL" -eq 1 ]; then
                echo "Open Docker Desktop for Windows and enable integration for this WSL distro."
            elif [ "$PLATFORM" = "linux" ]; then
                echo "Try: sudo systemctl start docker"
                echo "If Docker was just installed, log out/in or run 'newgrp docker' for group permissions."
            fi
            return 1
        fi
        DOCKER_COMPOSE_CMD=()

        if ! resolve_compose_command; then
            echo -e "${RED}Error: Docker Compose is not available${NC}"
            return 1
        fi

        # The source Compose contract uses service-level pull_policy to ensure
        # synthetic local application tags are never resolved from a registry.
        # Legacy docker-compose v1 does not implement that contract. Curl
        # installs use the release Compose file and retain the existing fallback.
        if [ "$USE_PREBUILT" -ne 1 ] && ! has_docker_compose_v2; then
            echo -e "${RED}Error: local source builds require Docker Compose v2.${NC}"
            echo "Install the Docker Compose plugin, then rerun './scanner.sh start --local'."
            return 1
        fi
    fi

    return 0
}

get_build_version() {
    if git rev-parse --is-inside-work-tree > /dev/null 2>&1; then
        local commit
        commit=$(git rev-parse --short HEAD 2>/dev/null || echo "unknown")
        # Docker COPY and the source bind mounts include untracked runtime modules too.
        if [ -n "$(git status --porcelain --untracked-files=normal 2>/dev/null)" ]; then
            commit="${commit}-dirty"
        fi
        echo "$commit"
    else
        echo "dev"
    fi
}

get_release_version() {
    if [ -f "$SCRIPT_DIR/VERSION" ]; then
        local version
        version="$(head -n 1 "$SCRIPT_DIR/VERSION" | tr -d '[:space:]')"
        if [ -n "$version" ]; then
            echo "$version"
            return 0
        fi
    fi

    echo "dev"
}

set_build_env() {
    local local_commit
    local release_version
    local image_tag
    local api_source_fingerprint=""
    local requested_scanner_version="${SCANNER_VERSION:-}"
    local requested_git_commit="${GIT_COMMIT:-}"
    local requested_ui_version="${NEXT_PUBLIC_APP_VERSION:-}"
    local_commit=$(get_build_version)
    release_version=$(get_release_version)
    image_tag="${SCANNER_IMAGE_TAG:-$DEFAULT_PREBUILT_IMAGE_TAG}"

    export SCANNER_RELEASE_VERSION="$release_version"
    export BUILD_GIT_COMMIT="$local_commit"
    export SHAKERSCAN_RUNTIME_DIR="$SCRIPT_DIR"
    # Docker Desktop bridge traffic can be excluded by a host VPN even while
    # the host itself has working egress. BuildKit host networking follows the
    # host route on macOS; this affects dependency-fetching build steps only,
    # never the network namespace of a running ShakerScan service. Operators
    # can override the choice explicitly when their Docker setup differs.
    if [ -z "${SHAKERSCAN_BUILD_NETWORK:-}" ]; then
        if [ "${PLATFORM:-}" = "macos" ]; then
            export SHAKERSCAN_BUILD_NETWORK="host"
            BUILD_NETWORK_AUTO_HOST=1
        else
            export SHAKERSCAN_BUILD_NETWORK="default"
        fi
    fi
    if [ -d "$SCRIPT_DIR/.git" ]; then
        export SHAKERSCAN_INSTALL_KIND="source_checkout"
    else
        export SHAKERSCAN_INSTALL_KIND="curl_install"
    fi

    if [ "$USE_PREBUILT" -eq 1 ]; then
        export SCANNER_VERSION="$image_tag"
        export GIT_COMMIT="${SCANNER_IMAGE_COMMIT:-image:${image_tag}}"
        export NEXT_PUBLIC_APP_VERSION="$image_tag"
        export SHAKERSCAN_EXPECTED_API_FINGERPRINT="unknown"
    else
        api_source_fingerprint="$(
            python3 -c 'import sys; sys.path.insert(0, sys.argv[1] + "/scanner"); from scanner_tools.build_fingerprint import hash_source_files, source_file_map; print(hash_source_files(source_file_map(sys.argv[1]), require_all=True) or "")' "$SCRIPT_DIR" 2>/dev/null || true
        )"
        export SCANNER_VERSION="${requested_scanner_version:-$local_commit}"
        export GIT_COMMIT="${requested_git_commit:-$local_commit}"
        export NEXT_PUBLIC_APP_VERSION="${requested_ui_version:-$SCANNER_VERSION}"
        export SHAKERSCAN_EXPECTED_API_FINGERPRINT="${api_source_fingerprint:-unknown}"
    fi
}

has_local_source_tree() {
    [ -f "$SCRIPT_DIR/docker-compose.yml" ] && \
        [ -f "$SCRIPT_DIR/scanner/Dockerfile" ] && \
        [ -f "$SCRIPT_DIR/scanner/Dockerfile.api" ] && \
        [ -f "$SCRIPT_DIR/ui/Dockerfile" ]
}

configure_runtime_mode() {
    local command="$1"
    local persisted_mode=""
    local release_version
    local image_lock="$SCRIPT_DIR/release-image-lock.env"
    local lock_key lock_value

    release_version="$(get_release_version)"

    if [ -f "$SCRIPT_DIR/install/release-images.sh" ]; then
        # Generated from install/release-images.json. Curl installs ship this projection too, so
        # source and installed lifecycle paths derive repository names from the same inventory.
        . "$SCRIPT_DIR/install/release-images.sh"
    fi

    if [ -n "${SCANNER_USE_PREBUILT:-}" ]; then
        RUNTIME_MODE_EXPLICIT=1
        if is_truthy "${SCANNER_USE_PREBUILT}"; then
            USE_PREBUILT=1
        else
            USE_PREBUILT=0
        fi
    fi

    if is_truthy "${SCANNER_LOCAL_BUILD:-0}"; then
        RUNTIME_MODE_EXPLICIT=1
        USE_PREBUILT=0
    fi

    if [ -n "$IMAGE_TAG_OVERRIDE" ]; then
        export SCANNER_IMAGE_TAG="$IMAGE_TAG_OVERRIDE"
        # CLI arguments have higher precedence than environment inherited from the installed
        # launcher. That launcher normally exports the certified digest lock before scanner.sh
        # parses its arguments; discard those resolved identities so --image-tag actually selects
        # all five repositories at the requested tag.
        unset SCANNER_IMAGE API_IMAGE UI_IMAGE
    fi

    # The three release images. Every lifecycle path (pull, cache fallback, status, identity
    # checks) derives from this one list; keep it in step with install/release-images.json.
    export SCANNER_IMAGE_REPO="${SCANNER_IMAGE_REPO:-${SCANNER_IMAGE_REPO_DEFAULT:-shakerscan/shakerscan-scanner}}"
    export API_IMAGE_REPO="${API_IMAGE_REPO:-${API_IMAGE_REPO_DEFAULT:-shakerscan/shakerscan-api}}"
    export UI_IMAGE_REPO="${UI_IMAGE_REPO:-${UI_IMAGE_REPO_DEFAULT:-shakerscan/shakerscan-ui}}"
    export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-shakerscan}"
    # The source Compose file consumes this exact image identity. Keeping the
    # build and sandbox retag on one explicit contract avoids guessing a tag
    # synthesized independently from the build configuration.
    export SCANNER_LOCAL_WORKER_IMAGE="${SCANNER_LOCAL_WORKER_IMAGE:-${COMPOSE_PROJECT_NAME}-worker:local}"
    export SCANNER_RELEASE_VERSION="$release_version"
    if [ -z "${SCANNER_IMAGE_TAG:-}" ]; then
        if [ -n "$release_version" ] && [ "$release_version" != "dev" ]; then
            export SCANNER_IMAGE_TAG="$release_version"
        else
            export SCANNER_IMAGE_TAG="$DEFAULT_PREBUILT_IMAGE_TAG"
        fi
    else
        export SCANNER_IMAGE_TAG
    fi

    if [ -f "$LOCAL_BUILD_MARKER" ]; then
        persisted_mode="$(head -n 1 "$LOCAL_BUILD_MARKER" 2>/dev/null | tr -d '[:space:]')"
    fi

    if [ "$RUNTIME_MODE_EXPLICIT" -eq 0 ]; then
        case "$persisted_mode" in
            local)
                # Never let stale runtime state turn a source-less curl install
                # into a local build that it cannot perform.
                if has_local_source_tree; then
                    USE_PREBUILT=0
                else
                    USE_PREBUILT=1
                fi
                ;;
            prebuilt) USE_PREBUILT=1 ;;
            *)
                # A full source tree defaults to local builds. Curl installs
                # intentionally omit these files and therefore stay prebuilt.
                if has_local_source_tree; then
                    USE_PREBUILT=0
                fi
                ;;
        esac
    fi

    # A release image lock beside this script is the installer's contract: the runtime files,
    # the five image digests, and the certification describe one release. It wins over a source
    # tree that happens to share the directory (the installer run over a checkout used to keep
    # local-build mode and rebuild the 5.7 GB scanner from source), unless the operator chose a
    # mode explicitly or disabled the lock. --image-tag remains the deliberate way to run a
    # different tag with the locked runtime files.
    if [ -f "$image_lock" ] && ! is_truthy "${SHAKERSCAN_DISABLE_IMAGE_LOCK:-0}"; then
        if [ "$RUNTIME_MODE_EXPLICIT" -eq 0 ] && [ "$USE_PREBUILT" -ne 1 ]; then
            echo -e "${YELLOW:-}A release image lock is present: using the locked release images instead of building this source tree. Pass --local to build from source.${NC:-}" >&2
            USE_PREBUILT=1
        fi
        if [ "$USE_PREBUILT" -eq 1 ] && [ -z "$IMAGE_TAG_OVERRIDE" ]; then
            while IFS='=' read -r lock_key lock_value; do
                case "$lock_key" in
                    SCANNER_IMAGE|API_IMAGE|UI_IMAGE)
                        case "$lock_value" in
                            *@sha256:????????????????????????????????????????????????????????????????)
                                if [ -z "${!lock_key:-}" ]; then
                                    export "$lock_key=$lock_value"
                                fi
                                ;;
                            *)
                                echo -e "${RED:-}Error: invalid release image lock entry for $lock_key in $image_lock${NC:-}" >&2
                                return 1
                                ;;
                        esac
                        ;;
                    SIGNER_IMAGE|MODEL_INTAKE_IMAGE|RUNTIME_MANIFEST_SHA256|''|'#'*) ;;
                    *)
                        echo -e "${RED:-}Error: unsupported release image lock key: $lock_key${NC:-}" >&2
                        return 1
                        ;;
                esac
            done < "$image_lock"
        fi
    fi

    case "$command" in
        build|rebuild)
            USE_PREBUILT=0
            ;;
    esac

    export SCANNER_IMAGE="${SCANNER_IMAGE:-${SCANNER_IMAGE_REPO}:${SCANNER_IMAGE_TAG}}"
    export API_IMAGE="${API_IMAGE:-${API_IMAGE_REPO}:${SCANNER_IMAGE_TAG}}"
    export UI_IMAGE="${UI_IMAGE:-${UI_IMAGE_REPO}:${SCANNER_IMAGE_TAG}}"

    if [ "$USE_PREBUILT" -eq 1 ] && [ ! -f "$SCRIPT_DIR/$PREBUILT_COMPOSE_FILE" ]; then
        echo -e "${YELLOW}Prebuilt override file missing ($PREBUILT_COMPOSE_FILE). Falling back to local build mode.${NC}"
        USE_PREBUILT=0
    fi

    update_compose_file_args
}

record_runtime_mode() {
    local mode="$1"
    local tmp="${LOCAL_BUILD_MARKER}.tmp.$$"

    case "$mode" in
        local|prebuilt) ;;
        *)
            echo -e "${RED}Error: invalid runtime mode '$mode'${NC}" >&2
            return 1
            ;;
    esac

    printf '%s\n' "$mode" > "$tmp"
    chmod 600 "$tmp"
    mv "$tmp" "$LOCAL_BUILD_MARKER"
}

total_memory_gb() {
    local kb
    local bytes

    if command_exists getconf; then
        local pages
        local page_size
        pages="$(getconf _PHYS_PAGES 2>/dev/null || echo "")"
        page_size="$(getconf PAGE_SIZE 2>/dev/null || echo "")"
        if [[ "$pages" =~ ^[0-9]+$ ]] && [[ "$page_size" =~ ^[0-9]+$ ]]; then
            echo $(( pages * page_size / 1073741824 ))
            return 0
        fi
    fi

    if [ -r /proc/meminfo ]; then
        kb="$(awk '/MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null || echo "")"
        if [[ "$kb" =~ ^[0-9]+$ ]]; then
            echo $(( kb / 1048576 ))
            return 0
        fi
    fi

    if command_exists sysctl; then
        bytes="$(sysctl -n hw.memsize 2>/dev/null || echo "")"
        if [[ "$bytes" =~ ^[0-9]+$ ]]; then
            echo $(( bytes / 1073741824 ))
            return 0
        fi
    fi

    echo 0
}

runtime_memory_gb() {
    local bytes
    local host_memory_gb

    # Both sources round DOWN. They used to disagree (host RAM rounded up, Docker's
    # MemTotal down), so the same 16GB host started 9 workers when Docker was not yet
    # usable from the installer's shell and 8 on the next restart.

    # Docker Desktop and VM-backed engines can expose substantially less memory
    # than the host. Size the fleet against the memory the containers can
    # actually use, then fall back to host RAM when Docker cannot report it.
    if command_exists docker; then
        bytes="$(docker info --format '{{.MemTotal}}' 2>/dev/null || echo "")"
        if [[ "$bytes" =~ ^[0-9]+$ ]] && [ "$bytes" -gt 0 ]; then
            # Round down so the startup fleet never spends a fractional GB that
            # the API's Docker-memory calculation correctly leaves unavailable.
            echo $(( bytes / 1073741824 ))
            return 0
        fi
    fi

    host_memory_gb="$(total_memory_gb)"
    echo "${host_memory_gb:-0}"
}

auto_workers_for_memory_gb() {
    local memory_gb="${1:-0}"
    local platform_reserve_gb="${SHAKERSCAN_PLATFORM_MEMORY_RESERVE_GB:-7}"
    local per_worker_gb="${SHAKERSCAN_PER_WORKER_MEM_GB:-1}"
    local auto_worker_max="${SHAKERSCAN_AUTO_WORKER_MAX:-}"
    local workers

    # A developer laptop gains little from launching a server-sized fleet at every
    # restart. Docker Desktop often exposes most of a large Mac's RAM, which used to
    # turn the memory formula into 16-20 Python workers and made migrations/imports
    # needlessly noisy. Linux servers keep the existing capacity-based ceiling; Mac
    # operators can still opt in to more workers with --workers or this environment
    # override.
    if [ -z "$auto_worker_max" ]; then
        if [ "$(uname -s 2>/dev/null || true)" = "Darwin" ]; then
            auto_worker_max=5
        else
            auto_worker_max=20
        fi
    fi
    if ! [[ "$auto_worker_max" =~ ^[0-9]+$ ]] || [ "$auto_worker_max" -lt 1 ]; then
        auto_worker_max=20
    fi
    [ "$auto_worker_max" -gt 20 ] && auto_worker_max=20

    if ! [[ "$memory_gb" =~ ^[0-9]+$ ]] || [ "$memory_gb" -le 0 ]; then
        echo 5
        return 0
    fi
    if ! [[ "$platform_reserve_gb" =~ ^[0-9]+$ ]]; then
        platform_reserve_gb=7
    fi
    if ! [[ "$per_worker_gb" =~ ^[0-9]+$ ]] || [ "$per_worker_gb" -lt 1 ]; then
        per_worker_gb=1
    fi

    # Very small installations cannot safely carry five scanner processes; every larger one
    # spends what memory it has, with five as the floor.
    if [ "$memory_gb" -lt 8 ]; then
        workers=$((memory_gb - 3))
        [ "$workers" -lt 1 ] && workers=1
    else
        # No flat band between 8 and 16GB. That step was a cliff: this reads the host's memory
        # while the API reads Docker's smaller MemTotal, so one 16GB machine could land on either
        # side and the dashboard reported "9 running - max 5". Capacity now grows with memory in
        # both places, and never falls below the five the flat band gave.
        # Reserve memory for Docker/the OS plus PostgreSQL, Redis, API and UI,
        # then spend the remaining budget at roughly 1GB per scanner worker.
        workers=$(( (memory_gb - platform_reserve_gb) / per_worker_gb ))
        [ "$workers" -lt 5 ] && workers=5
    fi

    [ "$workers" -gt "$auto_worker_max" ] && workers="$auto_worker_max"
    echo "$workers"
}

resolve_start_workers() {
    local memory_gb

    if [ "$WORKERS" != "auto" ]; then
        # 0: a control-plane or broker-only install (start_services warns).
        if ! [[ "$WORKERS" =~ ^[0-9]{1,3}$ ]] || [ "$((10#$WORKERS))" -gt 20 ]; then
            echo -e "${RED}Error: workers must be auto or a number between 0 and 20${NC}" >&2
            return 1
        fi
        echo "$((10#$WORKERS))"   # 00 and 007 are 0 and 7
        return 0
    fi

    memory_gb="$(runtime_memory_gb)"
    auto_workers_for_memory_gb "$memory_gb"
}

# Set a directory's mode, tolerating one a container already owns.
# A mode we cannot set is only fatal if the directory is also unusable, and that
# surfaces as a real error where it is used rather than as a dead CLI.
ensure_directory_mode() {
    local path="$1"
    local mode="$2"
    [ -d "$path" ] || return 0
    if ! chmod "$mode" "$path" 2>/dev/null; then
        if [ ! -w "$path" ] && [ ! -O "$path" ]; then
            echo -e "${YELLOW}Note: $path is owned by another user (usually the container runtime); leaving its permissions unchanged.${NC}" >&2
        fi
    fi
    return 0
}

prepare_runtime_files() {
    write_dotenv_value SHAKERSCAN_NETWORK_WORKER_ENABLED "${SHAKERSCAN_NETWORK_WORKER_ENABLED:-true}"
    write_dotenv_value SHAKERSCAN_MODEL_INTAKE_ENABLED "${SHAKERSCAN_MODEL_INTAKE_ENABLED:-true}"
    detect_platform
    export SHAKERSCAN_HOST_PLATFORM="$PLATFORM"
    write_dotenv_value SHAKERSCAN_HOST_PLATFORM "$SHAKERSCAN_HOST_PLATFORM"
    local sandbox_uid sandbox_gid
    sandbox_uid="$(id -u)"
    sandbox_gid="$(id -g)"
    # Root-run Linux installs still execute the isolated service as the image's
    # unprivileged scanner account. Non-root and Docker Desktop installs use the
    # host operator identity so the bind mount never needs world-write access.
    if [ "$sandbox_uid" = "0" ]; then
        sandbox_uid=10001
        sandbox_gid=10001
    elif [ -d results/model-intake-sandbox ] && [ ! -L results/model-intake-sandbox ]; then
        # Preserve the durable private-queue identity across an upgrade launched
        # by a different host account (notably old root-run installs using 10001).
        local existing_sandbox_uid existing_sandbox_gid
        existing_sandbox_uid="$(stat -c '%u' results/model-intake-sandbox 2>/dev/null || stat -f '%u' results/model-intake-sandbox 2>/dev/null || true)"
        existing_sandbox_gid="$(stat -c '%g' results/model-intake-sandbox 2>/dev/null || stat -f '%g' results/model-intake-sandbox 2>/dev/null || true)"
        if [ -n "$existing_sandbox_uid" ] && [ "$existing_sandbox_uid" != "0" ]; then
            sandbox_uid="$existing_sandbox_uid"
            sandbox_gid="$existing_sandbox_gid"
        fi
    fi
    export MODEL_INTAKE_SANDBOX_UID="$sandbox_uid"
    export MODEL_INTAKE_SANDBOX_GID="$sandbox_gid"
    write_dotenv_value MODEL_INTAKE_SANDBOX_UID "$MODEL_INTAKE_SANDBOX_UID"
    write_dotenv_value MODEL_INTAKE_SANDBOX_GID "$MODEL_INTAKE_SANDBOX_GID"
    local api_uid api_gid
    api_uid="$(id -u)"
    api_gid="$(id -g)"
    if [ "$api_uid" = "0" ]; then
        # The Model Intake sandbox runs as 10001; the web-facing API must not share it.
        local previous_root_uid
        previous_root_uid="$(read_dotenv_value SHAKERSCAN_ROOT_API_UID | tr -d '\r')"
        # Releases before the root setting existed always ran a root install's API as 10002.
        # SHAKERSCAN_API_UID alone is not a root choice: every non-root start saves the
        # operator's own id there, which must never become the root API identity.
        if [ -z "$previous_root_uid" ] && [ "$(read_dotenv_value SHAKERSCAN_API_UID | tr -d '\r')" = "10002" ]; then
            previous_root_uid=10002
        fi
        # Which id owns the existing files is a separate question from which id the API runs as
        # now. After a non-root start the operator's own id wrote them; it is never reused as the
        # root API identity, but its files still have to move to the one selected below.
        local previous_file_uid="$previous_root_uid" previous_file_gid="$previous_root_uid" saved_uid saved_gid
        if [ -z "$previous_file_uid" ]; then
            saved_uid="$(read_dotenv_value SHAKERSCAN_API_UID | tr -d '\r')"
            saved_gid="$(read_dotenv_value SHAKERSCAN_API_GID | tr -d '\r')"
            case "$saved_uid" in
                ''|*[!0-9]*|0|10001) ;;
                *) previous_file_uid="$saved_uid"
                   case "$saved_gid" in ''|*[!0-9]*|0|10001) previous_file_gid="$saved_uid" ;; *) previous_file_gid="$saved_gid" ;; esac ;;
            esac
        fi
        api_uid="${SHAKERSCAN_ROOT_API_UID:-$previous_root_uid}"
        api_uid="${api_uid:-10002}"
        case "$api_uid" in
            ''|*[!0-9]*)
                echo -e "${RED}Error: SHAKERSCAN_ROOT_API_UID must be a numeric id other than 0 and 10001.${NC}" >&2
                return 1
                ;;
        esac
        # Docker interprets leading zeroes numerically: 010001 is the sandbox's 10001.
        # Normalize without shell arithmetic, which can overflow or interpret an octal id.
        while [[ "$api_uid" == 0* ]] && [ "${#api_uid}" -gt 1 ]; do
            api_uid="${api_uid#0}"
        done
        if [ "$api_uid" = "0" ] || [ "$api_uid" = "10001" ] \
            || [ "${#api_uid}" -gt 10 ] \
            || { [ "${#api_uid}" -eq 10 ] && [[ "$api_uid" > 2147483647 ]]; }; then
            # Docker refuses container user ids above 2^31-1.
            echo -e "${RED}Error: SHAKERSCAN_ROOT_API_UID must be between 1 and 2147483647, other than 10001.${NC}" >&2
            return 1
        fi
        api_gid="$api_uid"
        # The API owns results/ (the encryption key included) under this id. A host account or
        # group that already uses it could read every stored secret, so refuse instead.
        if ! root_api_identity_is_free "$api_uid"; then
            echo -e "${RED}Error: id $api_uid already belongs to a host account or group ($(root_api_identity_owner "$api_uid")).${NC}" >&2
            echo -e "${RED}It would be able to read ShakerScan's results and encryption key. Choose a free id, e.g.:${NC}" >&2
            echo "  SHAKERSCAN_ROOT_API_UID=<free-id> ./scanner.sh start" >&2
            return 1
        fi
        write_dotenv_value SHAKERSCAN_ROOT_API_UID "$api_uid"
        # A new API identity takes over what the previous one wrote. Storage initialization only
        # re-owns results/ itself and the key, so the previous id's owner-only files (archived
        # payloads, worker output) would otherwise stay unreadable to the API.
        # The Model Intake sandbox tree keeps its own owner; only the API's files move.
        if [ -n "$previous_file_uid" ] && [ "$previous_file_uid" != "$api_uid" ] && [ -d "$SCRIPT_DIR/results" ]; then
            echo "Moving results/ files from the previous API id $previous_file_uid to $api_uid..."
            if ! find "$SCRIPT_DIR/results" -xdev -path "$SCRIPT_DIR/results/model-intake-sandbox" -prune \
                    -o -user "$previous_file_uid" -exec chown -h "$api_uid" {} + \
                || ! find "$SCRIPT_DIR/results" -xdev -path "$SCRIPT_DIR/results/model-intake-sandbox" -prune \
                    -o -group "$previous_file_gid" -exec chgrp -h "$api_gid" {} +; then
                echo -e "${YELLOW}Warning: some results/ files still belong to id $previous_file_uid; run: chown -R $api_uid:$api_gid $SCRIPT_DIR/results${NC}" >&2
            fi
        fi
        # The API reads this directory through its read-only /workspace mount. A root install
        # directory is private (the installer builds it in a 0700 staging directory), so the
        # API could not enter it and /health failed. Give the API's group read access only;
        # other host accounts stay out.
        chgrp "$api_gid" "$SCRIPT_DIR" 2>/dev/null && chmod g+rx "$SCRIPT_DIR" 2>/dev/null || true
    fi
    export SHAKERSCAN_API_UID="$api_uid"
    export SHAKERSCAN_API_GID="$api_gid"
    # Provisional socket group for Compose calls that run before the API image exists;
    # start_services resolves the real one from inside a container before compose_up.
    export SHAKERSCAN_DOCKER_GID="${SHAKERSCAN_DOCKER_GID:-$(host_docker_socket_gid)}"
    write_dotenv_value SHAKERSCAN_API_UID "$SHAKERSCAN_API_UID"
    write_dotenv_value SHAKERSCAN_API_GID "$SHAKERSCAN_API_GID"
    write_dotenv_value SHAKERSCAN_DOCKER_GID "$SHAKERSCAN_DOCKER_GID"
    record_api_sandbox_group
    mkdir -p results
    mkdir -p .shakerscan-fleet
    ensure_directory_mode .shakerscan-fleet 700
    ensure_runtime_datastore_credentials
    ensure_model_intake_operator_credential
    ensure_model_intake_local_session_secret

    if [ "$USE_PREBUILT" -eq 1 ]; then
        mkdir -p db

        if [ ! -f "$SCRIPT_DIR/$PREBUILT_COMPOSE_FILE" ]; then
            echo -e "${RED}Error: $PREBUILT_COMPOSE_FILE is missing.${NC}"
            echo "Re-run the installer or clone the repository again."
            return 1
        fi

        if [ ! -f "$SCRIPT_DIR/db/init.sql" ]; then
            echo -e "${RED}Error: db/init.sql is missing.${NC}"
            echo "Re-run the installer or clone the repository again."
            return 1
        fi
    elif [ ! -f "$SCRIPT_DIR/scanner/Dockerfile" ] || \
         [ ! -f "$SCRIPT_DIR/scanner/Dockerfile.api" ] || \
         [ ! -f "$SCRIPT_DIR/ui/Dockerfile" ]; then
        echo -e "${RED}Error: local build mode requires a full source checkout.${NC}"
        echo "Run from a clone of https://github.com/andriyze/shakerscan.git or omit --local to use Docker Hub images."
        return 1
    fi
}

wait_for_docker_daemon() {
    local timeout="${1:-120}"
    local elapsed=0

    while [ "$elapsed" -lt "$timeout" ]; do
        if docker_info_available; then
            return 0
        fi
        if docker_access_denied; then
            echo -e "${RED}Error: Docker is running, but this user cannot access the Docker daemon.${NC}"
            echo "Details: ${DOCKER_INFO_ERROR}"
            return 1
        fi
        sleep 2
        elapsed=$((elapsed + 2))
        if [ $((elapsed % 10)) -eq 0 ]; then
            echo "Waiting for Docker daemon... ${elapsed}s"
        fi
    done

    return 1
}

wait_for_url() {
    local label="$1"
    local url="$2"
    local timeout="${3:-120}"
    local elapsed=0

    while [ "$elapsed" -lt "$timeout" ]; do
        if curl -fsS --max-time 10 "$url" > /dev/null 2>&1; then
            echo -e "${GREEN}$label is ready${NC}"
            return 0
        fi
        sleep 2
        elapsed=$((elapsed + 2))
    done

    echo -e "${YELLOW}$label did not become ready within ${timeout}s.${NC}"
    return 1
}

build_versions_match() {
    local left="${1%-dirty}"
    local right="${2%-dirty}"
    local shared
    [ -n "$left" ] && [ -n "$right" ] || return 1
    [ "$left" = "$right" ] && return 0
    [[ "$left" =~ ^[0-9a-fA-F]+$ ]] && [[ "$right" =~ ^[0-9a-fA-F]+$ ]] || return 1
    if [ "${#left}" -lt "${#right}" ]; then
        shared="${right:0:${#left}}"
        [ "${#left}" -ge 7 ] && [ "$left" = "$shared" ]
    else
        shared="${left:0:${#right}}"
        [ "${#right}" -ge 7 ] && [ "$right" = "$shared" ]
    fi
}

# $1: the number of local scan workers started (0: a broker-only install, nothing to compare).
verify_running_build_identity() {
    local expected="${SCANNER_VERSION:-}" local_workers="${1:-1}"
    local api_json ui_json api_version ui_version worker_version
    local elapsed=0 timeout="${SHAKERSCAN_BUILD_IDENTITY_TIMEOUT:-90}"

    while [ "$elapsed" -lt "$timeout" ]; do
        api_json="$(curl -fsS --max-time 10 "$(api_probe_url)/health" 2>/dev/null || true)"
        ui_json="$(curl -fsS --max-time 10 "$(ui_probe_url)/api/build-identity" 2>/dev/null || true)"
        api_version="$(printf '%s' "$api_json" | jq -r '.scanner_version // empty' 2>/dev/null || true)"
        ui_version="$(printf '%s' "$ui_json" | jq -r '.ui_version // empty' 2>/dev/null || true)"
        worker_version="$(printf '%s' "$api_json" | jq -r '.worker_build.scanner_version // empty' 2>/dev/null || true)"

        # No local worker reports a build; any worker that does report (one still running from
        # before, or a broker node) must not be stale.
        if [[ "$local_workers" =~ ^0+$ ]] && build_versions_match "$expected" "$api_version" \
            && build_versions_match "$expected" "$ui_version" \
            && [ "$(printf '%s' "$api_json" | jq -r '(.worker_build.available != true) or ((.worker_build.stale_count // 0) == 0)' 2>/dev/null || true)" = "true" ]; then
            echo -e "${GREEN}Build identity verified: UI and API are $expected (no local scan workers)${NC}"
            return 0
        fi
        if build_versions_match "$expected" "$api_version" \
            && build_versions_match "$expected" "$ui_version" \
            && [ "$(printf '%s' "$api_json" | jq -r '.worker_build.available == true and .worker_build.fleet_uniform == true and (.worker_build.stale_count // 0) == 0 and (.worker_build.pending_count // 0) == 0' 2>/dev/null || true)" = "true" ] \
            && build_versions_match "$expected" "$worker_version"; then
            echo -e "${GREEN}Build identity verified: UI, API, and workers are $expected${NC}"
            return 0
        fi
        sleep 2
        elapsed=$((elapsed + 2))
    done

    echo -e "${RED}Error: the running ShakerScan components do not share one build identity.${NC}" >&2
    echo "  expected: ${expected:-unknown}" >&2
    echo "  UI:      ${ui_version:-unavailable}" >&2
    echo "  API:     ${api_version:-unavailable}" >&2
    echo "  workers: ${worker_version:-unavailable}" >&2
    echo "Startup failed closed. Re-run './scanner.sh start' after correcting image or worker pull failures." >&2
    return 1
}

# A scoped UI rebuild deliberately does not change the API/worker release identity. Verify the
# immutable UI artifact against the revision and version passed to its Docker build without
# imposing the full-stack identity invariant used by start and full rebuild.
verify_running_ui_identity() {
    local expected_revision="${GIT_COMMIT:-}"
    # docker-compose.yml deliberately bakes SCANNER_VERSION into UI_BUILD_VERSION.
    local expected_version="${SCANNER_VERSION:-}"
    local expected_api_fingerprint="${SHAKERSCAN_EXPECTED_API_FINGERPRINT:-unknown}"
    local ui_json ui_version ui_revision ui_api_fingerprint
    local elapsed=0 timeout="${SHAKERSCAN_BUILD_IDENTITY_TIMEOUT:-90}"

    while [ "$elapsed" -lt "$timeout" ]; do
        ui_json="$(curl -fsS --max-time 10 "$(ui_probe_url)/api/build-identity" 2>/dev/null || true)"
        ui_version="$(printf '%s' "$ui_json" | jq -r '.ui_version // empty' 2>/dev/null || true)"
        ui_revision="$(printf '%s' "$ui_json" | jq -r '.source_revision // empty' 2>/dev/null || true)"
        ui_api_fingerprint="$(printf '%s' "$ui_json" | jq -r '.expected_api_build_fingerprint // empty' 2>/dev/null || true)"
        if build_versions_match "$expected_version" "$ui_version" \
            && build_versions_match "$expected_revision" "$ui_revision" \
            && { [ "$expected_api_fingerprint" = "unknown" ] \
                || [ "$expected_api_fingerprint" = "$ui_api_fingerprint" ]; }; then
            echo -e "${GREEN}UI build identity verified: ${ui_version} (${ui_revision})${NC}"
            return 0
        fi
        sleep 2
        elapsed=$((elapsed + 2))
    done

    echo -e "${RED}Error: the rebuilt UI is not serving the requested artifact.${NC}" >&2
    echo "  expected version:  ${expected_version:-unknown}" >&2
    echo "  running version:   ${ui_version:-unavailable}" >&2
    echo "  expected revision: ${expected_revision:-unknown}" >&2
    echo "  running revision:  ${ui_revision:-unavailable}" >&2
    echo "  expected API source: ${expected_api_fingerprint:-unknown}" >&2
    echo "  UI expects API source: ${ui_api_fingerprint:-unavailable}" >&2
    return 1
}

verify_specialized_worker_identity() {
    local expect_agent="${1:-0}"
    local expect_device="${2:-0}"
    local health agent_status device_status elapsed=0
    local timeout="${SHAKERSCAN_BUILD_IDENTITY_TIMEOUT:-90}"

    [ "$expect_agent" -gt 0 ] || [ "$expect_device" -gt 0 ] || return 0
    while [ "$elapsed" -lt "$timeout" ]; do
        health="$(curl -fsS --max-time 10 "$(api_probe_url)/health" 2>/dev/null || true)"
        agent_status="$(printf '%s' "$health" | jq -r '.agent_tool_worker.status // empty' 2>/dev/null || true)"
        device_status="$(printf '%s' "$health" | jq -r '.device_worker.status // empty' 2>/dev/null || true)"
        if { [ "$expect_agent" -lt 1 ] || [ "$agent_status" = "ready" ]; } \
            && { [ "$expect_device" -lt 1 ] || [ "$device_status" = "ready" ]; }; then
            echo -e "${GREEN}Specialized worker identity verified${NC}"
            return 0
        fi
        sleep 2
        elapsed=$((elapsed + 2))
    done
    echo -e "${RED}Error: specialized worker build identity did not converge.${NC}" >&2
    echo "  agent scanner: ${agent_status:-unavailable}" >&2
    echo "  device worker: ${device_status:-not requested}" >&2
    return 1
}

confirm_active_testing() {
    local scan_name="$1"
    local target="$2"

    if [ "$CONFIRM_ACTIVE" -eq 1 ]; then
        return 0
    fi

    echo -e "${YELLOW}Warning: $scan_name includes active vulnerability probes against $target.${NC}"
    if [ ! -t 0 ]; then
        echo "Re-run with --confirm-active after confirming you own or are authorized to test this target."
        return 1
    fi

    read -r -p "Confirm you have authorization to actively test this target? Type 'yes': " CONFIRM_SCAN
    [ "$CONFIRM_SCAN" = "yes" ]
}

print_banner() {
    [ "${SHAKERSCAN_SKIP_BANNER:-0}" = "1" ] && return 0
    printf '%b\n' "${BLUE}╔══════════════════════════════════════════╗"
    printf '%s\n' "║     ShakerScan - Open Source Edition     ║"
    printf '%b\n' "╚══════════════════════════════════════════╝${NC}"
    echo ""
}

print_help() {
    print_banner
    echo "Usage: ./scanner.sh [command] [options]"
    echo ""
    echo "Commands:"
    echo "  start              Start all services (API, workers, UI)"
    echo "  stop               Stop all services"
    echo "  restart            Restart all services"
    echo "  reload             Reload edited worker source in local-build mode + verify parity"
    echo "  status             Show services, queue, workers, and access URLs"
    echo "  scale <N>          Scale to N workers (1-20)"
    echo "  logs [service]     View logs (api, worker, ui, postgres, redis)"
    echo "                       worker aggregates all shakerscan-worker* containers"
    echo "  scan <target>      Submit the deterministic DAST Scan"
    echo "  hunt <cmd>         Start or drive one canonical Hunt"
    echo "  approve <id>       Allow a Hunt permission request (y/N here); --all-pending, --watch"
    echo "  deny <id>          Deny a Hunt permission request"
    echo "  knowledge review   Review proposed target-instruction changes (diff, keypress per proposal)"
    echo "  secrets <cmd>      Secrets found on a target: list, revoke, expiry, grant, promote, reveal"
    echo "  intel <cmd>        Vulnerability intelligence: status, install <bundle path or https URL>"
    echo "  record <target>    Browse a target in a recorded browser; keep its traffic as a browser capture"
    echo "                       (runs in the shakerscan client: pipx install 'shakerscan[record]')"
    echo "  credentials <cmd>  Create, rotate, or admission-test encrypted profiles"
    echo "  collections <cmd>  Upload, bind, or select request collections"
    echo "  evidence export    Export content-free evidence manifests or bundles"
    echo "  report-rebuild <bundle>  Rebuild a deterministic report fully offline"
    echo "  install-deps       Install missing prerequisites"
    echo "  doctor             Check local prerequisites and common startup issues"
    echo "  env                Show PATH, launcher, and runtime guidance"
    echo "  version            Print the engine release (and source revision in a checkout)"
    echo "  agent [name]       Start Codex, Claude, OpenCode, Pi, OMP, or Antigravity (agy) in this runtime dir"
    echo "  <agent>            Shorthand for \`agent <name>\` (codex|claude|opencode|pi|omp|agy)"
    echo "  mcp                Start MCP: read-only Arsenal inspection plus target-bound Hunt V2"
    echo "  catalog [section]  What ShakerScan can do and how an agent drives it (tools, routes, decisions)"
    echo "  gungnir <cmd>      CT monitor: start, stop, status, logs"
    echo "  devices <cmd>      Network worker: start, stop, restart, status, logs"
    echo "  fleet init [...]   Initialize a WireGuard or outbound-HTTPS broker fleet"
    echo "  fleet preflight    Validate fleet prerequisites without changing state"
    echo "  fleet join-token   Mint a bounded ready-to-paste worker join command"
    echo "  fleet revoke-join-token  Revoke unused enrollment-token capacity"
    echo "  fleet reconcile    Reconcile registered workers into local WireGuard state"
    echo "  fleet accept       Run physical multi-node acceptance checks"
    echo "  join <url> [...]   Join this Linux host as a worker-only fleet node"
    echo "  build              Build Docker images"
    echo "  rebuild [opts]     Rebuild Docker images (cached by default)"
    echo "                       --no-cache  Full rebuild (slow, 10-20 min)"
    echo "                       scanner     Rebuild scanner/worker and API images"
    echo "                       ui          Rebuild + recreate UI only; leaves API/workers untouched"
    echo "  backup [dir] [--include-key]  Back up PostgreSQL, results, config, and release metadata"
    echo "                     (the encryption key is left out unless --include-key; keeps the newest"
    echo "                     SHAKERSCAN_BACKUP_KEEP=5 backups)"
    echo "  backup list        List backups and whether each holds the encryption key"
    echo "  backup delete <name|all> [--yes]  Permanently delete a backup, or every backup"
    echo "  images [prune]     List ShakerScan images and why each is kept; prune removes the ones nothing keeps"
    echo "                     (SHAKERSCAN_KEEP_RELEASES=2 keeps this release and one to roll back to; never a volume)"
    echo "  redis [status]     Redis health, persistence and volume"
    echo "  redis reset        Redis lost or cannot start: recreate it empty (queues only; scans and findings are"
    echo "                     in PostgreSQL), reconnect services; waiting scans are queued again automatically"
    echo "  reset              Reset database (WARNING: deletes all data)"
    echo "  shell              Open shell in scanner container"
    echo ""
    echo "Options:"
    echo "  -w, --workers N    Number of workers, 0-20 or auto; 0 for a broker-only install (default: $WORKERS)"
    echo "  -f, --follow       Follow logs"
    echo "  -y, --yes          Auto-confirm dependency installation"
    echo "  --local            Force local Docker build instead of prebuilt images"
    echo "  --prebuilt         Force prebuilt Docker Hub images (default for curl installs)"
    echo "  --image-tag TAG    Override Docker image tag (default: latest)"
    echo "  --remote           Bind UI/API to this host's Tailscale IPv4 address"
    echo "  --lan              Bind UI/API to this host's private LAN IPv4 (start/restart; not with --remote)"
    echo "                       --bind-host IP picks the address when there are several"
    echo "  --confirm-active   Confirm authorization when --active-testing is enabled"
    echo "  Scan-specific options are listed by './scanner.sh scan --help'"
    echo "  SHAKERSCAN_BIND_HOST=IP overrides the Docker bind address"
    echo "  SHAKERSCAN_DATA_BIND_HOST=IP separately binds local Redis/Postgres (default: 127.0.0.1)"
    echo "  SHAKERSCAN_PUBLIC_HOST=HOST overrides displayed/browser API host"
    echo "  SHAKERSCAN_PULL_IMAGES=0 skips Docker Hub pulls in prebuilt mode"
    echo ""
    echo "Auto-install support:"
    echo "  macOS; Linux with apt, dnf/yum, pacman, zypper, or apk"
    echo ""
    echo "Examples:"
    echo "  ./scanner.sh start                    # Source checkout: local build; curl install: prebuilt"
    echo "  ./scanner.sh start -y                 # Install prerequisites if missing, then start"
    echo "  ./scanner.sh start --remote           # VPS access over Tailscale"
    echo "  ./scanner.sh env                      # Show PATH and agent launch commands"
    echo "  ./scanner.sh agent codex              # Start an AI agent with local docs loaded"
    echo "  ./scanner.sh fleet init --endpoint fleet.example.com:51820 --public-url https://fleet.example.com"
    echo "  ./scanner.sh fleet init --network broker --public-url https://fleet.example.com"
    echo "  ./scanner.sh fleet join-token --ttl 24h"
    echo "  ./scanner.sh fleet join-token --ttl 1h --max-uses 5 --transport broker"
    echo "  ./scanner.sh start --local            # Build locally and start"
    echo "  ./scanner.sh rebuild ui               # Apply UI-only changes without touching the fleet"
    echo "  ./scanner.sh start -w 10              # Start with 10 workers"
    echo "  ./scanner.sh start --image-tag $(get_release_version)  # Use this release's published tag"
    echo "  ./scanner.sh scale 10                 # Scale to 10 workers"
    echo "  ./scanner.sh scan https://example.com --budget-profile balanced"
    echo "  ./scanner.sh scan https://example.com --budget-profile thorough --active-testing --confirm-active"
    echo "  ./scanner.sh install-deps             # Install dependencies"
    echo "  ./scanner.sh logs worker -f           # Follow worker logs"
    echo ""
    echo "Access:"
    echo "  UI:  $(ui_base_url)"
    echo "  API: $(api_base_url)"
}

start_services() {
    local start_workers
    local requested_workers="${1:-}"
    local restore_device_workers="${2:-0}"
    local restore_gungnir="${3:-0}"
    local clean_slate_reason

    # Before anything is stopped: the version running now decides whether this start is an upgrade.
    # Every step fails closed with an explicit return: callers such as `reset` call this in an
    # `||` list, where `set -e` does not apply.
    note_running_release
    # PostgreSQL 16 data with no postgres-cluster volume (never migrated, or the copy a migration
    # kept beside a lost database): refused before anything is downloaded or stopped.
    ensure_no_unmigrated_legacy_database || return 1
    prepare_runtime_files || return 1
    persist_remote_access_env || return 1
    warn_if_ui_port_has_foreign_listener || return 1
    if [ -n "$requested_workers" ]; then
        start_workers="$requested_workers"
    else
        start_workers="$(resolve_start_workers)" || return 1
    fi
    set_build_env || return 1
    # Backups and results are written to the install directory: an upgrade needs room there.
    ensure_install_dir_space || return 1
    echo -e "${GREEN}Starting ShakerScan with $start_workers worker(s)...${NC}"
    if [ "$start_workers" -eq 0 ]; then
        echo -e "${YELLOW}Starting with no local scan workers: scans run only on connected broker nodes. Add local workers with '$(cli_hint) start --workers N'.${NC}"
    fi
    if [ "$WORKERS" = "auto" ]; then
        echo "Worker sizing: auto ($(runtime_memory_gb)GB container RAM; ${SHAKERSCAN_PLATFORM_MEMORY_RESERVE_GB:-7}GB platform reserve; ${SHAKERSCAN_PER_WORKER_MEM_GB:-1}GB/worker)"
    fi
    if [ "$USE_PREBUILT" -eq 1 ]; then
        echo "Mode: prebuilt images"
        echo "  api:     ${API_IMAGE:-${API_IMAGE_REPO}:${SCANNER_IMAGE_TAG}}"
        echo "  scanner: ${SCANNER_IMAGE:-${SCANNER_IMAGE_REPO}:${SCANNER_IMAGE_TAG}}"
        echo "  ui:      ${UI_IMAGE:-${UI_IMAGE_REPO}:${SCANNER_IMAGE_TAG}}"
        # Before anything is downloaded or stopped: keep the running release's images for rollback,
        # and room for this release's.
        remember_running_release
        ensure_upgrade_space || return 1
        pull_prebuilt_images || return 1
    else
        echo "Mode: local build"
        if local_application_images_ready; then
            echo -e "${GREEN}Using the complete application image set from the successful full build receipt.${NC}"
        else
            echo -e "${GREEN}Building application images from this checkout...${NC}"
            build_local_images || return 1
            record_runtime_mode local || return 1
        fi
    fi
    if [ "$USE_PREBUILT" -eq 1 ]; then
        export SHAKERSCAN_DOCKER_GID="$(resolve_docker_socket_gid)"
        write_dotenv_value SHAKERSCAN_DOCKER_GID "$SHAKERSCAN_DOCKER_GID"
        record_api_sandbox_group
    fi
    # The images are ready. Before an upgrade replaces the running release, its PostgreSQL and
    # Redis must be saving their data to their volumes (nothing is stopped otherwise).
    ensure_datastores_persisting || return 1
    # Taking a stack down now cannot strand the host without a runnable release. Stop it
    # completely the way `restart` does, keeping its worker count and opt-in lanes.
    clean_slate_reason="$(start_clean_slate_reason)"
    if [ -n "$clean_slate_reason" ]; then
        if [ -z "$requested_workers" ]; then
            start_workers="$(restart_worker_count)"
        fi
        if [ "$(running_device_worker_count)" -gt 0 ]; then
            restore_device_workers=1
        fi
        if [ "$(running_compose_service_count gungnir-worker)" -gt 0 ]; then
            restore_gungnir=1
        fi
        echo -e "${YELLOW}Stopping the running stack first (${clean_slate_reason}); it restarts with $start_workers worker(s).${NC}"
        stop_services || return 1
    fi
    # Never an empty database over a lost one.
    ensure_database_volume_present || return 1
    source "$SCRIPT_DIR/scripts/target_upgrade_backup.sh" || return 1
    ensure_target_upgrade_backup || return 1
    compose_up -d postgres || return 1
    # An upgrade: a complete backup is offered first (the database dump below is always taken).
    offer_upgrade_backup || return 1
    if [ "${UPGRADE_FULL_BACKUP_TAKEN:-0}" = 1 ]; then
        echo "The full backup holds the database; no separate pre-upgrade dump is needed."
    else
        ensure_pre_upgrade_backup || return 1
    fi
    # Everything else waits for a healthy Redis; one that cannot start is repaired here.
    ensure_redis_ready || return 1
    compose_up -d --scale worker=$start_workers || return 1
    if [ "${REDIS_STATE_RESET:-0}" = 1 ]; then
        # Redis started empty: services that kept running hold the old queue state (consumer
        # groups, leases) and would not pick up new work until restarted.
        echo "Reconnecting the API and workers to Redis..."
        compose restart api worker agent-tool-worker || true
        REDIS_STATE_RESET=0
    fi
    if [ "${SHAKERSCAN_NETWORK_WORKER_ENABLED:-true}" = "false" ]; then
        compose --profile devices stop device-worker || return 1
        restore_device_workers=0
    elif [ "$restore_device_workers" -gt 0 ]; then
        echo -e "${YELLOW}Recreating connected-device worker from the selected image...${NC}"
        compose --profile devices up --no-build -d --force-recreate device-worker || return 1
    else
        echo -e "${GREEN}Starting network scanning capacity...${NC}"
        compose --profile devices up --no-build -d device-worker || return 1
        restore_device_workers=1
    fi
    if [ "$restore_gungnir" -gt 0 ]; then
        echo -e "${YELLOW}Recreating the Gungnir CT monitor from the selected image...${NC}"
        compose --profile gungnir up --no-build -d --force-recreate gungnir-worker || return 1
    fi
    echo ""
    wait_for_url "API" "$(api_probe_url)/health" 120 || return 1
    wait_for_url "UI" "$(ui_probe_url)" 120 || return 1
    verify_running_build_identity "$start_workers" || return 1
    verify_specialized_worker_identity \
        "$(running_compose_service_count agent-tool-worker)" \
        "$restore_device_workers" || return 1
    if [ "$USE_PREBUILT" -eq 1 ]; then
        record_runtime_mode prebuilt || return 1
        # This release is running: remember it (and the one before it, for rollback) and remove
        # older ShakerScan images.
        record_started_release prune || return 1
    else
        # Local builds: remember the release (so a restart is not taken for an upgrade); their
        # images are the operator's, never pruned here.
        record_started_release keep || return 1
    fi
    echo -e "${GREEN}Services started.${NC}"
    echo "  UI:  $(ui_base_url)"
    echo "  API: $(api_base_url)"
    echo ""
    echo "Use '$(cli_hint) status' to check service health"
    echo "Use '$(cli_hint) logs -f' to follow logs"
}

stop_services() {
    echo -e "${YELLOW}Stopping ShakerScan...${NC}"
    # Anything `compose down` would leave attached keeps the project networks in use
    # ("Network shakerscan_default Resource is still in use"), so remove it first.
    remove_containers_outside_compose_down
    # --remove-orphans also takes containers of services this release no longer defines.
    compose down --remove-orphans
    remove_scan_worker_containers "Removing API-scaled worker containers left outside Compose..."
    echo -e "${GREEN}Services stopped${NC}"
}

restart_services() {
    local restart_workers restart_device_workers restart_gungnir
    # Before the running release is stopped (start_services checks again).
    ensure_no_unmigrated_legacy_database || return 1
    prepare_runtime_files
    restart_workers="$(restart_worker_count)"
    # Preserve dedicated network capacity and the opt-in Gungnir monitor on the
    # selected image. start_services also enables missing default network capacity.
    restart_device_workers="$(running_device_worker_count)"
    restart_gungnir="$(running_compose_service_count gungnir-worker)"
    note_running_release
    # A restart onto another release replaces the running one: its datastores must be saving first.
    set_build_env || return 1
    ensure_datastores_persisting || return 1
    stop_services
    start_services "$restart_workers" "$restart_device_workers" "$restart_gungnir"
}

# Reload source into running containers without a full stop/start.
#
# On macOS Docker, single-file bind mounts (scanner.py and the top-level
# scanner modules in docker-compose.yml) do NOT reliably propagate host edits
# to running containers — editor rename-replace leaves the container on a
# stale inode, so scans silently run old code. A graceful `compose restart`
# re-resolves the mounts. This command does that and verifies host<->container
# parity so drift is caught loudly instead of debugged for an hour.
reload_services() {
    if [ "$USE_PREBUILT" -eq 1 ]; then
        echo -e "${RED}Error: reload is only available in local-build mode.${NC}"
        echo "Published images do not mount editable source. Use './scanner.sh restart' to refresh prebuilt services,"
        echo "or switch a source checkout to local mode with './scanner.sh start --local'."
        return 1
    fi

    echo -e "${BLUE}Reloading source into running containers...${NC}"
    compose restart api worker || return 1

    # API-scaled workers (created by the /workers scaler, not compose) are not
    # covered by `compose restart worker`; restart them directly.
    local scaled
    scaled=$(running_scan_worker_containers)
    for w in $scaled; do
        docker restart "$w" >/dev/null 2>&1 || true
    done

    # Preserve queue isolation while keeping an already-running network worker
    # on the same live source as the API and ordinary workers.
    if [ "$(running_device_worker_count)" -gt 0 ]; then
        compose --profile devices restart device-worker || return 1
    fi

    # Agent scanner workers mount the same editable API/scanner trees. Restart
    # this isolated lane too, otherwise a reload can leave Deep Hunt executing
    # old broker or accounting code while the API advertises the new contract.
    if [ "$(running_compose_service_count agent-tool-worker)" -gt 0 ]; then
        compose restart agent-tool-worker || return 1
    fi

    # Verify host<->container parity for worker modules and the baked API image.
    local host_sha cont_sha drift=0 api_drift=0 worker api_container api_diff
    worker=$(running_scan_worker_containers | head -n1)
    if [ -n "$worker" ]; then
        sleep 4
        for f in constants.py grading.py findings.py reporting.py signals.py target_context.py; do
            if command -v shasum >/dev/null 2>&1; then
                host_sha=$(shasum -a 256 "$SCRIPT_DIR/scanner/$f" 2>/dev/null | awk '{print $1}')
            else
                host_sha=$(sha256sum "$SCRIPT_DIR/scanner/$f" 2>/dev/null | awk '{print $1}')
            fi
            cont_sha=$(docker exec "$worker" sha256sum "/app/$f" 2>/dev/null | awk '{print $1}')
            if [ -n "$host_sha" ] && [ "$host_sha" != "$cont_sha" ]; then
                echo -e "  ${YELLOW}drift${NC} scanner/$f (host $host_sha != worker $cont_sha)"
                drift=1
            fi
        done
    fi

    if ! api_container=$(compose ps -q api) || [ -z "$api_container" ]; then
        echo "  could not verify API source: no running API container found" >&2
        return 1
    fi
    if ! api_diff=$(docker exec -i "$api_container" python3 - /app/_src/api /app \
            < "$SCRIPT_DIR/scripts/check_reload_sources.py"); then
        echo "  could not verify API source: check the container and source mounts" >&2
        return 1
    fi
    if [[ "$api_diff" == drift:* ]]; then
        printf '  %bdrift%b api (%s)\n' "$YELLOW" "$NC" "${api_diff#*:}"
        api_drift=1
    elif [ "$api_diff" != match ]; then
        echo "  could not verify API source: unexpected comparison result" >&2
        return 1
    fi

    if [ "$drift" -eq 0 ] && [ "$api_drift" -eq 0 ]; then
        echo -e "  ${GREEN}ok${NC} container source matches host"
    else
        if [ "$api_drift" -ne 0 ]; then
            echo -e "  ${YELLOW}API uses baked /app sources. Run '${NC}./scanner.sh rebuild scanner${YELLOW}' to apply API edits.${NC}"
        fi
        if [ "$drift" -ne 0 ]; then
            echo -e "  ${YELLOW}Some worker modules still differ; try '${NC}./scanner.sh restart${YELLOW}' for a full recreate.${NC}"
        fi
    fi
}

show_status() {
    local broker_state="$SCRIPT_DIR/.shakerscan-fleet/node/state.json"
    local broker_env="$SCRIPT_DIR/.shakerscan-fleet/node/compose.env"
    if [ -f "$broker_state" ] && [ "$(jq -r '.transport // empty' "$broker_state" 2>/dev/null)" = "broker" ]; then
        local node_id control_plane project_name
        node_id="$(jq -r '.node_id // "unknown"' "$broker_state")"
        control_plane="$(jq -r '.control_plane_url // "unknown"' "$broker_state")"
        project_name="$(awk -F= '$1 == "FLEET_COMPOSE_PROJECT_NAME" {print $2}' "$broker_env" 2>/dev/null | tail -1)"
        echo -e "${BLUE}Service Status:${NC}"
        echo -e "Runtime Role: ${GREEN}Fleet broker worker node${NC}"
        echo "  Node ID:       $node_id"
        echo "  Control plane: $control_plane"
        if [ -n "$project_name" ]; then
            echo ""
            docker ps --filter "label=com.docker.compose.project=$project_name" \
                --format 'table {{.Names}}\t{{.Status}}\t{{.Image}}'
        fi
        echo ""
        echo "Local API/UI: not installed on an outbound-only broker node (expected)"
        return 0
    fi

    local api_url
    api_url="$(api_probe_url)"
    echo -e "${BLUE}Service Status:${NC}"
    compose ps
    echo ""

    # Check API health
    if curl -s --max-time 10 "$api_url/health" > /dev/null 2>&1; then
        HEALTH=$(curl -s --max-time 10 "$api_url/health")
        echo -e "API Health: ${GREEN}$(echo $HEALTH | jq -r '.status')${NC}"
        echo "  Database: $(echo $HEALTH | jq -r '.database')"
        echo "  Redis: $(echo $HEALTH | jq -r '.redis')"
    else
        echo -e "API Health: ${RED}Not responding${NC}"
    fi

    # Check queue stats
    if curl -s --max-time 10 "$api_url/queue/stats" > /dev/null 2>&1; then
        QUEUE=$(curl -s --max-time 10 "$api_url/queue/stats")
        echo ""
        echo -e "${BLUE}Queue Status:${NC}"
        echo "  Pending: $(echo $QUEUE | jq -r '.pending')"
        echo "  Running: $(echo $QUEUE | jq -r '.running')"
        echo "  Completed: $(echo $QUEUE | jq -r '.completed')"
    fi

    # Worker fleet truth — read the SAME /workers source the API and benchmark
    # runner use, so CLI status can never disagree with them about how many
    # workers are real and which are running stale code (docs proposed-next-steps §3).
    if curl -s --max-time 10 "$api_url/workers" > /dev/null 2>&1; then
        WK=$(curl -s --max-time 10 "$api_url/workers")
        echo ""
        echo -e "${BLUE}Worker Fleet:${NC}"
        echo "  Running:  $(echo "$WK" | jq -r '.count')"
        echo "  Current:  $(echo "$WK" | jq -r '.current_count // "?"')  (on expected build $(echo "$WK" | jq -r '.expected_build_fingerprint // "?"'))"
        local stale_n pending_n uniform
        stale_n=$(echo "$WK" | jq -r '.stale_count // 0')
        pending_n=$(echo "$WK" | jq -r '.pending_count // 0')
        uniform=$(echo "$WK" | jq -r '.fleet_uniform')
        if [ "$stale_n" != "0" ]; then
            echo -e "  Stale:    ${RED}$stale_n${NC} running OLD code: $(echo "$WK" | jq -rc '.stale_workers')"
        else
            echo "  Stale:    0"
        fi
        [ "$pending_n" != "0" ] && echo -e "  Pending:  ${YELLOW}$pending_n${NC} (started, not yet registered a build)"
        if [ "$uniform" = "true" ]; then
            echo -e "  Uniform:  ${GREEN}yes — fleet safe to benchmark${NC}"
        else
            echo -e "  Uniform:  ${RED}NO — restart workers before trusting benchmark numbers${NC}"
        fi
    fi

    # The UI is baked into its image. Recreating services leaves the UI on
    # whatever artifact was last built. Worker staleness has always been
    # reported here; UI staleness was not, and a UI serving hours-old code
    # reads to an operator as a flaky page rather than a stale build.
    local ui_json ui_revision local_revision ui_expected_api api_fingerprint
    ui_json="$(curl -fsS --max-time 10 "$(ui_probe_url)/api/build-identity" 2>/dev/null || true)"
    ui_revision="$(printf '%s' "$ui_json" | jq -r '.source_revision // empty' 2>/dev/null || true)"
    ui_expected_api="$(printf '%s' "$ui_json" | jq -r '.expected_api_build_fingerprint // empty' 2>/dev/null || true)"
    api_fingerprint="$(curl -fsS --max-time 10 "$api_url/health" 2>/dev/null | jq -r '.build_fingerprint // empty' 2>/dev/null || true)"
    local_revision="$(git -C "$SCRIPT_DIR" rev-parse --short=8 HEAD 2>/dev/null || true)"
    if [ -n "$ui_revision" ]; then
        echo ""
        echo -e "${BLUE}UI Build:${NC}"
        echo "  Serving:  $ui_revision"
        # The same comparison the shell itself shows the operator, so the banner in
        # the sidebar and this line can never disagree about one release identity.
        if [ -n "$ui_expected_api" ] && [ "$ui_expected_api" != "unknown" ] \
            && [ -n "$api_fingerprint" ] && [ "$ui_expected_api" != "$api_fingerprint" ]; then
            echo -e "  API pair: ${RED}built against $ui_expected_api, API runs $api_fingerprint${NC}"
            echo -e "            ${YELLOW}run './scanner.sh rebuild' to restore one release identity${NC}"
        elif [ -n "$api_fingerprint" ]; then
            echo -e "  API pair: ${GREEN}matches the running API ($api_fingerprint)${NC}"
        fi
        if [ -z "$local_revision" ]; then
            echo "  Checkout: unknown (not a git checkout)"
        elif build_versions_match "$local_revision" "$ui_revision"; then
            echo -e "  Checkout: ${GREEN}$local_revision — UI matches this checkout${NC}"
        elif git -C "$SCRIPT_DIR" cat-file -e "${ui_revision}^{commit}" 2>/dev/null \
            && git -C "$SCRIPT_DIR" diff --quiet "$ui_revision" HEAD -- ui/ 2>/dev/null; then
            # Built from an earlier commit, but nothing under ui/ has changed
            # since. Saying STALE here would cry wolf on every backend commit and
            # teach the operator to ignore the one that matters.
            echo -e "  Checkout: ${GREEN}$local_revision — no UI changes since $ui_revision${NC}"
        else
            echo -e "  Checkout: ${RED}$local_revision — UI is STALE${NC}"
            echo -e "            ${YELLOW}run './scanner.sh rebuild ui' before trusting the pages${NC}"
        fi
    fi

    echo ""
    echo -e "${BLUE}Access:${NC}"
    echo "  UI:  $(ui_base_url)"
    echo "  API: $(api_base_url)"
    local warning
    if [ "${DOCKER_NEEDS_SUDO:-0}" -eq 0 ]; then
        upgrade_safety_warnings | while IFS= read -r warning; do
            echo -e "${YELLOW}Warning:${NC} $warning"
        done
    fi
}

show_logs() {
    SERVICE=$1
    FOLLOW=${2:-""}

    if [ -z "$SERVICE" ]; then
        if [ "$FOLLOW" = "-f" ]; then
            compose logs -f
        else
            compose logs --tail=100
        fi
    else
        if [ "$SERVICE" = "worker" ] || [ "$SERVICE" = "workers" ]; then
            show_worker_logs "$FOLLOW"
            return $?
        fi
        if [ "$FOLLOW" = "-f" ]; then
            compose logs -f $SERVICE
        else
            compose logs --tail=100 $SERVICE
        fi
    fi
}

scan_worker_containers() {
    local project="${COMPOSE_PROJECT_NAME:-shakerscan}"
    docker ps -a \
        --filter "label=com.docker.compose.project=$project" \
        --filter "label=com.docker.compose.service=worker" \
        --filter "label=com.docker.compose.oneoff=False" \
        --format '{{.Names}}' 2>/dev/null | sort
}

running_scan_worker_containers() {
    local project="${COMPOSE_PROJECT_NAME:-shakerscan}"
    docker ps \
        --filter "label=com.docker.compose.project=$project" \
        --filter "label=com.docker.compose.service=worker" \
        --filter "label=com.docker.compose.oneoff=False" \
        --format '{{.Names}}' 2>/dev/null | sort
}

running_scan_worker_count() {
    local count
    count=$(running_scan_worker_containers | wc -l | tr -d '[:space:]')
    echo "${count:-0}"
}

restart_worker_count() {
    local resolved
    local running
    resolved="$(resolve_start_workers)"
    running="$(running_scan_worker_count)"
    if [ "$WORKERS" = "auto" ] && [ "${running:-0}" -gt "$resolved" ]; then
        echo "$running"
    else
        echo "$resolved"
    fi
}

remove_scan_worker_containers() {
    local message="${1:-Removing scanner worker containers...}"
    local containers
    local container
    containers="$(scan_worker_containers)"
    if [ -z "$containers" ]; then
        return 0
    fi
    echo -e "${YELLOW}${message}${NC}"
    for container in $containers; do
        docker rm -f "$container" >/dev/null 2>&1 || true
    done
}

# One "name|service|config-hash|oneoff" row per container of this Compose project.
project_container_rows() {
    local project="${COMPOSE_PROJECT_NAME:-shakerscan}"
    docker ps -a \
        --filter "label=com.docker.compose.project=$project" \
        --format '{{.Names}}|{{.Label "com.docker.compose.service"}}|{{.Label "com.docker.compose.config-hash"}}|{{.Label "com.docker.compose.oneoff"}}' \
        2>/dev/null
}

# Containers the API started through the Docker socket (the worker scaler, the Gungnir
# auto-start). They carry the project labels but not the config hash Compose selects its own
# containers by, so Compose can neither see nor replace them.
containers_started_outside_compose() {
    project_container_rows | awk -F'|' '$3 == "" { print $1 }' | sort
}

# Containers a plain `compose down` leaves behind: the network, Gungnir and Model Intake lanes
# (their profiles are not active for `down`), containers started outside Compose, and one-off
# `compose run` containers. Each one still attached keeps the project networks "in use", and
# survives an upgrade on its old image.
containers_outside_compose_down() {
    project_container_rows | awk -F'|' '$2 == "device-worker" || $2 == "gungnir-worker" || $2 ~ /^model-intake-/ || $3 == "" || $4 == "True" { print $1 }' | sort
}

remove_containers_outside_compose_down() {
    local containers
    local container
    containers="$(containers_outside_compose_down)"
    if [ -z "$containers" ]; then
        return 0
    fi
    echo -e "${YELLOW}Stopping containers 'compose down' does not remove:${NC} $(echo $containers)"
    # One graceful stop call for all of them, then removal.
    docker stop $containers >/dev/null 2>&1 || true
    for container in $containers; do
        docker rm -f "$container" >/dev/null 2>&1 || true
    done
}

# Why `start` must stop the whole project before bringing it up, or nothing when Compose can
# converge it in place. It cannot while an earlier release still answers (the opt-in lanes and
# API-started workers would keep the old image and the build-identity check fails closed), while
# containers run without the API (an interrupted stop or upgrade), or while containers started
# outside Compose exist (`--scale` collides with their names).
start_clean_slate_reason() {
    local project="${COMPOSE_PROJECT_NAME:-shakerscan}"
    local outside running_version

    outside="$(containers_started_outside_compose)"
    if [ -n "$outside" ]; then
        echo "found containers started outside Compose: $(echo $outside)"
        return 0
    fi
    if [ -z "$(docker ps -q --filter "label=com.docker.compose.project=$project" 2>/dev/null)" ]; then
        return 0
    fi
    if [ "$(running_compose_service_count api)" -eq 0 ]; then
        echo "found ShakerScan containers running without the API"
        return 0
    fi
    running_version="$(curl -fsS --max-time 5 "$(api_probe_url)/health" 2>/dev/null | jq -r '.scanner_version // empty' 2>/dev/null || true)"
    if [ -n "$running_version" ] && ! build_versions_match "${SCANNER_VERSION:-}" "$running_version"; then
        echo "found ShakerScan $running_version running"
    fi
}

worker_log_containers() {
    scan_worker_containers
}

show_worker_logs() {
    local follow_arg="${1:-}"
    local containers
    local container
    local pids=""
    local status=0

    containers="$(worker_log_containers)"
    if [ -z "$containers" ]; then
        echo -e "${YELLOW}No shakerscan-worker containers found; falling back to Compose worker logs.${NC}"
        if [ "$follow_arg" = "-f" ]; then
            compose logs -f worker
        else
            compose logs --tail=100 worker
        fi
        return $?
    fi

    if [ "$follow_arg" = "-f" ]; then
        for container in $containers; do
            (
                docker logs --tail=100 -f "$container" 2>&1 |
                    awk -v name="$container" '{ print "[" name "] " $0; fflush(); }'
            ) &
            pids="$pids $!"
        done
        for pid in $pids; do
            wait "$pid" || status=1
        done
        return "$status"
    fi

    for container in $containers; do
        docker logs --tail=100 "$container" 2>&1 |
            awk -v name="$container" '{ print "[" name "] " $0; fflush(); }'
    done
}

run_v2_scan_cli() {
    # Local commands call the API on its bind address; the public host may not be
    # reachable from this machine (a cloud NAT address does not hairpin). Links
    # printed for the operator keep the public UI address.
    local cli_args=(
        --api-url "$(api_probe_url)"
        --ui-url "$(ui_base_url)"
    )
    if [ "$CONFIRM_ACTIVE" -eq 1 ]; then
        cli_args+=(--confirm-active)
    fi
    if [ ! -f "$SCRIPT_DIR/scripts/scan_cli.py" ]; then
        echo -e "${RED}Error: the V2 Scan CLI is missing from this runtime.${NC}" >&2
        return 1
    fi
    python3 "$SCRIPT_DIR/scripts/scan_cli.py" "${cli_args[@]}" "$@"
}

# The Pythons a ShakerScan client may be installed in, most specific first: the system python3,
# pipx's environment (the documented install, which keeps the client out of the system Python),
# and the interpreter behind a `shakerscan` client command on PATH.
client_record_pythons() {
    local venvs client_cmd shebang
    command_exists python3 && echo python3
    if command_exists pipx; then
        venvs="$(pipx environment --value PIPX_LOCAL_VENVS 2>/dev/null || true)"
        [ -n "$venvs" ] && echo "$venvs/shakerscan/bin/python"
    fi
    [ -n "${PIPX_HOME:-}" ] && echo "$PIPX_HOME/venvs/shakerscan/bin/python"
    echo "$HOME/.local/pipx/venvs/shakerscan/bin/python"
    echo "$HOME/.local/share/pipx/venvs/shakerscan/bin/python"
    echo "$HOME/Library/Application Support/pipx/venvs/shakerscan/bin/python"
    client_cmd="$(command -v shakerscan 2>/dev/null || true)"
    if [ -n "$client_cmd" ] && [ -f "$client_cmd" ]; then
        shebang="$(head -n 1 "$client_cmd" 2>/dev/null || true)"
        # An absolute interpreter (pip and pipx write these) or `env python3`; any other script,
        # such as the unrelated npm `shakerscan` CLI (`env node`), is not a client.
        case "$shebang" in
            '#!/usr/bin/env '*python*) echo "${shebang#\#!/usr/bin/env }" ;;
            '#!'*python*) echo "${shebang#\#!}" ;;
        esac
    fi
}

run_client_record() {
    # `record` opens a browser on this machine and uploads what it records; that is the
    # shakerscan client's job (with its optional Playwright extra), not the engine's. Hand the
    # command to an installed client, pointed at this instance; otherwise say how to get one.
    local py client_py="" client_cmd
    # The Homebrew wrapper owns an isolated Python and first-run Chromium setup.
    # Only delegate to this client, never another CLI or the engine launcher itself.
    client_cmd="$(command -v shakerscan 2>/dev/null || true)"
    if [ -f "$client_cmd" ] && [ "$(sed -n '2p;2q' "$client_cmd")" = 'export SHAKERSCAN_HOMEBREW=1' ]; then
        exec "$client_cmd" record --url "$(api_probe_url)" "$@"
    fi
    while IFS= read -r py; do
        [ -n "$py" ] || continue
        case "$py" in */*) [ -x "$py" ] || continue ;; esac
        if "$py" -c 'import shakerscan.record' > /dev/null 2>&1; then
            client_py="$py"
            break
        fi
    done < <(client_record_pythons)
    if [ -n "$client_py" ]; then
        # The client names its own missing Playwright extra. A missing browser download is said
        # here with this client's interpreter: its `playwright` command is usually not on PATH.
        if "$client_py" -c 'import playwright' > /dev/null 2>&1 \
            && ! "$client_py" -c 'import os, sys
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    sys.exit(0 if os.path.exists(p.chromium.executable_path) else 3)' > /dev/null 2>&1; then
            {
                echo "The ShakerScan client is installed, but its recording browser is not downloaded yet. Download it once:"
                echo "  \"$client_py\" -m playwright install chromium"
            } >&2
            return 2
        fi
        exec "$client_py" -m shakerscan record --url "$(api_probe_url)" "$@"
    fi
    {
        echo "shakerscan record runs in the ShakerScan client, which opens the recorded browser on this machine."
        echo "Install the client with its recording extra, then run this command again:"
        echo "  pipx install --force 'shakerscan[record]'"
        echo "It finds a client installed by pipx, by pip, or as the shakerscan command on PATH, and"
        echo "says how to download the recording browser if that is still needed."
    } >&2
    return 2
}

run_v2_product_cli() {
    local product="$1"
    shift || true
    if [ ! -f "$SCRIPT_DIR/scripts/v2_cli.py" ]; then
        echo -e "${RED}Error: the V2 product CLI is missing from this runtime.${NC}" >&2
        return 1
    fi
    python3 "$SCRIPT_DIR/scripts/v2_cli.py" \
        --api-url "$(api_probe_url)" "$product" "$@"
}


docker_storage_free_kb() {
    local docker_root
    docker_root="$(docker_cli info --format '{{.DockerRootDir}}' 2>/dev/null || true)"
    # Docker Desktop keeps this path inside its VM, so the host cannot measure
    # it reliably. The admission gate is authoritative only when the daemon's
    # storage root is visible on this host (normal Linux/VPS installs).
    if [ -z "$docker_root" ] || [ ! -d "$docker_root" ]; then
        return 1
    fi
    df -Pk "$docker_root" 2>/dev/null | awk 'END {print $4}'
}

write_build_receipt() {
    local status="$1"
    local exit_code="${2:-0}"
    local detail="${3:-}"
    local free_kb=""
    local finished_at=""
    local tmp

    [ "$BUILD_RECEIPT_ACTIVE" -eq 1 ] || return 0
    free_kb="$(docker_storage_free_kb 2>/dev/null || true)"
    if [ "$status" != "running" ]; then
        finished_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    fi
    tmp="${BUILD_RECEIPT_FILE}.tmp.$$"
    if jq -n \
        --arg operation "$BUILD_RECEIPT_OPERATION" \
        --arg scope "$BUILD_RECEIPT_SCOPE" \
        --arg status "$status" \
        --arg phase "$BUILD_RECEIPT_PHASE" \
        --arg started_at "$BUILD_RECEIPT_STARTED_AT" \
        --arg finished_at "$finished_at" \
        --arg source_revision "${GIT_COMMIT:-unknown}" \
        --arg detail "$detail" \
        --argjson exit_code "$exit_code" \
        --argjson free_kb "${free_kb:-null}" \
        '{schema_version:"shakerscan-build-receipt/v1",operation:$operation,scope:$scope,status:$status,phase:$phase,started_at:$started_at,finished_at:(if $finished_at == "" then null else $finished_at end),source_revision:$source_revision,exit_code:$exit_code,free_kb:$free_kb,detail:(if $detail == "" then null else $detail end)}' \
        > "$tmp" 2>/dev/null; then
        mv "$tmp" "$BUILD_RECEIPT_FILE"
    else
        rm -f "$tmp"
    fi
}

begin_build_receipt() {
    BUILD_RECEIPT_ACTIVE=1
    BUILD_RECEIPT_OPERATION="$1"
    BUILD_RECEIPT_SCOPE="${2:-all}"
    BUILD_RECEIPT_PHASE="preflight"
    BUILD_RECEIPT_STARTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    write_build_receipt running 0
}

local_application_images_ready() {
    local worker_image="${SCANNER_LOCAL_WORKER_IMAGE:-shakerscan-worker:local}"
    local api_image="${COMPOSE_PROJECT_NAME:-shakerscan}-api:latest"
    local ui_image="${COMPOSE_PROJECT_NAME:-shakerscan}-ui:latest"
    local image

    # Only a successful full build is an atomic application image set. A
    # scanner-only or UI-only rebuild deliberately cannot authorize startup of
    # the untouched roles at a new source revision.
    if ! jq -e --arg revision "${GIT_COMMIT:-unknown}" '
        .schema_version == "shakerscan-build-receipt/v1" and
        .status == "completed" and
        .phase == "complete" and
        .scope == "all" and
        .source_revision == $revision
    ' "$BUILD_RECEIPT_FILE" >/dev/null 2>&1; then
        return 1
    fi

    for image in "$worker_image" "$api_image" "$ui_image"; do
        docker image inspect "$image" >/dev/null 2>&1 || return 1
    done
}

build_failure_guidance() {
    echo -e "${RED}Build failed during phase: ${BUILD_RECEIPT_PHASE}${NC}" >&2
    echo "Receipt: $BUILD_RECEIPT_FILE" >&2
    echo "Safe cleanup (does not remove containers or volumes): docker builder prune -af" >&2
    echo "Also remove unused images: docker image prune -af" >&2
    echo "Never remove Docker volumes (docker volume prune, docker system prune --volumes): they hold" >&2
    echo "ShakerScan's database." >&2
}

fail_build() {
    local exit_code="${1:-1}"
    local detail="${2:-build command failed}"
    write_build_receipt failed "$exit_code" "$detail"
    build_failure_guidance
    return "$exit_code"
}

finish_build_receipt() {
    BUILD_RECEIPT_PHASE="complete"
    write_build_receipt completed 0
    echo -e "${BLUE}Build receipt: ${BUILD_RECEIPT_FILE}${NC}"
}

check_build_storage() {
    local no_cache="$1"
    local scope="$2"
    local free_kb
    local minimum_gb
    local minimum_kb

    if ! free_kb="$(docker_storage_free_kb)"; then
        echo -e "${YELLOW}Docker storage is managed outside the host filesystem; skipping the Linux disk admission check.${NC}"
        return 0
    fi
    if ! [[ "$free_kb" =~ ^[0-9]+$ ]]; then
        BUILD_RECEIPT_PHASE="preflight"
        fail_build 1 "could not measure Docker storage"
        return 1
    fi

    if [ -n "${SHAKERSCAN_BUILD_MIN_FREE_GB:-}" ]; then
        minimum_gb="$SHAKERSCAN_BUILD_MIN_FREE_GB"
    elif [ -z "$no_cache" ]; then
        minimum_gb=4
    elif [ "$scope" = "ui" ]; then
        minimum_gb=4
    elif [ "$scope" = "scanner" ]; then
        minimum_gb=20
    else
        minimum_gb=22
    fi
    if ! [[ "$minimum_gb" =~ ^[0-9]+$ ]] || [ "$minimum_gb" -lt 1 ]; then
        fail_build 2 "SHAKERSCAN_BUILD_MIN_FREE_GB must be a positive integer"
        return 1
    fi
    minimum_kb=$((minimum_gb * 1024 * 1024))
    if [ "$free_kb" -lt "$minimum_kb" ]; then
        fail_build 1 "insufficient Docker storage: $((free_kb / 1024 / 1024)) GiB free; ${minimum_gb} GiB required for ${scope}"
        return 1
    fi
    echo -e "${BLUE}Docker storage preflight: $((free_kb / 1024 / 1024)) GiB free; ${minimum_gb} GiB required.${NC}"
}

# Compose 5.6 builds through bake, which refuses a host-network build ("pass
# --allow=network.host") and offers no flag to grant it. Keep the macOS host
# default only where this Compose can build with it; an operator's explicit
# SHAKERSCAN_BUILD_NETWORK is never changed.
ensure_build_network_supported() {
    local probe_dir
    if [ "$BUILD_NETWORK_AUTO_HOST" -ne 1 ] || [ "${SHAKERSCAN_BUILD_NETWORK:-}" != "host" ]; then
        return 0
    fi
    BUILD_NETWORK_AUTO_HOST=0
    resolve_compose_command || return 0
    probe_dir="$(mktemp -d)" || return 0
    printf 'FROM scratch\n' > "$probe_dir/Dockerfile"
    printf 'services:\n  probe:\n    image: shakerscan-build-network-probe:local\n    build:\n      context: .\n      network: host\n' \
        > "$probe_dir/compose.yml"
    if ! "${DOCKER_COMPOSE_CMD[@]}" -p shakerscan-build-network-probe -f "$probe_dir/compose.yml" build -q > /dev/null 2>&1; then
        export SHAKERSCAN_BUILD_NETWORK="default"
        echo -e "${YELLOW}This Docker Compose cannot build with host networking; building on the default network. Set SHAKERSCAN_BUILD_NETWORK to choose explicitly.${NC}"
    fi
    docker_cli image rm shakerscan-build-network-probe:local > /dev/null 2>&1 || true
    rm -rf "$probe_dir"
}

run_build_step() {
    local phase="$1"
    shift
    local exit_code

    BUILD_RECEIPT_PHASE="$phase"
    write_build_receipt running 0
    if "$@"; then
        write_build_receipt running 0
        return 0
    else
        exit_code=$?
        fail_build "$exit_code" "command failed in ${phase}"
        return "$exit_code"
    fi
}

# Print the ID of an image that was just built. On Docker 29 with the containerd image
# store the tag is not queryable for a moment after `compose build` returns (the build
# printed "Built" and a clean install still failed with "could not resolve the newly
# built worker image"), so this asks again for a bounded time before giving up.
# Run the Docker CLI the way this session's Compose runs: when Compose had to go through
# sudo (the operator was just added to the docker group and the shell has not picked it
# up), a plain `docker` call would still be refused at the socket.
docker_cli() {
    if [ "${DOCKER_COMPOSE_CMD[0]:-}" = "sudo" ]; then
        sudo docker "$@"
    else
        docker "$@"
    fi
}

resolve_built_image_id() {
    local image="$1"
    local attempts="${SHAKERSCAN_IMAGE_RESOLVE_ATTEMPTS:-15}"
    local image_id error
    local attempt=1
    local err_file
    err_file="$(mktemp)"
    while [ "$attempt" -le "$attempts" ]; do
        error=""
        image_id="$(docker_cli image inspect --format '{{.Id}}' "$image" 2>"$err_file" || true)"
        error="$(cat "$err_file" 2>/dev/null || true)"
        if [[ "$image_id" =~ ^(sha256:)?[0-9a-f]{64}$ ]]; then
            rm -f "$err_file"
            printf '%s\n' "$image_id"
            return 0
        fi
        attempt=$((attempt + 1))
        sleep 1
    done
    rm -f "$err_file"
    echo -e "${RED}Image ${image} is not resolvable after ${attempts} attempts: ${error:-no image ID returned}${NC}" >&2
    return 1
}

build_local_scanner_family() {
    local no_cache="${1:-}"
    local worker_image_id
    local worker_image="${SCANNER_LOCAL_WORKER_IMAGE:-shakerscan-worker:local}"

    # Build the scanner runtime once. The slim API image uses it as a source stage.
    run_build_step scanner_runtime compose build $no_cache worker
    # The source Compose service builds and tags this exact explicit image.
    # Querying a running worker here can return the retired pre-build ID.
    if ! worker_image_id="$(resolve_built_image_id "$worker_image")"; then
        fail_build 1 "could not resolve the newly built worker image"
        return 1
    fi
    run_build_step api_overlay compose build $no_cache api
}

build_local_images() {
    local no_cache="${1:-}"

    # Every local build path (build, rebuild, and start from a checkout without a full build
    # receipt) reaches this; after the first check the probe is a no-op.
    ensure_build_network_supported
    build_local_scanner_family "$no_cache"
    run_build_step ui compose build $no_cache ui
}

build_images() {
    prepare_runtime_files
    set_build_env
    ensure_build_network_supported
    begin_build_receipt build all
    check_build_storage "" all
    echo -e "${GREEN}Building Docker images...${NC}"
    build_local_images
    record_runtime_mode local
    finish_build_receipt
    echo -e "${GREEN}Build complete${NC}"
    echo -e "${BLUE}Local-build mode recorded. Use './scanner.sh start' or './scanner.sh restart' to run these local images.${NC}"
}

rebuild_images() {
    prepare_runtime_files
    set_build_env
    ensure_build_network_supported
    local NO_CACHE=""
    local SERVICES=""
    local SERVICE_DESC="all services"
    local BUILD_SCOPE="all"
    local REFRESH_WORKERS=1
    local existing_workers
    local existing_agent_tool_worker
    local existing_device_workers
    local existing_api
    local existing_ui

    # Parse arguments
    while [[ $# -gt 0 ]]; do
        case $1 in
            --no-cache)
                NO_CACHE="--no-cache"
                shift
                ;;
            scanner)
                SERVICES="api worker"
                SERVICE_DESC="scanner services (api, worker)"
                BUILD_SCOPE="scanner"
                REFRESH_WORKERS=1
                shift
                ;;
            ui)
                SERVICES="ui"
                SERVICE_DESC="UI"
                BUILD_SCOPE="ui"
                REFRESH_WORKERS=0
                shift
                ;;
            all)
                SERVICES=""
                SERVICE_DESC="all services"
                REFRESH_WORKERS=1
                shift
                ;;
            *)
                echo -e "${RED}Unknown rebuild option: $1${NC}"
                echo "Usage: ./scanner.sh rebuild [--no-cache] [scanner|ui|all]"
                exit 1
                ;;
        esac
    done

    if [ -n "$NO_CACHE" ]; then
        echo -e "${YELLOW}Rebuilding $SERVICE_DESC (no cache - full rebuild)...${NC}"
    else
        echo -e "${GREEN}Rebuilding $SERVICE_DESC (using cache)...${NC}"
    fi

    begin_build_receipt rebuild "$BUILD_SCOPE"
    if [ "$SERVICES" = "ui" ]; then
        check_build_storage "$NO_CACHE" ui
    elif [ "$SERVICES" = "api worker" ]; then
        check_build_storage "$NO_CACHE" scanner
    else
        check_build_storage "$NO_CACHE" all
    fi

    existing_workers="$(running_scan_worker_count)"
    existing_agent_tool_worker="$(running_compose_service_count agent-tool-worker)"
    existing_device_workers="$(running_device_worker_count)"
    existing_api="$(running_compose_service_count api)"
    # A running installation should gain default network capacity on rebuild too.
    # Building a stopped stack still leaves all services stopped.
    if [ "$REFRESH_WORKERS" -eq 1 ] && [ "${existing_api:-0}" -gt 0 ]; then
        if [ "${SHAKERSCAN_NETWORK_WORKER_ENABLED:-true}" = "false" ]; then
            compose --profile devices stop device-worker || return 1
            existing_device_workers=0
        elif [ "${existing_device_workers:-0}" -eq 0 ]; then
            existing_device_workers=1
        fi
    fi
    existing_ui="$(running_compose_service_count ui)"

    if [ "$SERVICES" = "ui" ]; then
        run_build_step ui compose build $NO_CACHE ui
    elif [ "$SERVICES" = "api worker" ]; then
        build_local_scanner_family "$NO_CACHE"
    else
        build_local_scanner_family "$NO_CACHE"
        run_build_step ui compose build $NO_CACHE ui
    fi

    record_runtime_mode local

    if [ "$REFRESH_WORKERS" -eq 1 ] && \
        [ "$((${existing_api:-0} + ${existing_workers:-0} + ${existing_device_workers:-0} + ${existing_agent_tool_worker:-0}))" -gt 0 ]; then
        source "$SCRIPT_DIR/scripts/target_upgrade_backup.sh"
        ensure_target_upgrade_backup || return 1
    fi
    if [ "$REFRESH_WORKERS" -eq 1 ]; then
        refresh_workers_after_rebuild "$existing_workers"
        refresh_running_service_after_rebuild agent-tool-worker "$existing_agent_tool_worker"
        refresh_device_worker_after_rebuild "$existing_device_workers"
    fi

    if [ "$SERVICES" = "ui" ]; then
        refresh_running_service_after_rebuild ui "$existing_ui"
    elif [ "$SERVICES" = "api worker" ]; then
        refresh_running_service_after_rebuild api "$existing_api"
    else
        refresh_running_service_after_rebuild api "$existing_api"
        refresh_running_service_after_rebuild ui "$existing_ui"
    fi

    if [ "$SERVICES" = "ui" ] && [ "${existing_ui:-0}" -gt 0 ]; then
        wait_for_url "UI" "$(ui_probe_url)" 120
        verify_running_ui_identity
    fi

    # A full rebuild is an atomic deployment operation when the main stack was already running.
    # Do not report success while any primary execution component still serves the old image.
    if [ -z "$SERVICES" ] \
        && [ "${existing_api:-0}" -gt 0 ] \
        && [ "${existing_ui:-0}" -gt 0 ] \
        && [ "${existing_workers:-0}" -gt 0 ]; then
        wait_for_url "API" "$(api_probe_url)/health" 120
        wait_for_url "UI" "$(ui_probe_url)" 120
        verify_running_build_identity
        verify_specialized_worker_identity "$existing_agent_tool_worker" "$existing_device_workers"
    fi

    finish_build_receipt
    echo -e "${GREEN}Rebuild complete${NC}"
    echo ""
    if [ "$REFRESH_WORKERS" -eq 1 ] && [ "${existing_workers:-0}" -gt 0 ]; then
        echo -e "${BLUE}Local-build mode recorded. Running services were recreated from the rebuilt images.${NC}"
        echo -e "${BLUE}Use scanner.sh rather than raw 'docker compose up' so remote-access trust is re-derived.${NC}"
    else
        echo -e "${BLUE}Local-build mode recorded. Any running rebuilt services were recreated; stopped services remain stopped.${NC}"
        echo -e "${BLUE}Use scanner.sh rather than raw 'docker compose up' so remote-access trust is re-derived.${NC}"
    fi
    if [ "$SERVICES" = "ui" ]; then
        echo -e "${BLUE}API and workers were not rebuilt or restarted; scanner fleet freshness is unchanged.${NC}"
    fi
    if [ "$REFRESH_WORKERS" -eq 1 ] && [ "${existing_device_workers:-0}" -gt 0 ]; then
        echo -e "${BLUE}The running connected-device worker was also recreated from the rebuilt image.${NC}"
    fi
    echo -e "${BLUE}Use './scanner.sh restart --prebuilt' only when you intentionally want Docker Hub images.${NC}"
}

refresh_workers_after_rebuild() {
    local desired_count="${1:-0}"
    if [ "$desired_count" -lt 1 ]; then
        remove_scan_worker_containers "Removing stale stopped worker containers after rebuild..."
        return 0
    fi

    remove_scan_worker_containers "Recreating worker containers from rebuilt image..."
    compose up --no-build -d --force-recreate --scale worker="$desired_count" worker
}

running_compose_service_count() {
    local service="$1"
    local project="${COMPOSE_PROJECT_NAME:-shakerscan}"
    local count
    # A one-off `compose run <service> ...` container shares the service label but is not
    # an instance of the service (a one-off `api` container does not serve the API).
    count="$(docker ps \
        --filter "label=com.docker.compose.project=$project" \
        --filter "label=com.docker.compose.service=$service" \
        --filter "label=com.docker.compose.oneoff=False" \
        --format '{{.Names}}' 2>/dev/null | wc -l | tr -d '[:space:]')"
    echo "${count:-0}"
}

refresh_running_service_after_rebuild() {
    local service="$1"
    local running_count="${2:-0}"
    if [ "$running_count" -lt 1 ]; then
        return 0
    fi
    echo -e "${YELLOW}Recreating $service from rebuilt image...${NC}"
    # Dependencies retain their state and data. Only the service whose image
    # was rebuilt is replaced.
    compose up --no-build -d --no-deps --force-recreate "$service"
}

running_device_worker_count() {
    local project="${COMPOSE_PROJECT_NAME:-shakerscan}"
    local count
    count="$(docker ps \
        --filter "label=com.docker.compose.project=$project" \
        --filter "label=com.docker.compose.service=device-worker" \
        --format '{{.Names}}' 2>/dev/null | wc -l | tr -d '[:space:]')"
    echo "${count:-0}"
}

refresh_device_worker_after_rebuild() {
    local running_count="${1:-0}"
    if [ "$running_count" -lt 1 ]; then
        return 0
    fi
    echo -e "${YELLOW}Recreating connected-device worker from rebuilt image...${NC}"
    compose --profile devices up --no-build -d --force-recreate device-worker
}

reset_database() {
    local start_workers
    start_workers="$(resolve_start_workers)" || return 1
    echo -e "${RED}WARNING: This will delete all scan data!${NC}"
    read -p "Are you sure? (yes/no): " CONFIRM
    if [ "$CONFIRM" = "yes" ]; then
        note_running_release
        echo "Stopping services..."
        # As `stop`: the opt-in lanes and API-started workers `compose down` leaves running would
        # keep the old database connections, networks and images.
        remove_containers_outside_compose_down
        compose down -v --remove-orphans
        remove_scan_worker_containers "Removing API-scaled worker containers left outside Compose..."
        echo "Starting fresh..."
        # Exactly as `start`: the build environment (release version and image identity), the
        # runtime files, Redis readiness and the health and identity checks. The database was just
        # emptied, so there is nothing to save before it.
        SHAKERSCAN_PRE_UPGRADE_BACKUP=0 SHAKERSCAN_ALLOW_NEW_DATABASE=1 start_services "$start_workers" || return 1
        echo -e "${GREEN}Database reset complete${NC}"
    else
        echo "Cancelled"
    fi
}

# The encryption key that decrypts stored credentials, collections and sessions. It is left out of
# backups unless asked for: a backup holding both the ciphertext and its key exposes every secret.
backup_key_file() {
    printf '%s\n' "${AI_CREDENTIAL_ENC_KEY_FILE:-$SCRIPT_DIR/results/.credential_enc.key}"
}

backup_sha256() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}

backup_key_fingerprint() {
    local key_file
    key_file="$(backup_key_file)"
    if [ -f "$key_file" ]; then
        backup_sha256 "$key_file" | cut -c1-16
    elif [ -n "${AI_CREDENTIAL_ENC_KEY:-}" ]; then
        printf '%s' "$AI_CREDENTIAL_ENC_KEY" | backup_sha256 | cut -c1-16
    fi
}

# Every on-host spelling of the configured credential key (relative, absolute, or the
# container's /results/... path), plus the default location.
backup_key_paths() {
    local key_file="$1"
    printf '%s\n' "$SCRIPT_DIR/results/.credential_enc.key"
    case "$key_file" in
        /results/*) printf '%s\n' "$SCRIPT_DIR$key_file" ;;
        /*) printf '%s\n' "$key_file" ;;
        *) printf '%s\n' "$SCRIPT_DIR/$key_file" ;;
    esac
}

# Archive results/ into $2 without the credential encryption key unless $3 is 1. python3 checks
# names, inodes and the archived bytes; without it, tar excludes the key by name and leaves out
# every file whose bytes equal the key (hard links and copies). Upgrades take this backup on
# hosts that have no python3, so the fallback is a supported path, not an error.
archive_results_for_backup() {
    local key_file="$1" output="$2" include_key="$3"
    if command_exists python3 && python3 -c 'import sys, tarfile; sys.exit(sys.version_info < (3, 6))' >/dev/null 2>&1; then
        archive_results_with_python "$key_file" "$output" "$include_key"
        return $?
    fi
    echo "python3 is unavailable; archiving with tar (key excluded by name and by content)."
    archive_results_with_tar "$key_file" "$output" "$include_key"
}

archive_results_with_tar() {
    local key_file="$1" output="$2" include_key="$3"
    local -a excludes=()
    local key_path size candidate hops
    if [ "$include_key" != 1 ]; then
        excludes+=(--exclude='.credential_enc.key*')
        while IFS= read -r key_path; do
            # Resolve a symlinked key to the file that holds the bytes (bounded: a cycle stops).
            hops=0
            while [ -L "$key_path" ] && [ "$hops" -lt 40 ]; do
                candidate="$(readlink "$key_path")"
                case "$candidate" in
                    /*) key_path="$candidate" ;;
                    *) key_path="$(dirname "$key_path")/$candidate" ;;
                esac
                hops=$((hops + 1))
            done
            [ -f "$key_path" ] || continue
            if ! size="$(wc -c < "$key_path" 2>/dev/null | tr -d '[:space:]')" || [ -z "$size" ]; then
                echo -e "${RED}Cannot read the credential key at $key_path to exclude it from the backup.${NC}" >&2
                return 1
            fi
            while IFS= read -r candidate; do
                if cmp -s "$candidate" "$key_path"; then
                    # tar reads exclusions as patterns: escape glob characters in the path.
                    excludes+=(--exclude="$(printf '%s' "${candidate#"$SCRIPT_DIR"/}" | sed 's/[][*?\\]/\\&/g')")
                fi
            done < <(find "$SCRIPT_DIR/results" -type f -size "${size}c" 2>/dev/null)
        done < <(backup_key_paths "$key_file")
    fi
    if ! tar -C "$SCRIPT_DIR" ${excludes[@]+"${excludes[@]}"} -czf "$output" results; then
        rm -f "$output"
        return 1
    fi
    if [ "$include_key" != 1 ] && tar -tzf "$output" | grep -qE '(^|/)\.credential_enc\.key'; then
        rm -f "$output"
        echo -e "${RED}The archive still contained the credential key; it was removed.${NC}" >&2
        return 1
    fi
}

archive_results_with_python() {
    local key_file="$1" output="$2" include_key="$3"
    # Resolve key aliases before archiving, and verify actual member bytes afterwards.
    # tarfile does not dereference symlinks; inode checks also exclude hard-link aliases.
    python3 - "$SCRIPT_DIR" "$key_file" "$output" "$include_key" <<'PY_BACKUP'
import hashlib
import os
from pathlib import Path
import sys
import tarfile

root, configured, output, include = Path(sys.argv[1]).resolve(), Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4] == "1"
paths = {root / "results" / ".credential_enc.key"}
paths.add(configured if configured.is_absolute() else root / configured)
if str(configured).startswith("/results/"):
    paths.add(root / str(configured).lstrip("/"))
DEFAULT_NAME = ".credential_enc.key"
inodes, key_hashes, key_members = set(), set(), set()


def member_name(path):
    """The archive name a host path would have, or None outside results/."""
    try:
        relative = path.relative_to(root)
    except ValueError:
        return None
    return relative.as_posix() if relative.parts[:1] == ("results",) else None


try:
    if not include:
        for path in paths:
            for alias in (path, path.resolve()):
                name = member_name(alias)
                if name:
                    key_members.add(name)
            if not path.exists() and not path.is_symlink():
                continue
            resolved = path.resolve(strict=True)
            info = resolved.stat()
            if not resolved.is_file() or info.st_size > 65536:
                raise ValueError("invalid credential key file %s" % resolved)
            raw = resolved.read_bytes()
            inodes.add((info.st_dev, info.st_ino))
            key_hashes.add((len(raw), hashlib.sha256(raw).digest()))

    def secret_name(name):
        # The default key name is unique to ShakerScan and is excluded anywhere. A custom key
        # file name (say "key" or "data") is excluded only at its own path, with its lock and
        # rotation files, so unrelated files that happen to share the name stay in the backup.
        if Path(name).name.startswith(DEFAULT_NAME):
            return True
        return any(name == key or name == key + ".lock" or name.startswith(key + ".tmp")
                   for key in key_members)

    def keep(member):
        if include:
            return member
        if secret_name(member.name):
            return None
        if member.issym():
            return member  # a symlink records a path, never the key's bytes
        try:
            info = os.lstat(str(root / member.name))
        except OSError:
            return member
        return None if (info.st_dev, info.st_ino) in inodes else member

    with tarfile.open(str(output), "w:gz", compresslevel=6, dereference=False) as archive:
        archive.add(str(root / "results"), arcname="results", filter=keep)
    if not include:
        key_sizes = {size for size, _ in key_hashes}
        with tarfile.open(str(output), "r:gz") as archive:
            for member in archive:
                if secret_name(member.name):
                    raise ValueError("credential key member %s in backup" % member.name)
                if member.isfile() and member.size in key_sizes:
                    stream = archive.extractfile(member)
                    if stream is not None and (member.size, hashlib.sha256(stream.read()).digest()) in key_hashes:
                        raise ValueError("credential key bytes in backup member %s" % member.name)
except Exception as exc:  # noqa: BLE001 - report the cause and remove the partial archive
    try:
        output.unlink()
    except FileNotFoundError:
        pass
    print("Results backup failed or could not exclude the credential encryption key: %s: %s"
          % (type(exc).__name__, exc), file=sys.stderr)
    raise SystemExit(1)
PY_BACKUP
}

create_backup() {
    local backup_root="" include_key=0 arg
    for arg in "$@"; do
        case "$arg" in
            --include-key) include_key=1 ;;
            "") ;;
            *) backup_root="$arg" ;;
        esac
    done
    backup_root="${backup_root:-$SCRIPT_DIR/backups}"
    local timestamp
    local snapshot_dir

    timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
    snapshot_dir="$backup_root/shakerscan-$timestamp"
    if [ -e "$snapshot_dir" ]; then
        echo -e "${RED}Error: backup destination already exists: $snapshot_dir${NC}"
        return 1
    fi

    umask 077
    mkdir -p "$snapshot_dir"
    printf '%s\n' "Backup is incomplete; do not use for restore." > "$snapshot_dir/.incomplete"

    echo "Creating consistent PostgreSQL dump..."
    if ! compose exec -T postgres pg_dump -U scanner -d scanner -Fc > "$snapshot_dir/postgres.dump"; then
        echo -e "${RED}PostgreSQL backup failed. Partial files remain at $snapshot_dir${NC}"
        return 1
    fi

    echo "Archiving result artifacts..."
    local key_file
    key_file="$(backup_key_file)"
    if ! archive_results_for_backup "$key_file" "$snapshot_dir/results.tar.gz" "$include_key"; then
        echo -e "${RED}Results backup failed. Partial files remain at $snapshot_dir${NC}"
        return 1
    fi

    if [ -f "$SCRIPT_DIR/.env" ]; then
        if [ "$include_key" = 1 ]; then
            cp "$SCRIPT_DIR/.env" "$snapshot_dir/runtime.env"
        else
            # Any line that assigns the key, however spelled (export, "KEY: value", a leading
            # byte-order mark, or commented out), stays out. AI_CREDENTIAL_ENC_KEY_FILE is kept.
            grep -vE '(^|[^A-Za-z0-9_])AI_CREDENTIAL_ENC_KEY[[:space:]]*[=:]' \
                "$SCRIPT_DIR/.env" > "$snapshot_dir/runtime.env" || true
        fi
    fi
    [ ! -f "$SCRIPT_DIR/VERSION" ] || cp "$SCRIPT_DIR/VERSION" "$snapshot_dir/VERSION"
    [ ! -f "$SCRIPT_DIR/docker-compose.release.yml" ] || \
        cp "$SCRIPT_DIR/docker-compose.release.yml" "$snapshot_dir/docker-compose.release.yml"

    {
        printf 'created_at=%s\n' "$timestamp"
        printf 'release_version=%s\n' "$(get_release_version)"
        printf 'image_tag=%s\n' "${SCANNER_IMAGE_TAG:-$DEFAULT_PREBUILT_IMAGE_TAG}"
        printf 'compose_project=%s\n' "${COMPOSE_PROJECT_NAME:-shakerscan}"
        printf 'encryption_key_included=%s\n' "$([ "$include_key" = 1 ] && echo true || echo false)"
        printf 'encryption_key_fingerprint=%s\n' "$(backup_key_fingerprint)"
    } > "$snapshot_dir/manifest.txt"
    rm "$snapshot_dir/.incomplete"

    echo -e "${GREEN}Backup complete: $snapshot_dir${NC}"
    if [ "$include_key" = 1 ]; then
        echo -e "${YELLOW}This backup includes the encryption key: anyone holding it can decrypt every stored credential. Store it securely.${NC}"
    else
        echo "The encryption key is not included. Stored credentials, collections and sessions in this backup"
        echo "need the key with fingerprint $(backup_key_fingerprint); keep $(backup_key_file) separately."
    fi
    prune_backups "$backup_root"
}

# Keep the newest SHAKERSCAN_BACKUP_KEEP complete backups (default 5; 0 keeps every backup).
prune_backups() {
    local backup_root="${1:-$SCRIPT_DIR/backups}" keep="${SHAKERSCAN_BACKUP_KEEP:-5}" dir
    case "$keep" in ''|*[!0-9]*) keep=5 ;; esac
    [ "$keep" -gt 0 ] || return 0
    [ -d "$backup_root" ] || return 0
    local -a complete=()
    while IFS= read -r dir; do
        [ -n "$dir" ] && [ ! -e "$dir/.incomplete" ] && complete+=("$dir")
    done < <(find "$backup_root" -mindepth 1 -maxdepth 1 -type d -name 'shakerscan-*' | sort -r)
    local index=0
    for dir in ${complete[@]+"${complete[@]}"}; do
        index=$((index + 1))
        if [ "$index" -gt "$keep" ]; then
            rm -rf -- "$dir" && echo "Removed old backup $(basename "$dir") (keeping the newest $keep)."
        fi
    done
}

list_backups() {
    local backup_root="${1:-$SCRIPT_DIR/backups}" dir state key
    if [ ! -d "$backup_root" ] || [ -z "$(find "$backup_root" -mindepth 1 -maxdepth 1 -type d | head -1)" ]; then
        echo "No backups in $backup_root"
        return 0
    fi
    while IFS= read -r dir; do
        state="complete"
        [ ! -e "$dir/.incomplete" ] || state="incomplete"
        key="$(backup_key_state "$dir")"
        printf '%-44s %-11s %-24s %s\n' "$(basename "$dir")" "$state" "$key" "$(du -sh "$dir" 2>/dev/null | cut -f1)"
    done < <(find "$backup_root" -mindepth 1 -maxdepth 1 -type d | sort)
}

# Whether a backup holds the encryption key. Backups made before the key was left out (2.5.x and
# earlier) record nothing about it and include the key, so those are read, not assumed.
backup_key_state() {
    local dir="$1" listing
    if grep -q '^encryption_key_included=true' "$dir/manifest.txt" 2>/dev/null; then
        echo "KEY INCLUDED"
        return 0
    elif grep -q '^encryption_key_included=' "$dir/manifest.txt" 2>/dev/null; then
        echo "key excluded"
        return 0
    fi
    listing="$(tar -tzf "$dir/results.tar.gz" 2>/dev/null || true)"
    if grep -q '/\.credential_enc\.key$' <<< "$listing" \
        || grep -q '^AI_CREDENTIAL_ENC_KEY=' "$dir/runtime.env" 2>/dev/null; then
        echo "KEY INCLUDED"
    else
        echo "key excluded"
    fi
}

# The launcher's global -y/--yes sets ASSUME_YES and is not passed on, so honour both. When no
# answer can be read (no terminal, closed input), say so instead of exiting silently.
confirm_backup_delete() {
    local prompt="$1" confirm="$2" answer
    if [ "$confirm" = "--yes" ] || [ "${ASSUME_YES:-0}" = 1 ]; then
        return 0
    fi
    if ! read -r -p "$prompt (yes/no): " answer; then
        echo "Cancelled: no confirmation was received. Pass --yes to delete without a prompt."
        return 1
    fi
    [ "$answer" = yes ] && return 0
    echo "Cancelled"
    return 1
}

# Delete one backup by name, or every backup with `all`. Backups hold copies of deleted records,
# so removing them is part of deleting data completely.
delete_backups() {
    local name="${1:-}" backup_root="${2:-$SCRIPT_DIR/backups}" confirm="${3:-}" target
    if [ -z "$name" ]; then
        echo -e "${RED}Usage: ./scanner.sh backup delete <name|all> [--yes]${NC}"
        return 1
    fi
    if [ "$name" = all ]; then
        [ -d "$backup_root" ] || { echo "No backups in $backup_root"; return 0; }
        confirm_backup_delete "Permanently delete every backup in $backup_root?" "$confirm" || return 1
        find "$backup_root" -mindepth 1 -maxdepth 1 -type d -exec rm -rf -- {} +
        echo -e "${GREEN}Every backup in $backup_root was deleted.${NC}"
        return 0
    fi
    case "$name" in */*|.|..|'') echo -e "${RED}Give a backup name from 'backup list'.${NC}"; return 1 ;; esac
    target="$backup_root/$name"
    [ -d "$target" ] || { echo -e "${RED}No backup named $name in $backup_root${NC}"; return 1; }
    confirm_backup_delete "Permanently delete backup $name?" "$confirm" || return 1
    rm -rf -- "$target"
    echo -e "${GREEN}Deleted backup $name.${NC}"
}

backup_cmd() {
    case "${1:-}" in
        list) list_backups "${2:-}" ;;
        delete) delete_backups "${2:-}" "$SCRIPT_DIR/backups" "${3:-}" ;;
        prune) prune_backups "${2:-}" ;;
        *) create_backup "$@" ;;
    esac
}

scale_workers() {
    COUNT=$1
    if [ -z "$COUNT" ]; then
        echo -e "${RED}Error: Please specify number of workers${NC}"
        echo "Usage: ./scanner.sh scale <N>"
        exit 1
    fi

    # Validate count is a number between 1 and 20
    if ! [[ "$COUNT" =~ ^[0-9]+$ ]] || [ "$COUNT" -lt 1 ] || [ "$COUNT" -gt 20 ]; then
        echo -e "${RED}Error: Workers must be between 1 and 20${NC}"
        exit 1
    fi

    echo -e "${GREEN}Scaling to $COUNT workers...${NC}"
    compose_up -d --scale worker=$COUNT --no-recreate worker
    echo ""

    # Show current worker count
    RUNNING=$(compose ps worker 2>/dev/null | awk 'NR>1 && $0 ~ /Up|running/ {count++} END {print count+0}' || echo "?")
    echo -e "${GREEN}Workers scaled: $RUNNING running${NC}"
}

open_shell() {
    echo "Opening shell in scanner container..."
    compose_run --rm worker /bin/bash
}

# Read-only: name what makes a stop report "Resource is still in use" or an upgrade fail to
# replace the stack. `stop` removes ShakerScan's own leftovers; it never touches other containers.
doctor_leftover_containers() {
    local project="${COMPOSE_PROJECT_NAME:-shakerscan}"
    local running network holders found=0
    running="$(docker ps --filter "label=com.docker.compose.project=$project" --format '{{.Names}}' 2>/dev/null | sort | tr '\n' ' ')"
    if [ -n "${running// /}" ] && [ "$(running_compose_service_count api)" -eq 0 ]; then
        echo -e "  ${YELLOW}attention${NC} ShakerScan containers are running without the API (an interrupted stop or upgrade): ${running}"
        echo "            '$(cli_hint) stop' removes them without touching data volumes; then run '$(cli_hint) start'."
        found=1
    fi
    if [ -z "${running// /}" ]; then
        for network in $(docker network ls --filter "label=com.docker.compose.project=$project" --format '{{.Name}}' 2>/dev/null); do
            holders="$(docker network inspect -f '{{range .Containers}}{{.Name}} {{end}}' "$network" 2>/dev/null || true)"
            if [ -n "${holders// /}" ]; then
                echo -e "  ${YELLOW}attention${NC} network $network is still in use by: ${holders}"
                echo "            Detach each with 'docker network disconnect -f $network <name>'; restart Docker for a name that is no container."
                found=1
            fi
        done
    fi
    if [ "$found" -eq 0 ]; then
        echo -e "  ${GREEN}ok${NC} no leftover ShakerScan containers or networks in use"
    fi
}

doctor() {
    detect_platform
    echo -e "${BLUE}ShakerScan Doctor${NC}"
    echo "Platform: $(platform_label)"
    echo "Runtime mode: $([ "$USE_PREBUILT" -eq 1 ] && echo prebuilt || echo local-build)"
    echo "Compose project: ${COMPOSE_PROJECT_NAME:-shakerscan}"
    echo ""

    for dep in bash docker curl jq; do
        if command_exists "$dep"; then
            echo -e "  ${GREEN}ok${NC} $dep: $(command -v "$dep")"
        else
            echo -e "  ${YELLOW}missing${NC} $dep"
        fi
    done

    if has_docker_compose; then
        if has_docker_compose_v2; then
            echo -e "  ${GREEN}ok${NC} compose: docker compose"
        else
            echo -e "  ${YELLOW}legacy${NC} compose: docker-compose"
        fi
    else
        echo -e "  ${YELLOW}missing${NC} compose"
    fi

    if docker_info_available; then
        echo -e "  ${GREEN}ok${NC} Docker daemon reachable"
        if [ "$DOCKER_NEEDS_SUDO" -eq 0 ]; then
            doctor_leftover_containers
            local safety
            safety="$(upgrade_safety_warnings)"
            if [ -n "$safety" ]; then
                printf '%s\n' "$safety" | while IFS= read -r warning; do
                    echo -e "  ${YELLOW}warning${NC} $warning"
                done
            else
                echo -e "  ${GREEN}ok${NC} disk space for the next upgrade and in the install directory; database and Redis volumes present"
            fi
            if stack_is_running; then
                safety="$(datastore_persistence_problems)"
                if [ -n "$safety" ]; then
                    printf '%s\n' "$safety" | while IFS= read -r warning; do
                        echo -e "  ${YELLOW}warning${NC} $warning"
                    done
                else
                    echo -e "  ${GREEN}ok${NC} PostgreSQL and Redis are saving their data to their volumes"
                fi
            fi
        fi
    else
        echo -e "  ${YELLOW}not ready${NC} Docker daemon is not reachable"
    fi

    echo ""
    echo "Expected service URLs:"
    echo "  UI:  $(ui_base_url)"
    echo "  API: $(api_base_url)"

    if [ "$USE_PREBUILT" -eq 1 ]; then
        [ -f "$SCRIPT_DIR/$PREBUILT_COMPOSE_FILE" ] && echo -e "  ${GREEN}ok${NC} $PREBUILT_COMPOSE_FILE" || echo -e "  ${YELLOW}missing${NC} $PREBUILT_COMPOSE_FILE"
        [ -f "$SCRIPT_DIR/db/init.sql" ] && echo -e "  ${GREEN}ok${NC} db/init.sql" || echo -e "  ${YELLOW}missing${NC} db/init.sql"
    fi
}

# The command an operator actually has: the installed `shakerscan` wrapper when one
# execs this runtime, else this script. Hints that said './scanner.sh install-deps'
# on an installed runtime named a file the operator never ran.
installed_launcher_path() {
    local default_launcher="$HOME/.local/bin/shakerscan"
    local path_launcher
    if [ -x "$default_launcher" ] && grep -F "exec \"$SCRIPT_DIR/scanner.sh\"" "$default_launcher" >/dev/null 2>&1; then
        printf '%s\n' "$default_launcher"
        return 0
    fi
    path_launcher="$(command -v shakerscan 2>/dev/null || true)"
    if [ -n "$path_launcher" ] && grep -F "exec \"$SCRIPT_DIR/scanner.sh\"" "$path_launcher" >/dev/null 2>&1; then
        printf '%s\n' "$path_launcher"
        return 0
    fi
    return 1
}

cli_hint() {
    if installed_launcher_path >/dev/null 2>&1; then
        printf 'shakerscan'
    else
        printf './scanner.sh'
    fi
}

# Signed vulnerability-intelligence bundles live outside the image under results/intel. The engine
# (inside the api container) verifies the vendor signature and the snapshot digest before a bundle is
# put in force; a refused or missing bundle leaves the snapshot built into the image in force.
manage_intel_bundle() {
    local action="${1:-status}"
    local source="${2:-}"
    case "$action" in
        status)
            compose exec -T -w /app -e PYTHONPATH=/app api python -m scanner_tools.intel_bundle status
            ;;
        install)
            if [ -n "${SHAKERSCAN_AGENT_NAME:-}" ]; then
                echo -e "${RED}Error: installing a signed intelligence bundle is a person-only decision and cannot be run by an agent.${NC}" >&2
                echo "Ask the operator to run: $(cli_hint) intel install <bundle.tar.gz | bundle directory | https URL>" >&2
                return 2
            fi
            if [ -z "$source" ]; then
                echo -e "${RED}Usage: $(cli_hint) intel install <bundle.tar.gz | bundle directory | https URL>${NC}" >&2
                return 1
            fi
            # Fail closed unless external intelligence bundle updates are explicitly enabled in Settings.
            local intel_status_json intel_updates_enabled
            intel_status_json="$(curl -fsS --max-time 5 "$(api_probe_url)/exposure/intel/status" 2>/dev/null || true)"
            if [ -z "$intel_status_json" ]; then
                echo -e "${RED}Error: could not reach the local ShakerScan API at $(api_probe_url) to verify external bundle settings.${NC}" >&2
                echo "Start the stack first with $(cli_hint) start, or check $(cli_hint) status." >&2
                return 1
            fi
            intel_updates_enabled="$(printf '%s' "$intel_status_json" | python3 -c 'import json,sys
try:
    data = json.load(sys.stdin)
    print("true" if bool((data.get("sources") or {}).get("external_bundle_updates")) else "false")
except Exception:
    print("unknown")' 2>/dev/null || printf 'unknown')"
            if [ "$intel_updates_enabled" != "true" ]; then
                echo -e "${RED}Error: external intelligence bundle downloads and uploads are disabled by default.${NC}" >&2
                echo "Enable them first in Settings -> Threat intelligence, or run:" >&2
                echo "  $(cli_hint) api PUT /settings/automation '{\"intel_external_bundle_updates\":true}'" >&2
                return 1
            fi
            mkdir -p "$SCRIPT_DIR/results"
            local incoming incoming_name
            incoming="$(mktemp "$SCRIPT_DIR/results/intel-incoming.XXXXXX")" || return 1
            incoming_name="$(basename "$incoming")"
            case "$source" in
                https://*)
                    if ! curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 180 --max-redirs 5 --max-filesize 37748736 -o "$incoming" "$source"; then
                        rm -f "$incoming"
                        echo -e "${RED}Error: could not download the intelligence bundle.${NC}" >&2
                        return 1
                    fi
                    ;;
                http://*)
                    rm -f "$incoming"
                    echo -e "${RED}Error: intelligence bundles are fetched over HTTPS only.${NC}" >&2
                    return 1
                    ;;
                *)
                    if [ -d "$source" ]; then
                        if ! tar -C "$source" -czf "$incoming" manifest.json manifest.sig device_advisories.json; then
                            rm -f "$incoming"
                            return 1
                        fi
                    elif [ -f "$source" ]; then
                        if ! cp "$source" "$incoming"; then
                            rm -f "$incoming"
                            return 1
                        fi
                    else
                        rm -f "$incoming"
                        echo -e "${RED}Error: $source is not a bundle file or directory.${NC}" >&2
                        return 1
                    fi
                    ;;
            esac
            chmod 0644 "$incoming"
            compose exec -T -w /app -e PYTHONPATH=/app api python -m scanner_tools.intel_bundle install --from "/results/$incoming_name"
            local status=$?
            rm -f "$incoming"
            if [ "$status" -eq 0 ]; then
                echo "Bundle in force for new pages and scans; workers pick it up on their next read."
            fi
            return "$status"
            ;;
        *)
            echo -e "${RED}Usage: $(cli_hint) intel status | install <bundle>${NC}" >&2
            return 1
            ;;
    esac
}

show_env_help() {
    local launcher
    launcher="$(installed_launcher_path 2>/dev/null || true)"

    echo -e "${BLUE}ShakerScan Environment${NC}"
    echo "Runtime directory: $SCRIPT_DIR"
    echo "Current UI URL:    $(ui_base_url)"
    echo "Current API URL:   $(api_base_url)"
    echo ""

    if [ -n "$launcher" ]; then
        echo "Launcher:          $launcher"
    else
        echo "Launcher:          not found in PATH"
        echo "Expected path:     $HOME/.local/bin/shakerscan"
    fi

    case ":$PATH:" in
        *":$HOME/.local/bin:"*)
            echo "PATH:              $HOME/.local/bin is available"
            ;;
        *)
            echo "PATH:              $HOME/.local/bin is not in the current shell"
            echo "Current shell fix:"
            echo "  export PATH=\"$HOME/.local/bin:\$PATH\""
            ;;
    esac

    echo ""
    echo "AI agent launch:"
    if [ -n "$launcher" ]; then
        echo "  $launcher opencode   (or: $launcher agent opencode)"
        echo "  $launcher codex      (or: $launcher agent codex)"
        echo "  $launcher claude     (or: $launcher agent claude)"
        echo "  $launcher pi         (or: $launcher agent pi)"
        echo "  $launcher omp        (or: $launcher agent omp)"
        echo "  $launcher agy        (or: $launcher agent agy)"
    else
        echo "  $SCRIPT_DIR/scanner.sh opencode   (or: agent opencode)"
        echo "  $SCRIPT_DIR/scanner.sh codex      (or: agent codex)"
        echo "  $SCRIPT_DIR/scanner.sh claude     (or: agent claude)"
        echo "  $SCRIPT_DIR/scanner.sh pi         (or: agent pi)"
        echo "  $SCRIPT_DIR/scanner.sh omp        (or: agent omp)"
        echo "  $SCRIPT_DIR/scanner.sh agy        (or: agent agy)"
    fi
    echo ""
    echo "Use the launcher above for normal agent work."
    echo "It sets ShakerScan runtime URLs and planner identity and applies agent-specific integration."
    echo ""
    echo "Direct invocation (debugging only; not equivalent to the launcher):"
    echo "  cd \"$SCRIPT_DIR\""
    echo "  export SHAKERSCAN_API_BASE=\"$(api_probe_url)\""
    echo "  export SHAKERSCAN_UI_BASE=\"$(ui_base_url)\""
    echo "  codex   # or claude, opencode, omp, or agy"
    echo "Pi and OMP require launcher-supplied skill flags; use the launcher for Pi/OMP."
}

# Pi reads AGENTS.md regardless of project trust. Its .pi/.agents project resources are
# trust-gated, so decline those explicitly while passing ShakerScan's canonical skills and prompt
# templates on argv. Command-line resources still load, there is no trust prompt, and unrelated
# project extensions/settings are not admitted. The flat skills/*.md compatibility stubs and the
# skills/web/ methodology catalog stay out of Pi's skill index.
exec_pi_agent() {
    local args=(--no-approve) skill
    for skill in "$SCRIPT_DIR"/skills/*/SKILL.md; do
        if [ -f "$skill" ]; then
            args+=(--skill "${skill%/SKILL.md}")
        fi
    done
    if [ -d "$SCRIPT_DIR/.claude/commands" ]; then
        args+=(--prompt-template "$SCRIPT_DIR/.claude/commands")
    fi
    exec pi ${args[@]+"${args[@]}"}
}

use_omp_runtime() {
    # OMP discards empty env overrides. Clear inherited settings here and again
    # in the managed adapter, which may be spawned by an older shared daemon.
    unset SHAKERSCAN_API_TOKEN SHAKERSCAN_API_TOKEN_FILE SHAKERSCAN_WORKSPACE SHAKERSCAN_TENANT
    unset SHAKERSCAN_HUNT_ALLOW SHAKERSCAN_PREAUTHORIZATION_ID SHAKERSCAN_MCP_ALLOW_REMOTE_API
    unset SHAKERSCAN_OMP_RUNTIME SHAKERSCAN_OMP_SESSION SHAKERSCAN_AGENT_ORIGIN
    export SHAKERSCAN_API_URL="$(api_probe_url)"
    export SHAKERSCAN_API_BASE="$SHAKERSCAN_API_URL"
    export SHAKERSCAN_UI_BASE="$(ui_base_url)"
    case "$(probe_access_host)" in
        localhost|127.0.0.1|::1) ;;
        *) export SHAKERSCAN_MCP_ALLOW_REMOTE_API=true ;;
    esac
}

ensure_omp_mcp_config() {
    # In a git checkout, avoid creating an untracked .omp/ directory unless the developer already
    # has .omp/mcp.json; installed runtimes get .omp/mcp.json automatically so OMP loads MCP tools.
    if [ -L "$SCRIPT_DIR/.omp" ] || [ -L "$SCRIPT_DIR/.omp/mcp.json" ]; then
        echo "Error: refusing to launch OMP with a symlinked .omp/mcp.json" >&2
        return 1
    fi
    if [ -e "$SCRIPT_DIR/.git" ] && [ ! -e "$SCRIPT_DIR/.omp/mcp.json" ]; then
        echo "Note: in a git checkout, register MCP for OMP with 'shakerscan mcp install omp' (or use ./scanner.sh CLI)."
        use_omp_runtime
        return 0
    fi
    if ! python3 - "$SCRIPT_DIR" "$(probe_access_host)" "${SHAKERSCAN_API_PORT:-8080}" <<'PY'
import json, os, secrets, stat, sys
from pathlib import Path

root = Path(sys.argv[1])
omp_dir = root / ".omp"
wanted = {
    "type": "stdio",
    "command": str(root / "scanner.sh"),
    "args": ["mcp"],
    "env": {
        "SHAKERSCAN_OMP_RUNTIME": "1",
        "SHAKERSCAN_BIND_HOST": sys.argv[2],
        "SHAKERSCAN_API_PORT": sys.argv[3],
        "SHAKERSCAN_MCP_EXPLICIT_START": "1",
    },
}

def refresh(directory):
    try:
        fd = os.open("mcp.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    except FileNotFoundError:
        cfg = {}
    else:
        with os.fdopen(fd, encoding="utf-8") as source:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("expected a regular file with no hard links")
            cfg = json.load(source)
    if not isinstance(cfg, dict) or not isinstance(cfg.setdefault("mcpServers", {}), dict):
        raise ValueError("configuration and mcpServers must be JSON objects")
    servers = cfg["mcpServers"]
    if servers.get("shakerscan") == wanted:
        return
    servers["shakerscan"] = wanted
    tmp = ".mcp.json.tmp." + secrets.token_hex(12)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as dest:
            json.dump(cfg, dest, indent=2)
            dest.write("\n")
        os.replace(tmp, "mcp.json", src_dir_fd=directory, dst_dir_fd=directory)
    except BaseException:
        os.unlink(tmp, dir_fd=directory)
        raise

try:
    omp_dir.mkdir(mode=0o700, exist_ok=True)
    directory = os.open(omp_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        refresh(directory)
    finally:
        os.close(directory)
except (OSError, ValueError) as exc:
    raise SystemExit(f"Cannot refresh .omp/mcp.json: {exc}")
PY
    then
        echo "Error: check .omp/mcp.json and its permissions before starting OMP." >&2
        return 1
    fi
    use_omp_runtime
}

exec_omp_agent() {
    local args=() skill
    for skill in "$SCRIPT_DIR"/skills/*/SKILL.md; do
        if [ -f "$skill" ]; then
            args+=(--skill "${skill%/SKILL.md}")
        fi
    done
    exec omp ${args[@]+"${args[@]}"}
}

ensure_agy_skills() {
    # In a git checkout, do not create an untracked .agents/ directory; agy still reads AGENTS.md.
    if [ -e "$SCRIPT_DIR/.git" ]; then
        return 0
    fi
    local skill name dst marker existing
    mkdir -p "$SCRIPT_DIR/.agents/skills"
    for existing in "$SCRIPT_DIR"/.agents/skills/*; do
        if [ -d "$existing" ] && [ -f "$existing/.shakerscan-managed" ]; then
            name="$(basename "$existing")"
            if [ ! -f "$SCRIPT_DIR/skills/$name/SKILL.md" ]; then
                rm -rf "$existing"
            fi
        fi
    done
    for skill in "$SCRIPT_DIR"/skills/*/SKILL.md; do
        if [ -f "$skill" ]; then
            name="$(basename "$(dirname "$skill")")"
            dst="$SCRIPT_DIR/.agents/skills/$name"
            marker="$dst/.shakerscan-managed"
            # Never overwrite or delete a user-owned skill directory or symlink.
            if { [ -e "$dst" ] || [ -L "$dst" ]; } && [ ! -f "$marker" ]; then
                echo "Keeping existing .agents/skills/$name (not managed by ShakerScan)."
                continue
            fi
            if [ -f "$marker" ]; then
                rm -rf "$dst"
            fi
            mkdir -p "$dst"
            cp -R "$(dirname "$skill")/." "$dst/"
            : > "$marker"
        fi
    done
}

ensure_opencode_mcp_config() {
    if [ -f "$SCRIPT_DIR/opencode.jsonc" ]; then
        return 0
    fi
    if [ -f "$SCRIPT_DIR/opencode.json" ]; then
        # Refresh ShakerScan's own local MCP environment in upgraded runtime installs without
        # touching unrelated user settings or custom MCP registrations.
        python3 - "$SCRIPT_DIR" <<'PY' || true
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
path = root / "opencode.json"
try:
    cfg = json.loads(path.read_text(encoding="utf-8"))
except (OSError, ValueError):
    raise SystemExit(0)
if not isinstance(cfg, dict):
    raise SystemExit(0)
mcp = cfg.get("mcp")
entry = mcp.get("shakerscan") if isinstance(mcp, dict) else None
expected_cmd = [str(root / "scanner.sh"), "mcp"]
if not isinstance(entry, dict) or entry.get("command") != expected_cmd:
    raise SystemExit(0)
env = entry.get("environment")
if env is None:
    env = {}
if not isinstance(env, dict):
    raise SystemExit(0)
wanted = {
    "SHAKERSCAN_API_TOKEN": "",
    "SHAKERSCAN_API_TOKEN_FILE": "",
    "SHAKERSCAN_WORKSPACE": "",
    "SHAKERSCAN_TENANT": "",
    "SHAKERSCAN_HUNT_ALLOW": "",
    "SHAKERSCAN_PREAUTHORIZATION_ID": "",
    "SHAKERSCAN_MCP_EXPLICIT_START": "1",
}
if all(env.get(k) == v for k, v in wanted.items()):
    raise SystemExit(0)
entry["environment"] = {**env, **wanted}
path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
PY
        return 0
    fi
    local mcp_json
    mcp_json=$(python3 - "$SCRIPT_DIR" <<'PY'
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
instructions = [
    path for path in ("skills/opencode-bootstrap.md", "skills/hunt/SKILL.md")
    if (root / path).is_file()
]
cfg = {
    "$schema": "https://opencode.ai/config.json",
    "mcp": {
        "shakerscan": {
            "type": "local",
            "command": [str(root / "scanner.sh"), "mcp"],
            "environment": {
                "SHAKERSCAN_API_TOKEN": "", "SHAKERSCAN_API_TOKEN_FILE": "",
                "SHAKERSCAN_WORKSPACE": "", "SHAKERSCAN_TENANT": "",
                "SHAKERSCAN_HUNT_ALLOW": "", "SHAKERSCAN_PREAUTHORIZATION_ID": "",
                "SHAKERSCAN_MCP_EXPLICIT_START": "1",
            },
            "enabled": True,
        }
    },
}
if instructions:
    cfg["instructions"] = instructions
print(json.dumps(cfg, indent=2))
PY
    ) || return 0
    if [ -e "$SCRIPT_DIR/.git" ]; then
        if [ -z "${OPENCODE_CONFIG_CONTENT:-}" ]; then
            export OPENCODE_CONFIG_CONTENT="$mcp_json"
        fi
    else
        printf '%s\n' "$mcp_json" > "$SCRIPT_DIR/opencode.json"
    fi
}

start_agent() {
    local agent="${1:-}"
    local candidates=()

    if [ "$agent" = "-h" ] || [ "$agent" = "--help" ] || [ "$agent" = "help" ]; then
        echo "Usage: $0 agent [codex|claude|opencode|pi|omp|agy]"
        echo "       $0 <codex|claude|opencode|pi|omp|agy>"
        echo "Starts a supported coding agent inside the ShakerScan runtime directory."
        echo "With no name, the first installed supported agent is selected."
        return 0
    fi

    if [ -n "$agent" ]; then
        candidates=("$agent")
    else
        candidates=(codex claude opencode pi omp agy)
    fi

    for agent in "${candidates[@]}"; do
        case "$agent" in
            codex|claude|opencode|pi|omp|agy)
                if command_exists "$agent"; then
                    echo "Starting $agent in $SCRIPT_DIR"
                    echo "This lets the agent read README.md, AGENTS.md, skills/, and .claude/."
                    cd "$SCRIPT_DIR"
                    export SHAKERSCAN_AGENT_NAME="$agent"
                    # Remote mode intentionally may not publish loopback. Give
                    # project hooks and commands the host-reachable API plus the
                    # browser-facing UI URL derived from the persisted access
                    # configuration used by `scanner.sh status`.
                    export SHAKERSCAN_API_BASE="${SHAKERSCAN_API_BASE:-$(api_probe_url)}"
                    export SHAKERSCAN_UI_BASE="${SHAKERSCAN_UI_BASE:-$(ui_base_url)}"
                    if [ "$agent" = "pi" ]; then
                        exec_pi_agent
                    fi
                    if [ "$agent" = "omp" ]; then
                        ensure_omp_mcp_config || return 1
                        exec_omp_agent
                    fi
                    if [ "$agent" = "agy" ]; then
                        ensure_agy_skills
                    fi
                    if [ "$agent" = "opencode" ]; then
                        ensure_opencode_mcp_config
                    fi
                    exec "$agent"
                fi
                ;;
            *)
                echo -e "${RED}Error: unsupported agent '$agent'. Use codex, claude, opencode, pi, omp, or agy.${NC}"
                return 1
                ;;
        esac
    done

    echo -e "${RED}Error: no supported agent command found.${NC}"
    echo "Install Codex, Claude Code, OpenCode, Pi, OMP, or Antigravity (agy), then rerun the ShakerScan launcher:"
    echo "  $SCRIPT_DIR/scanner.sh agent"
    return 1
}

gungnir_cmd() {
    SUBCMD=${1:-"status"}

    case $SUBCMD in
        start)
            echo -e "${GREEN}Starting Gungnir CT monitor...${NC}"
            if [ "$USE_PREBUILT" -eq 1 ]; then
                compose --profile gungnir up --no-build -d gungnir-worker
            else
                compose --profile gungnir up -d gungnir-worker
            fi
            echo -e "${GREEN}Gungnir started. Monitoring CT logs for all targets.${NC}"
            echo ""
            echo "Use './scanner.sh gungnir status' to check status"
            echo "Use './scanner.sh gungnir logs' to view logs"
            ;;
        stop)
            echo -e "${YELLOW}Stopping Gungnir CT monitor...${NC}"
            compose --profile gungnir stop gungnir-worker
            # Update Redis status
            compose exec -T redis sh -c 'redis-cli -a "$REDIS_PASSWORD" HSET gungnir:status running false' > /dev/null 2>&1 || true
            echo -e "${GREEN}Gungnir stopped${NC}"
            ;;
        status)
            if curl -s "$(api_probe_url)/gungnir/status" > /dev/null 2>&1; then
                STATUS=$(curl -s "$(api_probe_url)/gungnir/status")
                RUNNING=$(printf '%s\n' "$STATUS" | jq -r '.running')
                if [ "$RUNNING" = "true" ]; then
                    echo -e "${GREEN}Gungnir CT Monitor: Running${NC}"
                else
                    echo -e "${YELLOW}Gungnir CT Monitor: Stopped${NC}"
                fi
                echo "  Domains monitored: $(printf '%s\n' "$STATUS" | jq -r '.domains_monitored')"
                echo "  Subdomains found: $(printf '%s\n' "$STATUS" | jq -r '.subdomains_found')"
                echo "  Session found: $(printf '%s\n' "$STATUS" | jq -r '.session_found')"
                LAST=$(printf '%s\n' "$STATUS" | jq -r '.last_discovery')
                if [ "$LAST" != "null" ] && [ -n "$LAST" ]; then
                    echo "  Last discovery: $LAST"
                fi
            else
                echo -e "${YELLOW}Gungnir CT Monitor: Not running${NC}"
                echo "  (API not responding or gungnir never started)"
            fi
            ;;
        logs)
            compose --profile gungnir logs --tail=100 gungnir-worker ${FOLLOW:-}
            ;;
        *)
            echo "Usage: ./scanner.sh gungnir {start|stop|status|logs}"
            echo ""
            echo "Commands:"
            echo "  start   Start the CT monitor"
            echo "  stop    Stop the CT monitor"
            echo "  status  Show monitoring status"
            echo "  logs    View gungnir logs (use -f to follow)"
            ;;
    esac
}

model_intake_cmd() {
    echo "Model Intake has moved to its own standalone product: https://github.com/andriyze/shakerscan-model-intake" >&2
    return 1
}

devices_cmd() {
    local subcmd=${1:-"status"}

    case "$subcmd" in
        start)
            echo -e "${GREEN}Starting network scanning capacity...${NC}"
            # Starting dedicated capacity must never trigger an implicit source
            # build. Source operators build once with `scanner.sh rebuild`;
            # release operators already have the selected prebuilt image.
            # `--no-build` also keeps enabling device capacity fast and avoids
            # consuming resources used by ordinary Web DAST workers.
            if [ "$USE_PREBUILT" -ne 1 ] && \
               ! docker image inspect "$SCANNER_LOCAL_WORKER_IMAGE" >/dev/null 2>&1; then
                echo -e "${RED}Error: local worker image $SCANNER_LOCAL_WORKER_IMAGE is missing.${NC}" >&2
                echo "Run './scanner.sh build' or './scanner.sh start --local' first." >&2
                return 1
            fi
            compose --profile devices up --no-build -d device-worker || return 1
            export SHAKERSCAN_NETWORK_WORKER_ENABLED=true
            write_dotenv_value SHAKERSCAN_NETWORK_WORKER_ENABLED true
            echo -e "${GREEN}Network worker started; automatic startup enabled${NC}"
            echo "Readiness: $(api_base_url)/devices/readiness"
            ;;
        restart)
            echo -e "${GREEN}Restarting isolated connected-device worker from the selected image...${NC}"
            if [ "$USE_PREBUILT" -ne 1 ] && \
               ! docker image inspect "$SCANNER_LOCAL_WORKER_IMAGE" >/dev/null 2>&1; then
                echo -e "${RED}Error: local worker image $SCANNER_LOCAL_WORKER_IMAGE is missing.${NC}" >&2
                echo "Run './scanner.sh build' or './scanner.sh start --local' first." >&2
                return 1
            fi
            compose --profile devices up --no-build -d --force-recreate device-worker || return 1
            export SHAKERSCAN_NETWORK_WORKER_ENABLED=true
            write_dotenv_value SHAKERSCAN_NETWORK_WORKER_ENABLED true
            echo -e "${GREEN}Connected-device worker restarted${NC}"
            echo "Readiness: $(api_base_url)/devices/readiness"
            ;;
        stop)
            echo -e "${YELLOW}Stopping connected-device worker...${NC}"
            compose --profile devices stop device-worker || return 1
            export SHAKERSCAN_NETWORK_WORKER_ENABLED=false
            write_dotenv_value SHAKERSCAN_NETWORK_WORKER_ENABLED false
            echo -e "${GREEN}Network worker stopped; automatic startup disabled${NC}"
            ;;
        status)
            compose --profile devices ps device-worker
            if curl -fsS "$(api_probe_url)/devices/readiness" >/dev/null 2>&1; then
                curl -fsS "$(api_probe_url)/devices/readiness" | jq '{enabled,status,reason,worker_count,capable_worker_count,required_worker_tools}'
            fi
            ;;
        logs)
            compose --profile devices logs --tail=100 device-worker ${FOLLOW:-}
            ;;
        *)
            echo "Usage: ./scanner.sh devices {start|stop|restart|status|logs}"
            return 1
            ;;
    esac
}

# Parse arguments
COMMAND=${1:-"help"}
shift || true

# Parse options
while [[ $# -gt 0 ]]; do
    case $1 in
        -w|--workers)
            if [ -z "${2:-}" ]; then
                echo -e "${RED}Error: $1 requires a value${NC}"
                exit 1
            fi
            WORKERS="$2"
            shift 2
            ;;
        -f|--follow)
            FOLLOW="-f"
            shift
            ;;
        -y|--yes)
            ASSUME_YES=1
            shift
            ;;
        --local)
            USE_PREBUILT=0
            RUNTIME_MODE_EXPLICIT=1
            shift
            ;;
        --local-build)
            if [ "$COMMAND" = "join" ]; then
                # `join --local-build` belongs to the fleet provisioner. Do not
                # consume it as the scanner wrapper's local runtime alias.
                ARGS+=("$1")
            else
                USE_PREBUILT=0
                RUNTIME_MODE_EXPLICIT=1
            fi
            shift
            ;;
        --prebuilt)
            USE_PREBUILT=1
            RUNTIME_MODE_EXPLICIT=1
            shift
            ;;
        --image-tag)
            if [ -z "${2:-}" ]; then
                echo -e "${RED}Error: --image-tag requires a value${NC}"
                exit 1
            fi
            IMAGE_TAG_OVERRIDE="$2"
            shift 2
            ;;
        --lan)
            LAN_ACCESS=1
            shift
            ;;
        --remote|--tailscale)
            REMOTE_ACCESS=1
            shift
            ;;
        --bind-host)
            if [ -z "${2:-}" ]; then
                echo -e "${RED}Error: --bind-host requires a value${NC}"
                exit 1
            fi
            export SHAKERSCAN_BIND_HOST="$2"
            shift 2
            ;;
        --public-host)
            if [ -z "${2:-}" ]; then
                echo -e "${RED}Error: --public-host requires a value${NC}"
                exit 1
            fi
            export SHAKERSCAN_PUBLIC_HOST="$2"
            shift 2
            ;;
        --confirm-active)
            CONFIRM_ACTIVE=1
            shift
            ;;
        *)
            ARGS+=("$1")
            shift
            ;;
    esac
done

# Help must never mutate state. Commands with their own parser keep their
# detailed help; simple wrapper commands are handled here before dependency
# checks or Docker operations.
COMMAND_HELP_ONLY=0
for arg in "${ARGS[@]}"; do
    if [ "$arg" = "--help" ] || [ "$arg" = "-h" ]; then
        COMMAND_HELP_ONLY=1
        break
    fi
done

if [ "$COMMAND_HELP_ONLY" -eq 1 ]; then
    case "$COMMAND" in
        scan|hunt|approve|deny|knowledge|secrets|credentials|collections|evidence|agent|ai|codex|claude|opencode|pi|omp|agy|fleet|join|model-intake-runner|report-rebuild|record|catalog)
            # Forward to the command's own help implementation below.
            ;;
        mcp)
            echo "Usage: ./scanner.sh mcp"
            echo "Starts MCP with read-only Arsenal inspection and target-bound Hunt V2 tools."
            exit 0
            ;;
        gungnir)
            gungnir_cmd --help
            exit 0
            ;;
        devices)
            echo "Usage: ./scanner.sh devices {start|stop|restart|status|logs}"
            exit 0
            ;;
        model-intake)
            # Help is not a failure: say where Model Intake went, then succeed.
            model_intake_cmd 2>&1 || true
            exit 0
            ;;
        *)
            print_help
            exit 0
            ;;
    esac
fi

if [ "$LAN_ACCESS" -eq 1 ]; then
    if [ "$REMOTE_ACCESS" -eq 1 ]; then
        echo 'Error: --lan cannot be combined with --remote/--tailscale.' >&2
        exit 2
    fi
    case "$COMMAND" in
        start|restart) ;;
        *) echo 'Error: --lan is supported only by start and restart.' >&2; exit 2 ;;
    esac
fi

load_access_env
# Before any Compose call: commands that never prepare runtime files still interpolate group_add.
sync_api_sandbox_group

if ! configure_access_mode; then
    exit 1
fi

configure_runtime_mode "$COMMAND"

case $COMMAND in
    help|--help|-h|install-deps|doctor|env|agent|ai|codex|claude|opencode|pi|omp|agy|record)
        ;;
    *)
        if [ "$COMMAND_HELP_ONLY" -ne 1 ] && ! ensure_command_dependencies "$COMMAND" "${ARGS[0]}"; then
            exit 1
        fi
        ;;
esac

# After the dependency check, so Docker is asked with sudo when the launcher needs it.
if command_changes_then_starts_containers "$COMMAND" "${ARGS[0]:-}" && ! ensure_no_unmigrated_legacy_database; then
    exit 1
fi

case $COMMAND in
    start)
        print_banner
        start_services
        print_lan_client_help
        ;;
    stop)
        stop_services
        ;;
    restart)
        restart_services
        print_lan_client_help
        ;;
    reload)
        reload_services
        ;;
    status)
        show_status
        ;;
    scale)
        scale_workers "${ARGS[0]}"
        ;;
    logs)
        show_logs "${ARGS[0]}" "$FOLLOW"
        ;;
    scan)
        run_v2_scan_cli "${ARGS[@]}"
        ;;
    hunt)
        run_v2_product_cli "hunt" "${ARGS[@]}"
        ;;
    approve|deny)
        # The person's decision on a Hunt permission request, at this terminal (y/N): the
        # engine has no accounts, so the host is the trust boundary.
        run_v2_product_cli "$COMMAND" "${ARGS[@]}"
        ;;
    knowledge)
        # Instruction proposals are decided by the person at this terminal, like approve.
        run_v2_product_cli "knowledge" "${ARGS[@]}"
        ;;
    record)
        run_client_record "${ARGS[@]}"
        ;;
    secrets)
        # A target's discovered secrets: listing never shows a value; reveal, grant and promote
        # are the person's decisions at this terminal, like approve.
        run_v2_product_cli "secrets" "${ARGS[@]}"
        ;;
    intel)
        manage_intel_bundle "${ARGS[@]}"
        ;;
    api)
        if [ ! -f "$SCRIPT_DIR/scripts/api_cli.py" ]; then
            echo -e "${RED}Error: the API helper is missing from this runtime.${NC}" >&2
            exit 1
        fi
        exec python3 "$SCRIPT_DIR/scripts/api_cli.py" --api-url "$(api_probe_url)" "${ARGS[@]}"
        ;;
    catalog)
        if [ ! -f "$SCRIPT_DIR/scripts/agent_catalog.py" ]; then
            echo -e "${RED}Error: the agent catalog is missing from this runtime.${NC}" >&2
            exit 1
        fi
        exec python3 "$SCRIPT_DIR/scripts/agent_catalog.py" --api-url "$(api_probe_url)" "${ARGS[@]}"
        ;;
    credentials)
        run_v2_product_cli "credentials" "${ARGS[@]}"
        ;;
    collections)
        run_v2_product_cli "collections" "${ARGS[@]}"
        ;;
    evidence)
        run_v2_product_cli "evidence" "${ARGS[@]}"
        ;;
    report-rebuild)
        if [ ! -f "$SCRIPT_DIR/scripts/rebuild_scan_report.py" ]; then
            echo -e "${RED}Error: the offline report builder is missing from this runtime.${NC}" >&2
            exit 1
        fi
        exec python3 "$SCRIPT_DIR/scripts/rebuild_scan_report.py" "${ARGS[@]}"
        ;;
    install-deps)
        install_dependencies
        ;;
    doctor)
        doctor
        ;;
    env)
        show_env_help
        ;;
    agent|ai)
        start_agent "${ARGS[0]}"
        ;;
    codex|claude|opencode|pi|omp|agy)
        if [ "${ARGS[0]:-}" = "-h" ] || [ "${ARGS[0]:-}" = "--help" ] || [ "${ARGS[0]:-}" = "help" ]; then
            start_agent "--help"
        elif [ "${#ARGS[@]}" -gt 0 ]; then
            echo -e "${RED}Error: '$0 $COMMAND' takes no extra arguments (got: ${ARGS[*]}).${NC}" >&2
            echo "Use '$0 $COMMAND --help' or the ShakerScan client ('shakerscan $COMMAND ...') for workspace options." >&2
            exit 2
        else
            start_agent "$COMMAND"
        fi
        ;;
    mcp)
        # `mcp install|uninstall|status` belong to the pipx/uv client; without this the adapter
        # would start and wait on stdin.
        if [[ " install uninstall status " == *" ${ARGS[0]:-none} "* ]]; then
            echo "shakerscan mcp ${ARGS[0]} is a command of the ShakerScan client, not of this engine launcher." >&2
            echo "Install the client (pipx install shakerscan, or uv tool install shakerscan), then run it again." >&2
            exit 2
        fi
        if [ ! -f "$SCRIPT_DIR/scripts/shakerscan_mcp.py" ]; then
            echo -e "${RED}Error: the MCP adapter is missing from this runtime.${NC}"
            echo "Re-run the ShakerScan installer to refresh runtime files."
            exit 1
        fi
        if [ "${SHAKERSCAN_OMP_RUNTIME:-}" = 1 ]; then
            use_omp_runtime
        fi
        # Direct adapter invocation defaults to loopback. This wrapper has
        # already validated and loaded the install's access configuration, so
        # use the actual host-reachable bind and explicitly authorize that
        # configured non-loopback origin when remote mode is active.
        export SHAKERSCAN_API_URL="${SHAKERSCAN_API_URL:-$(api_probe_url)}"
        case "$(probe_access_host)" in
            localhost|127.0.0.1|::1) ;;
            *) export SHAKERSCAN_MCP_ALLOW_REMOTE_API="${SHAKERSCAN_MCP_ALLOW_REMOTE_API:-true}" ;;
        esac
        exec python3 "$SCRIPT_DIR/scripts/shakerscan_mcp.py"
        ;;
    model-intake-runner)
        model_intake_cmd "${ARGS[@]}"
        ;;
    fleet)
        if [ "${ARGS[0]:-}" = "accept" ]; then
            if [ ! -f "$SCRIPT_DIR/scripts/fleet_acceptance.py" ]; then
                echo -e "${RED}Error: the fleet acceptance runner is missing from this runtime.${NC}"
                echo "Re-run the ShakerScan installer to refresh runtime files."
                exit 1
            fi
            exec python3 "$SCRIPT_DIR/scripts/fleet_acceptance.py" "${ARGS[@]:1}"
        fi
        if [ ! -f "$SCRIPT_DIR/scripts/fleet_cli.py" ]; then
            echo -e "${RED}Error: the fleet host provisioner is missing from this runtime.${NC}"
            echo "Re-run the ShakerScan installer to refresh runtime files."
            exit 1
        fi
        exec python3 "$SCRIPT_DIR/scripts/fleet_cli.py" --runtime "$SCRIPT_DIR" "${ARGS[@]}"
        ;;
    join)
        if [ ! -f "$SCRIPT_DIR/scripts/fleet_cli.py" ]; then
            echo -e "${RED}Error: the fleet host provisioner is missing from this runtime.${NC}"
            echo "Re-run the ShakerScan installer to refresh runtime files."
            exit 1
        fi
        exec python3 "$SCRIPT_DIR/scripts/fleet_cli.py" --runtime "$SCRIPT_DIR" join "${ARGS[@]}"
        ;;
    gungnir)
        gungnir_cmd "${ARGS[0]}"
        ;;
    devices)
        devices_cmd "${ARGS[0]}"
        ;;
    model-intake)
        model_intake_cmd "${ARGS[@]}"
        ;;
    build)
        build_images
        ;;
    rebuild)
        rebuild_images "${ARGS[@]}"
        ;;
    backup)
        backup_cmd "${ARGS[@]}"
        ;;
    images)
        set_build_env
        images_cmd "${ARGS[@]}"
        ;;
    redis)
        redis_cmd "${ARGS[@]}"
        ;;
    reset)
        reset_database
        ;;
    shell)
        open_shell
        ;;
    help|--help|-h)
        print_help
        ;;
    version|--version|-V)
        engine_revision="$(git -C "$SCRIPT_DIR" rev-parse --short HEAD 2>/dev/null || true)"
        echo "shakerscan engine $(get_release_version)${engine_revision:+ (source $engine_revision)}"
        ;;
    *)
        echo -e "${RED}Unknown command: $COMMAND${NC}"
        print_help
        exit 1
        ;;
esac
