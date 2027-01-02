#!/bin/sh
# Install Aegis WAF on a computer with Docker.
#
# Read this file before running it:
#   curl -fsSL https://raw.githubusercontent.com/nextgridit-team/Aegis-WAF/main/install.sh | sh
#
# Everything is in functions and the last line starts the install, so a
# download that stops halfway defines nothing and runs nothing.

set -eu

set_defaults() {
    AEGIS_REPO="nextgridit-team/Aegis-WAF"
    AEGIS_IMAGE_NAME="ghcr.io/nextgridit-team/aegis-waf"
    AEGIS_MIN_FREE_MB=5120
    AEGIS_MIN_RECOMMENDED_MB=2048
    AEGIS_ACTION="install"
    AEGIS_PLATFORM=""
    AEGIS_TARGET=""
    AEGIS_ASSUME_YES=0
    AEGIS_NAMESPACE="aegis-waf"
    AEGIS_PORTS_SET=0
    AEGIS_CLUSTER_CLI=""
    AEGIS_CLUSTER_LABEL=""
    AEGIS_CLUSTER_KIND=""
    AEGIS_CONTEXT=""
    AEGIS_CLUSTER=""
    AEGIS_CLUSTER_EXISTING=0
    AEGIS_CLUSTER_SECRET_EXISTS=0
    AEGIS_LOCAL_KEYS=0
    AEGIS_HINT_KIND=""
    AEGIS_HINT_CONTEXT=""
    AEGIS_HINT_OPTION=""
    AEGIS_DIR_ARG=""
    AEGIS_VERSION=""
    AEGIS_FILE_REF=""
    AEGIS_RELEASE_TAG=""
    AEGIS_PROBE_REF=""
    AEGIS_PROBE_STATUS=""
    AEGIS_HTTP_PORT=80
    AEGIS_HTTPS_PORT=443
    AEGIS_MANAGEMENT_PORT=9090
    AEGIS_LOCAL_ONLY=0
    AEGIS_DRY_RUN=0
    AEGIS_TTY=0
    AEGIS_OS=""
    AEGIS_ARCH=""
    AEGIS_RASPBERRY_PI=0
    AEGIS_MEMORY_MB=0
    AEGIS_INSTALL_DIR=""
    AEGIS_ANCHOR=""
    AEGIS_STAGE=""
    AEGIS_CREATED_DIR=0
    AEGIS_EXISTING=0
    AEGIS_PROJECT=""
    AEGIS_VOLUME=""
    AEGIS_AUTO_HTTPS=0
    AEGIS_AUTO_HTTPS_SUPPORT=""
    AEGIS_LAN_ADDRESS=""
    AEGIS_PUBLIC_ADDRESS=""
    AEGIS_PUBLISH_ADDRESS=""
    AEGIS_DASHBOARD_HOST=""
    AEGIS_DASHBOARD_SCHEME=""
    AEGIS_HEALTH_HOST=""
    AEGIS_DOWNLOAD_DIR=""
    AEGIS_DOWNLOAD_REASON=""
    AEGIS_DOWNLOAD_ATTEMPTS=4
    AEGIS_DOWNLOAD_FIRST_WAIT=1
    AEGIS_IMAGE_ATTEMPTS=4
    AEGIS_PROXMOX_VMID=""
    AEGIS_PROXMOX_STORAGE=""
    AEGIS_PROXMOX_BRIDGE=""
    AEGIS_PROXMOX_MEMORY_MB=2048
    AEGIS_PROXMOX_CORES=2
    AEGIS_PROXMOX_DISK_GB=10
    AEGIS_PROXMOX_SCRIPT=""
    AEGIS_GUEST_INSTALLER=""
    AEGIS_GUEST_VERSION=""
    AEGIS_PROXMOX_VMID_MIN=100
    AEGIS_PROXMOX_VMID_MAX=999999999
    AEGIS_PROXMOX_OPTION_SET=0
    AEGIS_PROXMOX_MEMORY_MIN_MB=512
    AEGIS_PROXMOX_MEMORY_MAX_MB=1048576
    AEGIS_PROXMOX_CORES_MIN=1
    AEGIS_PROXMOX_CORES_MAX=128
    AEGIS_PROXMOX_DISK_MIN_GB=8
    AEGIS_PROXMOX_DISK_MAX_GB=4096
}

usage() {
    printf '%s\n' \
        "Install Aegis WAF with Docker or into a Kubernetes, OKD or OpenShift cluster, create its keys and start it." \
        "" \
        "Usage: sh install.sh [options]" \
        "" \
        "  --dir <folder>            Install folder (default: ~/aegis-waf)" \
        "  --version <tag>           Image tag to install: latest, stable or a release tag (default: latest)" \
        "  --target <platform>       docker, kubernetes, okd, openshift or proxmox (default: Docker when available, Proxmox on a Proxmox VE host)" \
        "  --yes                     Do not ask before creating a Proxmox container or installing into a cluster" \
        "  --http-port <port>        Host port for web traffic, Docker only (default: 80)" \
        "  --https-port <port>       Host port for secure web traffic, Docker only (default: 443)" \
        "  --management-port <port>  Host port for the dashboard, Docker only (default: 9090)" \
        "  --local-only              Keep the docker dashboard on this computer (default: on the local network)" \
        "  --dry-run                 Show what would happen and change nothing" \
        "  --vmid <id>               Proxmox: container ID (default: the next free ID)" \
        "  --storage <name>          Proxmox: storage for the container disk (default: a storage with room)" \
        "  --bridge <name>           Proxmox: network bridge (default: vmbr0)" \
        "  --memory <MB>             Proxmox: guest memory in MB (default: 2048)" \
        "  --cores <count>           Proxmox: guest CPU cores (default: 2)" \
        "  --disk <GB>               Proxmox: guest disk size in GB (default: 10)" \
        "  -h, --help                Show this help" \
        "" \
        "With Docker it downloads compose.yaml for one build into the folder, downloads the Aegis and" \
        "database images, creates the keys in secrets/ and starts Aegis. It does not install Docker" \
        "and never uses sudo." \
        "The docker dashboard is served over HTTPS on a private network address, or on" \
        "localhost when there is no private address or the chosen release has no" \
        "automatic HTTPS; it is never published on a public address." \
        "With --target kubernetes, --target okd or --target openshift it installs the" \
        "deploy/kubernetes or deploy/okd files into the current cluster context, creates the" \
        "keys in the folder and in a cluster Secret, and keeps the dashboard private for port-forward." \
        "On a Proxmox VE host it creates one unprivileged container of its own, installs Docker and" \
        "this same installer inside it, and changes nothing on the host itself."
}

usage_error() {
    printf 'Aegis install: %s\nRun with --help for the options.\n' "$1" >&2
    exit 2
}

die() {
    printf 'Aegis install: %s\n' "$1" >&2
    exit 1
}

warn() {
    printf 'Aegis install: %s\n' "$1" >&2
}

validate_port() {
    case "$2" in
        '' | 0* | *[!0-9]*)
            usage_error "$1 needs a port number between 1 and 65535."
            ;;
    esac
    if [ "$2" -gt 65535 ]; then
        usage_error "$1 needs a port number between 1 and 65535."
    fi
}

validate_target() {
    case "$1" in
        docker | kubernetes | okd | openshift | proxmox) ;;
        *)
            usage_error "The target \"$1\" is not one Aegis supports. Use docker, kubernetes, okd or openshift, or proxmox."
            ;;
    esac
}

validate_proxmox_integer() {
    # $1 option name, $2 value, $3 minimum, $4 maximum.
    AEGIS_PROXMOX_OPTION_SET=1
    case "$2" in
        '' | 0* | *[!0-9]*)
            usage_error "$1 needs a whole number between $3 and $4."
            ;;
    esac
    if [ "$2" -lt "$3" ] || [ "$2" -gt "$4" ]; then
        usage_error "$1 needs a whole number between $3 and $4."
    fi
}

validate_proxmox_name() {
    # $1 option name, $2 value, $3 maximum length.
    AEGIS_PROXMOX_OPTION_SET=1
    case "$2" in
        '' | -* | .* | *[!A-Za-z0-9._-]*)
            usage_error "$1 needs a name made of letters, digits, dots, hyphens and underscores."
            ;;
    esac
    if [ "${#2}" -gt "$3" ]; then
        usage_error "$1 is too long; use at most $3 characters."
    fi
}

parse_args() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --dir)
                [ "$#" -ge 2 ] || usage_error "--dir needs a folder."
                AEGIS_DIR_ARG=$2
                shift 2
                ;;
            --dir=*)
                AEGIS_DIR_ARG=${1#*=}
                shift
                ;;
            --version)
                [ "$#" -ge 2 ] || usage_error "--version needs an image tag."
                AEGIS_VERSION=$2
                shift 2
                ;;
            --version=*)
                AEGIS_VERSION=${1#*=}
                shift
                ;;
            --target)
                [ "$#" -ge 2 ] || usage_error "--target needs a platform: docker, kubernetes, okd, openshift or proxmox."
                validate_target "$2"
                AEGIS_TARGET=$2
                shift 2
                ;;
            --target=*)
                validate_target "${1#*=}"
                AEGIS_TARGET=${1#*=}
                shift
                ;;
            --vmid)
                [ "$#" -ge 2 ] || usage_error "--vmid needs a container ID."
                validate_proxmox_integer "--vmid" "$2" "$AEGIS_PROXMOX_VMID_MIN" "$AEGIS_PROXMOX_VMID_MAX"
                AEGIS_PROXMOX_VMID=$2
                shift 2
                ;;
            --vmid=*)
                validate_proxmox_integer "--vmid" "${1#*=}" "$AEGIS_PROXMOX_VMID_MIN" "$AEGIS_PROXMOX_VMID_MAX"
                AEGIS_PROXMOX_VMID=${1#*=}
                shift
                ;;
            --storage)
                [ "$#" -ge 2 ] || usage_error "--storage needs a storage name."
                validate_proxmox_name "--storage" "$2" 64
                AEGIS_PROXMOX_STORAGE=$2
                shift 2
                ;;
            --storage=*)
                validate_proxmox_name "--storage" "${1#*=}" 64
                AEGIS_PROXMOX_STORAGE=${1#*=}
                shift
                ;;
            --bridge)
                [ "$#" -ge 2 ] || usage_error "--bridge needs a bridge name."
                validate_proxmox_name "--bridge" "$2" 15
                AEGIS_PROXMOX_BRIDGE=$2
                shift 2
                ;;
            --bridge=*)
                validate_proxmox_name "--bridge" "${1#*=}" 15
                AEGIS_PROXMOX_BRIDGE=${1#*=}
                shift
                ;;
            --memory)
                [ "$#" -ge 2 ] || usage_error "--memory needs a size in MB."
                validate_proxmox_integer "--memory" "$2" "$AEGIS_PROXMOX_MEMORY_MIN_MB" "$AEGIS_PROXMOX_MEMORY_MAX_MB"
                AEGIS_PROXMOX_MEMORY_MB=$2
                shift 2
                ;;
            --memory=*)
                validate_proxmox_integer "--memory" "${1#*=}" "$AEGIS_PROXMOX_MEMORY_MIN_MB" "$AEGIS_PROXMOX_MEMORY_MAX_MB"
                AEGIS_PROXMOX_MEMORY_MB=${1#*=}
                shift
                ;;
            --cores)
                [ "$#" -ge 2 ] || usage_error "--cores needs a count."
                validate_proxmox_integer "--cores" "$2" "$AEGIS_PROXMOX_CORES_MIN" "$AEGIS_PROXMOX_CORES_MAX"
                AEGIS_PROXMOX_CORES=$2
                shift 2
                ;;
            --cores=*)
                validate_proxmox_integer "--cores" "${1#*=}" "$AEGIS_PROXMOX_CORES_MIN" "$AEGIS_PROXMOX_CORES_MAX"
                AEGIS_PROXMOX_CORES=${1#*=}
                shift
                ;;
            --disk)
                [ "$#" -ge 2 ] || usage_error "--disk needs a size in GB."
                validate_proxmox_integer "--disk" "$2" "$AEGIS_PROXMOX_DISK_MIN_GB" "$AEGIS_PROXMOX_DISK_MAX_GB"
                AEGIS_PROXMOX_DISK_GB=$2
                shift 2
                ;;
            --disk=*)
                validate_proxmox_integer "--disk" "${1#*=}" "$AEGIS_PROXMOX_DISK_MIN_GB" "$AEGIS_PROXMOX_DISK_MAX_GB"
                AEGIS_PROXMOX_DISK_GB=${1#*=}
                shift
                ;;
            --yes)
                AEGIS_ASSUME_YES=1
                shift
                ;;
            --http-port)
                [ "$#" -ge 2 ] || usage_error "--http-port needs a port number."
                validate_port "--http-port" "$2"
                AEGIS_HTTP_PORT=$2
                AEGIS_PORTS_SET=1
                shift 2
                ;;
            --http-port=*)
                validate_port "--http-port" "${1#*=}"
                AEGIS_HTTP_PORT=${1#*=}
                AEGIS_PORTS_SET=1
                shift
                ;;
            --https-port)
                [ "$#" -ge 2 ] || usage_error "--https-port needs a port number."
                validate_port "--https-port" "$2"
                AEGIS_HTTPS_PORT=$2
                AEGIS_PORTS_SET=1
                shift 2
                ;;
            --https-port=*)
                validate_port "--https-port" "${1#*=}"
                AEGIS_HTTPS_PORT=${1#*=}
                AEGIS_PORTS_SET=1
                shift
                ;;
            --management-port)
                [ "$#" -ge 2 ] || usage_error "--management-port needs a port number."
                validate_port "--management-port" "$2"
                AEGIS_MANAGEMENT_PORT=$2
                AEGIS_PORTS_SET=1
                shift 2
                ;;
            --management-port=*)
                validate_port "--management-port" "${1#*=}"
                AEGIS_MANAGEMENT_PORT=${1#*=}
                AEGIS_PORTS_SET=1
                shift
                ;;
            --local-only)
                AEGIS_LOCAL_ONLY=1
                shift
                ;;
            --dry-run)
                AEGIS_DRY_RUN=1
                shift
                ;;
            -h | --help)
                AEGIS_ACTION="help"
                shift
                ;;
            *)
                usage_error "Unknown option: $1."
                ;;
        esac
    done
    if [ -n "$AEGIS_VERSION" ]; then
        validate_version
    fi
    validate_port_choices
}

validate_port_choices() {
    if [ "$AEGIS_HTTP_PORT" = "$AEGIS_HTTPS_PORT" ]; then
        usage_error "Port $AEGIS_HTTP_PORT is chosen for both --http-port and --https-port. Choose a different port for each."
    fi
    if [ "$AEGIS_HTTP_PORT" = "$AEGIS_MANAGEMENT_PORT" ]; then
        usage_error "Port $AEGIS_HTTP_PORT is chosen for both --http-port and --management-port. Choose a different port for each."
    fi
    if [ "$AEGIS_HTTPS_PORT" = "$AEGIS_MANAGEMENT_PORT" ]; then
        usage_error "Port $AEGIS_HTTPS_PORT is chosen for both --https-port and --management-port. Choose a different port for each."
    fi
}

cleanup() {
    if [ -n "${AEGIS_DOWNLOAD_DIR:-}" ] && [ -d "$AEGIS_DOWNLOAD_DIR" ]; then
        rm -rf "${AEGIS_DOWNLOAD_DIR:?}"
    fi
    if [ -n "${AEGIS_STAGE:-}" ] && [ -d "$AEGIS_STAGE" ]; then
        rm -rf "${AEGIS_STAGE:?}"
    fi
    if [ "${AEGIS_CREATED_DIR:-0}" = 1 ] && [ -n "${AEGIS_INSTALL_DIR:-}" ] && [ -d "$AEGIS_INSTALL_DIR" ]; then
        rmdir "$AEGIS_INSTALL_DIR" 2>/dev/null || true
    fi
}

detect_tty() {
    if ( : < /dev/tty ) 2>/dev/null; then
        AEGIS_TTY=1
    else
        AEGIS_TTY=0
    fi
}

is_raspberry_pi() {
    machine_model=""
    if [ -r /proc/device-tree/model ]; then
        machine_model=$(cat /proc/device-tree/model 2>/dev/null | tr -d '\000' || true)
    elif [ -r /proc/cpuinfo ]; then
        machine_model=$(cat /proc/cpuinfo 2>/dev/null || true)
    fi
    case "$machine_model" in
        *[Rr]aspberry* | *BCM2*) return 0 ;;
    esac
    return 1
}

machine_memory_mb() {
    if [ -r /proc/meminfo ]; then
        memory_kb=$(cat /proc/meminfo 2>/dev/null | awk '/^MemTotal:/ { print $2 }')
        case "$memory_kb" in
            '' | *[!0-9]*) printf '0\n' ;;
            *) printf '%s\n' "$((memory_kb / 1024))" ;;
        esac
        return 0
    fi
    printf '0\n'
}

detect_platform() {
    AEGIS_OS=$(uname -s 2>/dev/null || true)
    AEGIS_ARCH=$(uname -m 2>/dev/null || true)
    AEGIS_RASPBERRY_PI=0
    AEGIS_MEMORY_MB=0
    if [ "$AEGIS_OS" = "Linux" ]; then
        if is_raspberry_pi; then
            AEGIS_RASPBERRY_PI=1
        fi
        AEGIS_MEMORY_MB=$(machine_memory_mb) || AEGIS_MEMORY_MB=0
    fi
}

detect_reachable_cluster() {
    AEGIS_HINT_KIND=""
    AEGIS_HINT_CONTEXT=""
    AEGIS_HINT_OPTION=""
    for candidate in kubectl oc; do
        if ! command -v "$candidate" >/dev/null 2>&1; then
            continue
        fi
        versions=$("$candidate" api-versions 2>/dev/null) || versions=""
        if [ -z "$versions" ]; then
            continue
        fi
        context=$("$candidate" config current-context 2>/dev/null) || context=""
        if [ -z "$context" ]; then
            context="current"
        fi
        case "$versions" in
            *project.openshift.io/* | *route.openshift.io/* | *security.openshift.io/*)
                AEGIS_HINT_KIND="OKD or OpenShift"
                AEGIS_HINT_OPTION="--target okd or --target openshift"
                ;;
            *)
                AEGIS_HINT_KIND="Kubernetes"
                AEGIS_HINT_OPTION="--target kubernetes"
                ;;
        esac
        AEGIS_HINT_CONTEXT=$context
        return 0
    done
    return 1
}

is_pve_guest() {
    if command -v systemd-detect-virt >/dev/null 2>&1; then
        case "$(systemd-detect-virt 2>/dev/null || true)" in
            none | '') ;;
            *) return 0 ;;
        esac
    fi
    return 1
}

has_proxmox_tools() {
    if ! command -v pveversion >/dev/null 2>&1 || ! command -v pct >/dev/null 2>&1; then
        return 1
    fi
    if ! pveversion >/dev/null 2>&1; then
        return 1
    fi
    if ! ls -d /etc/pve >/dev/null 2>&1; then
        return 1
    fi
    return 0
}

is_proxmox_host() {
    if ! has_proxmox_tools; then
        return 1
    fi
    if is_pve_guest; then
        return 1
    fi
    return 0
}

select_platform() {
    case "$AEGIS_OS" in
        Linux | Darwin) ;;
        *)
            die "Aegis runs on Linux and macOS, and this computer reports ${AEGIS_OS:-an unknown system}. On Windows, run this command inside WSL, or use a Linux or macOS computer."
            ;;
    esac
    case "$AEGIS_TARGET" in
        docker)
            AEGIS_PLATFORM="docker"
            ;;
        kubernetes)
            AEGIS_PLATFORM="kubernetes"
            ;;
        okd | openshift)
            AEGIS_PLATFORM="okd"
            ;;
        proxmox)
            if ! has_proxmox_tools; then
                die "This computer is not a Proxmox VE host. --target proxmox creates a container on a Proxmox VE host, so run this command on the host itself, or use --target docker."
            fi
            AEGIS_PLATFORM="proxmox"
            ;;
        "")
            if is_proxmox_host; then
                AEGIS_PLATFORM="proxmox"
                return 0
            fi
            if command -v docker >/dev/null 2>&1; then
                AEGIS_PLATFORM="docker"
                return 0
            fi
            if detect_reachable_cluster; then
                die "Docker is not installed. You can install Docker from https://docs.docker.com/get-started/get-docker/ and run this command again, or install Aegis into the reachable ${AEGIS_HINT_KIND} cluster in context \"${AEGIS_HINT_CONTEXT}\" by running this command again with ${AEGIS_HINT_OPTION}."
            fi
            AEGIS_PLATFORM="docker"
            ;;
    esac
}

check_platform() {
    case "$AEGIS_PLATFORM" in
        docker)
            check_docker_platform
            ;;
        kubernetes | okd)
            # Cluster checks run after the tools and install folder are resolved.
            ;;
        proxmox)
            if ! command -v pct >/dev/null 2>&1; then
                die "The pct command is missing, so this is not a Proxmox VE host. Run this command on the Proxmox VE host itself, or use --target docker."
            fi
            ;;
        *)
            die "No checks are implemented for the ${AEGIS_PLATFORM:-unknown} platform."
            ;;
    esac
}

check_docker_platform() {
    check_system
    check_memory
    check_docker
    check_compose
}

check_system() {
    case "$AEGIS_ARCH" in
        x86_64 | amd64 | arm64 | aarch64) ;;
        armv7l | armv6l | armv8l)
            if [ "$AEGIS_RASPBERRY_PI" = 1 ]; then
                die "This Raspberry Pi runs a 32-bit system, and Aegis needs a 64-bit system. Install 64-bit Raspberry Pi OS and run this command again."
            fi
            die "Aegis needs a 64-bit Intel/AMD or ARM processor, and this computer runs a 32-bit ARM system (${AEGIS_ARCH}). Use a 64-bit system."
            ;;
        *)
            die "Aegis needs a 64-bit Intel/AMD or ARM processor, and this computer reports ${AEGIS_ARCH:-an unknown processor}. Use a 64-bit computer."
            ;;
    esac
}

check_memory() {
    if [ "$AEGIS_RASPBERRY_PI" = 1 ] && [ "$AEGIS_MEMORY_MB" -gt 0 ] && [ "$AEGIS_MEMORY_MB" -lt "$AEGIS_MIN_RECOMMENDED_MB" ]; then
        warn "This Raspberry Pi has ${AEGIS_MEMORY_MB} MB of memory, and Aegis with PostgreSQL needs about 1 GB; 2 GB or more is recommended."
    fi
}

check_tools() {
    if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
        die "Neither curl nor wget is installed, so Aegis cannot be downloaded. Install curl and run this command again."
    fi
    for tool in base64 od dd tr; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            die "The $tool tool is missing, and Aegis needs it to create its keys. Install $tool and run this command again."
        fi
    done
}

docker_cluster_hint() {
    # Prints the cluster alternative, for appending to a Docker failure
    # message; prints nothing when no cluster is reachable.
    if detect_reachable_cluster; then
        printf ', or install Aegis into the reachable %s cluster in context "%s" by running this command again with %s' \
            "$AEGIS_HINT_KIND" "$AEGIS_HINT_CONTEXT" "$AEGIS_HINT_OPTION"
    fi
}

check_docker() {
    if ! command -v docker >/dev/null 2>&1; then
        die "Docker is not installed. Install Docker from https://docs.docker.com/get-started/get-docker/ and run this command again."
    fi
    docker_output=""
    if ! docker_output=$(docker info 2>&1); then
        case "$docker_output" in
            *ermission\ denied* | *"permission"*)
                die "Your user cannot use Docker. Add your user to the docker group, sign in again, then run this command again$(docker_cluster_hint)."
                ;;
            *)
                if [ "$AEGIS_OS" = "Darwin" ]; then
                    die "Docker is installed but not running. Start Docker Desktop, OrbStack or Colima, then run this command again$(docker_cluster_hint)."
                fi
                die "Docker is not running. Start Docker, then run this command again$(docker_cluster_hint)."
                ;;
        esac
    fi
}

check_compose() {
    if ! docker compose version >/dev/null 2>&1; then
        die "Docker Compose v2 is not available. Install or update Docker Compose v2 (it comes with Docker Desktop and the docker-compose-plugin package), then run this command again."
    fi
}

resolve_install_dir() {
    dir=$AEGIS_DIR_ARG
    if [ -z "$dir" ]; then
        if [ -z "${HOME:-}" ]; then
            die "HOME is not set, so the default install folder is unknown. Pass --dir with a folder."
        fi
        dir="${HOME}/aegis-waf"
    fi
    tilde="~"
    case "$dir" in
        "$tilde"/*)
            if [ -z "${HOME:-}" ]; then
                die "HOME is not set, so ~ cannot be expanded. Pass --dir with an absolute folder."
            fi
            dir="${HOME}/${dir#"$tilde"/}"
            ;;
    esac
    case "$dir" in
        /*) ;;
        *) dir="$(pwd)/${dir}" ;;
    esac
    while [ "$dir" != "/" ] && [ "${dir%/}" != "$dir" ]; do
        dir=${dir%/}
    done
    if [ -z "$dir" ] || [ "$dir" = "/" ]; then
        die "Choose an installation folder other than / with --dir."
    fi
    if [ -e "$dir" ] && [ ! -d "$dir" ]; then
        die "$dir is a file, not a folder. Choose another installation folder with --dir."
    fi
    ancestor=$dir
    while [ ! -d "$ancestor" ]; do
        ancestor=$(dirname "$ancestor")
    done
    if [ ! -w "$ancestor" ]; then
        die "$ancestor is not writable, so Aegis cannot create $dir. Choose another folder with --dir or fix its permissions."
    fi
    AEGIS_INSTALL_DIR=$dir
    AEGIS_ANCHOR=$ancestor
}

check_disk() {
    free_kb=$(df -Pk "$AEGIS_ANCHOR" 2>/dev/null | awk 'NR == 2 { print $4 }') || free_kb=""
    case "$free_kb" in
        '' | *[!0-9]*)
            die "Could not read the free disk space for $AEGIS_ANCHOR. Check that df works, then run this command again."
            ;;
    esac
    free_mb=$((free_kb / 1024))
    if [ "$free_mb" -lt "$AEGIS_MIN_FREE_MB" ]; then
        die "Only ${free_mb} MB is free on the disk for $AEGIS_ANCHOR, and Aegis needs at least 5 GB. Free some space or choose another folder with --dir."
    fi
}

compose_project_name() {
    base=$(basename "$AEGIS_INSTALL_DIR")
    project=$(printf '%s' "$base" | tr '[:upper:]' '[:lower:]' | sed 's/[^a-z0-9_-]//g; s/^[^a-z0-9]*//')
    if [ -z "$project" ]; then
        project="aegis-waf"
    fi
    printf '%s\n' "$project"
}

volume_exists() {
    docker volume inspect "$1" >/dev/null 2>&1
}

secrets_complete() {
    for name in postgres_password database_url encryption_key bootstrap_secret; do
        if [ ! -s "$AEGIS_INSTALL_DIR/secrets/$name" ]; then
            return 1
        fi
    done
    return 0
}

inspect_existing() {
    AEGIS_PROJECT=$(compose_project_name)
    AEGIS_VOLUME="${AEGIS_PROJECT}_postgres"
    if [ -e "$AEGIS_INSTALL_DIR/compose.yaml" ] || [ -f "$AEGIS_INSTALL_DIR/.env" ] || [ -d "$AEGIS_INSTALL_DIR/secrets" ] || [ -f "$AEGIS_INSTALL_DIR/compose.management-tls.yaml" ]; then
        AEGIS_EXISTING=1
    fi
    if [ "$AEGIS_EXISTING" = 1 ]; then
        if ! secrets_complete && volume_exists "$AEGIS_VOLUME"; then
            die "A database volume named $AEGIS_VOLUME already exists in Docker, but the keys for it are missing from $AEGIS_INSTALL_DIR/secrets. Restore the secrets folder from a backup, or remove the volume with 'docker volume rm $AEGIS_VOLUME' if you mean to start with an empty database."
        fi
        return 0
    fi
    if [ -d "$AEGIS_INSTALL_DIR" ] && [ -n "$(ls -A "$AEGIS_INSTALL_DIR" 2>/dev/null)" ]; then
        die "The folder $AEGIS_INSTALL_DIR already contains files and does not look like an Aegis installation. Choose an empty folder with --dir."
    fi
    if volume_exists "$AEGIS_VOLUME"; then
        die "A database volume named $AEGIS_VOLUME already exists in Docker, but the keys for it are missing from $AEGIS_INSTALL_DIR/secrets. Restore the secrets folder from a backup, or remove the volume with 'docker volume rm $AEGIS_VOLUME' if you mean to start with an empty database."
    fi
}

read_env_value() {
    sed -n "s/^$1=//p" "$AEGIS_INSTALL_DIR/.env" 2>/dev/null | tail -n 1
}

existing_endpoint() {
    if [ ! -f "$AEGIS_INSTALL_DIR/compose.yaml" ] || [ ! -f "$AEGIS_INSTALL_DIR/.env" ]; then
        die "The Aegis installation in $AEGIS_INSTALL_DIR is incomplete: compose.yaml or .env is missing. Restore the folder from a backup, or remove $AEGIS_INSTALL_DIR and run this command again."
    fi
    if ! secrets_complete; then
        die "The Aegis installation in $AEGIS_INSTALL_DIR is incomplete: $AEGIS_INSTALL_DIR/secrets is missing one or more key files. Restore the secrets folder from a backup, or remove $AEGIS_INSTALL_DIR and run this command again."
    fi
    AEGIS_DASHBOARD_SCHEME="http"
    compose_file=$(read_env_value COMPOSE_FILE)
    case "$compose_file" in
        *compose.management-tls.yaml*) AEGIS_DASHBOARD_SCHEME="https" ;;
    esac
    publish=$(read_env_value MANAGEMENT_PUBLISH)
    AEGIS_DASHBOARD_HOST=${publish%:*}
    AEGIS_MANAGEMENT_PORT=${publish##*:}
    case "$AEGIS_DASHBOARD_HOST" in
        '' | 0.0.0.0) AEGIS_DASHBOARD_HOST="localhost" ;;
    esac
    case "$AEGIS_MANAGEMENT_PORT" in
        '' | *[!0-9]*) AEGIS_MANAGEMENT_PORT=9090 ;;
    esac
    AEGIS_HEALTH_HOST=$AEGIS_DASHBOARD_HOST
}

print_existing_commands() {
    printf 'Dashboard: %s://%s:%s/\n\n' "$AEGIS_DASHBOARD_SCHEME" "$AEGIS_DASHBOARD_HOST" "$AEGIS_MANAGEMENT_PORT"
    printf 'To check what an update would change first:\n  cd %s && docker compose pull app && docker compose run --rm --no-deps app update-check\n\n' "$AEGIS_INSTALL_DIR"
    printf 'To update Aegis to the newest build of this tag:\n  cd %s && docker compose up -d --pull always --no-deps --wait app\n\n' "$AEGIS_INSTALL_DIR"
    printf 'To change version, edit AEGIS_IMAGE in %s/.env first (see docs/getting-started.md).\n' "$AEGIS_INSTALL_DIR"
    printf 'To see the setup code again: cat %s/secrets/bootstrap_secret\n' "$AEGIS_INSTALL_DIR"
}

show_existing() {
    printf 'Aegis is already installed in %s. Nothing was changed.\n\n' "$AEGIS_INSTALL_DIR"
    print_existing_commands
}

docker_app_running() {
    container_id=$( (cd "$AEGIS_INSTALL_DIR" && docker compose ps -q app 2>/dev/null) | head -n 1 ) || container_id=""
    if [ -n "$container_id" ]; then
        return 0
    fi
    return 1
}

classify_ipv4() {
    printf '%s\n' "$1" | awk -F. '
        NF != 4 { print "ignore"; exit }
        {
            for (i = 1; i <= 4; i++) {
                if ($i !~ /^[0-9]+$/ || $i < 0 || $i > 255) { print "ignore"; exit }
            }
            a = $1 + 0
            b = $2 + 0
            if (a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168)) { print "private"; exit }
            if (a == 127 || (a == 169 && b == 254) || (a == 100 && b >= 64 && b <= 127) || a == 0 || a >= 224) { print "ignore"; exit }
            print "public"
        }'
}

interface_ipv4_addresses() {
    if command -v ip >/dev/null 2>&1 && ip -4 addr show >/dev/null 2>&1; then
        ip -4 addr show 2>/dev/null | awk '
            $1 ~ /^[0-9]+:$/ {
                iface = $2
                sub(/:$/, "", iface)
                sub(/@.*/, "", iface)
                next
            }
            $1 == "inet" {
                if (iface ~ /^(lo|docker|br-|veth|virbr|cni|flannel|podman)/) next
                split($2, addr, "/")
                print addr[1]
            }'
        return 0
    fi
    if command -v ifconfig >/dev/null 2>&1; then
        ifconfig 2>/dev/null | awk '
            $1 ~ /:$/ { iface = $1; sub(/:$/, "", iface); next }
            $2 == "Link" { iface = $1; next }
            $1 == "inet" {
                if (iface ~ /^(lo|docker|br-|veth|virbr|cni|flannel|podman)/) next
                value = $2
                sub(/^addr:/, "", value)
                print value
            }'
        return 0
    fi
    if command -v hostname >/dev/null 2>&1 && hostname -I >/dev/null 2>&1; then
        hostname -I 2>/dev/null | tr ' ' '\n'
        return 0
    fi
    return 1
}

detect_addresses() {
    AEGIS_LAN_ADDRESS=""
    AEGIS_PUBLIC_ADDRESS=""
    addresses=$(interface_ipv4_addresses) || addresses=""
    # shellcheck disable=SC2086 # addresses is a newline-separated list of IPv4 addresses
    for addr in $addresses; do
        kind=$(classify_ipv4 "$addr") || kind="ignore"
        case "$kind" in
            private)
                if [ -z "$AEGIS_LAN_ADDRESS" ]; then
                    AEGIS_LAN_ADDRESS=$addr
                fi
                ;;
            public)
                if [ -z "$AEGIS_PUBLIC_ADDRESS" ]; then
                    AEGIS_PUBLIC_ADDRESS=$addr
                fi
                ;;
        esac
    done
}

listening_addresses() {
    if command -v ss >/dev/null 2>&1 && ss -ltnH >/dev/null 2>&1; then
        ss -ltnH 2>/dev/null | awk '{ print $4 }'
        return 0
    fi
    if command -v netstat >/dev/null 2>&1; then
        if [ "$AEGIS_OS" = "Darwin" ]; then
            netstat -an -p tcp 2>/dev/null | awk 'tolower($6) == "listen" { print $4 }'
        else
            netstat -ltn 2>/dev/null | awk 'tolower($6) == "listen" { print $4 }'
        fi
        return 0
    fi
    if command -v lsof >/dev/null 2>&1; then
        lsof -nP -iTCP -sTCP:LISTEN -Fn 2>/dev/null | sed -n 's/^n//p'
        return 0
    fi
    return 1
}

port_in_use() {
    if ! addresses=$(listening_addresses); then
        die "Cannot check whether the ports are free because ss, netstat and lsof are all missing. Install one of them and run this command again."
    fi
    printf '%s\n' "$addresses" | awk -v target="$1" '
        {
            count = split($0, parts, "[:.]")
            if (parts[count] == target) { found = 1 }
        }
        END { exit !found }
    '
}

port_owner() {
    owner=""
    if command -v lsof >/dev/null 2>&1; then
        owner=$(lsof -nP -iTCP:"$1" -sTCP:LISTEN -F c 2>/dev/null | sed -n 's/^c//p' | head -n 1)
        if [ -n "$owner" ]; then
            printf '%s\n' "$owner"
            return 0
        fi
    fi
    if command -v ss >/dev/null 2>&1; then
        owner=$(ss -ltnpH 2>/dev/null | awk -v target="$1" '
            {
                count = split($4, parts, ":")
                if (parts[count] == target && match($0, /users:\(\("[^"]+"/)) {
                    name = substr($0, RSTART, RLENGTH)
                    sub(/^users:\(\("/, "", name)
                    print name
                    exit
                }
            }
        ')
        if [ -n "$owner" ]; then
            printf '%s\n' "$owner"
        fi
    fi
    return 0
}

next_free_port() {
    candidate=$1
    skip_a=${2:-}
    skip_b=${3:-}
    tries=0
    while [ "$tries" -lt 100 ]; do
        if [ "$candidate" != "$skip_a" ] && [ "$candidate" != "$skip_b" ] && ! port_in_use "$candidate"; then
            printf '%s\n' "$candidate"
            return 0
        fi
        candidate=$((candidate + 1))
        tries=$((tries + 1))
    done
    return 1
}

report_busy_ports() {
    for port in "$AEGIS_HTTP_PORT" "$AEGIS_HTTPS_PORT" "$AEGIS_MANAGEMENT_PORT"; do
        if port_in_use "$port"; then
            owner=$(port_owner "$port")
            if [ -n "$owner" ]; then
                printf 'Port %s is already in use by %s.\n' "$port" "$owner"
            else
                printf 'Port %s is already in use.\n' "$port"
            fi
        fi
    done
}

check_ports() {
    busy_port=0
    if port_in_use "$AEGIS_HTTP_PORT"; then
        busy_port=1
    fi
    if port_in_use "$AEGIS_HTTPS_PORT"; then
        busy_port=1
    fi
    if port_in_use "$AEGIS_MANAGEMENT_PORT"; then
        busy_port=1
    fi
    if [ "$busy_port" = 0 ]; then
        return 0
    fi
    report_busy_ports
    printf 'Aegis needs ports 80 and 443 to protect real web applications; other ports work for trying it out.\n'
    alt_http=$AEGIS_HTTP_PORT
    if port_in_use "$AEGIS_HTTP_PORT"; then
        alt_http=$(next_free_port 18080 "$AEGIS_HTTPS_PORT" "$AEGIS_MANAGEMENT_PORT") || alt_http=""
    fi
    alt_https=$AEGIS_HTTPS_PORT
    if port_in_use "$AEGIS_HTTPS_PORT"; then
        alt_https=$(next_free_port 18443 "$AEGIS_HTTP_PORT" "$AEGIS_MANAGEMENT_PORT") || alt_https=""
    fi
    alt_mgmt=$AEGIS_MANAGEMENT_PORT
    if port_in_use "$AEGIS_MANAGEMENT_PORT"; then
        alt_mgmt=$(next_free_port 19090 "$AEGIS_HTTP_PORT" "$AEGIS_HTTPS_PORT") || alt_mgmt=""
    fi
    if [ -z "$alt_http" ] || [ -z "$alt_https" ] || [ -z "$alt_mgmt" ]; then
        die "Could not find free replacement ports near 18080, 18443 and 19090. Free the busy ports or choose other ports with --http-port, --https-port and --management-port."
    fi
    if [ "$AEGIS_DRY_RUN" = 1 ]; then
        printf 'Dry run: would offer HTTP port %s, HTTPS port %s and dashboard port %s.\n' "$alt_http" "$alt_https" "$alt_mgmt"
        exit 1
    fi
    if [ "$AEGIS_TTY" != 1 ]; then
        die "Ports are in use and there is no terminal to ask for other ports. Free the busy ports, or choose free ports with --http-port ${alt_http:-18080} --https-port ${alt_https:-18443} --management-port ${alt_mgmt:-19090}."
    fi
    printf 'Use HTTP port %s, HTTPS port %s and dashboard port %s instead? [y/N] ' "$alt_http" "$alt_https" "$alt_mgmt"
    answer=""
    if ! IFS= read -r answer < /dev/tty; then
        answer=""
    fi
    case "$answer" in
        y | Y | yes | YES)
            AEGIS_HTTP_PORT=$alt_http
            AEGIS_HTTPS_PORT=$alt_https
            AEGIS_MANAGEMENT_PORT=$alt_mgmt
            ;;
        *)
            die "Nothing was installed. Free the busy ports or choose others with --http-port, --https-port and --management-port."
            ;;
    esac
}

validate_version() {
    case "$AEGIS_VERSION" in
        latest | stable) ;;
        v[0-9]*) ;;
        *) usage_error "The version \"$AEGIS_VERSION\" is not an image tag this script can use. Omit --version to install latest, or pass stable, latest or a release tag such as v1.0.0." ;;
    esac
    case "$AEGIS_VERSION" in
        *[!A-Za-z0-9._-]*) usage_error "The version \"$AEGIS_VERSION\" contains characters an image tag cannot have. Pass latest, stable or a tag such as v1.0.0." ;;
    esac
}

download_dir() {
    if [ -z "$AEGIS_DOWNLOAD_DIR" ]; then
        AEGIS_DOWNLOAD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/aegis-download.XXXXXX") || AEGIS_DOWNLOAD_DIR=""
        if [ -z "$AEGIS_DOWNLOAD_DIR" ]; then
            die "Could not create a temporary download folder in ${TMPDIR:-/tmp}. Check the free disk space and permissions, then run this command again."
        fi
    fi
}

download_http_status() {
    # Prints the HTTP status code named in the downloader's message file $1,
    # or nothing when the message names no HTTP answer (connection failure).
    awk '
        {
            p = index($0, "HTTP/1.1 ")
            if (p == 0) p = index($0, "HTTP/1.0 ")
            if (p > 0 && substr($0, p + 9, 3) ~ /^[0-9][0-9][0-9]$/) { print substr($0, p + 9, 3); exit }
            p = index($0, "ERROR ")
            if (p > 0 && substr($0, p + 6, 3) ~ /^[0-9][0-9][0-9]$/) { print substr($0, p + 6, 3); exit }
            p = index($0, "status ")
            if (p > 0 && substr($0, p + 7, 3) ~ /^[0-9][0-9][0-9]$/) { print substr($0, p + 7, 3); exit }
        }
    ' "$1"
}

download_attempt() {
    # Runs one download attempt: $1 url, $2 output path, $3 curl max-time.
    # Returns 0 on success. A failure sets download_error_kind to http,
    # connection or local, and download_error_status when the server named a
    # status code.
    download_error_kind=""
    download_error_status=""
    download_rc=0
    status_file="$2.status"
    error_file="$2.error"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --proto '=https' --connect-timeout 10 --max-time "$3" -o "$2" -w '%{http_code}' "$1" > "$status_file" 2> "$error_file" || download_rc=$?
        if [ "$download_rc" = 0 ]; then
            return 0
        fi
        download_error_status=$(cat "$status_file" 2>/dev/null || true)
        case "$download_rc" in
            22)
                case "$download_error_status" in
                    '' | 000) download_error_kind="connection" ;;
                    *) download_error_kind="http" ;;
                esac
                ;;
            1 | 2 | 3 | 23 | 26 | 27) download_error_kind="local" ;;
            *) download_error_kind="connection" ;;
        esac
        return "$download_rc"
    fi
    # BusyBox wget has no -t/--tries option, so the loop lives here.
    wget -q -O "$2" -T 30 "$1" 2> "$error_file" || download_rc=$?
    if [ "$download_rc" = 0 ]; then
        return 0
    fi
    if grep -q "can't open" "$error_file" 2>/dev/null; then
        download_error_kind="local"
        return "$download_rc"
    fi
    download_error_status=$(download_http_status "$error_file" || true)
    if [ -n "$download_error_status" ]; then
        download_error_kind="http"
    else
        download_error_kind="connection"
    fi
    return "$download_rc"
}

download_retryable_status() {
    case "$1" in
        408 | 429 | 5[0-9][0-9]) return 0 ;;
    esac
    return 1
}

download_wait() {
    # The pause grows after each failed attempt: 1, 2 then 4 times the first wait.
    case "$1" in
        1) sleep "$AEGIS_DOWNLOAD_FIRST_WAIT" ;;
        2) sleep "$((AEGIS_DOWNLOAD_FIRST_WAIT * 2))" ;;
        *) sleep "$((AEGIS_DOWNLOAD_FIRST_WAIT * 4))" ;;
    esac
}

download_set_reason() {
    case "$1" in
        http)
            case "$2" in
                404)
                    AEGIS_DOWNLOAD_REASON="the server answered HTTP 404, so the file does not exist for this version; check the version and run this command again"
                    ;;
                408 | 429 | 5[0-9][0-9])
                    AEGIS_DOWNLOAD_REASON="the server answered HTTP $2 on every attempt; this is usually a temporary server problem, so try again in a few minutes"
                    ;;
                *)
                    AEGIS_DOWNLOAD_REASON="the server answered HTTP $2; check the version and run this command again"
                    ;;
            esac
            ;;
        connection)
            AEGIS_DOWNLOAD_REASON="the connection failed; check your network connection and run this command again"
            ;;
        *)
            AEGIS_DOWNLOAD_REASON="the file could not be written; check the free disk space and permissions, then run this command again"
            ;;
    esac
}

download_record_failure() {
    # Also writes the reason inside the download folder, so a caller whose
    # fetch ran in a command substitution can still report it.
    printf '%s' "$AEGIS_DOWNLOAD_REASON" > "$AEGIS_DOWNLOAD_DIR/reason" 2>/dev/null || true
}

fetch_to_file() {
    # Downloads $1 into $2 and returns 0 only once the complete file is in
    # place. A server error (5xx, 429, 408) or a connection failure is tried
    # again with a growing pause; any other answer stops at once. A failed
    # attempt never leaves its part file behind, and on failure
    # AEGIS_DOWNLOAD_REASON says what happened.
    AEGIS_DOWNLOAD_REASON=""
    part_file="$2.part"
    attempt=1
    rm -f "$AEGIS_DOWNLOAD_DIR/reason" "$part_file" "$part_file.status" "$part_file.error" 2>/dev/null || true
    while [ "$attempt" -le "$AEGIS_DOWNLOAD_ATTEMPTS" ]; do
        if download_attempt "$1" "$part_file" "$3"; then
            rm -f "$part_file.status" "$part_file.error" 2>/dev/null || true
            if mv -f "$part_file" "$2"; then
                return 0
            fi
            rm -f "$part_file" 2>/dev/null || true
            AEGIS_DOWNLOAD_REASON="the file could not be saved; check the free disk space and permissions, then run this command again"
            download_record_failure
            return 1
        fi
        rm -f "$part_file" "$part_file.status" "$part_file.error" 2>/dev/null || true
        if [ "$download_error_kind" = "local" ]; then
            break
        fi
        if [ "$download_error_kind" = "http" ] && ! download_retryable_status "$download_error_status"; then
            break
        fi
        if [ "$attempt" -lt "$AEGIS_DOWNLOAD_ATTEMPTS" ]; then
            download_wait "$attempt"
        fi
        attempt=$((attempt + 1))
    done
    download_set_reason "$download_error_kind" "$download_error_status"
    download_record_failure
    return 1
}

fetch_text() {
    text_file="$AEGIS_DOWNLOAD_DIR/text"
    if ! fetch_to_file "$1" "$text_file" 30; then
        return 1
    fi
    cat "$text_file" || return 1
}

fetch_file() {
    download_dir
    fetch_to_file "$1" "$2" 300
}

newest_finished_release() {
    # Prints the newest finished release tag: a final vMAJOR.MINOR.PATCH
    # release on GitHub that is published, not a draft and not a pre-release.
    # Prints nothing when there is no finished release. Returns 1 with
    # AEGIS_DOWNLOAD_REASON recorded when the release list cannot be read.
    releases_url="https://api.github.com/repos/${AEGIS_REPO}/releases?per_page=100"
    if ! releases_text=$(fetch_text "$releases_url" 2>/dev/null); then
        return 1
    fi
    if ! release_tag_output=$(printf '%s\n' "$releases_text" | awk '
        BEGIN { payload = "" }
        { payload = payload $0 "\n" }
        END {
            if (payload !~ /^[ \t\r\n]*\[/ || payload !~ /\][ \t\r\n]*$/) exit 2
            # Drop JSON escapes so release notes cannot imitate a top-level key.
            gsub(/\\./, "", payload)
            bmaj = -1; bmin = -1; bpat = -1; best = ""
            tag = ""; draft = ""; pre = ""
            pos = 1
            while (pos <= length(payload)) {
                rest = substr(payload, pos)
                if (!match(rest, /"(tag_name|draft|prerelease)"[ \t]*:[ \t]*("[^"]*"|true|false)/)) break
                token = substr(rest, RSTART, RLENGTH)
                pos += RSTART + RLENGTH - 1
                key = token
                sub(/^"/, "", key)
                sub(/".*$/, "", key)
                val = token
                sub(/^"[^"]*"[ \t]*:[ \t]*/, "", val)
                gsub(/^"|"$/, "", val)
                if (key == "tag_name") {
                    consider()
                    tag = val; draft = ""; pre = ""
                } else if (key == "draft") {
                    draft = val
                } else if (key == "prerelease") {
                    pre = val
                }
            }
            consider()
            if (best != "") print best
        }
        function consider() {
            if (tag == "" || draft != "false" || pre != "false") return
            if (tag !~ /^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/) return
            split(substr(tag, 2), v, ".")
            maj = v[1] + 0; min = v[2] + 0; pat = v[3] + 0
            if (maj > bmaj || (maj == bmaj && (min > bmin || (min == bmin && pat > bpat)))) {
                bmaj = maj; bmin = min; bpat = pat; best = tag
            }
        }
    '); then
        AEGIS_DOWNLOAD_REASON="the release list could not be read"
        download_record_failure
        return 1
    fi
    if [ -n "$release_tag_output" ]; then
        printf '%s\n' "$release_tag_output"
    fi
    return 0
}

probe_version_auto_https() {
    # Checks whether Git ref $1 documents MANAGEMENT_TLS=auto. Returns 0 when
    # it does, 1 when it does not and 2 when the document could not be
    # downloaded (AEGIS_DOWNLOAD_REASON records why).
    probe_ref=$1
    if [ "$probe_ref" = "main" ]; then
        AEGIS_PROBE_REF=$probe_ref
        AEGIS_PROBE_STATUS=0
        return 0
    fi
    if [ -n "$AEGIS_PROBE_REF" ] && [ "$AEGIS_PROBE_REF" = "$probe_ref" ] && [ -n "$AEGIS_PROBE_STATUS" ]; then
        return "$AEGIS_PROBE_STATUS"
    fi
    download_dir
    probe_url="https://raw.githubusercontent.com/${AEGIS_REPO}/${probe_ref}/docs/deployment.md"
    AEGIS_PROBE_REF=$probe_ref
    if ! probe_text=$(fetch_text "$probe_url" 2>/dev/null); then
        AEGIS_PROBE_STATUS=2
        return 2
    fi
    case "$probe_text" in
        *'MANAGEMENT_TLS=auto'*) AEGIS_PROBE_STATUS=0 ;;
        *) AEGIS_PROBE_STATUS=1 ;;
    esac
    return "$AEGIS_PROBE_STATUS"
}

version_supports_auto_https() {
    if [ "$AEGIS_VERSION" = "latest" ]; then
        return 0
    fi
    probe_version_auto_https "$AEGIS_FILE_REF"
}

version_label() {
    if [ -n "$AEGIS_RELEASE_TAG" ]; then
        printf '%s (%s)' "$AEGIS_VERSION" "$AEGIS_RELEASE_TAG"
    else
        printf '%s' "$AEGIS_VERSION"
    fi
}

resolve_stable_version() {
    download_dir
    if ! newest_release=$(newest_finished_release); then
        probe_reason=""
        if [ -f "$AEGIS_DOWNLOAD_DIR/reason" ]; then
            probe_reason=$(cat "$AEGIS_DOWNLOAD_DIR/reason" 2>/dev/null || true)
        fi
        if [ -n "$probe_reason" ]; then
            die "Could not find the newest finished release: ${probe_reason}."
        fi
        die "Could not find the newest finished release. Check your network connection and run this command again."
    fi
    if [ -z "$newest_release" ]; then
        die "There is no finished release yet, so --version stable cannot be installed. Omit --version to install latest."
    fi
    AEGIS_VERSION="stable"
    AEGIS_FILE_REF=$newest_release
    AEGIS_RELEASE_TAG=$newest_release
}

resolve_version() {
    if [ -z "$AEGIS_VERSION" ]; then
        AEGIS_VERSION="latest"
    elif [ "$AEGIS_VERSION" = "stable" ]; then
        resolve_stable_version
    fi
    validate_version
    if [ "$AEGIS_VERSION" = "latest" ]; then
        AEGIS_FILE_REF="main"
    elif [ "$AEGIS_VERSION" != "stable" ]; then
        AEGIS_FILE_REF=$AEGIS_VERSION
    fi
}

decide_publishing() {
    probe_status=0
    version_supports_auto_https || probe_status=$?
    case "$probe_status" in
        0)
            AEGIS_AUTO_HTTPS=1
            AEGIS_AUTO_HTTPS_SUPPORT="yes"
            ;;
        1)
            AEGIS_AUTO_HTTPS=0
            AEGIS_AUTO_HTTPS_SUPPORT="no"
            ;;
        *)
            AEGIS_AUTO_HTTPS=0
            AEGIS_AUTO_HTTPS_SUPPORT="unknown"
            ;;
    esac
    if [ "$AEGIS_AUTO_HTTPS_SUPPORT" = "unknown" ]; then
        probe_reason=""
        if [ -n "$AEGIS_DOWNLOAD_DIR" ] && [ -f "$AEGIS_DOWNLOAD_DIR/reason" ]; then
            probe_reason=$(cat "$AEGIS_DOWNLOAD_DIR/reason" 2>/dev/null || true)
        fi
        if [ "$AEGIS_LOCAL_ONLY" != 1 ]; then
            die "Could not check whether version $(version_label) supports automatic HTTPS for the dashboard${probe_reason:+: $probe_reason}. Check your network connection and run this command again."
        fi
        warn "Could not check whether version $(version_label) supports automatic HTTPS for the dashboard${probe_reason:+: $probe_reason}; keeping the dashboard on this computer."
    fi
    if [ "$AEGIS_LOCAL_ONLY" = 1 ] || [ "$AEGIS_AUTO_HTTPS" != 1 ]; then
        AEGIS_PUBLISH_ADDRESS="127.0.0.1"
        AEGIS_DASHBOARD_HOST="localhost"
    elif [ -n "$AEGIS_LAN_ADDRESS" ]; then
        AEGIS_PUBLISH_ADDRESS=$AEGIS_LAN_ADDRESS
        AEGIS_DASHBOARD_HOST=$AEGIS_LAN_ADDRESS
    else
        AEGIS_PUBLISH_ADDRESS="127.0.0.1"
        AEGIS_DASHBOARD_HOST="localhost"
    fi
    if [ "$AEGIS_AUTO_HTTPS" = 1 ]; then
        AEGIS_DASHBOARD_SCHEME="https"
    else
        AEGIS_DASHBOARD_SCHEME="http"
    fi
    AEGIS_HEALTH_HOST=$AEGIS_PUBLISH_ADDRESS
}

print_plan() {
    printf 'Dry run: nothing was downloaded, created or started.\n\n'
    printf '  Folder:    %s\n' "$AEGIS_INSTALL_DIR"
    printf '  Version:   %s\n' "$(version_label)"
    if [ "$AEGIS_AUTO_HTTPS" = 1 ]; then
        printf '  Files:     compose.yaml, compose.management-tls.yaml\n'
    else
        printf '  Files:     compose.yaml\n'
    fi
    printf '  Image:     %s:%s\n' "$AEGIS_IMAGE_NAME" "$AEGIS_VERSION"
    printf '  Ports:     HTTP %s, HTTPS %s, dashboard %s on %s (%s)\n' "$AEGIS_HTTP_PORT" "$AEGIS_HTTPS_PORT" "$AEGIS_MANAGEMENT_PORT" "$AEGIS_PUBLISH_ADDRESS" "$AEGIS_DASHBOARD_SCHEME"
    printf '  Keys:      secrets/database_url, secrets/postgres_password, secrets/encryption_key, secrets/bootstrap_secret\n'
    printf '\nIt would then run: docker compose up -d --wait\n'
    printf 'Dashboard: %s://%s:%s/\n' "$AEGIS_DASHBOARD_SCHEME" "$AEGIS_DASHBOARD_HOST" "$AEGIS_MANAGEMENT_PORT"
    print_reach_notice
    printf 'To install into a Kubernetes, OKD or OpenShift cluster instead, run this command again with --target kubernetes, --target okd or --target openshift.\n'
}

print_reach_notice() {
    if [ "$AEGIS_AUTO_HTTPS_SUPPORT" = "no" ]; then
        printf 'Version %s does not support automatic HTTPS, so the dashboard is on this computer only; from another computer, run the tunnel command below and open %s://localhost:%s/ on your own computer.\n' "$(version_label)" "$AEGIS_DASHBOARD_SCHEME" "$AEGIS_MANAGEMENT_PORT"
        printf '  ssh -L %s:127.0.0.1:%s user@this-server\n' "$AEGIS_MANAGEMENT_PORT" "$AEGIS_MANAGEMENT_PORT"
        return 0
    fi
    if [ "$AEGIS_LOCAL_ONLY" = 1 ]; then
        printf 'The dashboard is limited to this computer by --local-only.\n'
        return 0
    fi
    if [ -z "$AEGIS_LAN_ADDRESS" ]; then
        if [ -n "$AEGIS_PUBLIC_ADDRESS" ]; then
            printf 'This computer has the public address %s and no private network address, so the dashboard is published on localhost only.\n' "$AEGIS_PUBLIC_ADDRESS"
        else
            printf 'No private network address was found on this computer, so the dashboard is published on localhost only.\n'
        fi
        printf 'Reach it from your own computer with a secure tunnel:\n  ssh -L %s:127.0.0.1:%s user@this-server\n' "$AEGIS_MANAGEMENT_PORT" "$AEGIS_MANAGEMENT_PORT"
        return 0
    fi
    printf 'The dashboard is published on this computer'\''s private network address %s, not on a public address.\n' "$AEGIS_LAN_ADDRESS"
    if [ -n "$AEGIS_PUBLIC_ADDRESS" ]; then
        printf 'This computer also has the public address %s; the dashboard is not published there.\n' "$AEGIS_PUBLIC_ADDRESS"
    fi
}

generate_hex_32() {
    dd if=/dev/urandom bs=32 count=1 2>/dev/null | od -A n -t x1 | tr -d ' \t\n'
}

generate_base64_32() {
    dd if=/dev/urandom bs=32 count=1 2>/dev/null | base64 | tr -d '\n'
}

generate_urlsafe_48() {
    dd if=/dev/urandom bs=48 count=1 2>/dev/null | base64 | tr -d '\n=' | tr '+/' '-_'
}

check_secret_values() {
    case "$postgres_password" in
        '' | *[!0-9a-f]*) die "Could not create the database password from /dev/urandom. Check that /dev/urandom is readable, then run this command again." ;;
    esac
    if [ "${#postgres_password}" -ne 64 ]; then
        die "Could not create the database password from /dev/urandom. Check that /dev/urandom is readable, then run this command again."
    fi
    case "$encryption_key" in
        '' | *[!A-Za-z0-9+/=]*) die "Could not create the encryption key from /dev/urandom. Check that /dev/urandom is readable, then run this command again." ;;
    esac
    if [ "${#encryption_key}" -ne 44 ]; then
        die "Could not create the encryption key from /dev/urandom. Check that /dev/urandom is readable, then run this command again."
    fi
    case "$bootstrap_secret" in
        '' | *[!A-Za-z0-9_-]*) die "Could not create the setup code from /dev/urandom. Check that /dev/urandom is readable, then run this command again." ;;
    esac
    if [ "${#bootstrap_secret}" -ne 64 ]; then
        die "Could not create the setup code from /dev/urandom. Check that /dev/urandom is readable, then run this command again."
    fi
}

write_secret_file() {
    if ! printf '%s\n' "$2" > "$1"; then
        die "Could not write the key file $1. Check the free disk space and permissions, then run this command again."
    fi
    if ! chmod 444 "$1"; then
        die "Could not set the permissions on $1. Check the ownership of $AEGIS_INSTALL_DIR, then run this command again."
    fi
}

create_secrets() {
    secret_dir="$AEGIS_STAGE/secrets"
    if ! mkdir "$secret_dir"; then
        die "Could not create $secret_dir. Check the free disk space and permissions, then run this command again."
    fi
    if ! chmod 700 "$secret_dir"; then
        die "Could not set the permissions on $secret_dir. Check the ownership of $AEGIS_INSTALL_DIR, then run this command again."
    fi
    umask 077
    postgres_password=$(generate_hex_32)
    encryption_key=$(generate_base64_32)
    bootstrap_secret=$(generate_urlsafe_48)
    check_secret_values
    database_url="postgres://aegis_waf:${postgres_password}@db:5432/aegis_waf?sslmode=disable"
    write_secret_file "$secret_dir/postgres_password" "$postgres_password"
    write_secret_file "$secret_dir/database_url" "$database_url"
    write_secret_file "$secret_dir/encryption_key" "$encryption_key"
    write_secret_file "$secret_dir/bootstrap_secret" "$bootstrap_secret"
    postgres_password=""
    database_url=""
    encryption_key=""
    bootstrap_secret=""
}

write_overlay() {
    if ! printf '%s\n' \
        "# Written by install.sh: serve the management dashboard over HTTPS from the first start." \
        'services:' \
        '  app:' \
        '    environment:' \
        '      MANAGEMENT_TLS: "auto"' > "$AEGIS_STAGE/compose.management-tls.yaml"; then
        die "Could not write $AEGIS_STAGE/compose.management-tls.yaml. Check the free disk space and permissions, then run this command again."
    fi
    if ! chmod 644 "$AEGIS_STAGE/compose.management-tls.yaml"; then
        die "Could not set the permissions on $AEGIS_STAGE/compose.management-tls.yaml. Check the ownership of $AEGIS_INSTALL_DIR, then run this command again."
    fi
}

write_env() {
    if ! printf '%s\n' \
        "# Written by install.sh for Aegis ${AEGIS_VERSION}." \
        "AEGIS_IMAGE=${AEGIS_IMAGE_NAME}:${AEGIS_VERSION}" \
        "HTTP_PUBLISH=0.0.0.0:${AEGIS_HTTP_PORT}" \
        "HTTPS_PUBLISH=0.0.0.0:${AEGIS_HTTPS_PORT}" \
        "MANAGEMENT_PUBLISH=${AEGIS_PUBLISH_ADDRESS}:${AEGIS_MANAGEMENT_PORT}" > "$AEGIS_STAGE/.env"; then
        die "Could not write $AEGIS_STAGE/.env. Check the free disk space and permissions, then run this command again."
    fi
    if [ "$AEGIS_AUTO_HTTPS" = 1 ]; then
        if ! printf 'COMPOSE_FILE=compose.yaml:compose.management-tls.yaml\n' >> "$AEGIS_STAGE/.env"; then
            die "Could not write $AEGIS_STAGE/.env. Check the free disk space and permissions, then run this command again."
        fi
    fi
    if ! chmod 644 "$AEGIS_STAGE/.env"; then
        die "Could not set the permissions on $AEGIS_STAGE/.env. Check the ownership of $AEGIS_INSTALL_DIR, then run this command again."
    fi
}

download_compose() {
    compose_url="https://raw.githubusercontent.com/${AEGIS_REPO}/${AEGIS_FILE_REF}/compose.yaml"
    if ! fetch_file "$compose_url" "$AEGIS_STAGE/compose.yaml"; then
        die "Downloading ${compose_url} failed: ${AEGIS_DOWNLOAD_REASON}."
    fi
    if [ ! -s "$AEGIS_STAGE/compose.yaml" ] \
        || ! grep -q '^services:' "$AEGIS_STAGE/compose.yaml" \
        || ! grep -q "$AEGIS_IMAGE_NAME" "$AEGIS_STAGE/compose.yaml" \
        || ! grep -q 'image: postgres:' "$AEGIS_STAGE/compose.yaml" \
        || ! grep -q '^volumes:' "$AEGIS_STAGE/compose.yaml"; then
        die "The downloaded compose.yaml is incomplete or is not an Aegis release file. Check your network connection and run this command again."
    fi
    if ! chmod 644 "$AEGIS_STAGE/compose.yaml"; then
        die "Could not set the permissions on $AEGIS_STAGE/compose.yaml. Check the ownership of $AEGIS_INSTALL_DIR, then run this command again."
    fi
}

move_into_place() {
    if ! mv "$AEGIS_STAGE/secrets" "$AEGIS_INSTALL_DIR/secrets"; then
        die "Could not move the keys into $AEGIS_INSTALL_DIR. Check the folder's permissions and free space, then run this command again."
    fi
    if ! mv "$AEGIS_STAGE/compose.yaml" "$AEGIS_INSTALL_DIR/compose.yaml"; then
        die "Could not move compose.yaml into $AEGIS_INSTALL_DIR. Check the folder's permissions and free space, then run this command again."
    fi
    if [ "$AEGIS_AUTO_HTTPS" = 1 ]; then
        if ! mv "$AEGIS_STAGE/compose.management-tls.yaml" "$AEGIS_INSTALL_DIR/compose.management-tls.yaml"; then
            die "Could not move compose.management-tls.yaml into $AEGIS_INSTALL_DIR. Check the folder's permissions and free space, then run this command again."
        fi
    fi
    if ! mv "$AEGIS_STAGE/.env" "$AEGIS_INSTALL_DIR/.env"; then
        die "Could not move .env into $AEGIS_INSTALL_DIR. Check the folder's permissions and free space, then run this command again."
    fi
}

http_ok() {
    if command -v curl >/dev/null 2>&1; then
        if [ "$AEGIS_DASHBOARD_SCHEME" = "https" ]; then
            curl -kfsS --connect-timeout 3 --max-time 5 -o /dev/null "$1" >/dev/null 2>&1
        else
            curl -fsS --connect-timeout 3 --max-time 5 -o /dev/null "$1" >/dev/null 2>&1
        fi
        return $?
    fi
    # Plain HTTP only: BusyBox wget cannot skip certificate verification, so
    # the HTTPS readiness check uses the container health state instead.
    wget -q -O /dev/null -T 5 "$1" >/dev/null 2>&1
}

container_healthy() {
    container_id=$( (cd "$AEGIS_INSTALL_DIR" && docker compose ps -q app 2>/dev/null) | head -n 1 ) || container_id=""
    if [ -z "$container_id" ]; then
        return 1
    fi
    health=$(docker inspect --format '{{.State.Health.Status}}' "$container_id" 2>/dev/null) || return 1
    if [ "$health" != "healthy" ]; then
        return 1
    fi
    return 0
}

readiness_ok() {
    if [ "$AEGIS_DASHBOARD_SCHEME" = "https" ] && ! command -v curl >/dev/null 2>&1; then
        container_healthy
        return
    fi
    http_ok "${AEGIS_DASHBOARD_SCHEME}://${AEGIS_HEALTH_HOST}:${AEGIS_MANAGEMENT_PORT}/readyz"
}

wait_ready() {
    tries=0
    while [ "$tries" -lt 30 ]; do
        if readiness_ok; then
            return 0
        fi
        tries=$((tries + 1))
        sleep 2
    done
    return 1
}

show_start_failure() {
    printf 'Aegis did not start or did not become healthy.\n\n' >&2
    if [ -s "$1" ]; then
        printf 'Docker Compose said:\n' >&2
        tail -n 15 "$1" >&2 || true
    fi
    app_log=$( (cd "$AEGIS_INSTALL_DIR" && docker compose logs --tail 25 app 2>&1) ) || app_log=""
    if [ -n "$app_log" ]; then
        printf '\nThe last lines of the Aegis log:\n%s\n' "$app_log" >&2
    fi
    printf '\nTry again in %s with:\n  docker compose up -d --wait\n' "$AEGIS_INSTALL_DIR" >&2
    printf 'To read more of the log: cd %s && docker compose logs app\n' "$AEGIS_INSTALL_DIR" >&2
}

image_registry_label() {
    case "$1" in
        app) printf 'the GitHub Container Registry (ghcr.io)' ;;
        db) printf 'Docker Hub' ;;
        *) printf 'the image registry' ;;
    esac
}

image_pull_failure_kind() {
    # Prints limit, missing, disk or transient for a failed pull log $1.
    if grep -Eqi 'toomanyrequests|pull rate limit|download limit|too many requests' "$1"; then
        printf 'limit'
    elif grep -Eqi 'manifest unknown|manifest for .* not found|: not found|pull access denied|repository does not exist' "$1"; then
        printf 'missing'
    elif grep -Eqi 'no space left on device|disk quota exceeded' "$1"; then
        printf 'disk'
    else
        printf 'transient'
    fi
}

show_image_download_failure() {
    # $1 compose service, $2 failure kind, $3 tries made.
    registry=$(image_registry_label "$1")
    continue_command="cd $AEGIS_INSTALL_DIR && docker compose up -d --wait"
    case "$1" in
        app) image_label="the Aegis image" ;;
        db) image_label="the database image" ;;
        *) image_label="the image" ;;
    esac
    case "$2" in
        limit)
            printf 'Aegis install: Docker Hub refused the download of %s because this computer has reached the Docker Hub download limit, and nothing is lost: wait for the limit to reset, then continue the installation with %s\n' "$image_label" "$continue_command" >&2
            ;;
        missing)
            if [ "$1" = "app" ]; then
                printf 'Aegis install: The image tag %s does not exist in %s, and nothing is lost: choose a published version, then continue the installation with %s\n' "$AEGIS_VERSION" "$registry" "$continue_command" >&2
            else
                printf 'Aegis install: The database image does not exist in %s, and nothing is lost: check the release files, then continue the installation with %s\n' "$registry" "$continue_command" >&2
            fi
            ;;
        disk)
            printf 'Aegis install: Downloading %s from %s stopped because the disk is full, and nothing is lost: free some space, then continue the installation with %s\n' "$image_label" "$registry" "$continue_command" >&2
            ;;
        *)
            printf 'Aegis install: Downloading %s from %s failed after %s tries, and nothing is lost: continue the installation with %s\n' "$image_label" "$registry" "$3" "$continue_command" >&2
            ;;
    esac
}

pull_service_image() {
    # Downloads the image of compose service $1, trying again after a
    # temporary registry failure. Exits with a plain message when docker
    # cannot download it.
    pull_log="$AEGIS_DOWNLOAD_DIR/image-${1}.log"
    pull_attempt=1
    while [ "$pull_attempt" -le "$AEGIS_IMAGE_ATTEMPTS" ]; do
        if ( cd "$AEGIS_INSTALL_DIR" && docker compose pull "$1" ) > "$pull_log" 2>&1; then
            rm -f "$pull_log" 2>/dev/null || true
            return 0
        fi
        pull_kind=$(image_pull_failure_kind "$pull_log")
        if [ "$pull_kind" != "transient" ]; then
            show_image_download_failure "$1" "$pull_kind" "$pull_attempt"
            exit 1
        fi
        if [ "$pull_attempt" -lt "$AEGIS_IMAGE_ATTEMPTS" ]; then
            download_wait "$pull_attempt"
        fi
        pull_attempt=$((pull_attempt + 1))
    done
    show_image_download_failure "$1" transient "$AEGIS_IMAGE_ATTEMPTS"
    exit 1
}

download_images() {
    download_dir
    printf 'Downloading the Aegis and database images (about 143 MB)...\n'
    pull_service_image app
    pull_service_image db
}

start_and_wait() {
    compose_up_and_wait "$AEGIS_STAGE/up.log"
}

compose_up_and_wait() {
    up_log=$1
    if ! ( cd "$AEGIS_INSTALL_DIR" && docker compose up -d --wait --wait-timeout 300 --pull never ) >"$up_log" 2>&1; then
        show_start_failure "$up_log"
        exit 1
    fi
    if ! wait_ready; then
        show_start_failure "$up_log"
        exit 1
    fi
}

start_existing() {
    download_dir
    download_images
    compose_up_and_wait "$AEGIS_DOWNLOAD_DIR/up.log"
}

prepare_stage() {
    if [ ! -d "$AEGIS_INSTALL_DIR" ]; then
        AEGIS_CREATED_DIR=1
    fi
    if ! mkdir -p "$AEGIS_INSTALL_DIR"; then
        die "Could not create $AEGIS_INSTALL_DIR. Choose another folder with --dir or fix its permissions."
    fi
    AEGIS_STAGE="${AEGIS_INSTALL_DIR}/.aegis-staging.$$"
    if ! mkdir "$AEGIS_STAGE" 2>/dev/null; then
        die "Could not write in $AEGIS_INSTALL_DIR. Check its permissions or choose another folder with --dir."
    fi
}

install_platform() {
    case "$AEGIS_PLATFORM" in
        docker)
            install_docker_platform
            ;;
        *)
            die "No installation is implemented for the ${AEGIS_PLATFORM:-unknown} platform."
            ;;
    esac
}

install_docker_platform() {
    prepare_stage
    download_compose
    if [ "$AEGIS_AUTO_HTTPS" = 1 ]; then
        write_overlay
    fi
    create_secrets
    write_env
    move_into_place
    download_images
    start_and_wait
}

check_cluster_options() {
    if [ "$AEGIS_PORTS_SET" = 1 ] || [ "$AEGIS_LOCAL_ONLY" = 1 ]; then
        usage_error "The port options and --local-only apply to Docker. Remove them for a cluster install; the cluster dashboard is always private through port-forward."
    fi
}

cluster_select_cli() {
    case "$AEGIS_PLATFORM" in
        kubernetes)
            AEGIS_CLUSTER_LABEL="Kubernetes"
            if command -v kubectl >/dev/null 2>&1; then
                AEGIS_CLUSTER_CLI="kubectl"
            elif command -v oc >/dev/null 2>&1; then
                # oc speaks the kubectl command set, so it can install into a
                # plain Kubernetes cluster as well.
                AEGIS_CLUSTER_CLI="oc"
            else
                die "Neither kubectl nor oc is installed, and Kubernetes needs one of them to install Aegis. Install kubectl and run this command again."
            fi
            ;;
        okd)
            AEGIS_CLUSTER_LABEL="OKD or OpenShift"
            if command -v oc >/dev/null 2>&1; then
                AEGIS_CLUSTER_CLI="oc"
            elif command -v kubectl >/dev/null 2>&1; then
                AEGIS_CLUSTER_CLI="kubectl"
            else
                die "Neither oc nor kubectl is installed, and OKD or OpenShift needs one of them to install Aegis. Install oc and run this command again."
            fi
            ;;
    esac
}

cluster_connect() {
    AEGIS_CONTEXT=$("$AEGIS_CLUSTER_CLI" config current-context 2>/dev/null) || AEGIS_CONTEXT=""
    if [ -z "$AEGIS_CONTEXT" ]; then
        die "No current cluster context is configured. Select one with '$AEGIS_CLUSTER_CLI config use-context <name>' and run this command again."
    fi
    AEGIS_CLUSTER=$("$AEGIS_CLUSTER_CLI" config view --minify -o jsonpath='{.contexts[0].context.cluster}' 2>/dev/null) || AEGIS_CLUSTER=""
    if [ -z "$AEGIS_CLUSTER" ]; then
        AEGIS_CLUSTER=$AEGIS_CONTEXT
    fi
    cluster_versions=$("$AEGIS_CLUSTER_CLI" api-versions 2>/dev/null) || cluster_versions=""
    if [ -z "$cluster_versions" ]; then
        die "Cannot reach the cluster in context \"$AEGIS_CONTEXT\" with $AEGIS_CLUSTER_CLI. Check that the cluster is running and you are signed in, then run this command again."
    fi
    case "$cluster_versions" in
        *project.openshift.io/* | *route.openshift.io/* | *security.openshift.io/*)
            AEGIS_CLUSTER_KIND="okd"
            ;;
        *)
            AEGIS_CLUSTER_KIND="kubernetes"
            ;;
    esac
    case "$AEGIS_PLATFORM:$AEGIS_CLUSTER_KIND" in
        kubernetes:okd)
            die "The cluster in context \"$AEGIS_CONTEXT\" is OKD or OpenShift, not plain Kubernetes. Run this command again with --target okd or --target openshift."
            ;;
        okd:kubernetes)
            die "The cluster in context \"$AEGIS_CONTEXT\" is Kubernetes, not OKD or OpenShift. Run this command again with --target kubernetes."
            ;;
    esac
}

print_cluster_target() {
    printf 'Target:     %s\n' "$AEGIS_CLUSTER_LABEL"
    printf 'Cluster:    %s\n' "$AEGIS_CLUSTER"
    printf 'Context:    %s\n' "$AEGIS_CONTEXT"
    printf 'Namespace:  %s\n' "$AEGIS_NAMESPACE"
}

inspect_cluster_existing() {
    AEGIS_CLUSTER_EXISTING=0
    if "$AEGIS_CLUSTER_CLI" --namespace "$AEGIS_NAMESPACE" get deployment aegis-waf >/dev/null 2>&1; then
        AEGIS_CLUSTER_EXISTING=1
    fi
}

inspect_cluster_secret() {
    AEGIS_CLUSTER_SECRET_EXISTS=0
    if "$AEGIS_CLUSTER_CLI" --namespace "$AEGIS_NAMESPACE" get secret aegis-waf-secrets >/dev/null 2>&1; then
        AEGIS_CLUSTER_SECRET_EXISTS=1
    fi
}

cluster_secret_matches_local() {
    for name in postgres_password database_url encryption_key bootstrap_secret; do
        stored=$("$AEGIS_CLUSTER_CLI" --namespace "$AEGIS_NAMESPACE" get secret aegis-waf-secrets -o jsonpath="{.data.${name}}" 2>/dev/null) || stored=""
        local_encoded=$(base64 < "$AEGIS_INSTALL_DIR/secrets/$name" | tr -d '\n') || local_encoded=""
        if [ -z "$stored" ] || [ "$stored" != "$local_encoded" ]; then
            stored=""
            local_encoded=""
            return 1
        fi
        stored=""
        local_encoded=""
    done
    return 0
}

check_cluster_secret_matches() {
    if [ "$AEGIS_CLUSTER_SECRET_EXISTS" = 0 ]; then
        return 0
    fi
    if [ "$AEGIS_LOCAL_KEYS" = 0 ]; then
        die "The cluster already has the key secret aegis-waf-secrets in namespace $AEGIS_NAMESPACE, but no copy of its keys is in $AEGIS_INSTALL_DIR/secrets. Restore the secrets folder from a backup, or choose the folder that holds it with --dir, then run this command again. Nothing was changed."
    fi
    if ! cluster_secret_matches_local; then
        die "The key secret aegis-waf-secrets in namespace $AEGIS_NAMESPACE does not match the keys in $AEGIS_INSTALL_DIR/secrets. Nothing was changed. Restore the matching secrets folder from a backup, or choose the folder that holds it with --dir, then run this command again."
    fi
}

cluster_deploy_subdir() {
    if [ "$AEGIS_PLATFORM" = "okd" ]; then
        printf 'okd\n'
    else
        printf 'kubernetes\n'
    fi
}

show_cluster_existing() {
    deploy_dir=$(cluster_deploy_subdir)
    printf 'Aegis is already installed in namespace %s of cluster %s. Nothing was changed.\n\n' "$AEGIS_NAMESPACE" "$AEGIS_CLUSTER"
    printf 'Open the dashboard on this computer and leave this command running:\n  %s -n %s port-forward deployment/aegis-waf 9090:9090\n\n' "$AEGIS_CLUSTER_CLI" "$AEGIS_NAMESPACE"
    printf 'Then open http://localhost:9090/ on this computer.\n\n'
    printf 'To update Aegis:\n  cd %s\n  %s apply -k deploy/%s\n  %s -n %s rollout status deployment/aegis-waf\n\n' "$AEGIS_INSTALL_DIR" "$AEGIS_CLUSTER_CLI" "$deploy_dir" "$AEGIS_CLUSTER_CLI" "$AEGIS_NAMESPACE"
    printf 'To see the setup code again: cat %s/secrets/bootstrap_secret\n' "$AEGIS_INSTALL_DIR"
}

inspect_cluster_local() {
    AEGIS_LOCAL_KEYS=0
    if [ ! -d "$AEGIS_INSTALL_DIR" ]; then
        return 0
    fi
    if [ -z "$(ls -A "$AEGIS_INSTALL_DIR" 2>/dev/null)" ]; then
        return 0
    fi
    if [ ! -d "$AEGIS_INSTALL_DIR/secrets" ]; then
        die "The folder $AEGIS_INSTALL_DIR already contains files and does not look like an Aegis installation. Choose an empty folder with --dir."
    fi
    if ! secrets_complete; then
        die "The Aegis keys in $AEGIS_INSTALL_DIR/secrets are incomplete: one or more key files are missing. Restore the secrets folder from a backup, or choose an empty folder with --dir."
    fi
    for entry in "$AEGIS_INSTALL_DIR"/*; do
        case "$(basename "$entry")" in
            secrets | deploy) ;;
            *)
                die "The folder $AEGIS_INSTALL_DIR already contains files and does not look like an Aegis installation. Choose an empty folder with --dir."
                ;;
        esac
    done
    AEGIS_LOCAL_KEYS=1
}

cluster_can_create_namespace() {
    answer=$("$AEGIS_CLUSTER_CLI" auth can-i create namespaces 2>/dev/null) || answer=""
    case "$answer" in
        yes | Yes | YES) return 0 ;;
    esac
    return 1
}

cluster_can_create_project() {
    answer=$("$AEGIS_CLUSTER_CLI" auth can-i create projectrequests 2>/dev/null) || answer=""
    case "$answer" in
        yes | Yes | YES) return 0 ;;
    esac
    return 1
}

check_cluster_rights() {
    if ! "$AEGIS_CLUSTER_CLI" get namespace "$AEGIS_NAMESPACE" >/dev/null 2>&1; then
        if [ "$AEGIS_PLATFORM" = "okd" ] && [ "$AEGIS_CLUSTER_CLI" = "oc" ]; then
            # oc new-project gives its creator the project's administrator role,
            # and it requires the projectrequest right, not create namespaces.
            if ! cluster_can_create_project; then
                die "Your user cannot create the project $AEGIS_NAMESPACE in cluster $AEGIS_CLUSTER. Ask a cluster administrator to create it or grant your user the right to create projects, then run this command again."
            fi
            return 0
        fi
        if ! cluster_can_create_namespace; then
            die "Your user cannot create the namespace $AEGIS_NAMESPACE in cluster $AEGIS_CLUSTER. Ask a cluster administrator to create it or grant the right, then run this command again."
        fi
    fi
    for resource in deployments.apps statefulsets.apps services secrets networkpolicies.networking.k8s.io; do
        answer=$("$AEGIS_CLUSTER_CLI" auth can-i create "$resource" --namespace "$AEGIS_NAMESPACE" 2>/dev/null) || answer=""
        case "$answer" in
            yes | Yes | YES) ;;
            *)
                die "Your user cannot create $resource in namespace $AEGIS_NAMESPACE. Ask a cluster administrator for permission, then run this command again."
                ;;
        esac
    done
}

check_storage_class() {
    if ! classes=$("$AEGIS_CLUSTER_CLI" get storageclass -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.metadata.annotations.storageclass\.kubernetes\.io/is-default-class}{" "}{.metadata.annotations.storageclass\.beta\.kubernetes\.io/is-default-class}{"\n"}{end}' 2>/dev/null); then
        die "Could not list the storage classes of cluster $AEGIS_CLUSTER, so the installer cannot check that a default storage class exists for the PostgreSQL volume. Ask a cluster administrator to confirm a default storage class exists or grant your user the right to list storage classes, then run this command again."
    fi
    if ! printf '%s\n' "$classes" | awk '$2 == "true" || $3 == "true" { found = 1 } END { exit !found }'; then
        die "Cluster $AEGIS_CLUSTER has no default storage class, so the PostgreSQL volume cannot be created. Set a default storage class and run this command again."
    fi
}

confirm_cluster_install() {
    if [ "$AEGIS_ASSUME_YES" = 1 ]; then
        printf 'Installing into namespace %s of cluster %s.\n' "$AEGIS_NAMESPACE" "$AEGIS_CLUSTER"
        return 0
    fi
    if [ "$AEGIS_TTY" != 1 ]; then
        die "There is no terminal to confirm the cluster install. Check the cluster name, context and namespace above, then run this command again with --yes."
    fi
    printf 'Install Aegis into namespace %s of cluster %s? [y/N] ' "$AEGIS_NAMESPACE" "$AEGIS_CLUSTER"
    answer=""
    if ! IFS= read -r answer < /dev/tty; then
        answer=""
    fi
    case "$answer" in
        y | Y | yes | YES) return 0 ;;
        *) die "Nothing was installed." ;;
    esac
}

print_cluster_plan() {
    deploy_dir=$(cluster_deploy_subdir)
    printf 'Dry run: nothing was downloaded, created or started.\n\n'
    printf '  Target:    %s\n' "$AEGIS_CLUSTER_LABEL"
    printf '  Cluster:   %s\n' "$AEGIS_CLUSTER"
    printf '  Context:   %s\n' "$AEGIS_CONTEXT"
    printf '  Namespace: %s\n' "$AEGIS_NAMESPACE"
    printf '  Folder:    %s\n' "$AEGIS_INSTALL_DIR"
    printf '  Version:   %s\n' "$(version_label)"
    printf '  Files:     deploy/%s\n' "$deploy_dir"
    printf '  Image:     %s:%s\n' "$AEGIS_IMAGE_NAME" "$AEGIS_VERSION"
    printf '  Keys:      secrets/database_url, secrets/postgres_password, secrets/encryption_key, secrets/bootstrap_secret\n'
    printf '\nIt would then create the namespace and keys, run %s apply -k deploy/%s and wait for Aegis to become ready.\n' "$AEGIS_CLUSTER_CLI" "$deploy_dir"
    printf 'Dashboard: http://localhost:9090/ (private, through port-forward)\n'
}

download_cluster_file() {
    relative_path=$1
    destination="$AEGIS_STAGE/$relative_path"
    if ! mkdir -p "$(dirname "$destination")"; then
        die "Could not create the folder for $relative_path in $AEGIS_STAGE. Check the free disk space and permissions, then run this command again."
    fi
    url="https://raw.githubusercontent.com/${AEGIS_REPO}/${AEGIS_FILE_REF}/${relative_path}"
    if ! fetch_file "$url" "$destination"; then
        die "Downloading ${url} failed: ${AEGIS_DOWNLOAD_REASON}."
    fi
    if [ ! -s "$destination" ]; then
        die "The downloaded $relative_path is empty. Check your network connection and run this command again."
    fi
    if ! chmod 644 "$destination"; then
        die "Could not set the permissions on $destination. Check the ownership of $AEGIS_INSTALL_DIR, then run this command again."
    fi
}

validate_cluster_files() {
    manifest_dir="$AEGIS_STAGE/deploy/kubernetes"
    if ! grep -q '^kind: Kustomization' "$manifest_dir/kustomization.yaml" \
        || ! grep -q "$AEGIS_IMAGE_NAME" "$manifest_dir/kustomization.yaml" \
        || ! grep -q 'newTag:' "$manifest_dir/kustomization.yaml" \
        || ! grep -q '^  - app.yaml' "$manifest_dir/kustomization.yaml" \
        || ! grep -q '^  - database.yaml' "$manifest_dir/kustomization.yaml" \
        || ! grep -q '^kind: Deployment' "$manifest_dir/app.yaml" \
        || ! grep -q 'name: aegis-waf' "$manifest_dir/app.yaml" \
        || ! grep -q "$AEGIS_IMAGE_NAME" "$manifest_dir/app.yaml" \
        || ! grep -q '^kind: StatefulSet' "$manifest_dir/database.yaml" \
        || ! grep -q 'image: postgres:' "$manifest_dir/database.yaml" \
        || ! grep -q '^kind: NetworkPolicy' "$manifest_dir/network-policy.yaml"; then
        die "The downloaded Kubernetes files are incomplete or are not an Aegis release. Check your network connection and run this command again."
    fi
    if [ "$AEGIS_PLATFORM" = "okd" ]; then
        if ! grep -q '^kind: Kustomization' "$AEGIS_STAGE/deploy/okd/kustomization.yaml" \
            || ! grep -q '\.\./kubernetes' "$AEGIS_STAGE/deploy/okd/kustomization.yaml" \
            || ! grep -q 'runAsUser' "$AEGIS_STAGE/deploy/okd/kustomization.yaml"; then
            die "The downloaded OKD files are incomplete or are not an Aegis release. Check your network connection and run this command again."
        fi
    fi
}

apply_cluster_version_tag() {
    kustomization="$AEGIS_STAGE/deploy/kubernetes/kustomization.yaml"
    if ! sed "s/^\([[:space:]]*newTag:\).*/\1 ${AEGIS_VERSION}/" "$kustomization" > "$kustomization.tmp"; then
        die "Could not set the image tag in $kustomization. Check the free disk space and permissions, then run this command again."
    fi
    if ! mv "$kustomization.tmp" "$kustomization"; then
        die "Could not set the image tag in $kustomization. Check the free disk space and permissions, then run this command again."
    fi
    if ! grep -qF "newTag: ${AEGIS_VERSION}" "$kustomization"; then
        die "Could not set the image tag in $kustomization to ${AEGIS_VERSION}. Check the downloaded file and run this command again."
    fi
}

download_cluster_files() {
    download_cluster_file deploy/kubernetes/kustomization.yaml
    download_cluster_file deploy/kubernetes/app.yaml
    download_cluster_file deploy/kubernetes/database.yaml
    download_cluster_file deploy/kubernetes/network-policy.yaml
    if [ "$AEGIS_PLATFORM" = "okd" ]; then
        download_cluster_file deploy/okd/kustomization.yaml
    fi
    validate_cluster_files
    apply_cluster_version_tag
}

move_cluster_into_place() {
    if [ "$AEGIS_LOCAL_KEYS" = 0 ]; then
        if ! mv "$AEGIS_STAGE/secrets" "$AEGIS_INSTALL_DIR/secrets"; then
            die "Could not move the keys into $AEGIS_INSTALL_DIR. Check the folder's permissions and free space, then run this command again."
        fi
    fi
    if [ -e "$AEGIS_INSTALL_DIR/deploy" ]; then
        if ! rm -rf "${AEGIS_INSTALL_DIR:?}/deploy"; then
            die "Could not replace $AEGIS_INSTALL_DIR/deploy. Check the folder's permissions, then run this command again."
        fi
    fi
    if ! mv "$AEGIS_STAGE/deploy" "$AEGIS_INSTALL_DIR/deploy"; then
        die "Could not move the deployment files into $AEGIS_INSTALL_DIR. Check the folder's permissions and free space, then run this command again."
    fi
}

create_cluster_namespace() {
    if "$AEGIS_CLUSTER_CLI" get namespace "$AEGIS_NAMESPACE" >/dev/null 2>&1; then
        return 0
    fi
    if [ "$AEGIS_PLATFORM" = "okd" ] && [ "$AEGIS_CLUSTER_CLI" = "oc" ]; then
        if ! "$AEGIS_CLUSTER_CLI" new-project "$AEGIS_NAMESPACE" >/dev/null; then
            die "Could not create the project $AEGIS_NAMESPACE. Check your rights and run this command again."
        fi
        return 0
    fi
    if ! "$AEGIS_CLUSTER_CLI" create namespace "$AEGIS_NAMESPACE" >/dev/null; then
        die "Could not create the namespace $AEGIS_NAMESPACE. Check your rights and run this command again."
    fi
}

ensure_cluster_secret() {
    if "$AEGIS_CLUSTER_CLI" --namespace "$AEGIS_NAMESPACE" get secret aegis-waf-secrets >/dev/null 2>&1; then
        printf 'The key secret aegis-waf-secrets already exists in namespace %s; its keys are kept unchanged.\n' "$AEGIS_NAMESPACE"
        return 0
    fi
    if ! "$AEGIS_CLUSTER_CLI" --namespace "$AEGIS_NAMESPACE" create secret generic aegis-waf-secrets \
        --from-file="postgres_password=$AEGIS_INSTALL_DIR/secrets/postgres_password" \
        --from-file="database_url=$AEGIS_INSTALL_DIR/secrets/database_url" \
        --from-file="encryption_key=$AEGIS_INSTALL_DIR/secrets/encryption_key" \
        --from-file="bootstrap_secret=$AEGIS_INSTALL_DIR/secrets/bootstrap_secret" >/dev/null; then
        die "Could not create the key secret aegis-waf-secrets in namespace $AEGIS_NAMESPACE. Check your rights and run this command again."
    fi
}

apply_cluster_files() {
    deploy_path="$AEGIS_INSTALL_DIR/deploy/$(cluster_deploy_subdir)"
    apply_log="$AEGIS_STAGE/apply.log"
    if ! "$AEGIS_CLUSTER_CLI" apply -k "$deploy_path" > "$apply_log" 2>&1; then
        printf 'Could not install the Aegis files into cluster %s.\n\n' "$AEGIS_CLUSTER" >&2
        if [ -s "$apply_log" ]; then
            tail -n 15 "$apply_log" >&2 || true
        fi
        die "The installation into cluster $AEGIS_CLUSTER did not finish."
    fi
}

show_cluster_start_failure() {
    printf 'Aegis did not start or did not become ready in namespace %s.\n\n' "$AEGIS_NAMESPACE" >&2
    pods=$("$AEGIS_CLUSTER_CLI" --namespace "$AEGIS_NAMESPACE" get pods 2>&1) || pods=""
    if [ -n "$pods" ]; then
        printf '%s\n' "$pods" >&2
    fi
    app_log=$("$AEGIS_CLUSTER_CLI" --namespace "$AEGIS_NAMESPACE" logs deployment/aegis-waf --tail=25 2>&1) || app_log=""
    if [ -n "$app_log" ]; then
        printf '\nThe last lines of the Aegis log:\n%s\n' "$app_log" >&2
    fi
    deploy_dir=$(cluster_deploy_subdir)
    printf '\nTry again in %s with:\n  %s apply -k deploy/%s\n  %s -n %s rollout status deployment/aegis-waf\n' "$AEGIS_INSTALL_DIR" "$AEGIS_CLUSTER_CLI" "$deploy_dir" "$AEGIS_CLUSTER_CLI" "$AEGIS_NAMESPACE" >&2
}

wait_cluster_ready() {
    if ! "$AEGIS_CLUSTER_CLI" --namespace "$AEGIS_NAMESPACE" rollout status statefulset/aegis-waf-db --timeout=300s >/dev/null 2>&1; then
        show_cluster_start_failure
        return 1
    fi
    if ! "$AEGIS_CLUSTER_CLI" --namespace "$AEGIS_NAMESPACE" rollout status deployment/aegis-waf --timeout=300s >/dev/null 2>&1; then
        show_cluster_start_failure
        return 1
    fi
    return 0
}

install_cluster_platform() {
    prepare_stage
    download_cluster_files
    if [ "$AEGIS_LOCAL_KEYS" = 0 ]; then
        create_secrets
    fi
    move_cluster_into_place
    create_cluster_namespace
    ensure_cluster_secret
    apply_cluster_files
    if ! wait_cluster_ready; then
        exit 1
    fi
}

print_cluster_finish() {
    setup_code=""
    if [ -s "$AEGIS_INSTALL_DIR/secrets/bootstrap_secret" ]; then
        setup_code=$(cat "$AEGIS_INSTALL_DIR/secrets/bootstrap_secret")
    fi
    printf '\nAegis is running in namespace %s of cluster %s.\n\n' "$AEGIS_NAMESPACE" "$AEGIS_CLUSTER"
    printf 'The dashboard stays private inside the cluster; the script did not create a public address for it.\n'
    printf 'Keep a copy of %s/secrets somewhere safe: it is needed to restore a backup.\n' "$AEGIS_INSTALL_DIR"
    if [ "$AEGIS_PLATFORM" = "okd" ]; then
        printf 'OKD and OpenShift installation is experimental until it has been run on a real OKD or OpenShift cluster.\n'
    fi
    printf '\nRun this port-forward command and leave it running:\n  %s -n %s port-forward deployment/aegis-waf 9090:9090\n' "$AEGIS_CLUSTER_CLI" "$AEGIS_NAMESPACE"
    printf 'Dashboard:  http://localhost:9090/ (private; open it with port-forward)\n'
    if [ -n "$setup_code" ]; then
        printf 'Setup code: %s\n\n' "$setup_code"
    fi
    printf 'Then open http://localhost:9090/ on this computer, enter the setup code and create your administrator account.\n'
    setup_code=""
}

run_cluster_install() {
    check_cluster_options
    cluster_select_cli
    cluster_connect
    print_cluster_target
    inspect_cluster_existing
    if [ "$AEGIS_CLUSTER_EXISTING" = 1 ]; then
        show_cluster_existing
        return 0
    fi
    inspect_cluster_local
    inspect_cluster_secret
    check_cluster_secret_matches
    check_cluster_rights
    check_storage_class
    resolve_version
    if [ "$AEGIS_DRY_RUN" = 1 ]; then
        print_cluster_plan
        return 0
    fi
    confirm_cluster_install
    install_cluster_platform
    print_cluster_finish
}

check_proxmox_options() {
    if [ "$AEGIS_PORTS_SET" = 1 ] || [ "$AEGIS_LOCAL_ONLY" = 1 ] || [ -n "$AEGIS_DIR_ARG" ]; then
        usage_error "The port, folder and --local-only options apply to Docker. Remove them for a Proxmox install; the container gets the installer's defaults."
    fi
}

check_no_proxmox_options() {
    if [ "$AEGIS_PROXMOX_OPTION_SET" = 1 ]; then
        usage_error "The Proxmox options --vmid, --storage, --bridge, --memory, --cores and --disk apply to --target proxmox. Remove them for a Docker or cluster install."
    fi
}

check_platform_options() {
    case "$AEGIS_PLATFORM" in
        proxmox)
            check_proxmox_options
            ;;
        *)
            check_no_proxmox_options
            ;;
    esac
}

validate_proxmox_script() {
    if [ ! -s "$AEGIS_PROXMOX_SCRIPT" ] \
        || [ "$(head -n 1 "$AEGIS_PROXMOX_SCRIPT")" != "#!/bin/sh" ] \
        || ! grep -q '^# aegis-proxmox-install: ' "$AEGIS_PROXMOX_SCRIPT" \
        || ! grep -q '^set -eu$' "$AEGIS_PROXMOX_SCRIPT" \
        || ! grep -q '^main "\$@"$' "$AEGIS_PROXMOX_SCRIPT"; then
        die "The downloaded Proxmox installer is incomplete or is not an Aegis release file. Check your network connection and run this command again."
    fi
    if ! chmod 700 "$AEGIS_PROXMOX_SCRIPT"; then
        die "Could not set the permissions on $AEGIS_PROXMOX_SCRIPT. Check the free disk space and permissions, then run this command again."
    fi
}

download_proxmox_script() {
    download_dir
    script_url="https://raw.githubusercontent.com/${AEGIS_REPO}/${AEGIS_FILE_REF}/scripts/install-proxmox.sh"
    AEGIS_PROXMOX_SCRIPT="$AEGIS_DOWNLOAD_DIR/install-proxmox.sh"
    if ! fetch_file "$script_url" "$AEGIS_PROXMOX_SCRIPT"; then
        die "Downloading ${script_url} failed: ${AEGIS_DOWNLOAD_REASON}."
    fi
    validate_proxmox_script
}

validate_guest_installer() {
    if [ ! -s "$AEGIS_GUEST_INSTALLER" ] \
        || [ "$(head -n 1 "$AEGIS_GUEST_INSTALLER")" != "#!/bin/sh" ] \
        || ! grep -q '^set -eu$' "$AEGIS_GUEST_INSTALLER" \
        || ! grep -q '^main "\$@"$' "$AEGIS_GUEST_INSTALLER" \
        || ! grep -q 'AEGIS_REPO="nextgridit-team/Aegis-WAF"' "$AEGIS_GUEST_INSTALLER"; then
        die "The downloaded install.sh for the container is incomplete or is not an Aegis release file. Check your network connection and run this command again."
    fi
    if ! chmod 700 "$AEGIS_GUEST_INSTALLER"; then
        die "Could not set the permissions on $AEGIS_GUEST_INSTALLER. Check the free disk space and permissions, then run this command again."
    fi
}

download_guest_installer() {
    download_dir
    install_url="https://raw.githubusercontent.com/${AEGIS_REPO}/${AEGIS_FILE_REF}/install.sh"
    AEGIS_GUEST_INSTALLER="$AEGIS_DOWNLOAD_DIR/guest-install.sh"
    if ! fetch_file "$install_url" "$AEGIS_GUEST_INSTALLER"; then
        die "Downloading ${install_url} failed: ${AEGIS_DOWNLOAD_REASON}."
    fi
    validate_guest_installer
}

run_proxmox_install() {
    resolve_version
    if [ -n "$AEGIS_RELEASE_TAG" ]; then
        AEGIS_GUEST_VERSION=$AEGIS_RELEASE_TAG
    else
        AEGIS_GUEST_VERSION=$AEGIS_VERSION
    fi
    download_proxmox_script
    if [ "$AEGIS_DRY_RUN" != 1 ]; then
        download_guest_installer
    fi
    set -- --version "$AEGIS_GUEST_VERSION" \
        --memory "$AEGIS_PROXMOX_MEMORY_MB" --cores "$AEGIS_PROXMOX_CORES" --disk "$AEGIS_PROXMOX_DISK_GB"
    if [ -n "$AEGIS_PROXMOX_VMID" ]; then
        set -- "$@" --vmid "$AEGIS_PROXMOX_VMID"
    fi
    if [ -n "$AEGIS_PROXMOX_STORAGE" ]; then
        set -- "$@" --storage "$AEGIS_PROXMOX_STORAGE"
    fi
    if [ -n "$AEGIS_PROXMOX_BRIDGE" ]; then
        set -- "$@" --bridge "$AEGIS_PROXMOX_BRIDGE"
    fi
    if [ "$AEGIS_ASSUME_YES" = 1 ]; then
        set -- "$@" --yes
    fi
    if [ "$AEGIS_DRY_RUN" = 1 ]; then
        set -- "$@" --dry-run
    fi
    if [ -n "$AEGIS_GUEST_INSTALLER" ]; then
        set -- "$@" --install-sh "$AEGIS_GUEST_INSTALLER"
    fi
    helper_status=0
    sh "$AEGIS_PROXMOX_SCRIPT" "$@" || helper_status=$?
    if [ "$helper_status" != 0 ]; then
        exit "$helper_status"
    fi
}

has_desktop() {
    if [ "$AEGIS_OS" != "Linux" ]; then
        return 0
    fi
    if [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ] || [ -n "${XDG_CURRENT_DESKTOP:-}" ] || [ -n "${DESKTOP_SESSION:-}" ]; then
        return 0
    fi
    for browser in firefox chromium chromium-browser google-chrome google-chrome-stable brave-browser microsoft-edge; do
        if command -v "$browser" >/dev/null 2>&1; then
            return 0
        fi
    done
    return 1
}

print_finish() {
    setup_code=$(cat "$AEGIS_INSTALL_DIR/secrets/bootstrap_secret")
    printf '\nAegis is running.\n\n'
    if [ "$AEGIS_AUTO_HTTPS" = 1 ]; then
        printf 'Your browser shows a certificate warning the first time because Aegis uses its own certificate until you add a trusted one; accept the warning once, or upload a trusted certificate under Certificates.\n'
    fi
    print_reach_notice
    if ! has_desktop; then
        if [ "$AEGIS_DASHBOARD_HOST" = "localhost" ]; then
            if [ "$AEGIS_LOCAL_ONLY" = 1 ] && [ "$AEGIS_AUTO_HTTPS_SUPPORT" != "no" ]; then
                printf '\nThis computer has no web browser. Reach the dashboard with a secure tunnel from your own computer:\n'
                printf '  ssh -L %s:127.0.0.1:%s user@this-server\n' "$AEGIS_MANAGEMENT_PORT" "$AEGIS_MANAGEMENT_PORT"
                printf 'Then open %s://localhost:%s/ on your own computer.\n' "$AEGIS_DASHBOARD_SCHEME" "$AEGIS_MANAGEMENT_PORT"
            fi
        else
            printf '\nThis computer has no web browser; open the dashboard address shown at the end from a computer on the same network.\n'
        fi
    fi
    printf 'Keep a copy of %s/secrets somewhere safe: it is needed to restore a backup.\n' "$AEGIS_INSTALL_DIR"
    if [ "$AEGIS_HTTP_PORT" != "80" ] || [ "$AEGIS_HTTPS_PORT" != "443" ]; then
        printf '\nAegis listens for web traffic on HTTP port %s and HTTPS port %s; real applications need ports 80 and 443.\n' "$AEGIS_HTTP_PORT" "$AEGIS_HTTPS_PORT"
    fi
    printf 'To update Aegis to the newest build of this tag, run:\n  cd %s && docker compose up -d --pull always --no-deps --wait app\n\n' "$AEGIS_INSTALL_DIR"
    printf 'To install into a Kubernetes, OKD or OpenShift cluster instead, run this command again with --target kubernetes, --target okd or --target openshift.\n'
    printf '\nDashboard:  %s://%s:%s/\n' "$AEGIS_DASHBOARD_SCHEME" "$AEGIS_DASHBOARD_HOST" "$AEGIS_MANAGEMENT_PORT"
    printf 'Setup code: %s\n\n' "$setup_code"
    printf 'Open the dashboard, enter the setup code and create your administrator account.\n'
    setup_code=""
}

main() {
    set_defaults
    trap cleanup 0
    trap 'exit 130' INT
    trap 'exit 143' TERM
    parse_args "$@"
    if [ "$AEGIS_ACTION" = "help" ]; then
        usage
        return 0
    fi
    detect_tty
    detect_platform
    select_platform
    check_platform_options
    check_platform
    check_tools
    case "$AEGIS_PLATFORM" in
        proxmox)
            run_proxmox_install
            ;;
        docker)
            resolve_install_dir
            check_disk
            inspect_existing
            if [ "$AEGIS_EXISTING" = 1 ]; then
                existing_endpoint
                if docker_app_running; then
                    show_existing
                    return 0
                fi
                if [ "$AEGIS_DRY_RUN" = 1 ]; then
                    printf 'Aegis is installed in %s but is not running. Dry run: would start it with docker compose up -d --wait using the existing settings and keys.\n' "$AEGIS_INSTALL_DIR"
                    return 0
                fi
                printf 'Aegis is installed in %s but is not running. Starting it with the existing settings and keys.\n' "$AEGIS_INSTALL_DIR"
                start_existing
                printf '\nAegis is running in %s. The existing settings and keys were not changed.\n\n' "$AEGIS_INSTALL_DIR"
                print_existing_commands
                return 0
            fi
            detect_addresses
            check_ports
            resolve_version
            decide_publishing
            if [ "$AEGIS_DRY_RUN" = 1 ]; then
                print_plan
                return 0
            fi
            install_platform
            print_finish
            ;;
        kubernetes | okd)
            resolve_install_dir
            run_cluster_install
            ;;
    esac
}

main "$@"
