#!/bin/sh
# aegis-proxmox-install: create an unprivileged Proxmox VE container and run
# the Aegis installer inside it. install.sh downloads this file from the same
# version, checks the marker below and runs it on a Proxmox VE host.
#
# Nothing is installed or changed on the Proxmox host itself: the host side
# only reads Proxmox's own state and creates one container. The container stays
# unprivileged and gets only the two features Docker needs (nesting, keyctl).
#
# Everything is in functions and the last line starts the run, so a download
# that stops halfway defines nothing and runs nothing.

set -eu

# Marker checked by install.sh after downloading this file.
AEGIS_PROXMOX_MARKER="aegis-proxmox-install"
AEGIS_GUEST_NAME="aegis-waf"
AEGIS_GUEST_DESCRIPTION="Aegis WAF (created by the Aegis installer)"
AEGIS_GUEST_APP_DIR="/root/aegis-waf"
AEGIS_GUEST_INSTALLER="/root/aegis-install.sh"
AEGIS_GUEST_DOCKER_INSTALLER="/tmp/get-docker.sh"
AEGIS_DOCKER_URL="https://get.docker.com"
AEGIS_DISK_MARGIN_MB=1024
AEGIS_MIN_TEMPLATE_FREE_MB=512
AEGIS_VMID_MIN=100
AEGIS_VMID_MAX=999999999
AEGIS_MEMORY_MIN_MB=512
AEGIS_MEMORY_MAX_MB=1048576
AEGIS_CORES_MIN=1
AEGIS_CORES_MAX=128
AEGIS_DISK_MIN_GB=8
AEGIS_DISK_MAX_GB=4096
AEGIS_GUEST_WAIT_TRIES=30
AEGIS_GUEST_NET_TRIES=60
AEGIS_PROMPT_TRIES=3

set_defaults() {
    AEGIS_ACTION="run"
    AEGIS_VMID=""
    AEGIS_STORAGE=""
    AEGIS_BRIDGE=""
    AEGIS_MEMORY_MB=2048
    AEGIS_CORES=2
    AEGIS_DISK_GB=10
    AEGIS_VERSION=""
    AEGIS_FILE_REF=""
    AEGIS_INSTALL_SH=""
    AEGIS_ASSUME_YES=0
    AEGIS_DRY_RUN=0
    AEGIS_TTY=0
    AEGIS_CHOSEN_VMID=""
    AEGIS_CHOSEN_STORAGE=""
    AEGIS_CHOSEN_BRIDGE=""
    AEGIS_TEMPLATE=""
    AEGIS_TEMPLATE_STORAGE=""
    AEGIS_TEMPLATE_DOWNLOAD=0
    AEGIS_EXISTING_VMID=""
    AEGIS_CREATED_VMID=""
    AEGIS_GUEST_PHASE="none"
    AEGIS_ARCH=""
    AEGIS_STORAGE_NOTE=""
    AEGIS_BRIDGE_NOTE=""
}

usage() {
    printf '%s\n' \
        "Set up Aegis in its own unprivileged container on this Proxmox VE host." \
        "" \
        "Usage: sh install-proxmox.sh [options]" \
        "" \
        "  --version <tag>       Image tag for the Aegis installer inside the container" \
        "  --file-ref <ref>      Git ref the Aegis installer files come from" \
        "  --install-sh <file>   Downloaded install.sh to copy into the container" \
        "  --vmid <id>           Container ID (default: the next free ID)" \
        "  --storage <name>      Storage for the container disk (default: a storage with room)" \
        "  --bridge <name>       Network bridge (default: vmbr0)" \
        "  --memory <MB>         Guest memory in MB (default: 2048)" \
        "  --cores <count>       Guest CPU cores (default: 2)" \
        "  --disk <GB>           Guest disk size in GB (default: 10)" \
        "  --yes                 Do not ask before creating the container" \
        "  --dry-run             Show the plan and change nothing" \
        "  -h, --help            Show this help" \
        "" \
        "install.sh downloads this file on a Proxmox VE host and runs it with the options above." \
        "Run the one-line install command on the host instead of running this file by hand." \
        "" \
        "Examples:" \
        "  sh install-proxmox.sh --version latest --file-ref main --install-sh ./install.sh --yes" \
        "  sh install-proxmox.sh --version latest --file-ref main --dry-run"
}

usage_error() {
    printf 'Aegis Proxmox install: %s\nRun with --help for the options.\n' "$1" >&2
    exit 2
}

die() {
    printf 'Aegis Proxmox install: %s\n' "$1" >&2
    exit 1
}

warn() {
    printf 'Aegis Proxmox install: %s\n' "$1" >&2
}

validate_name() {
    # $1 option name, $2 value, $3 maximum length.
    case "$2" in
        '' | -* | .* | *[!A-Za-z0-9._-]*)
            usage_error "$1 needs a name made of letters, digits, dots, hyphens and underscores."
            ;;
    esac
    if [ "${#2}" -gt "$3" ]; then
        usage_error "$1 is too long; use at most $3 characters."
    fi
}

validate_integer() {
    # $1 option name, $2 value, $3 minimum, $4 maximum.
    case "$2" in
        '' | 0* | *[!0-9]*)
            usage_error "$1 needs a whole number between $3 and $4."
            ;;
    esac
    if [ "$2" -lt "$3" ] || [ "$2" -gt "$4" ]; then
        usage_error "$1 needs a whole number between $3 and $4."
    fi
}

validate_version_value() {
    case "$1" in
        latest | v[0-9]*) ;;
        *) usage_error "The version \"$1\" is not an image tag this script can use. Pass latest or a release tag such as v1.0.0." ;;
    esac
    case "$1" in
        *[!A-Za-z0-9._-]*) usage_error "The version \"$1\" contains characters an image tag cannot have." ;;
    esac
}

parse_args() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --version | --file-ref | --install-sh | --vmid | --storage | --bridge | --memory | --cores | --disk)
                if [ "$#" -lt 2 ]; then
                    usage_error "$1 needs a value."
                fi
                parse_option "$1" "$2"
                shift 2
                ;;
            --version=* | --file-ref=* | --install-sh=* | --vmid=* | --storage=* | --bridge=* | --memory=* | --cores=* | --disk=*)
                parse_option "${1%%=*}" "${1#*=}"
                shift
                ;;
            --yes)
                AEGIS_ASSUME_YES=1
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
    if [ "$AEGIS_ACTION" = "help" ]; then
        return 0
    fi
    if [ -z "$AEGIS_VERSION" ]; then
        usage_error "--version is needed."
    fi
    if [ -z "$AEGIS_FILE_REF" ]; then
        usage_error "--file-ref is needed."
    fi
    if [ "$AEGIS_DRY_RUN" != 1 ] && [ -z "$AEGIS_INSTALL_SH" ]; then
        usage_error "--install-sh is needed unless --dry-run is given."
    fi
}

parse_option() {
    case "$1" in
        --version)
            validate_version_value "$2"
            AEGIS_VERSION=$2
            ;;
        --file-ref)
            validate_name "--file-ref" "$2" 128
            AEGIS_FILE_REF=$2
            ;;
        --install-sh)
            AEGIS_INSTALL_SH=$2
            ;;
        --vmid)
            validate_integer "--vmid" "$2" "$AEGIS_VMID_MIN" "$AEGIS_VMID_MAX"
            AEGIS_VMID=$2
            ;;
        --storage)
            validate_name "--storage" "$2" 64
            AEGIS_STORAGE=$2
            ;;
        --bridge)
            validate_name "--bridge" "$2" 15
            AEGIS_BRIDGE=$2
            ;;
        --memory)
            validate_integer "--memory" "$2" "$AEGIS_MEMORY_MIN_MB" "$AEGIS_MEMORY_MAX_MB"
            AEGIS_MEMORY_MB=$2
            ;;
        --cores)
            validate_integer "--cores" "$2" "$AEGIS_CORES_MIN" "$AEGIS_CORES_MAX"
            AEGIS_CORES=$2
            ;;
        --disk)
            validate_integer "--disk" "$2" "$AEGIS_DISK_MIN_GB" "$AEGIS_DISK_MAX_GB"
            AEGIS_DISK_GB=$2
            ;;
        *)
            usage_error "Unknown option: $1."
            ;;
    esac
}

detect_tty() {
    if ( : < /dev/tty ) 2>/dev/null; then
        AEGIS_TTY=1
    else
        AEGIS_TTY=0
    fi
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

check_host() {
    if [ "$(id -u 2>/dev/null || true)" != "0" ]; then
        die "This command must run as root on the Proxmox VE host. Sign in as root on the host (for example ssh root@your-host) and run the same one-line install command again."
    fi
    if ! command -v pveversion >/dev/null 2>&1 || ! pveversion >/dev/null 2>&1 \
        || ! command -v pct >/dev/null 2>&1 || ! command -v pvesm >/dev/null 2>&1 \
        || ! command -v pvesh >/dev/null 2>&1 || ! command -v pveam >/dev/null 2>&1 \
        || ! ls -d /etc/pve >/dev/null 2>&1; then
        die "This computer is not a Proxmox VE host. Run the install command on a Proxmox VE host, or on an ordinary computer with Docker."
    fi
    if is_pve_guest; then
        die "This computer is a guest, not a Proxmox VE host. Run the install command on the Proxmox VE host itself."
    fi
    if ! command -v ip >/dev/null 2>&1; then
        die "The ip command is missing, so the network bridges of this host cannot be read. Install iproute2 and run this command again."
    fi
}

guest_is_ours() {
    if ! conf=$(pct config "$1" 2>/dev/null); then
        return 1
    fi
    case "$conf" in
        *"$AEGIS_GUEST_DESCRIPTION"*) return 0 ;;
    esac
    return 1
}

find_existing_guest() {
    if ! list_output=$(pct list 2>/dev/null); then
        die "Could not list the containers on this Proxmox VE host with pct list. Check that Proxmox is healthy, then run this command again."
    fi
    candidates=$(printf '%s\n' "$list_output" | awk -v name="$AEGIS_GUEST_NAME" '$1 ~ /^[0-9]+$/ && $NF == name { print $1 }')
    # shellcheck disable=SC2086 # candidates is a newline-separated list of container IDs
    for id in $candidates; do
        if guest_is_ours "$id"; then
            AEGIS_EXISTING_VMID=$id
            return 0
        fi
    done
    return 0
}

show_existing_dashboard() {
    id=$1
    env_text=$(pct exec "$id" -- cat "$AEGIS_GUEST_APP_DIR/.env" 2>/dev/null) || env_text=""
    scheme="http"
    case "$env_text" in
        *compose.management-tls.yaml*) scheme="https" ;;
    esac
    publish=$(printf '%s\n' "$env_text" | sed -n 's/^MANAGEMENT_PUBLISH=//p' | tail -n 1)
    host=${publish%:*}
    port=${publish##*:}
    case "$port" in
        '' | *[!0-9]*) port=9090 ;;
    esac
    case "$host" in
        '' | 0.0.0.0 | 127.0.0.1)
            host=$(pct exec "$id" -- hostname -I 2>/dev/null | awk '{ print $1 }') || host=""
            ;;
    esac
    case "$host" in
        '' | 0.0.0.0 | 127.0.0.1) host="localhost" ;;
    esac
    printf 'Dashboard:  %s://%s:%s/\n' "$scheme" "$host" "$port"
    setup_code=$(pct exec "$id" -- cat "$AEGIS_GUEST_APP_DIR/secrets/bootstrap_secret" 2>/dev/null) || setup_code=""
    if [ -n "$setup_code" ]; then
        printf 'Setup code: %s\n' "$setup_code"
        setup_code=""
    fi
    printf '\n'
}

show_guest_existing() {
    id=$1
    printf 'Aegis is already installed in the Proxmox VE container %s (%s). Nothing was changed.\n\n' "$id" "$AEGIS_GUEST_NAME"
    status=$(pct status "$id" 2>/dev/null) || status=""
    case "$status" in
        *running*)
            show_existing_dashboard "$id"
            ;;
        *)
            printf 'The container is stopped. Start it with:\n  pct start %s\n\n' "$id"
            ;;
    esac
    printf 'Open a shell in the guest:\n  pct enter %s\n\n' "$id"
    printf 'Update Aegis inside the guest:\n  pct exec %s -- sh -c '\''cd %s && docker compose up -d --pull always --no-deps --wait app'\''\n\n' "$id" "$AEGIS_GUEST_APP_DIR"
    printf 'Remove the guest together with its Aegis data:\n  pct stop %s\n  pct destroy %s\n' "$id" "$id"
}

choose_vmid() {
    if [ -n "$AEGIS_VMID" ]; then
        if ! pvesh get /cluster/nextid --vmid "$AEGIS_VMID" >/dev/null 2>&1; then
            die "Container ID $AEGIS_VMID cannot be used: it is already in use or outside the ID range allowed on this Proxmox VE host. Choose another free ID with --vmid, or omit --vmid to use the next free ID."
        fi
        AEGIS_CHOSEN_VMID=$AEGIS_VMID
        return 0
    fi
    next_id=$(pvesh get /cluster/nextid 2>/dev/null) || next_id=""
    case "$next_id" in
        '' | *[!0-9]*)
            die "Could not find the next free container ID with pvesh get /cluster/nextid. Pass a free ID with --vmid and run this command again."
            ;;
    esac
    AEGIS_CHOSEN_VMID=$next_id
}

storage_rows() {
    # Prints "name available_kb" for every active storage that accepts content $1.
    if ! status=$(pvesm status --content "$1" 2>/dev/null); then
        die "Could not list the Proxmox VE storage for content type $1 with pvesm status. Check the storage configuration in the Proxmox web interface and run this command again."
    fi
    printf '%s\n' "$status" | awk 'NR > 1 && $3 == "active" && $6 ~ /^[0-9]+$/ { print $1, $6 }'
}

join_names() {
    printf '%s\n' "$1" | awk 'NR == 1 { out = $0; next } { out = out ", " $0 } END { print out }'
}

default_from_candidates() {
    list=$1
    preferred=$2
    # shellcheck disable=SC2086 # list is a newline-separated list of names
    for name in $list; do
        if [ "$name" = "$preferred" ]; then
            printf '%s\n' "$name"
            return 0
        fi
    done
    printf '%s\n' "$list" | head -n 1
}

count_lines() {
    printf '%s\n' "$1" | grep -c . || true
}

ask_choice() {
    # $1 what is chosen, $2 newline-separated choices, $3 default choice.
    # The question goes to the terminal, so the chosen name stays the only
    # output on standard output.
    label=$1
    options=$2
    default_choice=$3
    printf 'Choose the %s:\n' "$label" > /dev/tty
    printf '%s\n' "$options" | awk '{ print "  " $0 }' > /dev/tty
    tries=0
    while [ "$tries" -lt "$AEGIS_PROMPT_TRIES" ]; do
        printf 'Enter a name [%s]: ' "$default_choice" > /dev/tty
        if ! IFS= read -r answer < /dev/tty; then
            answer=""
        fi
        if [ -z "$answer" ]; then
            printf '%s\n' "$default_choice"
            return 0
        fi
        if printf '%s\n' "$options" | grep -qxF "$answer"; then
            printf '%s\n' "$answer"
            return 0
        fi
        printf 'Not one of the choices: %s\n' "$answer" > /dev/tty
        tries=$((tries + 1))
    done
    die "No valid $label was chosen. Nothing was created."
}

check_storage_choice() {
    # $1 storage rows, $2 needed MB.
    rows=$1
    needed_mb=$2
    available_kb=$(printf '%s\n' "$rows" | awk -v name="$AEGIS_STORAGE" '$1 == name { print $2 }')
    if [ -z "$available_kb" ]; then
        die "The storage $AEGIS_STORAGE is not an active container storage (content type rootdir) on this Proxmox VE host. Check the storage in the Proxmox web interface, choose another with --storage, or omit --storage."
    fi
    if [ "$available_kb" -lt "$((needed_mb * 1024))" ]; then
        die "The storage $AEGIS_STORAGE has $((available_kb / 1024)) MB free, and a ${AEGIS_DISK_GB} GB container disk with ${AEGIS_DISK_MARGIN_MB} MB to spare needs $needed_mb MB. Free some space, choose another storage with --storage, or choose a smaller disk with --disk."
    fi
}

choose_storage() {
    needed_mb=$((AEGIS_DISK_GB * 1024 + AEGIS_DISK_MARGIN_MB))
    rows=$(storage_rows rootdir)
    if [ -z "$rows" ]; then
        die "No active Proxmox VE storage accepts container disks (content type rootdir). Add such a storage in the Proxmox web interface and run this command again."
    fi
    if [ -n "$AEGIS_STORAGE" ]; then
        check_storage_choice "$rows" "$needed_mb"
        AEGIS_CHOSEN_STORAGE=$AEGIS_STORAGE
        return 0
    fi
    candidates=$(printf '%s\n' "$rows" | awk -v need="$((needed_mb * 1024))" '$2 >= need { print $1 }')
    if [ -z "$candidates" ]; then
        die "No Proxmox VE storage can hold a ${AEGIS_DISK_GB} GB container disk with ${AEGIS_DISK_MARGIN_MB} MB to spare ($needed_mb MB free is needed). Free some space, add storage in the Proxmox web interface, or choose a smaller disk with --disk, then run this command again."
    fi
    default_storage=$(default_from_candidates "$candidates" local-lvm)
    if [ "$(count_lines "$candidates")" -eq 1 ]; then
        AEGIS_CHOSEN_STORAGE=$default_storage
        return 0
    fi
    if [ "$AEGIS_TTY" != 1 ]; then
        AEGIS_CHOSEN_STORAGE=$default_storage
        AEGIS_STORAGE_NOTE="Several container storages have enough room ($(join_names "$candidates")); there is no terminal to ask, so the default $default_storage is used. Choose another with --storage."
        return 0
    fi
    AEGIS_CHOSEN_STORAGE=$(ask_choice "storage for the container disk" "$candidates" "$default_storage")
}

select_template() {
    # $1 architecture (amd64 or arm64), $2 lines from pveam available --section system.
    arch=$1
    printf '%s\n' "$2" | awk -v arch="$arch" '
        $1 == "system" && $2 ~ /^debian-[0-9]+-standard_/ && index($2, "_" arch ".tar.zst") > 0 {
            name = $2
            prefix = name
            sub(/_.*/, "", prefix)
            split(prefix, parts, "-")
            major = parts[2] + 0
            if (major == 12 && best12 == "") best12 = name
            if (best == "" || major > bestmajor) { best = name; bestmajor = major }
        }
        END {
            if (best12 != "") print best12
            else if (best != "") print best
        }
    '
}

choose_template() {
    case "$(uname -m 2>/dev/null || true)" in
        x86_64 | amd64) AEGIS_ARCH="amd64" ;;
        aarch64 | arm64) AEGIS_ARCH="arm64" ;;
        *)
            die "Aegis needs a 64-bit Proxmox VE host (amd64 or arm64), and this host reports $(uname -m 2>/dev/null || printf 'an unknown processor')."
            ;;
    esac
    vztmpl_rows=$(storage_rows vztmpl)
    vztmpl_names=$(printf '%s\n' "$vztmpl_rows" | awk '$1 != "" { print $1 }')
    if [ -z "$vztmpl_names" ]; then
        die "No active Proxmox VE storage accepts container templates (content type vztmpl). Add such a storage in the Proxmox web interface and run this command again."
    fi
    AEGIS_TEMPLATE_STORAGE=$(default_from_candidates "$vztmpl_names" local)
    if ! pveam update >/dev/null 2>&1; then
        warn "Could not refresh the Proxmox VE template list; looking at the templates already listed on this host."
    fi
    if ! available=$(pveam available --section system 2>/dev/null); then
        die "Could not read the Proxmox VE container templates with pveam available. Check the network connection of this host and run this command again."
    fi
    AEGIS_TEMPLATE=$(select_template "$AEGIS_ARCH" "$available")
    if [ -z "$AEGIS_TEMPLATE" ]; then
        die "No Debian container template for $AEGIS_ARCH was found in the Proxmox VE template list. Check the templates in the Proxmox web interface and run this command again."
    fi
    if ! template_list=$(pveam list "$AEGIS_TEMPLATE_STORAGE" 2>/dev/null); then
        die "Could not read the templates on storage $AEGIS_TEMPLATE_STORAGE with pveam list. Check the storage in the Proxmox web interface and run this command again."
    fi
    if printf '%s\n' "$template_list" | grep -qF "$AEGIS_TEMPLATE"; then
        AEGIS_TEMPLATE_DOWNLOAD=0
        return 0
    fi
    AEGIS_TEMPLATE_DOWNLOAD=1
    available_kb=$(printf '%s\n' "$vztmpl_rows" | awk -v name="$AEGIS_TEMPLATE_STORAGE" '$1 == name { print $2 }')
    if [ -n "$available_kb" ] && [ "$available_kb" -lt "$((AEGIS_MIN_TEMPLATE_FREE_MB * 1024))" ]; then
        die "The template storage $AEGIS_TEMPLATE_STORAGE has $((available_kb / 1024)) MB free, and downloading the Debian container template needs ${AEGIS_MIN_TEMPLATE_FREE_MB} MB. Free some space or add template storage in the Proxmox web interface, then run this command again."
    fi
}

list_bridges() {
    if ! links=$(ip -o link show type bridge 2>/dev/null); then
        die "Could not list the network bridges of this Proxmox VE host with ip. Install iproute2 and run this command again."
    fi
    printf '%s\n' "$links" | awk -F': ' 'NF >= 2 { print $2 }'
}

choose_bridge() {
    bridges=$(list_bridges)
    if [ -z "$bridges" ]; then
        die "No network bridge was found on this Proxmox VE host. Create a Linux bridge (for example vmbr0) under the node's System > Network in the Proxmox web interface, then run this command again."
    fi
    if [ -n "$AEGIS_BRIDGE" ]; then
        if ! printf '%s\n' "$bridges" | grep -qxF "$AEGIS_BRIDGE"; then
            die "The bridge $AEGIS_BRIDGE is not a network bridge on this Proxmox VE host. Create it in the Proxmox web interface or omit --bridge to use the default."
        fi
        AEGIS_CHOSEN_BRIDGE=$AEGIS_BRIDGE
        return 0
    fi
    default_bridge=$(default_from_candidates "$bridges" vmbr0)
    if [ "$(count_lines "$bridges")" -eq 1 ]; then
        AEGIS_CHOSEN_BRIDGE=$default_bridge
        return 0
    fi
    if [ "$AEGIS_TTY" != 1 ]; then
        AEGIS_CHOSEN_BRIDGE=$default_bridge
        AEGIS_BRIDGE_NOTE="Several network bridges exist ($(join_names "$bridges")); there is no terminal to ask, so the default $default_bridge is used. Choose another with --bridge."
        return 0
    fi
    AEGIS_CHOSEN_BRIDGE=$(ask_choice "network bridge" "$bridges" "$default_bridge")
}

print_plan() {
    if [ -n "$AEGIS_STORAGE_NOTE" ]; then
        printf '%s\n\n' "$AEGIS_STORAGE_NOTE"
    fi
    if [ -n "$AEGIS_BRIDGE_NOTE" ]; then
        printf '%s\n\n' "$AEGIS_BRIDGE_NOTE"
    fi
    printf 'A Proxmox VE host was found. Aegis will run in its own new unprivileged container;\nnothing is installed on this host and none of its settings change.\n\n'
    printf '  Guest:     container %s named %s on this node\n' "$AEGIS_CHOSEN_VMID" "$AEGIS_GUEST_NAME"
    printf '  Template:  %s on storage %s' "$AEGIS_TEMPLATE" "$AEGIS_TEMPLATE_STORAGE"
    if [ "$AEGIS_TEMPLATE_DOWNLOAD" = 1 ]; then
        printf ' (downloaded first)'
    fi
    printf '\n'
    printf '  Disk:      %s GB on storage %s\n' "$AEGIS_DISK_GB" "$AEGIS_CHOSEN_STORAGE"
    printf '  Network:   bridge %s, address by DHCP\n' "$AEGIS_CHOSEN_BRIDGE"
    printf '  Limits:    %s CPU cores, %s MB memory, %s GB disk\n' "$AEGIS_CORES" "$AEGIS_MEMORY_MB" "$AEGIS_DISK_GB"
    printf '  Start:     automatic when this Proxmox VE host starts\n'
    printf '  Rights:    unprivileged container, features nesting=1,keyctl=1 only\n'
    printf '  Version:   %s\n' "$AEGIS_VERSION"
    printf '  Inside:    Docker from Docker'\''s official installer, then install.sh with the same version\n'
    printf '\nIt would then create the container, start it, copy install.sh into it and run it there.\n'
}

confirm_install() {
    if [ "$AEGIS_ASSUME_YES" = 1 ]; then
        return 0
    fi
    if [ "$AEGIS_TTY" != 1 ]; then
        die "There is no terminal to ask before creating the container. Check the plan above, then run this command again with --yes."
    fi
    printf 'Create the container and install Aegis in it? [y/N] '
    answer=""
    if ! IFS= read -r answer < /dev/tty; then
        answer=""
    fi
    case "$answer" in
        y | Y | yes | YES) return 0 ;;
        *) die "Nothing was created." ;;
    esac
}

download_template() {
    if [ "$AEGIS_TEMPLATE_DOWNLOAD" != 1 ]; then
        return 0
    fi
    printf 'Downloading the Debian container template %s on storage %s...\n' "$AEGIS_TEMPLATE" "$AEGIS_TEMPLATE_STORAGE"
    if ! download_output=$(pveam download "$AEGIS_TEMPLATE_STORAGE" "$AEGIS_TEMPLATE" 2>&1); then
        show_command_failure "$download_output" "Could not download the container template $AEGIS_TEMPLATE on storage $AEGIS_TEMPLATE_STORAGE. Check the network connection and free space of this host, then run this command again."
    fi
    if ! listed=$(pveam list "$AEGIS_TEMPLATE_STORAGE" 2>/dev/null) || ! printf '%s\n' "$listed" | grep -qF "$AEGIS_TEMPLATE"; then
        die "The container template $AEGIS_TEMPLATE is not listed on storage $AEGIS_TEMPLATE_STORAGE after downloading it. Check the Proxmox VE task log on the host, then run this command again."
    fi
}

show_command_failure() {
    # $1 command output, $2 message.
    if [ -n "$1" ]; then
        printf '%s\n' "$1" | tail -n 20 >&2
    fi
    die "$2"
}

create_guest() {
    printf 'Creating the container %s...\n' "$AEGIS_CHOSEN_VMID"
    if ! create_output=$(pct create "$AEGIS_CHOSEN_VMID" "${AEGIS_TEMPLATE_STORAGE}:vztmpl/${AEGIS_TEMPLATE}" \
        --hostname "$AEGIS_GUEST_NAME" \
        --description "$AEGIS_GUEST_DESCRIPTION" \
        --ostype debian \
        --unprivileged 1 \
        --features nesting=1,keyctl=1 \
        --cores "$AEGIS_CORES" \
        --memory "$AEGIS_MEMORY_MB" \
        --rootfs "${AEGIS_CHOSEN_STORAGE}:${AEGIS_DISK_GB}" \
        --net0 "name=eth0,bridge=${AEGIS_CHOSEN_BRIDGE},ip=dhcp,type=veth" \
        --onboot 1 2>&1); then
        if guest_is_ours "$AEGIS_CHOSEN_VMID"; then
            AEGIS_CREATED_VMID=$AEGIS_CHOSEN_VMID
            AEGIS_GUEST_PHASE="created"
        fi
        show_command_failure "$create_output" "Could not create the container $AEGIS_CHOSEN_VMID with template $AEGIS_TEMPLATE on storage $AEGIS_CHOSEN_STORAGE. Check the Proxmox VE task log on the host, then run this command again."
    fi
    AEGIS_CREATED_VMID=$AEGIS_CHOSEN_VMID
    AEGIS_GUEST_PHASE="created"
}

start_guest() {
    if ! start_output=$(pct start "$AEGIS_CHOSEN_VMID" 2>&1); then
        show_command_failure "$start_output" "The container $AEGIS_CHOSEN_VMID was created but did not start. Check the Proxmox VE task log on the host, then run this command again."
    fi
}

wait_guest_ready() {
    tries=0
    while [ "$tries" -lt "$AEGIS_GUEST_WAIT_TRIES" ]; do
        if pct exec "$AEGIS_CHOSEN_VMID" -- true >/dev/null 2>&1; then
            return 0
        fi
        tries=$((tries + 1))
        sleep 1
    done
    die "The container $AEGIS_CHOSEN_VMID started but did not accept commands within ${AEGIS_GUEST_WAIT_TRIES} seconds. Check its console in the Proxmox web interface, then run this command again."
}

wait_guest_network() {
    tries=0
    while [ "$tries" -lt "$AEGIS_GUEST_NET_TRIES" ]; do
        route=$(pct exec "$AEGIS_CHOSEN_VMID" -- ip -4 route show default 2>/dev/null) || route=""
        if [ -n "$route" ]; then
            return 0
        fi
        tries=$((tries + 1))
        sleep 1
    done
    die "The container $AEGIS_CHOSEN_VMID did not get a network address by DHCP on bridge $AEGIS_CHOSEN_BRIDGE within ${AEGIS_GUEST_NET_TRIES} seconds. Check that a DHCP server is reachable on that bridge, then run this command again."
}

push_installer() {
    if [ -z "$AEGIS_INSTALL_SH" ] || [ ! -s "$AEGIS_INSTALL_SH" ]; then
        die "The installer file for the guest is missing. Run the one-line install command again so that it downloads install.sh."
    fi
    if ! push_output=$(pct push "$AEGIS_CHOSEN_VMID" "$AEGIS_INSTALL_SH" "$AEGIS_GUEST_INSTALLER" --perms 0700 2>&1); then
        show_command_failure "$push_output" "Could not copy install.sh into the container $AEGIS_CHOSEN_VMID. Check the Proxmox VE task log on the host, then run this command again."
    fi
}

guest_apt_update() {
    tries=0
    while [ "$tries" -lt 3 ]; do
        if apt_output=$(pct exec "$AEGIS_CHOSEN_VMID" -- env DEBIAN_FRONTEND=noninteractive apt-get update -qq 2>&1); then
            return 0
        fi
        tries=$((tries + 1))
        if [ "$tries" -lt 3 ]; then
            sleep 2
        fi
    done
    show_command_failure "$apt_output" "Could not update the package list inside the container $AEGIS_CHOSEN_VMID. Check the network connection of this host and the DHCP server on bridge $AEGIS_CHOSEN_BRIDGE, then run this command again."
}

download_guest_docker_installer() {
    tries=0
    while [ "$tries" -lt 3 ]; do
        if pct exec "$AEGIS_CHOSEN_VMID" -- curl -fsSL -o "$AEGIS_GUEST_DOCKER_INSTALLER" "$AEGIS_DOCKER_URL" >/dev/null 2>&1 \
            && pct exec "$AEGIS_CHOSEN_VMID" -- sh -c "test -s $AEGIS_GUEST_DOCKER_INSTALLER" >/dev/null 2>&1; then
            return 0
        fi
        tries=$((tries + 1))
        if [ "$tries" -lt 3 ]; then
            sleep 2
        fi
    done
    die "Could not download Docker's official installer from $AEGIS_DOCKER_URL inside the container $AEGIS_CHOSEN_VMID. Check the network connection of this host, then run this command again."
}

install_guest_docker() {
    AEGIS_GUEST_PHASE="docker"
    printf 'Installing Docker inside the container...\n'
    guest_apt_update
    if ! apt_output=$(pct exec "$AEGIS_CHOSEN_VMID" -- env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ca-certificates curl 2>&1); then
        show_command_failure "$apt_output" "Could not install ca-certificates and curl inside the container $AEGIS_CHOSEN_VMID. Check the network connection of this host, then run this command again."
    fi
    download_guest_docker_installer
    if ! docker_output=$(pct exec "$AEGIS_CHOSEN_VMID" -- sh "$AEGIS_GUEST_DOCKER_INSTALLER" 2>&1); then
        show_command_failure "$docker_output" "Installing Docker inside the container $AEGIS_CHOSEN_VMID failed."
    fi
    if ! pct exec "$AEGIS_CHOSEN_VMID" -- docker compose version >/dev/null 2>&1; then
        die "Docker Compose v2 is not available inside the container $AEGIS_CHOSEN_VMID after installing Docker."
    fi
}

run_guest_installer() {
    AEGIS_GUEST_PHASE="installing"
    printf 'Installing Aegis inside the container %s. This takes a few minutes.\n\n' "$AEGIS_CHOSEN_VMID"
    if ! pct exec "$AEGIS_CHOSEN_VMID" -- sh "$AEGIS_GUEST_INSTALLER" --version "$AEGIS_VERSION"; then
        die "The Aegis installer inside the container $AEGIS_CHOSEN_VMID did not finish."
    fi
    AEGIS_GUEST_PHASE="installed"
}

guest_holds_data() {
    if [ "$AEGIS_GUEST_PHASE" != "installing" ]; then
        return 1
    fi
    if ! pct exec "$1" -- true >/dev/null 2>&1; then
        # Cannot look inside the container: leave it in place rather than risk data.
        return 0
    fi
    if pct exec "$1" -- sh -c "test -e $AEGIS_GUEST_APP_DIR" >/dev/null 2>&1; then
        return 0
    fi
    return 1
}

cleanup_failed_guest() {
    id=$AEGIS_CREATED_VMID
    if ! guest_is_ours "$id"; then
        warn "Container $id does not carry the Aegis marker any more, so it was not removed. Check it in the Proxmox web interface before deciding what to do."
        return 0
    fi
    if guest_holds_data "$id"; then
        warn "Container $id was left in place because it already holds Aegis files. To inspect it: pct enter $id; to remove it yourself: pct stop $id && pct destroy $id"
        return 0
    fi
    pct stop "$id" >/dev/null 2>&1 || true
    if pct destroy "$id" >/dev/null 2>&1; then
        warn "The container $id created by this run was removed, so nothing from this run is left on this host."
    else
        warn "Could not remove the container $id created by this run. Remove it yourself with: pct stop $id && pct destroy $id"
    fi
}

cleanup_on_exit() {
    if [ -z "$AEGIS_CREATED_VMID" ]; then
        return 0
    fi
    case "$AEGIS_GUEST_PHASE" in
        installed | none) return 0 ;;
    esac
    cleanup_failed_guest
}

install_guest() {
    download_template
    create_guest
    start_guest
    wait_guest_ready
    wait_guest_network
    push_installer
    install_guest_docker
    run_guest_installer
}

main() {
    set_defaults
    trap cleanup_on_exit 0
    trap 'exit 130' INT
    trap 'exit 143' TERM
    if [ "$#" -eq 0 ]; then
        usage >&2
        exit 2
    fi
    parse_args "$@"
    if [ "$AEGIS_ACTION" = "help" ]; then
        usage
        return 0
    fi
    detect_tty
    check_host
    find_existing_guest
    if [ -n "$AEGIS_EXISTING_VMID" ]; then
        show_guest_existing "$AEGIS_EXISTING_VMID"
        return 0
    fi
    choose_vmid
    choose_storage
    choose_template
    choose_bridge
    if [ "$AEGIS_DRY_RUN" = 1 ]; then
        printf 'Dry run: nothing was created or changed.\n\n'
        print_plan
        return 0
    fi
    print_plan
    confirm_install
    install_guest
}

main "$@"
