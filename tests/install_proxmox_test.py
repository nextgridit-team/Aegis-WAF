#!/usr/bin/env python3
"""Self-test for the Proxmox VE path of install.sh.

The Proxmox commands (pveversion, pct, pvesm, pvesh, pveam), the host tools and
the network are stand-ins under a temporary PATH. The container's own commands
are answered by the pct stand-in from a temporary root folder, and the inner
install.sh runs for real against the same stand-ins inside that folder. No
Proxmox host, container, Docker daemon or network is touched.
"""
import fcntl
import json
import os
from pathlib import Path
import pty
import select
import stat
import subprocess
import tempfile
import termios
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "install.sh"
HELPER = ROOT / "scripts" / "install-proxmox.sh"
IMAGE = "ghcr.io/nextgridit-team/aegis-waf"
DESCRIPTION = "Aegis WAF (created by the Aegis installer)"

REAL_TOOLS = (
    "awk",
    "base64",
    "basename",
    "chmod",
    "cp",
    "dd",
    "dirname",
    "env",
    "grep",
    "head",
    "mkdir",
    "mktemp",
    "mv",
    "od",
    "rm",
    "rmdir",
    "sed",
    "sh",
    "tail",
    "tr",
)


def find_real(name):
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        candidate = Path(directory) / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    raise RuntimeError(f"missing real tool {name}")


CAT_STUB = r"""
case "${1:-}" in
  /proc/cpuinfo | /proc/device-tree/model)
    if [ -n "${STUB_CPUINFO:-}" ]; then printf '%s\n' "$STUB_CPUINFO"; exit 0; fi
    ;;
  /proc/meminfo)
    if [ -n "${STUB_MEM_KB:-}" ]; then printf 'MemTotal:       %s kB\n' "$STUB_MEM_KB"; exit 0; fi
    ;;
esac
exec @CAT@ "$@"
"""

LS_STUB = r"""
if [ "$*" = "-d /etc/pve" ]; then
  if [ "${STUB_PVE_ETC:-1}" = 1 ]; then printf '/etc/pve\n'; exit 0; fi
  printf "ls: cannot access '/etc/pve': No such file or directory\n" >&2
  exit 2
fi
exec @LS@ "$@"
"""

SLEEP_STUB = r"""
if [ -n "${STUB_LOG:-}" ]; then printf 'sleep %s\n' "$*" >> "$STUB_LOG"; fi
if [ "${STUB_SLEEP_ZERO:-0}" = 1 ]; then exit 0; fi
@SLEEP@ "$@"
"""

ID_STUB = r"""
printf '%s\n' "${STUB_UID:-0}"
"""

VIRT_STUB = r"""
if [ "${STUB_VIRT:-none}" = "none" ]; then
  printf 'none\n'
  exit 1
fi
printf '%s\n' "${STUB_VIRT}"
exit 0
"""

UNAME_STUB = r"""
case "${1:-}" in
  -s) printf '%s\n' "${STUB_OS:-Linux}" ;;
  -m) printf '%s\n' "${STUB_ARCH:-x86_64}" ;;
  *) printf 'Linux\n' ;;
esac
"""

DF_STUB = r"""
printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\n'
printf 'stub 100000000 1000 %s 1%% /\n' "${STUB_DF_KB:-50000000}"
"""

IP_STUB = r"""
if [ -n "${STUB_LOG:-}" ]; then printf 'ip %s\n' "$*" >> "$STUB_LOG"; fi
case "$*" in
  *"link show type bridge"*)
    if [ "${STUB_IP_FAIL:-0}" = 1 ]; then printf 'RTNETLINK answers: invalid argument\n' >&2; exit 1; fi
    n=2
    for b in ${STUB_BRIDGES-vmbr0}; do
      printf '%d: %s: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default qlen 1000\n' "$n" "$b"
      n=$((n + 1))
    done
    exit 0
    ;;
  *"-4 addr show"*)
    printf '2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n'
    printf '    inet 192.168.50.10/24 brd 192.168.50.255 scope global eth0\n'
    exit 0
    ;;
  *"-4 route show default"*)
    printf 'default via 192.168.50.1 dev eth0\n'
    exit 0
    ;;
esac
exit 0
"""

SS_STUB = r"""
if [ -n "${STUB_LOG:-}" ]; then printf 'ss %s\n' "$*" >> "$STUB_LOG"; fi
exit 0
"""

LSOF_STUB = r"""
if [ -n "${STUB_LOG:-}" ]; then printf 'lsof %s\n' "$*" >> "$STUB_LOG"; fi
exit 1
"""

PVEVERSION_STUB = r"""
if [ "${STUB_GUEST_MODE:-0}" = 1 ]; then exit 127; fi
if [ -n "${STUB_LOG:-}" ]; then printf 'pveversion %s\n' "$*" >> "$STUB_LOG"; fi
if [ "${STUB_PVEVERSION_FAIL:-0}" = 1 ]; then printf 'pveversion: not found\n' >&2; exit 127; fi
printf 'pve-manager/8.2.4/stub\n'
"""

PVESM_STUB = r"""
if [ "${STUB_GUEST_MODE:-0}" = 1 ]; then exit 127; fi
if [ -n "${STUB_LOG:-}" ]; then printf 'pvesm %s\n' "$*" >> "$STUB_LOG"; fi
if [ "${STUB_PVESM_FAIL:-0}" = 1 ]; then printf 'storage status failed\n' >&2; exit 2; fi
content=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --content) content=$2; shift 2 ;;
    *) shift ;;
  esac
done
case "$content" in
  rootdir)
    printf 'Name             Type     Status           Total            Used       Available        %%\n'
    cat "${STUB_PVESM_ROOTDIR_FILE:?}"
    ;;
  vztmpl)
    printf 'Name             Type     Status           Total            Used       Available        %%\n'
    cat "${STUB_PVESM_VZTMPl_FILE:?}"
    ;;
  *) printf 'unsupported content type\n' >&2; exit 2 ;;
esac
"""

PVESH_STUB = r"""
if [ "${STUB_GUEST_MODE:-0}" = 1 ]; then exit 127; fi
if [ -n "${STUB_LOG:-}" ]; then printf 'pvesh %s\n' "$*" >> "$STUB_LOG"; fi
cmd=${1:-}; shift || true
path=${1:-}; shift || true
case "$cmd:$path" in
  get:/cluster/nextid)
    if [ "${1:-}" = "--vmid" ]; then
      if [ "${STUB_PVESH_NEXTID_FAIL:-0}" = 1 ]; then exit 1; fi
      id=${2:-}
      if [ -f "${STUB_PCT_STATE:?}/ct/$id.conf" ]; then
        printf 'VMID %s already exists\n' "$id" >&2
        exit 2
      fi
      for taken in ${STUB_TAKEN_IDS:-}; do
        if [ "$taken" = "$id" ]; then printf 'VMID %s already exists\n' "$id" >&2; exit 2; fi
      done
      printf '%s\n' "$id"
      exit 0
    fi
    if [ "${STUB_PVESH_NEXTID_FAIL:-0}" = 1 ]; then exit 1; fi
    printf '%s\n' "${STUB_NEXTID:-100}"
    ;;
  *)
    printf 'unexpected pvesh call: %s %s\n' "$cmd" "$path" >&2
    exit 1
    ;;
esac
"""

PVEAM_STUB = r"""
if [ "${STUB_GUEST_MODE:-0}" = 1 ]; then exit 127; fi
if [ -n "${STUB_LOG:-}" ]; then printf 'pveam %s\n' "$*" >> "$STUB_LOG"; fi
cmd=${1:-}; shift || true
case "$cmd" in
  update)
    if [ "${STUB_PVEAM_UPDATE_FAIL:-0}" = 1 ]; then printf 'template list update failed\n' >&2; exit 1; fi
    exit 0
    ;;
  available)
    if [ "${STUB_PVEAM_AVAILABLE_FAIL:-0}" = 1 ]; then printf 'template list unavailable\n' >&2; exit 1; fi
    cat "${STUB_PVEAM_AVAILABLE_FILE:?}"
    exit 0
    ;;
  list)
    if [ "${STUB_PVEAM_LIST_FAIL:-0}" = 1 ]; then printf 'template list failed\n' >&2; exit 1; fi
    storage=${1:-}
    listed="${STUB_PCT_STATE:?}/templates-$storage"
    if [ -f "$listed" ]; then
      while IFS= read -r t; do
        [ -n "$t" ] || continue
        printf '%s:vztmpl/%s 134.00MB\n' "$storage" "$t"
      done < "$listed"
    fi
    exit 0
    ;;
  download)
    storage=${1:-}; template=${2:-}
    if [ "${STUB_PVEAM_DOWNLOAD_FAIL:-0}" = 1 ]; then printf 'download failed\n' >&2; exit 1; fi
    printf '%s\n' "$template" >> "${STUB_PCT_STATE:?}/templates-$storage"
    exit 0
    ;;
  *)
    printf 'unexpected pveam command: %s\n' "$cmd" >&2
    exit 1
    ;;
esac
"""

PCT_STUB = r"""
if [ "${STUB_GUEST_MODE:-0}" = 1 ]; then exit 127; fi
if [ -n "${STUB_LOG:-}" ]; then printf 'pct %s\n' "$*" >> "$STUB_LOG"; fi
task() {
  if [ -n "${STUB_TASKS_LOG:-}" ]; then printf '%s\n' "$1" >> "$STUB_TASKS_LOG"; fi
}
guest() {
  id=$1; g=$2
  shift 2
  cmd=${1:-}
  case "$cmd" in
    true) exit 0 ;;
    ip)
      if [ "${STUB_GUEST_NO_NETWORK:-0}" = 1 ]; then exit 0; fi
      printf 'default via 192.0.2.1 dev eth0\n'
      exit 0
      ;;
    hostname)
      printf '192.168.50.20 \n'
      exit 0
      ;;
    cat)
      rel=${2:-}
      case "$rel" in
        /root/aegis-waf/*)
          if [ -f "$g$rel" ]; then cat "$g$rel"; exit 0; fi
          exit 1
          ;;
        *) exit 1 ;;
      esac
      ;;
    env)
      shift
      case "$*" in
        *"apt-get update"*)
          if [ "${STUB_APT_UPDATE_FAIL:-0}" = 1 ]; then printf 'E: Could not get lock or reach archive\n' >&2; exit 1; fi
          exit 0
          ;;
        *"apt-get install"*)
          if [ "${STUB_APT_INSTALL_FAIL:-0}" = 1 ]; then printf 'E: Unable to locate package\n' >&2; exit 1; fi
          exit 0
          ;;
        *) exit 1 ;;
      esac
      ;;
    curl)
      if [ "${STUB_GET_DOCKER_DOWNLOAD_FAIL:-0}" = 1 ]; then exit 1; fi
      mkdir -p "$g/tmp"
      printf '#!/bin/sh\necho docker installer stub\n' > "$g/tmp/get-docker.sh"
      exit 0
      ;;
    sh)
      shift
      if [ "${1:-}" = "-c" ]; then
        shift
        case "${1:-}" in
          "test -e /root/aegis-waf")
            if [ -e "$g/root/aegis-waf" ]; then exit 0; fi
            exit 1
            ;;
          "test -s /tmp/get-docker.sh")
            if [ -s "$g/tmp/get-docker.sh" ]; then exit 0; fi
            exit 1
            ;;
          *) exit 1 ;;
        esac
      fi
      script=${1:-}
      shift || true
      case "$script" in
        /tmp/get-docker.sh)
          if [ "${STUB_GET_DOCKER_RUN_FAIL:-0}" = 1 ]; then printf 'E: docker install failed\n' >&2; exit 1; fi
          exit 0
          ;;
        /root/aegis-install.sh)
          case "${STUB_INNER_FAIL:-0}" in
            0) ;;
            1)
              mkdir -p "$g/root/aegis-waf/secrets"
              printf 'left-in-guest-placeholder-value-0123456789abcdef\n' > "$g/root/aegis-waf/secrets/bootstrap_secret"
              printf 'inner install failed after writing files\n' >&2
              exit 1
              ;;
            *)
              printf 'inner install failed before writing files\n' >&2
              exit 1
              ;;
          esac
          HOME="$g/root" STUB_GUEST_MODE=1 STUB_PVE_ETC=0 exec /bin/sh "$g$script" "$@"
          ;;
        *) exit 1 ;;
      esac
      ;;
    docker)
      if [ "${STUB_COMPOSE_MISSING:-0}" = 1 ]; then exit 1; fi
      exit 0
      ;;
    *)
      printf 'unexpected guest command: %s\n' "$cmd" >&2
      exit 1
      ;;
  esac
}
state="${STUB_PCT_STATE:?}"
cmd=${1:-}; shift || true
case "$cmd" in
  list)
    if [ "${STUB_PCT_LIST_FAIL:-0}" = 1 ]; then printf 'pct list failed\n' >&2; exit 1; fi
    printf 'VMID       Status     Lock         Name\n'
    for conf in "$state/ct"/*.conf; do
      [ -f "$conf" ] || continue
      id=$(basename "$conf" .conf)
      name=$(sed -n 's/^hostname: //p' "$conf" | head -n 1)
      st=$(cat "$state/ct/$id.status" 2>/dev/null || printf stopped)
      printf '%-10s %-10s %-12s %s\n' "$id" "$st" "" "$name"
    done
    exit 0
    ;;
  config)
    id=${1:-}
    if [ ! -f "$state/ct/$id.conf" ]; then
      printf "configuration file 'nodes/pve/lxc/%s.conf' does not exist\n" "$id" >&2
      exit 2
    fi
    cat "$state/ct/$id.conf"
    exit 0
    ;;
  status)
    id=${1:-}
    if [ ! -f "$state/ct/$id.conf" ]; then
      printf "container '%s' does not exist\n" "$id" >&2
      exit 2
    fi
    printf 'status: %s\n' "$(cat "$state/ct/$id.status" 2>/dev/null || printf stopped)"
    exit 0
    ;;
  create)
    id=${1:-}; template=${2:-}
    task "pct create $id $template $*"
    if [ -f "$state/ct/$id.conf" ]; then
      printf 'unable to create CT %s - already exists\n' "$id" >&2
      exit 1
    fi
    if [ "${STUB_PCT_CREATE_FAIL:-0}" = 1 ]; then
      printf 'TASK ERROR: unable to create CT %s - storage error\n' "$id" >&2
      exit 1
    fi
    shift 2 || true
    hostname=""; description=""; unprivileged=""; features=""; cores=""; memory=""; rootfs=""; net0=""; onboot=""; ostype=""
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --hostname) hostname=$2; shift 2 ;;
        --description) description=$2; shift 2 ;;
        --unprivileged) unprivileged=$2; shift 2 ;;
        --features) features=$2; shift 2 ;;
        --cores) cores=$2; shift 2 ;;
        --memory) memory=$2; shift 2 ;;
        --rootfs) rootfs=$2; shift 2 ;;
        --net0) net0=$2; shift 2 ;;
        --onboot) onboot=$2; shift 2 ;;
        --ostype) ostype=$2; shift 2 ;;
        *) shift ;;
      esac
    done
    mkdir -p "$state/ct" "$state/guest/$id/root" "$state/guest/$id/tmp"
    chmod 700 "$state/guest/$id" "$state/guest/$id/root" 2>/dev/null || true
    {
      printf 'hostname: %s\n' "$hostname"
      printf 'description: %s\n' "$description"
      printf 'unprivileged: %s\n' "$unprivileged"
      printf 'features: %s\n' "$features"
      printf 'cores: %s\n' "$cores"
      printf 'memory: %s\n' "$memory"
      printf 'rootfs: %s\n' "$rootfs"
      printf 'net0: %s\n' "$net0"
      printf 'onboot: %s\n' "$onboot"
      printf 'ostype: %s\n' "$ostype"
    } > "$state/ct/$id.conf"
    printf 'stopped\n' > "$state/ct/$id.status"
    if [ "${STUB_PCT_CREATE_FAIL_AFTER_WRITE:-0}" = 1 ]; then
      printf 'TASK ERROR: unable to create CT %s\n' "$id" >&2
      exit 1
    fi
    exit 0
    ;;
  start)
    id=${1:-}
    task "pct start $id"
    if [ ! -f "$state/ct/$id.conf" ]; then exit 2; fi
    if [ "${STUB_PCT_START_FAIL:-0}" = 1 ]; then
      printf 'TASK ERROR: unable to start CT %s\n' "$id" >&2
      exit 1
    fi
    if [ "${STUB_PCT_LOSE_MARKER:-0}" = 1 ]; then
      sed 's/Aegis WAF (created by the Aegis installer)/other container/' "$state/ct/$id.conf" > "$state/ct/$id.conf.tmp"
      mv "$state/ct/$id.conf.tmp" "$state/ct/$id.conf"
    fi
    printf 'running\n' > "$state/ct/$id.status"
    exit 0
    ;;
  stop)
    id=${1:-}
    task "pct stop $id"
    if [ -f "$state/ct/$id.conf" ]; then printf 'stopped\n' > "$state/ct/$id.status"; fi
    exit 0
    ;;
  destroy)
    id=${1:-}
    task "pct destroy $id"
    if [ ! -f "$state/ct/$id.conf" ]; then
      printf "container '%s' does not exist\n" "$id" >&2
      exit 2
    fi
    if [ "${STUB_PCT_DESTROY_FAIL:-0}" = 1 ]; then exit 1; fi
    rm -f "$state/ct/$id.conf" "$state/ct/$id.status"
    rm -rf "${state:?}/guest/$id"
    exit 0
    ;;
  push)
    id=${1:-}; src=${2:-}; dst=${3:-}
    task "pct push $id $src $dst $*"
    if [ ! -f "$state/ct/$id.conf" ]; then exit 2; fi
    if [ "${STUB_PCT_PUSH_FAIL:-0}" = 1 ]; then printf 'push failed\n' >&2; exit 1; fi
    shift 3 || true
    perms=0644
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --perms) perms=$2; shift 2 ;;
        *) shift ;;
      esac
    done
    g="$state/guest/$id"
    case "$dst" in
      /*) ;;
      *) printf 'bad destination\n' >&2; exit 1 ;;
    esac
    case "$dst" in
      *..*) printf 'bad destination\n' >&2; exit 1 ;;
    esac
    mkdir -p "$(dirname "$g$dst")"
    cp "$src" "$g$dst"
    chmod "$perms" "$g$dst"
    exit 0
    ;;
  exec)
    id=${1:-}; shift || true
    if [ "${1:-}" = "--" ]; then shift; fi
    if [ ! -f "$state/ct/$id.conf" ]; then
      printf "container '%s' does not exist\n" "$id" >&2
      exit 2
    fi
    if [ "$(cat "$state/ct/$id.status" 2>/dev/null || printf stopped)" != "running" ]; then
      printf "container '%s' not running!\n" "$id" >&2
      exit 2
    fi
    if [ "${STUB_PCT_EXEC_WAIT_FAIL:-0}" = 1 ] && [ "${1:-}" = "true" ]; then
      exit 1
    fi
    guest "$id" "$state/guest/$id" "$@"
    ;;
  *)
    printf 'unexpected pct command: %s\n' "$cmd" >&2
    exit 1
    ;;
esac
"""

CURL_STUB = r"""
if [ -n "${STUB_LOG:-}" ]; then printf 'curl %s\n' "$*" >> "$STUB_LOG"; fi
if [ -n "${STUB_ENV_LOG:-}" ]; then env >> "$STUB_ENV_LOG"; fi
out=""
wcode=""
url=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) out=$2; shift 2 ;;
    -w) wcode=$2; shift 2 ;;
    --proto | --connect-timeout | --max-time | -T) shift 2 ;;
    -*) shift ;;
    *) url=$1; shift ;;
  esac
done
if [ -n "${STUB_CURL_FAIL_MATCH:-}" ]; then
  case "$url" in
    *"$STUB_CURL_FAIL_MATCH"*)
      if [ -n "$wcode" ]; then printf '404'; fi
      printf 'curl: (22) The requested URL returned error: 404\n' >&2
      exit 22
      ;;
  esac
fi
case "$url" in
  *readyz*)
    if [ -n "$wcode" ]; then printf '200'; fi
    exit 0
    ;;
  *api.github.com/*/releases*)
    if [ -n "$out" ]; then cat "${STUB_RELEASES_FILE:?}" > "$out"; fi
    if [ -n "$wcode" ]; then printf '200'; fi
    exit 0
    ;;
  */scripts/install-proxmox.sh)
    if [ "${STUB_BAD_HELPER:-0}" = 1 ]; then
      if [ -n "$out" ]; then printf '#!/bin/sh\necho truncated\n' > "$out"; fi
    else
      if [ -n "$out" ]; then cp "${STUB_HELPER_SOURCE:?}" "$out"; fi
    fi
    if [ -n "$wcode" ]; then printf '200'; fi
    exit 0
    ;;
  */install.sh)
    if [ "${STUB_BAD_INSTALLER:-0}" = 1 ]; then
      if [ -n "$out" ]; then printf '#!/bin/sh\necho truncated\n' > "$out"; fi
    else
      if [ -n "$out" ]; then cp "${STUB_INSTALLER_SOURCE:?}" "$out"; fi
    fi
    if [ -n "$wcode" ]; then printf '200'; fi
    exit 0
    ;;
  */docs/deployment.md)
    if [ -n "$out" ]; then cat "${STUB_DEPLOY_DOC:?}" > "$out"; fi
    if [ -n "$wcode" ]; then printf '200'; fi
    exit 0
    ;;
  */compose.yaml)
    if [ -n "$out" ]; then cat "${STUB_COMPOSE_SOURCE:?}" > "$out"; fi
    if [ -n "$wcode" ]; then printf '200'; fi
    exit 0
    ;;
  *)
    if [ -n "$wcode" ]; then printf '404'; fi
    printf 'curl: (22) The requested URL returned error: 404 for %s\n' "$url" >&2
    exit 22
    ;;
esac
"""

DOCKER_STUB = r"""
if [ -n "${STUB_LOG:-}" ]; then printf 'docker %s\n' "$*" >> "$STUB_LOG"; fi
if [ -n "${STUB_ENV_LOG:-}" ]; then env >> "$STUB_ENV_LOG"; fi
case "${1:-}" in
  info) printf 'Server Version: stub\n'; exit 0 ;;
  inspect) printf 'healthy\n'; exit 0 ;;
  volume) exit 1 ;;
  compose)
    shift
    case "${1:-}" in
      version) printf 'Docker Compose version v2.29.0\n'; exit 0 ;;
      ps) printf 'stub-app-container\n'; exit 0 ;;
      pull) exit 0 ;;
      up) exit 0 ;;
      logs) printf 'aegis app log line\n'; exit 0 ;;
      *) exit 0 ;;
    esac
    ;;
  *) exit 0 ;;
esac
"""


class InstallProxmoxTests(unittest.TestCase):
    """install.sh and scripts/install-proxmox.sh on a stand-in Proxmox VE host."""

    def setUp(self):
        self._temp = tempfile.TemporaryDirectory(prefix="aegis-proxmox-test-")
        self.addCleanup(self._temp.cleanup)
        self.root = Path(self._temp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.tmp = self.root / "tmp"
        self.tmp.mkdir()
        self.log = self.root / "calls.log"
        self.env_log = self.root / "env.log"
        self.tasks_log = self.root / "tasks.log"
        self.state = self.root / "pct-state"
        (self.state / "ct").mkdir(parents=True)
        (self.state / "guest").mkdir()
        self.rootdir_file = self.root / "pvesm-rootdir.txt"
        self.write_rootdir(("local-lvm     lvmthin     active       100000000        10000000      90000000    10.00%",
                            "local             dir     active        50000000        10000000      40000000    20.00%"))
        self.vztmpl_file = self.root / "pvesm-vztmpl.txt"
        self.vztmpl_file.write_text(
            "local             dir     active        50000000        10000000      40000000    20.00%\n",
            encoding="utf-8",
        )
        self.available_file = self.root / "pveam-available.txt"
        self.available_file.write_text(
            "system          debian-11-standard_11.7-1_amd64.tar.zst\n"
            "system          debian-12-standard_12.7-1_amd64.tar.zst\n"
            "system          debian-13-standard_13.1-2_amd64.tar.zst\n"
            "system          debian-12-standard_12.7-1_arm64.tar.zst\n",
            encoding="utf-8",
        )
        self.releases_file = self.root / "releases.json"
        self.releases_file.write_text(
            json.dumps(
                [
                    {"tag_name": "v1.2.0", "draft": False, "prerelease": False},
                    {"tag_name": "v1.3.0-rc1", "draft": False, "prerelease": True},
                ]
            ),
            encoding="utf-8",
        )
        self.compose_fixture = ROOT / "compose.yaml"
        self.deploy_doc = ROOT / "docs" / "deployment.md"

    def write_rootdir(self, rows):
        self.rootdir_file.write_text("\n".join(rows) + "\n", encoding="utf-8")

    def write_stub(self, bin_dir, name, body):
        path = bin_dir / name
        path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
        path.chmod(0o755)

    def make_bin(self, include_docker=True, omit=()):
        bin_dir = Path(tempfile.mkdtemp(dir=self.root, prefix="bin-"))
        for name in REAL_TOOLS:
            os.symlink(find_real(name), bin_dir / name)
        self.write_stub(bin_dir, "cat", CAT_STUB.replace("@CAT@", find_real("cat")))
        self.write_stub(bin_dir, "ls", LS_STUB.replace("@LS@", find_real("ls")))
        self.write_stub(bin_dir, "sleep", SLEEP_STUB.replace("@SLEEP@", find_real("sleep")))
        self.write_stub(bin_dir, "id", ID_STUB)
        self.write_stub(bin_dir, "systemd-detect-virt", VIRT_STUB)
        self.write_stub(bin_dir, "uname", UNAME_STUB)
        self.write_stub(bin_dir, "df", DF_STUB)
        self.write_stub(bin_dir, "ip", IP_STUB)
        self.write_stub(bin_dir, "ss", SS_STUB)
        self.write_stub(bin_dir, "lsof", LSOF_STUB)
        self.write_stub(bin_dir, "curl", CURL_STUB)
        self.write_stub(bin_dir, "pveversion", PVEVERSION_STUB)
        self.write_stub(bin_dir, "pvesm", PVESM_STUB)
        self.write_stub(bin_dir, "pvesh", PVESH_STUB)
        self.write_stub(bin_dir, "pveam", PVEAM_STUB)
        self.write_stub(bin_dir, "pct", PCT_STUB)
        if include_docker:
            self.write_stub(bin_dir, "docker", DOCKER_STUB)
        for name in omit:
            path = bin_dir / name
            if path.exists():
                path.unlink()
        return bin_dir

    def base_env(self, bin_dir, extra=None):
        env = {
            "PATH": str(bin_dir),
            "HOME": str(self.home),
            "TMPDIR": str(self.tmp),
            "LC_ALL": "C",
            "STUB_LOG": str(self.log),
            "STUB_ENV_LOG": str(self.env_log),
            "STUB_TASKS_LOG": str(self.tasks_log),
            "STUB_PCT_STATE": str(self.state),
            "STUB_PVESM_ROOTDIR_FILE": str(self.rootdir_file),
            "STUB_PVESM_VZTMPl_FILE": str(self.vztmpl_file),
            "STUB_PVEAM_AVAILABLE_FILE": str(self.available_file),
            "STUB_RELEASES_FILE": str(self.releases_file),
            "STUB_COMPOSE_SOURCE": str(self.compose_fixture),
            "STUB_DEPLOY_DOC": str(self.deploy_doc),
            "STUB_HELPER_SOURCE": str(HELPER),
            "STUB_INSTALLER_SOURCE": str(SCRIPT),
            "STUB_SLEEP_ZERO": "1",
            "STUB_UID": "0",
            "STUB_PVE_ETC": "1",
            "STUB_VIRT": "none",
            "STUB_NEXTID": "105",
            "STUB_BRIDGES": "vmbr0",
        }
        if extra:
            env.update(extra)
        return env

    def run_script(self, *args, extra_env=None, include_docker=True, omit=(), timeout=90):
        env = self.base_env(self.make_bin(include_docker=include_docker, omit=omit), extra_env)
        return subprocess.run(
            ["/bin/sh", str(SCRIPT), *args],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            start_new_session=True,
            check=False,
        )

    def run_with_pty(self, args, answers, extra_env=None, timeout=60):
        env = self.base_env(self.make_bin(), extra_env)
        master, slave = pty.openpty()

        def setup():
            os.setsid()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

        process = subprocess.Popen(
            ["/bin/sh", str(SCRIPT), *args],
            stdin=slave,
            stdout=slave,
            stderr=slave,
            env=env,
            preexec_fn=setup,
            close_fds=True,
        )
        os.close(slave)
        output = b""
        pending = list(answers)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            ready, _, _ = select.select([master], [], [], 0.2)
            if ready:
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                output += chunk
                if pending and (b"[y/N]" in output or b"Enter a name [" in output):
                    prompt_marker = pending[0][0]
                    if prompt_marker.encode() in output:
                        os.write(master, pending[0][1])
                        pending.pop(0)
            elif process.poll() is not None:
                break
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)
        os.close(master)
        return process.returncode, output.decode("utf-8", errors="replace")

    def calls(self):
        return self.log.read_text(encoding="utf-8") if self.log.exists() else ""

    def tasks(self):
        return self.tasks_log.read_text(encoding="utf-8") if self.tasks_log.exists() else ""

    def guest_root(self, vmid):
        return self.state / "guest" / str(vmid)

    def secret_values(self, vmid):
        secrets = self.guest_root(vmid) / "root" / "aegis-waf" / "secrets"
        values = {}
        if secrets.is_dir():
            for path in secrets.iterdir():
                if path.is_file():
                    values[path.name] = path.read_text(encoding="utf-8").strip()
        return values

    def pct_conf(self, vmid):
        return (self.state / "ct" / f"{vmid}.conf").read_text(encoding="utf-8")

    def pct_status(self, vmid):
        path = self.state / "ct" / f"{vmid}.status"
        return path.read_text(encoding="utf-8").strip() if path.exists() else ""

    def seed_container(self, vmid, hostname="aegis-waf", description=DESCRIPTION, status="stopped"):
        (self.state / "ct").mkdir(parents=True, exist_ok=True)
        lines = [f"hostname: {hostname}"]
        if description:
            lines.append(f"description: {description}")
        lines.append("unprivileged: 1")
        (self.state / "ct" / f"{vmid}.conf").write_text("\n".join(lines) + "\n", encoding="utf-8")
        (self.state / "ct" / f"{vmid}.status").write_text(status + "\n", encoding="utf-8")
        guest = self.guest_root(vmid)
        (guest / "root").mkdir(parents=True, exist_ok=True)
        guest.chmod(0o700)
        (guest / "root").chmod(0o700)
        return guest

    def seed_installed_guest(self, vmid, status="running", with_code=True):
        guest = self.seed_container(vmid, status=status)
        app = guest / "root" / "aegis-waf"
        (app / "secrets").mkdir(parents=True, exist_ok=True)
        (app / "secrets").chmod(0o700)
        (app / ".env").write_text(
            "# Written by install.sh for Aegis latest.\n"
            f"AEGIS_IMAGE={IMAGE}:latest\n"
            "MANAGEMENT_PUBLISH=192.168.50.20:9090\n"
            "COMPOSE_FILE=compose.yaml:compose.management-tls.yaml\n",
            encoding="utf-8",
        )
        if with_code:
            code = "existing-setup-code-0123456789abcdef0123456789abcdef0123456789abcdef01"
            (app / "secrets" / "bootstrap_secret").write_text(code + "\n", encoding="utf-8")
            (app / "secrets" / "bootstrap_secret").chmod(0o444)
        return guest

    # --- Recognition and target selection ---

    def test_proxmox_host_gets_its_own_guest_by_default(self):
        result = self.run_script("--dry-run")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("A Proxmox VE host was found.", result.stdout)
        self.assertIn("container 105 named aegis-waf", result.stdout)
        self.assertIn("nothing is installed on this host and none of its settings change", result.stdout)
        self.assertNotIn("Docker is not installed", result.stderr)

    def test_debian_without_proxmox_gets_the_normal_install(self):
        result = self.run_script("--dry-run", extra_env={"STUB_PVE_ETC": "0"}, omit=("pveversion",))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("Proxmox VE host", result.stdout)
        self.assertIn("Dry run: nothing was downloaded, created or started.", result.stdout)
        self.assertIn("Folder:", result.stdout)

    def test_guest_on_proxmox_is_not_a_host(self):
        result = self.run_script("--dry-run", extra_env={"STUB_VIRT": "lxc"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("Proxmox VE host", result.stdout)
        self.assertIn("Dry run: nothing was downloaded, created or started.", result.stdout)

    def test_target_proxmox_runs_on_a_proxmox_host_that_is_a_virtual_machine(self):
        result = self.run_script("--target", "proxmox", "--dry-run", extra_env={"STUB_VIRT": "kvm"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("A Proxmox VE host was found.", result.stdout)
        self.assertIn("Dry run: nothing was created or changed.", result.stdout)
        self.assertNotIn("pct create", self.calls())

    def test_pveversion_failure_is_not_a_proxmox_host(self):
        result = self.run_script("--dry-run", extra_env={"STUB_PVEVERSION_FAIL": "1"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("A Proxmox VE host was found.", result.stdout)

    def test_target_proxmox_on_an_ordinary_computer_is_refused(self):
        result = self.run_script("--target", "proxmox", extra_env={"STUB_PVE_ETC": "0"}, omit=("pveversion",))
        self.assertEqual(result.returncode, 1)
        self.assertIn("not a Proxmox VE host", result.stderr)
        self.assertEqual(self.calls().count("pct create"), 0)

    def test_target_docker_on_a_proxmox_host_chooses_docker(self):
        result = self.run_script("--target", "docker", include_docker=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("Docker is not installed", result.stderr)
        self.assertNotIn("pct create", self.calls())
        self.assertNotIn("pvesm", self.calls())

    def test_proxmox_options_are_refused_for_docker(self):
        result = self.run_script("--target", "docker", "--vmid", "106", include_docker=False)
        self.assertEqual(result.returncode, 2)
        self.assertIn("apply to --target proxmox", result.stderr)

    def test_docker_only_options_are_refused_for_proxmox(self):
        for args in (("--http-port", "18080"), ("--local-only",), ("--dir", str(self.root / "x"))):
            with self.subTest(args=args):
                result = self.run_script("--yes", *args)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("apply to Docker", result.stderr)
                self.assertEqual(self.calls().count("pct create"), 0)

    def test_proxmox_options_validate_at_the_parse_boundary(self):
        for option, value in (
            ("--vmid", "0"),
            ("--vmid", "99"),
            ("--vmid", "abc"),
            ("--vmid", "0100"),
            ("--memory", "0"),
            ("--memory", "999999999"),
            ("--cores", "0"),
            ("--disk", "7"),
            ("--storage", "bad name"),
            ("--storage", "-x"),
            ("--bridge", "a" * 16),
        ):
            with self.subTest(option=option, value=value):
                result = self.run_script(option, value, "--dry-run")
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn(option, result.stderr)
                self.assertNotIn("Traceback", result.stderr)

    def test_proxmox_help_lists_the_options(self):
        result = self.run_script("--help")
        self.assertEqual(result.returncode, 0)
        for option in ("--target <platform>", "proxmox", "--vmid", "--storage", "--bridge", "--memory", "--cores", "--disk"):
            self.assertIn(option, result.stdout)

    # --- Dry run and plan ---

    def test_dry_run_shows_the_full_plan_and_changes_nothing(self):
        result = self.run_script("--dry-run", extra_env={"STUB_TAKES": "1"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Dry run: nothing was created or changed.", result.stdout)
        self.assertIn("Guest:     container 105 named aegis-waf", result.stdout)
        self.assertIn("Template:  debian-12-standard_12.7-1_amd64.tar.zst on storage local", result.stdout)
        self.assertIn("Disk:      10 GB on storage local-lvm", result.stdout)
        self.assertIn("Network:   bridge vmbr0, address by DHCP", result.stdout)
        self.assertIn("Limits:    2 CPU cores, 2048 MB memory, 10 GB disk", result.stdout)
        self.assertIn("Start:     automatic when this Proxmox VE host starts", result.stdout)
        self.assertIn("Rights:    unprivileged container, features nesting=1,keyctl=1 only", result.stdout)
        self.assertIn("Version:   latest", result.stdout)
        self.assertIn("Inside:    Docker from Docker's official installer, then install.sh with the same version", result.stdout)
        log = self.calls()
        for mutation in ("pct create", "pct start", "pct destroy", "pveam download", "pct push"):
            self.assertNotIn(mutation, log)
        self.assertIn("pvesm status --content rootdir", log)
        self.assertIn("pveam available --section system", log)
        self.assertFalse((self.home / "aegis-waf").exists())

    def test_help_and_bare_invocation_of_the_helper(self):
        env = self.base_env(self.make_bin())
        bare = subprocess.run(["/bin/sh", str(HELPER)], env=env, capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(bare.returncode, 2)
        self.assertIn("Usage: sh install-proxmox.sh", bare.stderr)
        helped = subprocess.run(["/bin/sh", str(HELPER), "--help"], env=env, capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(helped.returncode, 0, helped.stderr)
        self.assertIn("--vmid <id>", helped.stdout)
        self.assertNotIn("--file-ref", helped.stdout)
        unknown = subprocess.run(
            ["/bin/sh", str(HELPER), "--version", "latest", "--file-ref", "main", "--dry-run"],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(unknown.returncode, 2, unknown.stderr)
        self.assertIn("Unknown option: --file-ref.", unknown.stderr)

    # --- Selections and defaults ---

    def test_several_storages_and_bridges_without_a_terminal_use_the_default_and_say_which(self):
        result = self.run_script("--dry-run", extra_env={"STUB_BRIDGES": "vmbr0 vmbr1"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Several container storages have enough room (local-lvm, local)", result.stdout)
        self.assertIn("the default local-lvm is used", result.stdout)
        self.assertIn("Several network bridges exist (vmbr0, vmbr1)", result.stdout)
        self.assertIn("the default vmbr0 is used", result.stdout)
        self.assertIn("Disk:      10 GB on storage local-lvm", result.stdout)
        self.assertIn("Network:   bridge vmbr0", result.stdout)

    def test_several_storages_and_bridges_with_a_terminal_ask(self):
        returncode, output = self.run_with_pty(
            ["--dry-run", "--yes"],
            [
                ("Enter a name [", b"local\n"),
                ("Enter a name [", b"vmbr1\n"),
            ],
            extra_env={"STUB_BRIDGES": "vmbr0 vmbr1"},
        )
        self.assertEqual(returncode, 0, output)
        self.assertIn("Choose the storage for the container disk:", output)
        self.assertIn("Choose the network bridge:", output)
        self.assertIn("Disk:      10 GB on storage local", output)
        self.assertIn("Network:   bridge vmbr1", output)

    def test_explicit_storage_bridge_and_limits_are_used(self):
        result = self.run_script(
            "--dry-run",
            "--storage", "local",
            "--bridge", "vmbr1",
            "--memory", "4096",
            "--cores", "4",
            "--disk", "12",
            "--vmid", "200",
            extra_env={"STUB_BRIDGES": "vmbr0 vmbr1"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Guest:     container 200 named aegis-waf", result.stdout)
        self.assertIn("Disk:      12 GB on storage local", result.stdout)
        self.assertIn("Network:   bridge vmbr1, address by DHCP", result.stdout)
        self.assertIn("Limits:    4 CPU cores, 4096 MB memory, 12 GB disk", result.stdout)

    def test_unknown_storage_or_bridge_is_refused(self):
        with self.subTest(case="storage"):
            result = self.run_script("--dry-run", "--storage", "nope")
            self.assertEqual(result.returncode, 1)
            self.assertIn("not an active container storage", result.stderr)
        with self.subTest(case="bridge"):
            result = self.run_script("--dry-run", "--bridge", "vmbr9")
            self.assertEqual(result.returncode, 1)
            self.assertIn("not a network bridge", result.stderr)

    def test_no_storage_with_room_stops_before_anything_changes(self):
        self.write_rootdir(("local-lvm     lvmthin     active       100000000        99000000      1000000    99.00%",))
        result = self.run_script("--yes")
        self.assertEqual(result.returncode, 1)
        self.assertIn("No Proxmox VE storage can hold a 10 GB container disk", result.stderr)
        self.assertIn("11264 MB free is needed", result.stderr)
        self.assertNotIn("pct create", self.calls())

    def test_no_container_storage_at_all_has_its_own_message(self):
        self.write_rootdir(("",))
        result = self.run_script("--dry-run")
        self.assertEqual(result.returncode, 1)
        self.assertIn("No active Proxmox VE storage accepts container disks", result.stderr)

    def test_arm64_host_gets_the_arm64_template_and_an_unknown_arch_is_refused(self):
        result = self.run_script("--dry-run", extra_env={"STUB_ARCH": "aarch64"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("debian-12-standard_12.7-1_arm64.tar.zst", result.stdout)
        result = self.run_script("--dry-run", extra_env={"STUB_ARCH": "riscv64"})
        self.assertEqual(result.returncode, 1)
        self.assertIn("Aegis needs a 64-bit Proxmox VE host", result.stderr)

    def test_storage_with_too_little_room_for_an_explicit_disk_names_the_numbers(self):
        self.write_rootdir(("local-lvm     lvmthin     active       100000000        92000000      8000000    92.00%",))
        result = self.run_script("--dry-run", "--storage", "local-lvm")
        self.assertEqual(result.returncode, 1)
        self.assertIn("has 7812 MB free", result.stderr)
        self.assertIn("needs 11264 MB", result.stderr)

    def test_no_bridge_stops_before_anything_changes(self):
        result = self.run_script("--yes", extra_env={"STUB_BRIDGES": ""})
        self.assertEqual(result.returncode, 1)
        self.assertIn("No network bridge was found", result.stderr)
        self.assertNotIn("pct create", self.calls())

    def test_template_already_on_the_host_is_not_downloaded(self):
        (self.state / "templates-local").write_text("debian-12-standard_12.7-1_amd64.tar.zst\n", encoding="utf-8")
        result = self.run_script("--dry-run")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("(downloaded first)", result.stdout)
        self.assertNotIn("pveam download", self.calls())

    def test_missing_template_is_downloaded_first(self):
        result = self.run_script("--yes")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("(downloaded first)", result.stdout)
        self.assertIn("pveam download local debian-12-standard_12.7-1_amd64.tar.zst", self.calls())
        log = self.calls()
        self.assertLess(log.index("pveam download"), log.index("pct create"))

    def test_no_debian_template_stops(self):
        self.available_file.write_text("system          ubuntu-24.04-standard_24.04-2_amd64.tar.zst\n", encoding="utf-8")
        result = self.run_script("--dry-run")
        self.assertEqual(result.returncode, 1)
        self.assertIn("No Debian container template for amd64", result.stderr)

    def test_template_list_failure_stops_with_its_own_message(self):
        result = self.run_script("--dry-run", extra_env={"STUB_PVEAM_AVAILABLE_FAIL": "1"})
        self.assertEqual(result.returncode, 1)
        self.assertIn("Could not read the Proxmox VE container templates", result.stderr)

    def test_template_storage_failure_stops_with_its_own_message(self):
        self.vztmpl_file.write_text("", encoding="utf-8")
        result = self.run_script("--dry-run")
        self.assertEqual(result.returncode, 1)
        self.assertIn("No active Proxmox VE storage accepts container templates", result.stderr)

    def test_storage_list_failure_is_not_an_empty_list(self):
        result = self.run_script("--dry-run", extra_env={"STUB_PVESM_FAIL": "1"})
        self.assertEqual(result.returncode, 1)
        self.assertIn("Could not list the Proxmox VE storage", result.stderr)

    # --- Cluster and container ID ---

    def test_cluster_next_id_is_used_and_the_guest_is_created_on_this_node(self):
        result = self.run_script("--yes", extra_env={"STUB_NEXTID": "215"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("pvesh get /cluster/nextid", self.calls())
        log = self.calls()
        create_line = next(line for line in log.splitlines() if line.startswith("pct create "))
        self.assertTrue(create_line.startswith("pct create 215 "), create_line)
        for node_option in ("--node", "node="):
            self.assertNotIn(node_option, create_line)

    def test_explicit_vmid_is_checked_for_being_free(self):
        result = self.run_script("--dry-run", "--vmid", "200")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("pvesh get /cluster/nextid --vmid 200", self.calls())
        self.assertIn("container 200 named aegis-waf", result.stdout)

    def test_taken_vmid_is_refused_before_anything_changes(self):
        self.seed_container(200, hostname="web", description="")
        result = self.run_script("--yes", "--vmid", "200")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Container ID 200 cannot be used", result.stderr)
        self.assertNotIn("pct create", self.calls())

    # --- Existing guest ---

    def test_rerun_finds_the_existing_guest_and_shows_commands(self):
        self.seed_installed_guest(105, status="running")
        result = self.run_script("--yes")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Aegis is already installed in the Proxmox VE container 105", result.stdout)
        self.assertIn("Nothing was changed.", result.stdout)
        self.assertIn("Dashboard:  https://192.168.50.20:9090/", result.stdout)
        self.assertIn("Setup code: existing-setup-code-0123456789abcdef0123456789abcdef0123456789abcdef01", result.stdout)
        self.assertIn("Open a shell in the guest:\n  pct enter 105", result.stdout)
        self.assertIn("Update Aegis inside the guest:", result.stdout)
        self.assertIn("cd /root/aegis-waf && docker compose up -d --pull always --no-deps --wait app", result.stdout)
        self.assertIn("Remove the guest together with its Aegis data:\n  pct stop 105\n  pct destroy 105", result.stdout)
        log = self.calls()
        self.assertNotIn("pct create", log)
        self.assertNotIn("pct start", log)
        self.assertNotIn("pct destroy", log)
        self.assertNotIn("pveam", log)

    def test_rerun_with_a_stopped_guest_shows_how_to_start_it(self):
        self.seed_installed_guest(105, status="stopped")
        result = self.run_script("--yes")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("The container is stopped. Start it with:\n  pct start 105", result.stdout)
        self.assertIn("pct destroy 105", result.stdout)
        self.assertNotIn("Dashboard:", result.stdout)
        self.assertNotIn("pct create", self.calls())

    def test_a_container_named_aegis_waf_without_the_marker_is_not_ours(self):
        self.seed_container(105, hostname="aegis-waf", description="", status="running")
        result = self.run_script("--yes", extra_env={"STUB_NEXTID": "106"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("pct create 106 ", self.calls())
        log = self.calls()
        self.assertNotIn("pct destroy 105", log)
        self.assertNotIn("pct stop 105", log)
        self.assertNotIn("pct start 105", log)

    def test_existing_unrelated_guests_are_never_touched(self):
        self.seed_container(100, hostname="web", description="", status="running")
        self.seed_container(101, hostname="db", description="", status="stopped")
        result = self.run_script("--yes")
        self.assertEqual(result.returncode, 0, result.stderr)
        log = self.calls()
        for line in log.splitlines():
            for guest_id in ("100", "101"):
                self.assertFalse(
                    line.startswith(f"pct create {guest_id} ")
                    or line.startswith(f"pct start {guest_id}")
                    or line.startswith(f"pct stop {guest_id}")
                    or line.startswith(f"pct destroy {guest_id}")
                    or line.startswith(f"pct push {guest_id} ")
                    or line.startswith(f"pct exec {guest_id} "),
                    line,
                )

    # --- Full install and the contract with the guest ---

    def expect_successful_install(self, result, vmid="105"):
        self.assertEqual(result.returncode, 0, result.stderr)
        log = self.calls()
        create_line = next(line for line in log.splitlines() if line.startswith("pct create "))
        for part in (
            f"pct create {vmid} local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst",
            "--hostname aegis-waf",
            f"--description {DESCRIPTION}",
            "--ostype debian",
            "--unprivileged 1",
            "--features nesting=1,keyctl=1",
            "--cores 2",
            "--memory 2048",
            "--rootfs local-lvm:10",
            "--net0 name=eth0,bridge=vmbr0,ip=dhcp,type=veth",
            "--onboot 1",
        ):
            self.assertIn(part, create_line)
        self.assertNotIn("--password", create_line)
        self.assertNotIn("privileged 0", create_line)
        for forbidden in ("--mp", "--dev", "host=", "mount="):
            self.assertNotIn(forbidden, create_line)
        lines = log.splitlines()
        def index_of(prefix):
            return next(i for i, line in enumerate(lines) if line.startswith(prefix))
        self.assertLess(index_of("pct create"), index_of("pct start"))
        self.assertLess(index_of("pct start"), index_of("pct push "))
        self.assertLess(index_of("pct push "), index_of(f"pct exec {vmid} -- env DEBIAN_FRONTEND=noninteractive apt-get"))
        self.assertIn(f"pct push {vmid} ", log)
        self.assertIn("/root/aegis-install.sh --perms 0700", log)
        self.assertIn("apt-get update", log)
        self.assertIn("apt-get install -y -qq ca-certificates curl", log)
        self.assertIn("https://get.docker.com", log)
        self.assertIn("sh /tmp/get-docker.sh", log)
        self.assertIn(f"pct exec {vmid} -- sh /root/aegis-install.sh --version latest", log)
        # The guest's own install ran for real against the stand-ins.
        values = self.secret_values(vmid)
        self.assertEqual(sorted(values), ["bootstrap_secret", "database_url", "encryption_key", "postgres_password"])
        self.assertIn(f"Setup code: {values['bootstrap_secret']}", result.stdout)
        self.assertIn("Dashboard:  https://192.168.50.10:9090/", result.stdout)
        non_empty = [line for line in result.stdout.splitlines() if line.strip()]
        self.assertEqual(non_empty[-3], "Dashboard:  https://192.168.50.10:9090/")
        self.assertEqual(non_empty[-2], f"Setup code: {values['bootstrap_secret']}")
        # No secret in the process-argument log, the environment log or the task log.
        env_log = self.env_log.read_text(encoding="utf-8") if self.env_log.exists() else ""
        for name, value in values.items():
            self.assertNotIn(value, log, name)
            self.assertNotIn(value, env_log, name)
            self.assertNotIn(value, self.tasks(), name)
        # No secret in a world-readable file: the guest secrets folder and its
        # parent are 0700 and the files inside are mode 0444 only under them.
        secrets_dir = self.guest_root(vmid) / "root" / "aegis-waf" / "secrets"
        self.assertEqual(stat.S_IMODE(secrets_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((self.guest_root(vmid) / "root").stat().st_mode), 0o700)
        # Only Proxmox commands, read-only host queries and the guest's own
        # commands ran; nothing was installed or changed on the host itself.
        host_commands = ("pct ", "pvesm ", "pveam ", "pvesh ", "id ", "pveversion", "ip ", "ls ")
        host_text = "\n".join(
            line for line in log.splitlines()
            if line.startswith(host_commands) and not line.startswith("pct exec ")
        )
        for forbidden in (" apt-get", " dpkg", " systemctl", " iptables", "npm ", "pip ", "tee /etc", "sed -i /etc"):
            self.assertNotIn(forbidden, host_text)
        for mutating in ("pvesm set", "pvesm alloc", "pct set", "pvesh set", "pvesh create"):
            self.assertNotIn(mutating, host_text)
        return values

    def test_yes_installs_docker_and_aegis_inside_the_created_guest(self):
        result = self.run_script("--yes")
        self.expect_successful_install(result)

    def test_install_uses_the_chosen_options_in_the_pct_create_call(self):
        result = self.run_script(
            "--yes",
            "--vmid", "207",
            "--storage", "local",
            "--bridge", "vmbr1",
            "--memory", "4096",
            "--cores", "4",
            "--disk", "12",
            extra_env={"STUB_NEXTID": "207", "STUB_BRIDGES": "vmbr0 vmbr1"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        create_line = next(line for line in self.calls().splitlines() if line.startswith("pct create "))
        self.assertIn("pct create 207 local:vztmpl/", create_line)
        self.assertIn("--cores 4", create_line)
        self.assertIn("--memory 4096", create_line)
        self.assertIn("--rootfs local:12", create_line)
        self.assertIn("--net0 name=eth0,bridge=vmbr1,ip=dhcp,type=veth", create_line)

    def test_stable_version_uses_the_same_release_files_inside_the_guest(self):
        result = self.run_script("--yes", "--version", "stable")
        self.assertEqual(result.returncode, 0, result.stderr)
        log = self.calls()
        self.assertIn("/v1.2.0/scripts/install-proxmox.sh", log)
        self.assertIn("/v1.2.0/install.sh", log)
        self.assertIn("pct exec 105 -- sh /root/aegis-install.sh --version v1.2.0", log)
        self.assertIn(f"AEGIS_IMAGE={IMAGE}:v1.2.0", (self.guest_root(105) / "root" / "aegis-waf" / ".env").read_text(encoding="utf-8"))

    def test_confirmation_is_asked_once_and_no_terminal_needs_yes(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 1)
        self.assertIn("there is no terminal to ask", result.stderr.lower())
        self.assertIn("--yes", result.stderr)
        self.assertNotIn("pct create", self.calls())
        self.assertFalse((self.home / "aegis-waf").exists())

    def test_confirmation_rejects_no_and_accepts_yes_on_a_terminal(self):
        self.write_rootdir(("local-lvm     lvmthin     active       100000000        10000000      90000000    10.00%",))
        returncode, output = self.run_with_pty([], [("[y/N]", b"n\n")])
        self.assertEqual(returncode, 1, output)
        self.assertIn("Create the container and install Aegis in it? [y/N]", output)
        self.assertIn("Nothing was created.", output)
        self.assertNotIn("pct create", self.calls())
        if self.log.exists():
            self.log.unlink()
        for path in self.state.rglob("*"):
            if path.is_file():
                path.unlink()
        returncode, output = self.run_with_pty([], [("[y/N]", b"y\n")])
        self.assertEqual(returncode, 0, output)
        self.assertIn("Create the container and install Aegis in it? [y/N]", output)
        self.assertIn("pct create 105 ", self.calls())
        self.assertIn("Dashboard:", output)

    def test_guest_setup_uses_the_pushed_installer_and_shows_dashboard_and_code_last(self):
        result = self.run_script("--yes")
        self.assertEqual(result.returncode, 0, result.stderr)
        guest_installer = self.guest_root(105) / "root" / "aegis-install.sh"
        self.assertTrue(guest_installer.is_file())
        self.assertEqual(stat.S_IMODE(guest_installer.stat().st_mode), 0o700)
        self.assertEqual(guest_installer.read_bytes(), SCRIPT.read_bytes())

    def test_downloaded_helper_is_checked_before_it_runs(self):
        result = self.run_script("--yes", extra_env={"STUB_BAD_HELPER": "1"})
        self.assertEqual(result.returncode, 1)
        self.assertIn("downloaded Proxmox installer is incomplete or is not an Aegis release file", result.stderr)
        self.assertNotIn("pct create", self.calls())

    def test_downloaded_guest_installer_is_checked_before_it_is_pushed(self):
        result = self.run_script("--yes", extra_env={"STUB_BAD_INSTALLER": "1"})
        self.assertEqual(result.returncode, 1)
        self.assertIn("downloaded install.sh for the container is incomplete", result.stderr)
        self.assertNotIn("pct create", self.calls())

    # --- Failures halfway ---

    def test_break_before_the_guest_exists_removes_nothing(self):
        result = self.run_script("--yes", extra_env={"STUB_PCT_CREATE_FAIL": "1"})
        self.assertEqual(result.returncode, 1)
        self.assertIn("Could not create the container 105", result.stderr)
        self.assertNotIn("pct destroy", self.calls())

    def test_break_after_a_partial_create_removes_only_the_marked_guest(self):
        result = self.run_script("--yes", extra_env={"STUB_PCT_CREATE_FAIL_AFTER_WRITE": "1"})
        self.assertEqual(result.returncode, 1)
        self.assertIn("Could not create the container 105", result.stderr)
        log = self.calls()
        self.assertIn("pct destroy 105", log)
        self.assertIn("removed", result.stderr)
        self.assertEqual(self.pct_status(105), "")

    def test_break_at_start_removes_the_created_guest_and_says_so(self):
        result = self.run_script("--yes", extra_env={"STUB_PCT_START_FAIL": "1"})
        self.assertEqual(result.returncode, 1)
        self.assertIn("did not start", result.stderr)
        self.assertIn("The container 105 created by this run was removed", result.stderr)
        self.assertIn("pct destroy 105", self.calls())
        self.assertEqual(self.pct_status(105), "")

    def test_break_during_docker_install_removes_the_created_guest(self):
        for knob in ("STUB_APT_UPDATE_FAIL", "STUB_APT_INSTALL_FAIL", "STUB_GET_DOCKER_DOWNLOAD_FAIL", "STUB_GET_DOCKER_RUN_FAIL", "STUB_COMPOSE_MISSING"):
            with self.subTest(knob=knob):
                self.tearDown_state()
                result = self.run_script("--yes", extra_env={knob: "1"})
                self.assertEqual(result.returncode, 1, result.stderr)
                log = self.calls()
                self.assertIn("pct destroy 105", log)
                self.assertIn("The container 105 created by this run was removed", result.stderr)
                self.assertEqual(self.pct_status(105), "")
                self.assertNotIn("pct exec 105 -- sh /root/aegis-install.sh", log)

    def tearDown_state(self):
        for path in list(self.state.rglob("*")):
            if path.is_file():
                path.unlink()
        for directory in sorted((p for p in self.state.rglob("*") if p.is_dir()), reverse=True):
            if directory.name != "ct" and directory.name != "guest":
                directory.rmdir()
        for log in (self.log, self.env_log, self.tasks_log):
            if log.exists():
                log.unlink()

    def test_break_during_the_inner_install_with_files_left_keeps_the_guest(self):
        result = self.run_script("--yes", extra_env={"STUB_INNER_FAIL": "1"})
        self.assertEqual(result.returncode, 1)
        self.assertIn("did not finish", result.stderr)
        self.assertIn("left in place because it already holds Aegis files", result.stderr)
        log = self.calls()
        self.assertNotIn("pct destroy", log)
        self.assertNotIn("pct stop", log)
        self.assertIn("pct enter 105", result.stderr)

    def test_break_during_the_inner_install_before_files_removes_the_guest(self):
        result = self.run_script("--yes", extra_env={"STUB_INNER_FAIL": "2"})
        self.assertEqual(result.returncode, 1)
        self.assertIn("did not finish", result.stderr)
        self.assertIn("The container 105 created by this run was removed", result.stderr)
        self.assertIn("pct destroy 105", self.calls())
        self.assertEqual(self.pct_status(105), "")

    def test_cleanup_refuses_to_remove_a_container_that_lost_its_marker(self):
        result = self.run_script(
            "--yes",
            extra_env={"STUB_GET_DOCKER_RUN_FAIL": "1", "STUB_PCT_LOSE_MARKER": "1"},
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("does not carry the Aegis marker", result.stderr)
        self.assertNotIn("pct destroy", self.calls())
        self.assertIn("pct create 105 ", self.calls())

    def test_cleanup_reports_when_the_guest_cannot_be_removed(self):
        result = self.run_script("--yes", extra_env={"STUB_PCT_START_FAIL": "1", "STUB_PCT_DESTROY_FAIL": "1"})
        self.assertEqual(result.returncode, 1)
        self.assertIn("Could not remove the container 105 created by this run", result.stderr)

    def test_guest_that_never_gets_a_dhcp_address_is_removed(self):
        result = self.run_script("--yes", extra_env={"STUB_GUEST_NO_NETWORK": "1"})
        self.assertEqual(result.returncode, 1)
        self.assertIn("did not get a network address by DHCP", result.stderr)
        self.assertIn("pct destroy 105", self.calls())

    def test_failed_download_changes_nothing(self):
        result = self.run_script("--yes", extra_env={"STUB_CURL_FAIL_MATCH": "install-proxmox.sh"})
        self.assertEqual(result.returncode, 1)
        self.assertIn("Downloading", result.stderr)
        self.assertIn("failed", result.stderr)
        self.assertEqual(self.calls().count("pct create"), 0)

    def test_proxmox_read_failures_name_their_own_step(self):
        cases = (
            ("pct list failed", {"STUB_PCT_LIST_FAIL": "1"}, "Could not list the containers"),
            ("next id failed", {"STUB_PVESH_NEXTID_FAIL": "1"}, "Could not find the next free container ID"),
            ("template list failed", {"STUB_PVEAM_LIST_FAIL": "1"}, "Could not read the templates on storage local"),
        )
        for label, extra, message in cases:
            with self.subTest(case=label):
                self.tearDown_state()
                result = self.run_script("--dry-run", extra_env=extra)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(message, result.stderr)
                self.assertNotIn("pct create", self.calls())

    def test_push_failure_removes_the_created_guest(self):
        result = self.run_script("--yes", extra_env={"STUB_PCT_PUSH_FAIL": "1"})
        self.assertEqual(result.returncode, 1)
        self.assertIn("Could not copy install.sh into the container 105", result.stderr)
        self.assertIn("pct destroy 105", self.calls())
        self.assertNotIn("apt-get", self.calls())

    def test_guest_command_wait_times_out_with_a_bounded_loop(self):
        result = self.run_script("--yes", extra_env={"STUB_PCT_EXEC_WAIT_FAIL": "1"})
        self.assertEqual(result.returncode, 1)
        self.assertIn("did not accept commands within 30 seconds", result.stderr)
        self.assertIn("pct destroy 105", self.calls())
        sleeps = [line for line in self.calls().splitlines() if line.startswith("sleep ")]
        self.assertLessEqual(len(sleeps), 31)


if __name__ == "__main__":
    unittest.main()
