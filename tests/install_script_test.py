#!/usr/bin/env python3
"""Self-test for install.sh with stand-in docker, kubectl, oc, curl and network tools.

The script runs through the checks, port handling, downloaded files, key
creation, start-and-wait, existing installation handling, Docker and cluster
target selection, cluster preflight checks, confirmation, OKD detection and
every negative path without touching a real Docker daemon, cluster or network.
"""
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import select
import shutil
import stat
import subprocess
import sys
import tempfile
import termios
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "install.sh"
BOOTSTRAP = ROOT / "scripts" / "bootstrap-secrets.py"
IMAGE = "ghcr.io/nextgridit-team/aegis-waf"
HEX64 = re.compile(r"^[0-9a-f]{64}$")
URLSAFE64 = re.compile(r"^[A-Za-z0-9_-]{64}$")
BASE64_32 = re.compile(r"^[A-Za-z0-9+/]{43}=$")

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
    "ls",
    "mkdir",
    "mktemp",
    "mv",
    "od",
    "rm",
    "rmdir",
    "sed",
    "tail",
    "tr",
)

DOCKER_STUB = """
if [ -n "${STUB_LOG:-}" ]; then printf 'docker %s\\n' "$*" >> "$STUB_LOG"; fi
if [ -n "${STUB_ENV_LOG:-}" ]; then env >> "$STUB_ENV_LOG"; fi
case "${1:-}" in
  info)
    case "${STUB_DOCKER_MODE:-ok}" in
      permission) echo "permission denied while trying to connect to the Docker API" >&2; exit 1 ;;
      not-running) echo "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?" >&2; exit 1 ;;
      *) echo "Server Version: stub"; exit 0 ;;
    esac
    ;;
  compose)
    shift
    case "${1:-}" in
      version)
        if [ "${STUB_COMPOSE:-ok}" = "ok" ]; then echo "Docker Compose version v2.29.0"; exit 0; fi
        exit 1
        ;;
      ps)
        if [ "${STUB_HEALTH:-healthy}" = "missing" ]; then exit 0; fi
        echo "stub-app-container"
        exit 0
        ;;
      up)
        if [ -n "${STUB_IMAGE_STATE:-}" ]; then
          case " $* " in
            *" --pull always "*) printf 'current\\n' > "$STUB_IMAGE_STATE" ;;
          esac
        fi
        if [ "${STUB_UP:-ok}" = "fail" ]; then
          echo "Error response from daemon: pull access denied for aegis-waf" >&2
          exit 1
        fi
        echo "Container aegis-db Healthy"
        echo "Container aegis-app Started"
        exit 0
        ;;
      pull)
        shift
        pull_service="${1:-all}"
        if [ -n "${STUB_PULL_FAIL_TIMES:-}" ]; then
          case "${STUB_PULL_FAIL_SERVICE:-any}" in
            any|"$pull_service")
              pull_counter="${STUB_COUNTER_DIR:?}/docker-pull-${pull_service}"
              pull_count=0
              if [ -f "$pull_counter" ]; then pull_count=$(cat "$pull_counter"); fi
              pull_count=$((pull_count + 1))
              echo "$pull_count" > "$pull_counter"
              if [ "$pull_count" -le "$STUB_PULL_FAIL_TIMES" ]; then
                case "${STUB_PULL_FAIL_MODE:-transient}" in
                  limit)
                    echo "Error response from daemon: toomanyrequests: You have reached your pull rate limit." >&2
                    ;;
                  missing)
                    if [ "$pull_service" = "db" ]; then
                      echo "manifest for postgres:18-alpine not found: manifest unknown" >&2
                    else
                      echo "failed to resolve reference ghcr.io/nextgridit-team/aegis-waf:no-such-tag: not found" >&2
                    fi
                    ;;
                  disk)
                    echo "Error response from daemon: write /var/lib/docker/tmp/pull: no space left on device" >&2
                    ;;
                  *)
                    echo "Error response from daemon: Get https://registry-1.docker.io/v2/: authentication required" >&2
                    ;;
                esac
                exit 1
              fi
              ;;
          esac
        fi
        echo "$pull_service Image pulled"
        exit 0
        ;;
      logs)
        echo "aegis app log line"
        exit 0
        ;;
      *) exit 0 ;;
    esac
    ;;
  volume)
    if [ "${2:-}" = "inspect" ] && [ -n "${STUB_VOLUME:-}" ] && [ "${3:-}" = "$STUB_VOLUME" ]; then exit 0; fi
    exit 1
    ;;
  inspect)
    case "${STUB_HEALTH:-healthy}" in
      missing) exit 1 ;;
      unhealthy) echo "unhealthy" ;;
      *) echo "healthy" ;;
    esac
    exit 0
    ;;
  *) exit 0 ;;
esac
"""

WGET_STUB = """
if [ -n "${STUB_LOG:-}" ]; then echo "wget $*" >> "$STUB_LOG"; fi
out=""
url=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -q) shift ;;
    -O) out=$2; shift 2 ;;
    -T) shift 2 ;;
    -*) echo "wget: unrecognized option: $1" >&2; exit 1 ;;
    *) url=$1; shift ;;
  esac
done
if [ -n "${STUB_FAIL_STATUS:-}" ]; then
  case "$url" in
    *readyz*) ;;
    *"${STUB_FAIL_MATCH:-}"*)
      counter_file="${STUB_COUNTER_DIR:?}/wget-${url##*/}"
      count=0
      if [ -f "$counter_file" ]; then count=$(cat "$counter_file"); fi
      count=$((count + 1))
      echo "$count" > "$counter_file"
      if [ "$count" -le "${STUB_FAIL_TIMES:-1}" ]; then
        if [ -n "${STUB_FAIL_BODY:-}" ] && [ -n "$out" ] && [ "$out" != "-" ]; then echo "partly written body" > "$out"; fi
        if [ "$STUB_FAIL_STATUS" = "connection" ]; then
          echo "wget: can't connect to remote host: Connection refused" >&2
          exit 1
        fi
        case "$STUB_FAIL_STATUS" in
          404) echo "wget: server returned error: HTTP/1.1 404 Not Found" >&2 ;;
          503) echo "wget: server returned error: HTTP/1.1 503 Service Unavailable" >&2 ;;
          *) echo "wget: server returned error: HTTP/1.1 $STUB_FAIL_STATUS Error" >&2 ;;
        esac
        exit 1
      fi
      ;;
  esac
fi
case "$url" in
  *api.github.com/*/releases*)
    if [ -n "${STUB_RELEASES_FILE:-}" ] && [ -f "$STUB_RELEASES_FILE" ]; then
      cat "$STUB_RELEASES_FILE" > "$out"
    else
      printf '[]' > "$out"
    fi
    exit 0
    ;;
  *docs/deployment.md*)
    if [ "${STUB_DOCS:-auto}" = "old" ]; then
      text="MANAGEMENT_TLS true for stored certificates."
    else
      text="Set MANAGEMENT_TLS=auto for HTTPS with the self-signed fallback."
    fi
    if [ -n "$out" ] && [ "$out" != "-" ]; then
      echo "$text" > "$out"
    else
      echo "$text"
    fi
    exit 0
    ;;
  *readyz*)
    if [ "${STUB_READY:-ok}" = "ok" ]; then exit 0; fi
    exit 1
    ;;
  *compose.yaml*)
    cp "$STUB_COMPOSE_SOURCE" "$out"
    exit 0
    ;;
  *deploy/*)
    case "${STUB_DEPLOY_MODE:-ok}" in
      fail) exit 1 ;;
      empty) : > "$out"; exit 0 ;;
      broken) echo "not a manifest" > "$out"; exit 0 ;;
    esac
    rel=${url#*/deploy/}
    cp "$STUB_DEPLOY_SOURCE/deploy/$rel" "$out"
    exit 0
    ;;
  *) exit 1 ;;
esac
"""

SLEEP_STUB = """
if [ -n "${STUB_LOG:-}" ]; then echo "sleep $*" >> "$STUB_LOG"; fi
if [ "${STUB_SLEEP_ZERO:-}" = "1" ]; then exit 0; fi
exec @SLEEP@ "$@"
"""

CURL_STUB = """
if [ -n "${STUB_LOG:-}" ]; then echo "curl $*" >> "$STUB_LOG"; fi
out=""
url=""
wcode=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) out=$2; shift 2 ;;
    -w) wcode=$2; shift 2 ;;
    -*) shift ;;
    *) url=$1; shift ;;
  esac
done
if [ -n "${STUB_FAIL_STATUS:-}" ]; then
  case "$url" in
    *readyz*) ;;
    *"${STUB_FAIL_MATCH:-}"*)
      counter_file="${STUB_COUNTER_DIR:?}/curl-${url##*/}"
      count=0
      if [ -f "$counter_file" ]; then count=$(cat "$counter_file"); fi
      count=$((count + 1))
      echo "$count" > "$counter_file"
      if [ "$count" -le "${STUB_FAIL_TIMES:-1}" ]; then
        if [ -n "${STUB_FAIL_BODY:-}" ] && [ -n "$out" ]; then echo "partly written body" > "$out"; fi
        if [ "$STUB_FAIL_STATUS" = "connection" ]; then
          echo "curl: (7) Failed to connect: Connection refused" >&2
          exit "${STUB_FAIL_RC:-7}"
        fi
        if [ -n "$wcode" ]; then printf '%s' "$STUB_FAIL_STATUS"; fi
        echo "curl: (22) The requested URL returned error: $STUB_FAIL_STATUS" >&2
        exit "${STUB_FAIL_RC:-22}"
      fi
      ;;
  esac
fi
case "$url" in
  *api.github.com/*/releases*)
    if [ -n "${STUB_RELEASES_FILE:-}" ] && [ -f "$STUB_RELEASES_FILE" ]; then
      cat "$STUB_RELEASES_FILE" > "$out"
    else
      printf '[]' > "$out"
    fi
    if [ -n "$wcode" ]; then printf '%s' 200; fi
    exit 0
    ;;
  *docs/deployment.md*)
    if [ "${STUB_DOCS:-auto}" = "old" ]; then
      text="MANAGEMENT_TLS true for stored certificates."
    else
      text="Set MANAGEMENT_TLS=auto for HTTPS with the self-signed fallback."
    fi
    if [ -n "$out" ]; then echo "$text" > "$out"; else echo "$text"; fi
    if [ -n "$wcode" ]; then printf '%s' 200; fi
    exit 0
    ;;
  *readyz*)
    if [ "${STUB_READY:-ok}" = "ok" ]; then exit 0; fi
    exit 1
    ;;
  *compose.yaml*)
    case "${STUB_CURL_MODE:-ok}" in
      half)
        head -c 400 "$STUB_COMPOSE_SOURCE" > "$out"
        echo "curl: (18) transfer closed with outstanding read data remaining" >&2
        exit 18
        ;;
      empty)
        : > "$out"
        if [ -n "$wcode" ]; then printf '%s' 200; fi
        exit 0
        ;;
      *)
        cp "$STUB_COMPOSE_SOURCE" "$out"
        if [ -n "$wcode" ]; then printf '%s' 200; fi
        exit 0
        ;;
    esac
    ;;
  *deploy/*)
    case "${STUB_DEPLOY_MODE:-ok}" in
      fail) exit 1 ;;
      empty) : > "$out"; if [ -n "$wcode" ]; then printf '%s' 200; fi; exit 0 ;;
      broken) echo "not a manifest" > "$out"; if [ -n "$wcode" ]; then printf '%s' 200; fi; exit 0 ;;
    esac
    rel=${url#*/deploy/}
    cp "$STUB_DEPLOY_SOURCE/deploy/$rel" "$out"
    if [ -n "$wcode" ]; then printf '%s' 200; fi
    exit 0
    ;;
  *) exit 1 ;;
esac
"""

IP_STUB = """
if [ -n "${STUB_LOG:-}" ]; then printf 'ip %s\\n' "$*" >> "$STUB_LOG"; fi
iface() { printf '2: %s: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\\n' "$1"; }
addr() { printf '    inet %s brd 0.0.0.0 scope global %s\\n' "$2" "$1"; }
case "${STUB_IP_MODE:-lan}" in
  lan)
    iface eth0
    addr eth0 192.168.50.10/24
    ;;
  public)
    iface eth0
    addr eth0 203.0.113.10/24
    ;;
  both)
    iface eth0
    addr eth0 192.168.50.10/24
    iface eth1
    addr eth1 203.0.113.10/24
    ;;
  none)
    iface lo
    addr lo 127.0.0.1/8
    iface docker0
    addr docker0 172.17.0.1/16
    ;;
esac
exit 0
"""

SS_STUB = """
if [ -n "${STUB_LOG:-}" ]; then printf 'ss %s\\n' "$*" >> "$STUB_LOG"; fi
case " $* " in
  *" -ltnH "* | *" -ltnpH "*)
    for p in ${STUB_BUSY_PORTS:-}; do
      printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:*\\n' "$p"
    done
    ;;
esac
exit 0
"""

LSOF_STUB = """
if [ -n "${STUB_LOG:-}" ]; then printf 'lsof %s\\n' "$*" >> "$STUB_LOG"; fi
port=""
for arg in "$@"; do
  case "$arg" in
    -iTCP:*) port=${arg#-iTCP:} ;;
  esac
done
case " ${STUB_BUSY_PORTS:-} " in
  *" $port "*)
    if [ -n "${STUB_PORT_OWNER:-}" ]; then
      printf 'c%s\\n' "$STUB_PORT_OWNER"
      exit 0
    fi
    ;;
esac
exit 1
"""

UNAME_STUB = """
case "${1:-}" in
  -s) printf '%s\\n' "${STUB_OS:-Linux}" ;;
  -m) printf '%s\\n' "${STUB_ARCH:-x86_64}" ;;
  *) printf 'Linux\\n' ;;
esac
"""

DF_STUB = """
printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\\n'
printf 'stub 100000000 1000 %s 1%% /\\n' "${STUB_DF_KB:-50000000}"
"""

IFCONFIG_STUB = """
case "${STUB_IFCONFIG_STYLE:-mac}:${STUB_IP_MODE:-lan}" in
  mac:lan)
    printf 'eth0: flags=4163<UP,BROADCAST,RUNNING>  mtu 1500\\n'
    printf '        inet 192.168.50.10  netmask 255.255.255.0  broadcast 192.168.50.255\\n'
    ;;
  busybox:lan)
    printf 'eth0      Link encap:Ethernet  HWaddr 00:11:22:33:44:55\\n'
    printf '          inet addr:192.168.60.20  Bcast:192.168.60.255  Mask:255.255.255.0\\n'
    ;;
  *:none)
    printf 'lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\\n'
    printf '        inet 127.0.0.1  netmask 255.0.0.0\\n'
    ;;
esac
exit 0
"""

CAT_STUB = r"""
case "${1:-}" in
  /proc/cpuinfo | /proc/device-tree/model)
    if [ -n "${STUB_CPUINFO:-}" ]; then
      printf '%s\n' "$STUB_CPUINFO"
      exit 0
    fi
    ;;
  /proc/meminfo)
    if [ -n "${STUB_MEM_KB:-}" ]; then
      printf 'MemTotal:       %s kB\n' "$STUB_MEM_KB"
      exit 0
    fi
    ;;
esac
exec @CAT@ "$@"
"""


CLI_STUB = r"""
if [ -n "${STUB_LOG:-}" ]; then printf '@CLI@ %s\n' "$*" >> "$STUB_LOG"; fi
if [ -n "${STUB_ENV_LOG:-}" ]; then env >> "$STUB_ENV_LOG"; fi
ns=""
from_files=""
output=""
pos=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -n|--namespace) ns=$2; shift 2 ;;
    --namespace=*) ns=${1#*=}; shift ;;
    -o|--output) output=$2; shift 2 ;;
    --from-file=*) from_files="$from_files ${1#*=}"; shift ;;
    --*) shift ;;
    -*) shift ;;
    *) pos="$pos $1"; shift ;;
  esac
done
set -- $pos
cmd1=${1:-}
cmd2=${2:-}
case "$cmd1" in
  config)
    case "$cmd2" in
      current-context) printf '%s\n' "${STUB_CLUSTER_CONTEXT-test-context}"; exit 0 ;;
      view) printf '%s' "${STUB_CLUSTER_NAME-test-cluster}"; exit 0 ;;
    esac
    exit 0
    ;;
  api-versions)
    if [ "${STUB_CLUSTER_MODE:-reachable}" = "unreachable" ]; then exit 1; fi
    printf 'v1\napps/v1\nnetworking.k8s.io/v1\n'
    if [ "${STUB_CLUSTER_KIND:-kubernetes}" = "openshift" ]; then
      printf 'project.openshift.io/v1\nroute.openshift.io/v1\nsecurity.openshift.io/v1\n'
    fi
    exit 0
    ;;
  get)
    case "$cmd2" in
      namespace)
        if [ "${STUB_NAMESPACE_EXISTS:-0}" = "1" ]; then exit 0; fi
        exit 1
        ;;
      deployment)
        if [ "${STUB_DEPLOYMENT_EXISTS:-0}" = "1" ]; then exit 0; fi
        exit 1
        ;;
      secret)
        if [ "${STUB_SECRET_EXISTS:-0}" != "1" ]; then exit 1; fi
        case "$output" in
          *data.*)
            key=${output#*.data.}
            key=${key%?}
            if [ -n "${STUB_SECRET_DIR:-}" ] && [ -f "$STUB_SECRET_DIR/$key" ]; then
              base64 < "$STUB_SECRET_DIR/$key" | tr -d '\n'
            fi
            exit 0
            ;;
        esac
        exit 0
        ;;
      storageclass)
        if [ "${STUB_STORAGE_CLASS_DENIED:-0}" = "1" ]; then
          printf 'Error from server (Forbidden)\n' >&2
          exit 1
        fi
        if [ "${STUB_NO_DEFAULT_STORAGE_CLASS:-0}" = "1" ]; then
          printf 'standard false false\n'
        else
          printf 'standard true false\n'
        fi
        exit 0
        ;;
      pods)
        printf 'NAME READY STATUS\naegis-waf-test 1/1 Running\n'
        exit 0
        ;;
    esac
    exit 1
    ;;
  auth)
    if [ "${STUB_DENY_RESOURCE:-}" = "${4:-}" ]; then
      printf 'no\n'
    else
      printf 'yes\n'
    fi
    exit 0
    ;;
  create)
    if [ "${STUB_NAMESPACE_CREATE_FAIL:-0}" = "1" ] && [ "$cmd2" = "namespace" ]; then
      printf 'Error from server (Forbidden)\n' >&2
      exit 1
    fi
    if [ "${STUB_SECRET_CREATE_FAIL:-0}" = "1" ] && [ "$cmd2" = "secret" ]; then
      printf 'Error from server (Forbidden)\n' >&2
      exit 1
    fi
    if [ "$cmd2" = "secret" ]; then
      for entry in $from_files; do
        case "$entry" in
          *=*) path=${entry#*=} ;;
          *) path=$entry ;;
        esac
        if [ ! -e "$path" ]; then
          printf 'error: missing secrets file\n' >&2
          exit 1
        fi
      done
    fi
    printf 'created\n'
    exit 0
    ;;
  new-project)
    if [ "${STUB_NAMESPACE_CREATE_FAIL:-0}" = "1" ]; then
      printf 'Error from server (Forbidden)\n' >&2
      exit 1
    fi
    printf 'Now using project aegis-waf\n'
    exit 0
    ;;
  apply)
    if [ "${STUB_APPLY_FAIL:-0}" = "1" ]; then
      printf 'error: apply failed\n' >&2
      exit 1
    fi
    if [ ! -d "$cmd2" ]; then
      printf 'error: missing deployment folder %s\n' "$cmd2" >&2
      exit 1
    fi
    printf 'applied\n'
    exit 0
    ;;
  rollout)
    if [ "${STUB_ROLLOUT_FAIL:-0}" = "1" ]; then
      printf 'error: rollout did not finish\n' >&2
      exit 1
    fi
    printf 'rollout done\n'
    exit 0
    ;;
  logs)
    printf 'aegis cluster log line\n'
    exit 0
    ;;
  *) exit 0 ;;
esac
"""


def find_real(name):
    found = shutil.which(name)
    if found is None:
        raise RuntimeError(f"required host tool {name!r} not found")
    return found


class InstallScriptTests(unittest.TestCase):
    """The install script passes every check and leaves a correct folder."""

    def setUp(self):
        self._temp = tempfile.TemporaryDirectory(prefix="aegis-install-test-")
        self.addCleanup(self._temp.cleanup)
        self.root = Path(self._temp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.tmp = self.root / "tmp"
        self.tmp.mkdir()
        self.log = self.root / "calls.log"
        self.env_log = self.root / "env.log"
        self.fixture = self.root / "fixture-compose.yaml"
        self.fixture.write_bytes((ROOT / "compose.yaml").read_bytes())
        self.default_releases = self.root / "releases-default.json"
        self.default_releases.write_text(
            json.dumps(
                [
                    {"tag_name": "v1.0.0-rc8", "draft": False, "prerelease": True},
                    {"tag_name": "v0.1.0-rc1", "draft": False, "prerelease": False},
                ]
            ),
            encoding="utf-8",
        )
        self.script_text = SCRIPT.read_text(encoding="utf-8")

    def releases_fixture(self, *releases):
        path = Path(tempfile.mkdtemp(dir=self.root, prefix="releases-")) / "releases.json"
        path.write_text(json.dumps(list(releases)), encoding="utf-8")
        return path

    def write_stub(self, bin_dir, name, body):
        path = bin_dir / name
        path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
        path.chmod(0o755)

    def make_bin(self, include_docker=True, include_ip=True, include_ifconfig=False, omit=(), include_kubectl=False, include_oc=False):
        bin_dir = Path(tempfile.mkdtemp(dir=self.root, prefix="bin-"))
        for name in REAL_TOOLS:
            os.symlink(find_real(name), bin_dir / name)
        self.write_stub(bin_dir, "cat", CAT_STUB.replace("@CAT@", find_real("cat")))
        self.write_stub(bin_dir, "sleep", SLEEP_STUB.replace("@SLEEP@", find_real("sleep")))
        stubs = (
            ("docker", DOCKER_STUB),
            ("curl", CURL_STUB),
            ("wget", WGET_STUB),
            ("ss", SS_STUB),
            ("lsof", LSOF_STUB),
            ("uname", UNAME_STUB),
            ("df", DF_STUB),
        )
        for name, body in stubs:
            if name == "docker" and not include_docker:
                continue
            if name in omit:
                continue
            self.write_stub(bin_dir, name, body)
        if include_kubectl:
            self.write_stub(bin_dir, "kubectl", CLI_STUB.replace("@CLI@", "kubectl"))
        if include_oc:
            self.write_stub(bin_dir, "oc", CLI_STUB.replace("@CLI@", "oc"))
        if include_ip:
            self.write_stub(bin_dir, "ip", IP_STUB)
        if include_ifconfig:
            self.write_stub(bin_dir, "ifconfig", IFCONFIG_STUB)
        return bin_dir

    def base_env(self, bin_dir, extra=None):
        counters = Path(tempfile.mkdtemp(dir=self.root, prefix="counters-"))
        env = {
            "PATH": str(bin_dir),
            "HOME": str(self.home),
            "STUB_COUNTER_DIR": str(counters),
            "TMPDIR": str(self.tmp),
            "LC_ALL": "C",
            "STUB_LOG": str(self.log),
            "STUB_ENV_LOG": str(self.env_log),
            "STUB_COMPOSE_SOURCE": str(self.fixture),
            "STUB_DEPLOY_SOURCE": str(ROOT),
            "STUB_RELEASES_FILE": str(self.default_releases),
        }
        if extra:
            env.update(extra)
        return env

    def run_script(
        self,
        *args,
        extra_env=None,
        include_docker=True,
        include_ip=True,
        include_ifconfig=False,
        include_kubectl=False,
        include_oc=False,
        omit=(),
        timeout=60,
    ):
        env = self.base_env(
            self.make_bin(include_docker, include_ip, include_ifconfig, omit, include_kubectl, include_oc),
            extra_env,
        )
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

    def run_piped(self, text, extra_env=None, timeout=60):
        env = self.base_env(self.make_bin(), extra_env)
        return subprocess.run(
            ["/bin/sh"],
            input=text,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            start_new_session=True,
            check=False,
        )

    def snapshot(self, directory):
        items = {}
        for path in sorted(Path(directory).rglob("*")):
            rel = str(path.relative_to(directory))
            mode = stat.S_IMODE(path.stat().st_mode)
            if path.is_dir():
                items[rel] = ("dir", mode)
            else:
                items[rel] = ("file", mode, hashlib.sha256(path.read_bytes()).hexdigest())
        return items

    def check_secret_bundle(self, directory):
        secrets = Path(directory) / "secrets"
        self.assertTrue(secrets.is_dir(), f"{secrets} is missing")
        self.assertEqual(stat.S_IMODE(secrets.stat().st_mode), 0o700)
        names = sorted(p.name for p in secrets.iterdir())
        self.assertEqual(names, ["bootstrap_secret", "database_url", "encryption_key", "postgres_password"])
        values = {}
        for name in names:
            path = secrets / name
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o444, name)
            text = path.read_text(encoding="utf-8")
            self.assertTrue(text.endswith("\n"), name)
            self.assertEqual(text.count("\n"), 1, name)
            values[name] = text[:-1]
        self.assertRegex(values["postgres_password"], HEX64)
        expected_url = f"postgres://aegis_waf:{values['postgres_password']}@db:5432/aegis_waf?sslmode=disable"
        self.assertEqual(values["database_url"], expected_url)
        self.assertRegex(values["encryption_key"], BASE64_32)
        self.assertEqual(len(base64.b64decode(values["encryption_key"], validate=True)), 32)
        self.assertRegex(values["bootstrap_secret"], URLSAFE64)
        return values

    def reference_bootstrap(self):
        work = Path(tempfile.mkdtemp(dir=self.root, prefix="bootstrap-"))
        (work / "scripts").mkdir()
        shutil.copyfile(BOOTSTRAP, work / "scripts" / "bootstrap-secrets.py")
        result = subprocess.run(
            [sys.executable, str(work / "scripts" / "bootstrap-secrets.py")],
            capture_output=True,
            text=True,
            cwd=work,
            timeout=60,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return work

    def read_env(self, directory):
        lines = {}
        for line in (Path(directory) / ".env").read_text(encoding="utf-8").splitlines():
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                lines[key] = value
        return lines

    def assert_no_calls(self, prefix):
        log = self.log.read_text(encoding="utf-8") if self.log.exists() else ""
        self.assertNotIn(prefix, log)

    def count_downloads(self, tool, needle):
        log = self.log.read_text(encoding="utf-8") if self.log.exists() else ""
        return sum(1 for line in log.splitlines() if line.startswith(tool + " ") and needle in line)

    def test_last_line_starts_the_install(self):
        self.assertEqual(self.script_text.rstrip().splitlines()[-1], 'main "$@"')
        self.assertNotIn("export ", self.script_text)

    def test_help_lists_options(self):
        result = self.run_script("--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        for option in (
            "--dir",
            "--version",
            "--target",
            "--yes",
            "--http-port",
            "--https-port",
            "--management-port",
            "--local-only",
            "--dry-run",
            "--help",
        ):
            self.assertIn(option, result.stdout)

    def test_bad_arguments_fail_with_usage(self):
        cases = (
            (("--bogus",), "Unknown option"),
            (("--http-port", "0"), "between 1 and 65535"),
            (("--https-port", "70000"), "between 1 and 65535"),
            (("--management-port", "abc"), "between 1 and 65535"),
            (("--version", "../escape"), "not an image tag"),
            (("--dir",), "needs a folder"),
            (("--target",), "needs a platform"),
            (("--target", "vagrant"), "Use docker, kubernetes, okd or openshift"),
            (("--target=",), "Use docker, kubernetes, okd or openshift"),
        )
        for args, message in cases:
            with self.subTest(args=args):
                result = self.run_script(*args, include_docker=False)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn(message, result.stderr)

    def test_preflight_problems_stop_before_changes(self):
        cases = (
            ({"STUB_OS": "FreeBSD"}, {}, "Linux and macOS"),
            ({"STUB_ARCH": "i686"}, {}, "64-bit"),
            ({}, {"include_docker": False}, "Docker is not installed"),
            ({"STUB_DOCKER_MODE": "not-running"}, {}, "Docker is not running"),
            ({"STUB_DOCKER_MODE": "permission"}, {}, "cannot use Docker"),
            ({"STUB_COMPOSE": "fail"}, {}, "Docker Compose v2 is not available"),
            ({"STUB_DF_KB": "1024"}, {}, "5 GB"),
        )
        for index, (extra, kwargs, message) in enumerate(cases):
            with self.subTest(message=message):
                target = self.root / f"preflight-{index}"
                result = self.run_script("--dir", str(target), extra_env=extra, **kwargs)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(message, result.stderr)
                self.assertFalse(target.exists())
                self.assertFalse(self.log.exists() and "curl " in self.log.read_text(encoding="utf-8"))

    def test_successful_install_latest_lan_https(self):
        target = self.root / "install-latest"
        result = self.run_script(
            "--dir", str(target),
            "--http-port", "18080",
            "--https-port", "18443",
            "--management-port", "19090",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((target / "compose.yaml").is_file())
        overlay = (target / "compose.management-tls.yaml").read_text(encoding="utf-8")
        self.assertIn('MANAGEMENT_TLS: "auto"', overlay)
        env = self.read_env(target)
        self.assertEqual(env["AEGIS_IMAGE"], f"{IMAGE}:latest")
        self.assertEqual(env["COMPOSE_FILE"], "compose.yaml:compose.management-tls.yaml")
        self.assertEqual(env["HTTP_PUBLISH"], "0.0.0.0:18080")
        self.assertEqual(env["HTTPS_PUBLISH"], "0.0.0.0:18443")
        self.assertEqual(env["MANAGEMENT_PUBLISH"], "192.168.50.10:19090")
        values = self.check_secret_bundle(target)
        self.assertIn("Dashboard:  https://192.168.50.10:19090/", result.stdout)
        self.assertIn(f"Setup code: {values['bootstrap_secret']}", result.stdout)
        self.assertIn("certificate warning", result.stdout)
        self.assertIn("private network address 192.168.50.10", result.stdout)
        self.assertIn("Keep a copy of", result.stdout)
        self.assertIn("secrets", result.stdout)
        log = self.log.read_text(encoding="utf-8")
        self.assertIn("/main/compose.yaml", log)
        self.assertIn("docker compose up -d --wait --wait-timeout 300", log)
        self.assertIn("https://192.168.50.10:19090/readyz", log)
        self.assertIn("-kfsS", log)
        for value in values.values():
            self.assertNotIn(value, log)
            self.assertNotIn(value, self.env_log.read_text(encoding="utf-8"))

    def test_closing_lines_are_dashboard_setup_code_and_next_step(self):
        target = self.root / "install-closing"
        result = self.run_script(
            "--dir", str(target),
            "--http-port", "18082",
            "--https-port", "18445",
            "--management-port", "19099",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        values = self.check_secret_bundle(target)
        lines = [line for line in result.stdout.splitlines() if line.strip()]
        self.assertEqual(
            lines[-3:],
            [
                "Dashboard:  https://192.168.50.10:19099/",
                f"Setup code: {values['bootstrap_secret']}",
                "Open the dashboard, enter the setup code and create your administrator account.",
            ],
        )
        update_index = lines.index("To update Aegis to the newest build of this tag, run:")
        self.assertLess(update_index, len(lines) - 3)
        self.assertIn(
            f"  cd {target} && docker compose up -d --pull always --no-deps --wait app",
            lines,
        )
        self.assertIn("This computer has no web browser; open the dashboard address shown at the end from a computer on the same network.", result.stdout)
        for variable in ("DISPLAY", "WAYLAND_DISPLAY", "XDG_CURRENT_DESKTOP", "DESKTOP_SESSION"):
            with self.subTest(desktop=variable):
                desktop_target = self.root / f"install-desktop-{variable}"
                desktop = self.run_script(
                    "--dir", str(desktop_target),
                    "--management-port", "19099",
                    extra_env={variable: ":0"},
                )
                self.assertEqual(desktop.returncode, 0, desktop.stderr)
                self.assertNotIn("no web browser", desktop.stdout)
                self.assertNotIn("has no web browser", desktop.stdout)

    def test_update_command_moves_an_older_latest_to_the_current_one(self):
        target = self.root / "install-update"
        image_state = self.root / "image-state"
        result = self.run_script(
            "--dir", str(target),
            "--management-port", "19099",
            extra_env={"STUB_IMAGE_STATE": str(image_state)},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        image_state.write_text("older\n", encoding="utf-8")
        before = self.snapshot(target)
        command = None
        for line in result.stdout.splitlines():
            if "docker compose up -d --pull always --no-deps --wait app" in line:
                command = line.strip()
                break
        self.assertIsNotNone(command, result.stdout)
        self.assertEqual(command.split(" && ")[0], f"cd {target}")
        self.log.write_text("", encoding="utf-8")
        env = self.base_env(self.make_bin(), {"STUB_IMAGE_STATE": str(image_state)})
        run = subprocess.run(
            ["/bin/sh", "-c", command],
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
            start_new_session=True,
            check=False,
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(image_state.read_text(encoding="utf-8").strip(), "current")
        self.assertEqual(self.snapshot(target), before)
        self.assertEqual(self.read_env(target)["AEGIS_IMAGE"], f"{IMAGE}:latest")
        log = self.log.read_text(encoding="utf-8")
        self.assertIn("docker compose up -d --pull always --no-deps --wait app", log)
        self.assertNotIn("docker compose down", log)
        self.assertNotIn("docker volume rm", log)
        self.assertNotIn("--wait-timeout", log)

    def test_image_download_retries_after_a_registry_failure(self):
        target = self.root / "install-pull-retry"
        result = self.run_script(
            "--dir", str(target),
            "--management-port", "19101",
            extra_env={
                "STUB_PULL_FAIL_TIMES": "1",
                "STUB_PULL_FAIL_SERVICE": "app",
                "STUB_SLEEP_ZERO": "1",
            },
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertIn("Downloading the Aegis and database images (about 143 MB)...", result.stdout)
        log = self.log.read_text(encoding="utf-8")
        lines = log.splitlines()
        pulls = [line for line in lines if line.startswith("docker compose pull")]
        self.assertEqual(pulls, ["docker compose pull app", "docker compose pull app", "docker compose pull db"])
        up_index = next(i for i, line in enumerate(lines) if line.startswith("docker compose up -d --wait --wait-timeout"))
        last_pull_index = max(i for i, line in enumerate(lines) if line.startswith("docker compose pull"))
        self.assertLess(last_pull_index, up_index)
        self.assertIn("docker compose up -d --wait --wait-timeout 300 --pull never", log)
        sleeps = [line for line in lines if line.startswith("sleep ")]
        self.assertEqual(sleeps, ["sleep 1"])

    def test_image_download_failure_after_all_tries_is_not_a_start_failure(self):
        for service, registry in (("app", "GitHub Container Registry"), ("db", "Docker Hub")):
            with self.subTest(service=service):
                if self.log.exists():
                    self.log.unlink()
                target = self.root / f"install-pull-fail-{service}"
                result = self.run_script(
                    "--dir", str(target),
                    "--management-port", "19102",
                    extra_env={
                        "STUB_PULL_FAIL_TIMES": "99",
                        "STUB_PULL_FAIL_SERVICE": service,
                        "STUB_SLEEP_ZERO": "1",
                    },
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(self.count_downloads("docker", f"compose pull {service}"), 4, result.stderr)
                self.assertIn("Downloading the Aegis and database images (about 143 MB)...", result.stdout)
                self.assertIn(registry, result.stderr)
                self.assertIn("nothing is lost", result.stderr)
                self.assertIn(
                    f"continue the installation with cd {target} && docker compose up -d --wait",
                    result.stderr,
                )
                self.assertNotIn("did not start", result.stderr)
                self.assertNotIn("Docker Compose said", result.stderr)
                self.assertTrue((target / "compose.yaml").is_file())
                self.assertTrue((target / "secrets" / "bootstrap_secret").is_file())
                self.assert_no_calls("compose up")
                sleeps = [line for line in self.log.read_text(encoding="utf-8").splitlines() if line.startswith("sleep ")]
                self.assertEqual(sleeps, ["sleep 1", "sleep 2", "sleep 4"])

    def test_image_download_does_not_retry_a_missing_tag_a_full_disk_or_a_download_limit(self):
        cases = (
            ("missing", "app", ("does not exist", "GitHub Container Registry")),
            ("disk", "app", ("disk is full", "GitHub Container Registry")),
            ("limit", "db", ("Docker Hub download limit", "Docker Hub")),
        )
        for mode, service, messages in cases:
            with self.subTest(mode=mode):
                if self.log.exists():
                    self.log.unlink()
                target = self.root / f"install-pull-{mode}"
                result = self.run_script(
                    "--dir", str(target),
                    "--management-port", "19103",
                    extra_env={
                        "STUB_PULL_FAIL_TIMES": "99",
                        "STUB_PULL_FAIL_SERVICE": service,
                        "STUB_PULL_FAIL_MODE": mode,
                        "STUB_SLEEP_ZERO": "1",
                    },
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(self.count_downloads("docker", f"compose pull {service}"), 1, result.stderr)
                self.assert_no_calls("compose up")
                sleeps = [line for line in self.log.read_text(encoding="utf-8").splitlines() if line.startswith("sleep ")]
                self.assertEqual(sleeps, [])
                self.assertIn("nothing is lost", result.stderr)
                self.assertIn(
                    f"continue the installation with cd {target} && docker compose up -d --wait",
                    result.stderr,
                )
                for message in messages:
                    self.assertIn(message, result.stderr)

    def test_local_only_keeps_dashboard_on_localhost(self):
        target = self.root / "install-local"
        result = self.run_script("--dir", str(target), "--local-only", "--management-port", "19091")
        self.assertEqual(result.returncode, 0, result.stderr)
        env = self.read_env(target)
        self.assertEqual(env["MANAGEMENT_PUBLISH"], "127.0.0.1:19091")
        self.assertEqual(env["COMPOSE_FILE"], "compose.yaml:compose.management-tls.yaml")
        self.assertIn("Dashboard:  https://localhost:19091/", result.stdout)
        self.assertIn("limited to this computer by --local-only", result.stdout)
        log = self.log.read_text(encoding="utf-8")
        self.assertIn("https://127.0.0.1:19091/readyz", log)

    def test_public_address_is_never_published(self):
        with self.subTest(case="public only"):
            target = self.root / "install-public"
            result = self.run_script("--dir", str(target), "--management-port", "19092", extra_env={"STUB_IP_MODE": "public"})
            self.assertEqual(result.returncode, 0, result.stderr)
            env = self.read_env(target)
            self.assertEqual(env["MANAGEMENT_PUBLISH"], "127.0.0.1:19092")
            self.assertNotIn("203.0.113.10", env["MANAGEMENT_PUBLISH"])
            self.assertIn("Dashboard:  https://localhost:19092/", result.stdout)
            self.assertIn("public address 203.0.113.10", result.stdout)
            self.assertIn("published on localhost only", result.stdout)
            self.assertIn("ssh -L 19092:127.0.0.1:19092", result.stdout)
        with self.subTest(case="public and private"):
            target = self.root / "install-both"
            result = self.run_script("--dir", str(target), "--management-port", "19093", extra_env={"STUB_IP_MODE": "both"})
            self.assertEqual(result.returncode, 0, result.stderr)
            env = self.read_env(target)
            self.assertEqual(env["MANAGEMENT_PUBLISH"], "192.168.50.10:19093")
            self.assertIn("This computer also has the public address 203.0.113.10; the dashboard is not published there.", result.stdout)
        with self.subTest(case="no address"):
            target = self.root / "install-none"
            result = self.run_script("--dir", str(target), "--management-port", "19094", extra_env={"STUB_IP_MODE": "none"})
            self.assertEqual(result.returncode, 0, result.stderr)
            env = self.read_env(target)
            self.assertEqual(env["MANAGEMENT_PUBLISH"], "127.0.0.1:19094")
            self.assertIn("No private network address was found", result.stdout)

    def test_version_without_auto_https_installs_on_this_computer_only(self):
        with self.subTest(case="version tag without automatic HTTPS"):
            target = self.root / "install-old"
            result = self.run_script(
                "--dir", str(target),
                "--version", "v1.0.0-rc7",
                "--management-port", "19095",
                extra_env={"STUB_DOCS": "old"},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, "")
            self.assertFalse((target / "compose.management-tls.yaml").exists())
            env = self.read_env(target)
            self.assertEqual(env["AEGIS_IMAGE"], f"{IMAGE}:v1.0.0-rc7")
            self.assertEqual(env["MANAGEMENT_PUBLISH"], "127.0.0.1:19095")
            self.assertNotIn("COMPOSE_FILE", env)
            self.assertIn("Dashboard:  http://localhost:19095/", result.stdout)
            self.assertIn(
                "Version v1.0.0-rc7 does not support automatic HTTPS, so the dashboard is on this computer only",
                result.stdout,
            )
            self.assertIn("ssh -L 19095:127.0.0.1:19095", result.stdout)
            self.assertNotIn("certificate warning", result.stdout)
            log = self.log.read_text(encoding="utf-8")
            self.assertIn("/v1.0.0-rc7/docs/deployment.md", log)
            self.assertIn("/v1.0.0-rc7/compose.yaml", log)
            self.assertIn("http://127.0.0.1:19095/readyz", log)
        with self.subTest(case="--local-only still installs an old version"):
            if self.log.exists():
                self.log.unlink()
            target = self.root / "install-old-local"
            result = self.run_script(
                "--dir", str(target),
                "--version", "v1.0.0-rc7",
                "--local-only",
                "--management-port", "19095",
                extra_env={"STUB_DOCS": "old"},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, "")
            self.assertFalse((target / "compose.management-tls.yaml").exists())
            env = self.read_env(target)
            self.assertEqual(env["AEGIS_IMAGE"], f"{IMAGE}:v1.0.0-rc7")
            self.assertEqual(env["MANAGEMENT_PUBLISH"], "127.0.0.1:19095")
            self.assertNotIn("COMPOSE_FILE", env)
            self.assertIn("Dashboard:  http://localhost:19095/", result.stdout)
            self.assertIn("does not support automatic HTTPS", result.stdout)
            self.assertIn("ssh -L 19095:127.0.0.1:19095", result.stdout)

    def test_version_with_auto_https_uses_network_https(self):
        target = self.root / "install-newer"
        result = self.run_script(
            "--dir", str(target),
            "--version", "v1.0.0-rc9",
            "--management-port", "19096",
            extra_env={"STUB_DOCS": "auto"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        env = self.read_env(target)
        self.assertEqual(env["AEGIS_IMAGE"], f"{IMAGE}:v1.0.0-rc9")
        self.assertEqual(env["COMPOSE_FILE"], "compose.yaml:compose.management-tls.yaml")
        self.assertIn("Dashboard:  https://192.168.50.10:19096/", result.stdout)
        self.assertNotIn("does not support automatic HTTPS", result.stdout)
        log = self.log.read_text(encoding="utf-8")
        self.assertIn("/v1.0.0-rc9/docs/deployment.md", log)
        self.assertIn("/v1.0.0-rc9/compose.yaml", log)
        self.assertIn("https://192.168.50.10:19096/readyz", log)

    def test_stable_uses_newest_finished_release(self):
        releases = self.releases_fixture(
            {
                "tag_name": "v1.9.0",
                "draft": False,
                "prerelease": False,
                "body": '{"tag_name": "v9.9.9", "draft": false, "prerelease": false}',
            },
            {"tag_name": "v1.10.0", "draft": False, "prerelease": False},
            {"tag_name": "v2.0.0", "draft": True, "prerelease": False},
            {"tag_name": "v3.0.0", "draft": False, "prerelease": True},
            {"tag_name": "v1.2.0", "draft": False, "prerelease": False},
        )
        env = {"STUB_RELEASES_FILE": str(releases), "STUB_DOCS": "auto"}
        with self.subTest(case="dry run names the release"):
            target = self.root / "stable-dry"
            result = self.run_script(
                "--dir", str(target),
                "--version", "stable",
                "--management-port", "19101",
                "--dry-run",
                extra_env=env,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Version:   stable (v1.10.0)", result.stdout)
            self.assertIn(f"Image:     {IMAGE}:stable", result.stdout)
            self.assertIn("Files:     compose.yaml, compose.management-tls.yaml", result.stdout)
            self.assertFalse(target.exists())
        with self.subTest(case="install takes that release's files"):
            if self.log.exists():
                self.log.unlink()
            target = self.root / "stable-install"
            result = self.run_script(
                "--dir", str(target),
                "--version", "stable",
                "--management-port", "19102",
                extra_env=env,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            installed = self.read_env(target)
            self.assertEqual(installed["AEGIS_IMAGE"], f"{IMAGE}:stable")
            self.assertEqual(installed["COMPOSE_FILE"], "compose.yaml:compose.management-tls.yaml")
            log = self.log.read_text(encoding="utf-8")
            self.assertIn("/v1.10.0/compose.yaml", log)
            self.assertIn("/v1.10.0/docs/deployment.md", log)
            self.assertNotIn("/stable/", log)
            self.assertNotIn("/main/", log)

    def test_stable_without_finished_release_changes_nothing(self):
        target = self.root / "stable-none"
        result = self.run_script(
            "--dir", str(target),
            "--version", "stable",
            extra_env={"STUB_SLEEP_ZERO": "1"},
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("There is no finished release yet", result.stderr)
        self.assertIn("latest", result.stderr)
        self.assertFalse(target.exists())
        self.assertEqual(self.count_downloads("curl", "compose.yaml"), 0)
        self.assert_no_calls("compose up")

    def test_stable_without_auto_https_installs_on_this_computer_only(self):
        releases = self.releases_fixture({"tag_name": "v1.0.0", "draft": False, "prerelease": False})
        env = {"STUB_RELEASES_FILE": str(releases), "STUB_DOCS": "old"}
        target = self.root / "stable-old"
        result = self.run_script(
            "--dir", str(target),
            "--version", "stable",
            "--management-port", "19103",
            extra_env=env,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertFalse((target / "compose.management-tls.yaml").exists())
        installed = self.read_env(target)
        self.assertEqual(installed["AEGIS_IMAGE"], f"{IMAGE}:stable")
        self.assertEqual(installed["MANAGEMENT_PUBLISH"], "127.0.0.1:19103")
        self.assertNotIn("COMPOSE_FILE", installed)
        self.assertIn("Version stable (v1.0.0) does not support automatic HTTPS, so the dashboard is on this computer only", result.stdout)
        self.assertIn("ssh -L 19103:127.0.0.1:19103", result.stdout)
        self.assertIn("Dashboard:  http://localhost:19103/", result.stdout)
        self.assertNotIn("certificate warning", result.stdout)
        log = self.log.read_text(encoding="utf-8")
        self.assertIn("/v1.0.0/compose.yaml", log)
        self.assertIn("/v1.0.0/docs/deployment.md", log)
        self.assertIn("http://127.0.0.1:19103/readyz", log)
        self.assertNotIn("/main/", log)

    def test_second_run_with_stable_changes_nothing(self):
        releases = self.releases_fixture({"tag_name": "v1.1.0", "draft": False, "prerelease": False})
        env = {"STUB_RELEASES_FILE": str(releases), "STUB_DOCS": "auto"}
        target = self.root / "stable-rerun"
        result = self.run_script(
            "--dir", str(target),
            "--version", "stable",
            "--management-port", "19104",
            extra_env=env,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        before = self.snapshot(target)
        releases_requests = self.count_downloads("curl", "/releases")
        compose_requests = self.count_downloads("curl", "compose.yaml")
        newer = self.releases_fixture({"tag_name": "v1.2.0", "draft": False, "prerelease": False})
        if self.log.exists():
            self.log.unlink()
        result = self.run_script(
            "--dir", str(target),
            "--version", "stable",
            extra_env={"STUB_RELEASES_FILE": str(newer), "STUB_DOCS": "auto"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Aegis is already installed", result.stdout)
        self.assertIn("Nothing was changed.", result.stdout)
        self.assertEqual(self.snapshot(target), before)
        self.assertEqual(self.count_downloads("curl", "/releases"), 0)
        self.assertEqual(self.count_downloads("curl", "compose.yaml"), 0)
        self.assertEqual(releases_requests, 1)
        self.assertEqual(compose_requests, 1)
        self.assertFalse(self.log.exists() and "v1.2.0" in self.log.read_text(encoding="utf-8"))

    def test_default_version_stays_latest(self):
        with self.subTest(case="finished release without auto stays latest"):
            releases = self.releases_fixture({"tag_name": "v1.0.0", "draft": False, "prerelease": False})
            if self.log.exists():
                self.log.unlink()
            target = self.root / "default-old"
            result = self.run_script(
                "--dir", str(target),
                "--management-port", "19105",
                "--dry-run",
                extra_env={"STUB_RELEASES_FILE": str(releases), "STUB_DOCS": "old"},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Version:   latest", result.stdout)
            self.assertIn(f"Image:     {IMAGE}:latest", result.stdout)
            self.assertNotIn("Version:   stable", result.stdout)
            self.assertEqual(self.count_downloads("curl", "/releases"), 0)
        with self.subTest(case="finished release with auto stays latest"):
            releases = self.releases_fixture({"tag_name": "v1.1.0", "draft": False, "prerelease": False})
            env = {"STUB_RELEASES_FILE": str(releases), "STUB_DOCS": "auto"}
            if self.log.exists():
                self.log.unlink()
            target = self.root / "default-new"
            result = self.run_script(
                "--dir", str(target),
                "--management-port", "19106",
                "--dry-run",
                extra_env=env,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Version:   latest", result.stdout)
            self.assertIn(f"Image:     {IMAGE}:latest", result.stdout)
            self.assertNotIn("Version:   stable", result.stdout)
            self.assertEqual(self.count_downloads("curl", "/releases"), 0)
            if self.log.exists():
                self.log.unlink()
            result = self.run_script(
                "--dir", str(target),
                "--management-port", "19107",
                extra_env=env,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            installed = self.read_env(target)
            self.assertEqual(installed["AEGIS_IMAGE"], f"{IMAGE}:latest")
            self.assertEqual(installed["COMPOSE_FILE"], "compose.yaml:compose.management-tls.yaml")
            log = self.log.read_text(encoding="utf-8")
            self.assertIn("/main/compose.yaml", log)
            self.assertNotIn("/v1.1.0/", log)
            self.assertEqual(self.count_downloads("curl", "/releases"), 0)

    def test_stable_lookup_failure_is_clear_and_default_stays_latest(self):
        failure = {
            "STUB_FAIL_STATUS": "503",
            "STUB_FAIL_TIMES": "99",
            "STUB_FAIL_MATCH": "releases",
            "STUB_SLEEP_ZERO": "1",
        }
        with self.subTest(case="explicit stable refuses"):
            target = self.root / "stable-api-fail"
            result = self.run_script(
                "--dir", str(target),
                "--version", "stable",
                extra_env=failure,
            )
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("Could not find the newest finished release", result.stderr)
            self.assertIn("HTTP 503", result.stderr)
            self.assertFalse(target.exists())
            self.assertEqual(self.count_downloads("curl", "compose.yaml"), 0)
        with self.subTest(case="default installs latest without checking releases"):
            if self.log.exists():
                self.log.unlink()
            target = self.root / "default-api-fail"
            result = self.run_script(
                "--dir", str(target),
                "--management-port", "19108",
                extra_env=failure,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, "")
            installed = self.read_env(target)
            self.assertEqual(installed["AEGIS_IMAGE"], f"{IMAGE}:latest")
            log = self.log.read_text(encoding="utf-8")
            self.assertIn("/main/compose.yaml", log)
            self.assertEqual(self.count_downloads("curl", "/releases"), 0)

    def test_busy_port_without_terminal_offers_alternatives_and_stops(self):
        for port in ("80", "443", "9090"):
            with self.subTest(port=port):
                target = self.root / f"install-busy-{port}"
                result = self.run_script(
                    "--dir", str(target),
                    extra_env={"STUB_BUSY_PORTS": port, "STUB_PORT_OWNER": "nginx"},
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(f"Port {port} is already in use by nginx.", result.stdout)
                self.assertIn("Aegis needs ports 80 and 443", result.stdout)
                self.assertIn("there is no terminal to ask for other ports", result.stderr)
                for option in ("--http-port", "--https-port", "--management-port"):
                    self.assertIn(option, result.stderr)
                self.assertFalse(target.exists())
                self.assert_no_calls("curl ")

    def test_busy_port_dry_run_shows_alternative_ports(self):
        result = self.run_script(
            "--dir", str(self.root / "install-busy-dry"),
            "--dry-run",
            extra_env={"STUB_BUSY_PORTS": "80"},
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Dry run: would offer HTTP port 18080, HTTPS port 443 and dashboard port 9090", result.stdout)

    def test_busy_port_prompt_reads_from_terminal(self):
        target = self.root / "install-busy-tty"
        returncode, output = self.run_with_pty(
            ["--dir", str(target), "--management-port", "19097"],
            b"y\n",
            extra_env={"STUB_BUSY_PORTS": "80", "STUB_PORT_OWNER": "nginx"},
        )
        self.assertEqual(returncode, 0, output)
        self.assertIn("Port 80 is already in use by nginx.", output)
        self.assertIn("Use HTTP port 18080, HTTPS port 443 and dashboard port 19097 instead? [y/N]", output)
        env = self.read_env(target)
        self.assertEqual(env["HTTP_PUBLISH"], "0.0.0.0:18080")
        self.assertEqual(env["HTTPS_PUBLISH"], "0.0.0.0:443")

    def run_with_pty(
        self,
        args,
        answer,
        extra_env=None,
        include_docker=True,
        include_kubectl=False,
        include_oc=False,
    ):
        bin_dir = self.make_bin(
            include_docker=include_docker,
            include_kubectl=include_kubectl,
            include_oc=include_oc,
        )
        env = self.base_env(bin_dir, extra_env)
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
        sent = False
        deadline = time.monotonic() + 30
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
                if not sent and b"[y/N]" in output:
                    os.write(master, answer)
                    sent = True
            elif process.poll() is not None:
                break
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)
        os.close(master)
        return process.returncode, output.decode("utf-8", errors="replace")

    def test_no_terminal_uses_defaults_through_a_pipe(self):
        result = self.run_piped(self.script_text)
        self.assertEqual(result.returncode, 0, result.stderr)
        target = self.home / "aegis-waf"
        self.assertTrue((target / "compose.yaml").is_file())
        self.check_secret_bundle(target)
        self.assertNotIn("[y/N]", result.stdout)

    def test_download_that_stops_halfway_leaves_nothing(self):
        for mode, message in (("half", "Downloading"), ("empty", "incomplete or is not an Aegis release file")):
            with self.subTest(mode=mode):
                target = self.root / f"install-{mode}"
                if self.log.exists():
                    self.log.unlink()
                result = self.run_script(
                    "--dir", str(target),
                    extra_env={"STUB_CURL_MODE": mode, "STUB_SLEEP_ZERO": "1"},
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(message, result.stderr)
                self.assertFalse(target.exists())
                self.assert_no_calls("compose up")

    def test_download_retries_after_two_server_failures(self):
        with self.subTest(case="compose file"):
            target = self.root / "retry-compose"
            result = self.run_script(
                "--dir", str(target),
                "--management-port", "19201",
                extra_env={
                    "STUB_FAIL_STATUS": "503",
                    "STUB_FAIL_TIMES": "2",
                    "STUB_FAIL_MATCH": "compose.yaml",
                    "STUB_FAIL_BODY": "1",
                    "STUB_SLEEP_ZERO": "1",
                },
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((target / "compose.yaml").read_bytes(), self.fixture.read_bytes())
            self.assertEqual(self.count_downloads("curl", "compose.yaml"), 3)
            self.assertNotIn("503", result.stderr)
            self.assertEqual(list(self.root.rglob("*.part")), [])
            self.assertEqual(list(self.tmp.glob("aegis-download.*")), [])
        with self.subTest(case="version document"):
            if self.log.exists():
                self.log.unlink()
            target = self.root / "retry-document"
            result = self.run_script(
                "--dir", str(target),
                "--version", "v1.0.0-rc9",
                "--management-port", "19202",
                extra_env={
                    "STUB_FAIL_STATUS": "503",
                    "STUB_FAIL_TIMES": "2",
                    "STUB_FAIL_MATCH": "deployment.md",
                    "STUB_SLEEP_ZERO": "1",
                },
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.count_downloads("curl", "deployment.md"), 3)
            self.assertEqual(self.count_downloads("curl", "compose.yaml"), 1)
            self.assertEqual(self.read_env(target)["COMPOSE_FILE"], "compose.yaml:compose.management-tls.yaml")

    def test_version_document_failure_names_the_problem(self):
        cases = (
            ("503", "try again in a few minutes"),
            ("connection", "network connection"),
        )
        for status, message in cases:
            with self.subTest(status=status):
                if self.log.exists():
                    self.log.unlink()
                target = self.root / f"document-fail-{status}"
                result = self.run_script(
                    "--dir", str(target),
                    "--version", "v1.0.0-rc9",
                    extra_env={
                        "STUB_FAIL_STATUS": status,
                        "STUB_FAIL_TIMES": "99",
                        "STUB_FAIL_MATCH": "deployment.md",
                        "STUB_SLEEP_ZERO": "1",
                    },
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(self.count_downloads("curl", "deployment.md"), 4, result.stderr)
                self.assertIn(message, result.stderr)
                self.assertNotIn("does not support automatic HTTPS", result.stderr)
                self.assertFalse(target.exists())
                self.assertEqual(self.count_downloads("curl", "compose.yaml"), 0)

    def test_version_document_failure_with_local_only_warns_and_installs(self):
        target = self.root / "document-fail-local"
        result = self.run_script(
            "--dir", str(target),
            "--version", "v1.0.0-rc9",
            "--local-only",
            "--management-port", "19203",
            extra_env={
                "STUB_FAIL_STATUS": "connection",
                "STUB_FAIL_TIMES": "99",
                "STUB_FAIL_MATCH": "deployment.md",
                "STUB_SLEEP_ZERO": "1",
            },
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("keeping the dashboard on this computer", result.stderr)
        self.assertFalse((target / "compose.management-tls.yaml").exists())
        env = self.read_env(target)
        self.assertEqual(env["AEGIS_IMAGE"], f"{IMAGE}:v1.0.0-rc9")
        self.assertEqual(env["MANAGEMENT_PUBLISH"], "127.0.0.1:19203")
        self.assertNotIn("COMPOSE_FILE", env)
        self.assertIn("Dashboard:  http://localhost:19203/", result.stdout)
        self.assertIn("ssh -L 19203:127.0.0.1:19203 user@this-server", result.stdout)

    def test_download_pause_grows_between_attempts(self):
        target = self.root / "retry-pause"
        result = self.run_script(
            "--dir", str(target),
            extra_env={
                "STUB_FAIL_STATUS": "503",
                "STUB_FAIL_TIMES": "99",
                "STUB_FAIL_MATCH": "compose.yaml",
                "STUB_SLEEP_ZERO": "1",
            },
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        sleeps = [line for line in self.log.read_text(encoding="utf-8").splitlines() if line.startswith("sleep ")]
        self.assertEqual(sleeps, ["sleep 1", "sleep 2", "sleep 4"])

    def test_download_fails_after_every_server_error_attempt(self):
        for status in ("500", "503", "599", "429", "408"):
            with self.subTest(status=status):
                if self.log.exists():
                    self.log.unlink()
                target = self.root / f"retry-all-{status}"
                result = self.run_script(
                    "--dir", str(target),
                    extra_env={
                        "STUB_FAIL_STATUS": status,
                        "STUB_FAIL_TIMES": "99",
                        "STUB_FAIL_MATCH": "compose.yaml",
                        "STUB_FAIL_BODY": "1",
                        "STUB_SLEEP_ZERO": "1",
                    },
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(self.count_downloads("curl", "compose.yaml"), 4, result.stderr)
                self.assertIn("Downloading https://", result.stderr)
                self.assertIn("try again in a few minutes", result.stderr)
                self.assertNotIn("network connection", result.stderr)
                self.assertFalse(target.exists())
                self.assertEqual(list(self.root.rglob("*.part")), [])
                self.assertEqual(list(self.tmp.glob("aegis-download.*")), [])
                self.assert_no_calls("compose up")

    def test_download_does_not_retry_client_errors(self):
        for status in ("400", "403", "404"):
            with self.subTest(status=status):
                if self.log.exists():
                    self.log.unlink()
                target = self.root / f"no-retry-{status}"
                result = self.run_script(
                    "--dir", str(target),
                    extra_env={
                        "STUB_FAIL_STATUS": status,
                        "STUB_FAIL_TIMES": "99",
                        "STUB_FAIL_MATCH": "compose.yaml",
                        "STUB_SLEEP_ZERO": "1",
                    },
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(self.count_downloads("curl", "compose.yaml"), 1, result.stderr)
                self.assertIn(f"HTTP {status}", result.stderr)
                self.assertNotIn("try again in a few minutes", result.stderr)
                if status == "404":
                    self.assertIn("does not exist for this version", result.stderr)
                self.assertFalse(target.exists())
                self.assert_no_calls("compose up")

    def test_download_connection_failure_is_retried_and_reported(self):
        for tool, omit in (("curl", ()), ("wget", ("curl",))):
            with self.subTest(tool=tool):
                if self.log.exists():
                    self.log.unlink()
                target = self.root / f"connection-{tool}"
                result = self.run_script(
                    "--dir", str(target),
                    omit=omit,
                    extra_env={
                        "STUB_FAIL_STATUS": "connection",
                        "STUB_FAIL_TIMES": "99",
                        "STUB_FAIL_MATCH": "compose.yaml",
                        "STUB_SLEEP_ZERO": "1",
                    },
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(self.count_downloads(tool, "compose.yaml"), 4, result.stderr)
                self.assertIn("Downloading https://", result.stderr)
                self.assertIn("network connection", result.stderr)
                self.assertNotIn("try again in a few minutes", result.stderr)
                self.assertNotIn("server answered", result.stderr)
                self.assertFalse(target.exists())

    def test_wget_only_host_retries_downloads(self):
        with self.subTest(case="success after two failures"):
            target = self.root / "wget-retry-ok"
            result = self.run_script(
                "--dir", str(target),
                "--management-port", "19203",
                omit=("curl",),
                extra_env={
                    "STUB_FAIL_STATUS": "503",
                    "STUB_FAIL_TIMES": "2",
                    "STUB_FAIL_MATCH": "compose.yaml",
                    "STUB_FAIL_BODY": "1",
                    "STUB_SLEEP_ZERO": "1",
                },
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((target / "compose.yaml").read_bytes(), self.fixture.read_bytes())
            self.assertEqual(self.count_downloads("wget", "compose.yaml"), 3)
            log = self.log.read_text(encoding="utf-8")
            self.assertNotIn(" -t ", log)
            self.assertNotIn("--no-check-certificate", log)
        with self.subTest(case="every attempt fails"):
            if self.log.exists():
                self.log.unlink()
            target = self.root / "wget-retry-fail"
            result = self.run_script(
                "--dir", str(target),
                omit=("curl",),
                extra_env={
                    "STUB_FAIL_STATUS": "503",
                    "STUB_FAIL_TIMES": "99",
                    "STUB_FAIL_MATCH": "compose.yaml",
                    "STUB_SLEEP_ZERO": "1",
                },
            )
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(self.count_downloads("wget", "compose.yaml"), 4, result.stderr)
            self.assertIn("try again in a few minutes", result.stderr)
            self.assertFalse(target.exists())
        with self.subTest(case="404 is not retried"):
            if self.log.exists():
                self.log.unlink()
            target = self.root / "wget-retry-404"
            result = self.run_script(
                "--dir", str(target),
                omit=("curl",),
                extra_env={
                    "STUB_FAIL_STATUS": "404",
                    "STUB_FAIL_TIMES": "99",
                    "STUB_FAIL_MATCH": "compose.yaml",
                    "STUB_SLEEP_ZERO": "1",
                },
            )
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(self.count_downloads("wget", "compose.yaml"), 1, result.stderr)
            self.assertIn("HTTP 404", result.stderr)
            self.assertFalse(target.exists())

    def test_cluster_download_retries_and_reports_a_server_problem(self):
        with self.subTest(case="recovers after two 503 answers"):
            target = self.root / "cluster-retry-ok"
            result = self.run_script(
                "--dir", str(target),
                "--target", "kubernetes",
                "--yes",
                include_docker=False,
                include_kubectl=True,
                extra_env={
                    "STUB_FAIL_STATUS": "503",
                    "STUB_FAIL_TIMES": "2",
                    "STUB_FAIL_MATCH": "app.yaml",
                    "STUB_SLEEP_ZERO": "1",
                },
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((target / "deploy" / "kubernetes" / "app.yaml").is_file())
            self.assertEqual(self.count_downloads("curl", "app.yaml"), 3)
        with self.subTest(case="every attempt fails"):
            if self.log.exists():
                self.log.unlink()
            target = self.root / "cluster-retry-fail"
            result = self.run_script(
                "--dir", str(target),
                "--target", "kubernetes",
                "--yes",
                include_docker=False,
                include_kubectl=True,
                extra_env={
                    "STUB_FAIL_STATUS": "503",
                    "STUB_FAIL_TIMES": "99",
                    "STUB_FAIL_MATCH": "app.yaml",
                    "STUB_SLEEP_ZERO": "1",
                },
            )
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(self.count_downloads("curl", "app.yaml"), 4, result.stderr)
            self.assertIn("try again in a few minutes", result.stderr)
            self.assertFalse(target.exists())
            self.assert_no_calls("kubectl apply")

    def test_a_truncated_script_runs_nothing(self):
        text = self.script_text
        last_line_start = text.rstrip("\n").rfind("\n") + 1
        cuts = sorted({len(text) // 4, len(text) // 2, (len(text) * 3) // 4, last_line_start})
        for index, cut in enumerate(cuts):
            with self.subTest(cut=cut):
                if self.log.exists():
                    self.log.unlink()
                home = self.root / f"trunc-home-{index}"
                home.mkdir()
                self.run_piped(text[:cut], extra_env={"HOME": str(home)})
                self.assertFalse((home / "aegis-waf").exists())
                self.assert_no_calls("docker ")
                self.assert_no_calls("curl ")

    def test_second_run_changes_nothing(self):
        target = self.root / "install-existing"
        args = ("--dir", str(target), "--http-port", "18081", "--https-port", "18444", "--management-port", "19098")
        first = self.run_script(*args)
        self.assertEqual(first.returncode, 0, first.stderr)
        before = self.snapshot(target)
        self.log.write_text("", encoding="utf-8")
        second = self.run_script(*args)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertIn("Aegis is already installed in", second.stdout)
        self.assertIn("Nothing was changed.", second.stdout)
        self.assertIn("To update Aegis to the newest build of this tag:", second.stdout)
        self.assertIn("docker compose up -d --pull always --no-deps --wait app", second.stdout)
        self.assertIn("To check what an update would change first:", second.stdout)
        self.assertIn("docker compose pull app && docker compose run --rm --no-deps app update-check", second.stdout)
        self.assertIn("Dashboard: https://192.168.50.10:19098/", second.stdout)
        self.assertEqual(before, self.snapshot(target))
        log = self.log.read_text(encoding="utf-8")
        self.assertNotIn("curl ", log)
        self.assertNotIn("compose up", log)
        self.assertNotIn("compose pull", log)
        self.assertNotIn("compose run", log)
        self.assertEqual([p for p in target.rglob(".aegis-staging.*")], [])

    def test_second_run_after_failed_start_starts_aegis(self):
        target = self.root / "install-recover"
        args = ("--dir", str(target), "--http-port", "18081", "--https-port", "18444", "--management-port", "19097")
        first = self.run_script(*args, extra_env={"STUB_UP": "fail"})
        self.assertEqual(first.returncode, 1, first.stderr)
        self.assertIn("Aegis did not start or did not become healthy.", first.stderr)
        before = self.snapshot(target)
        self.log.write_text("", encoding="utf-8")
        second = self.run_script(*args, extra_env={"STUB_HEALTH": "missing"})
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertIn("Aegis is installed in", second.stdout)
        self.assertIn("but is not running", second.stdout)
        self.assertIn("Starting it with the existing settings and keys.", second.stdout)
        self.assertIn("Aegis is running in", second.stdout)
        self.assertIn("Dashboard: https://192.168.50.10:19097/", second.stdout)
        self.assertIn("To update Aegis to the newest build of this tag:", second.stdout)
        self.assertIn("docker compose up -d --pull always --no-deps --wait app", second.stdout)
        self.assertEqual(before, self.snapshot(target))
        log = self.log.read_text(encoding="utf-8")
        self.assertIn("compose up -d --wait", log)
        self.assertIn("compose pull app", log)
        self.assertIn("compose pull db", log)
        self.assertEqual(self.count_downloads("curl", "compose.yaml"), 0)
        self.assertEqual(self.count_downloads("curl", "/releases"), 0)
        with self.subTest(case="start still fails"):
            self.log.write_text("", encoding="utf-8")
            failed = self.run_script(*args, extra_env={"STUB_HEALTH": "missing", "STUB_UP": "fail"})
            self.assertEqual(failed.returncode, 1, failed.stderr)
            self.assertIn("Aegis is installed in", failed.stdout)
            self.assertIn("but is not running", failed.stdout)
            self.assertIn("Aegis did not start or did not become healthy.", failed.stderr)
            self.assertEqual(before, self.snapshot(target))
        with self.subTest(case="dry run changes nothing"):
            self.log.write_text("", encoding="utf-8")
            dry = self.run_script(*args, "--dry-run", extra_env={"STUB_HEALTH": "missing"})
            self.assertEqual(dry.returncode, 0, dry.stderr)
            self.assertIn("Dry run: would start it with docker compose up -d --wait", dry.stdout)
            self.assertEqual(before, self.snapshot(target))
            self.assert_no_calls("compose up")

    def test_existing_volume_without_keys_stops(self):
        with self.subTest(case="folder missing"):
            target = self.root / "orphan-volume"
            result = self.run_script(
                "--dir", str(target),
                extra_env={"STUB_VOLUME": "orphan-volume_postgres"},
            )
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("orphan-volume_postgres", result.stderr)
            self.assertIn("keys for it are missing", result.stderr)
            self.assertIn("docker volume rm orphan-volume_postgres", result.stderr)
            self.assertFalse(target.exists())
            self.assert_no_calls("curl ")
        with self.subTest(case="folder has files but no keys"):
            target = self.root / "partial-volume"
            target.mkdir()
            (target / "compose.yaml").write_text("services:\n", encoding="utf-8")
            result = self.run_script(
                "--dir", str(target),
                extra_env={"STUB_VOLUME": "partial-volume_postgres"},
            )
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("partial-volume_postgres", result.stderr)
            self.assertIn("keys for it are missing", result.stderr)
            self.assertEqual((target / "compose.yaml").read_text(encoding="utf-8"), "services:\n")

    def test_incomplete_installation_and_foreign_folder_stop(self):
        with self.subTest(case="incomplete"):
            target = self.root / "incomplete-install"
            target.mkdir()
            (target / "compose.yaml").write_text("services:\n", encoding="utf-8")
            (target / ".env").write_text("AEGIS_IMAGE=ghcr.io/nextgridit-team/aegis-waf:latest\n", encoding="utf-8")
            result = self.run_script("--dir", str(target))
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("is incomplete", result.stderr)
            self.assertIn("missing one or more key files", result.stderr)
        with self.subTest(case="secrets only"):
            target = self.root / "secrets-only"
            (target / "secrets").mkdir(parents=True)
            for name in ("bootstrap_secret", "database_url", "encryption_key", "postgres_password"):
                (target / "secrets" / name).write_text("placeholder\n", encoding="utf-8")
            result = self.run_script("--dir", str(target))
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("compose.yaml or .env is missing", result.stderr)
        with self.subTest(case="foreign folder"):
            target = self.root / "foreign-folder"
            target.mkdir()
            (target / "notes.txt").write_text("mine\n", encoding="utf-8")
            result = self.run_script("--dir", str(target))
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("already contains files", result.stderr)
            self.assertTrue((target / "notes.txt").is_file())

    def test_generated_keys_match_bootstrap_secrets_and_differ_per_install(self):
        first = self.root / "install-keys-1"
        second = self.root / "install-keys-2"
        one = self.run_script("--dir", str(first), "--management-port", "19099")
        self.assertEqual(one.returncode, 0, one.stderr)
        two = self.run_script("--dir", str(second), "--management-port", "19100")
        self.assertEqual(two.returncode, 0, two.stderr)
        first_values = self.check_secret_bundle(first)
        second_values = self.check_secret_bundle(second)
        for name in first_values:
            self.assertNotEqual(first_values[name], second_values[name], name)
        reference = self.reference_bootstrap()
        reference_values = self.check_secret_bundle(reference)
        self.assertEqual(sorted(first_values), sorted(reference_values))

    def test_ifconfig_address_detection_for_macos_and_busybox(self):
        for index, (style, address) in enumerate((("mac", "192.168.50.10"), ("busybox", "192.168.60.20"))):
            with self.subTest(style=style):
                target = self.root / f"install-ifconfig-{index}"
                result = self.run_script(
                    "--dir", str(target),
                    "--management-port", str(19101 + index),
                    extra_env={"STUB_IFCONFIG_STYLE": style},
                    include_ip=False,
                    include_ifconfig=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                env = self.read_env(target)
                self.assertEqual(env["MANAGEMENT_PUBLISH"], f"{address}:{19101 + index}")
                self.assertIn(f"Dashboard:  https://{address}:{19101 + index}/", result.stdout)

    def test_raspberry_pi_platforms(self):
        pi_cpuinfo = "Hardware\t: BCM2711\nModel\t\t: Raspberry Pi 4 Model B Rev 1.5"
        with self.subTest(case="32-bit"):
            target = self.root / "install-pi32"
            result = self.run_script(
                "--dir", str(target),
                extra_env={"STUB_ARCH": "armv7l", "STUB_CPUINFO": pi_cpuinfo},
            )
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("Raspberry Pi", result.stderr)
            self.assertIn("32-bit system", result.stderr)
            self.assertIn("64-bit", result.stderr)
            self.assertFalse(target.exists())
        with self.subTest(case="64-bit with little memory warns"):
            target = self.root / "install-pi-lowmem"
            result = self.run_script(
                "--dir", str(target),
                "--management-port", "19103",
                extra_env={"STUB_ARCH": "aarch64", "STUB_CPUINFO": pi_cpuinfo, "STUB_MEM_KB": "1024000"},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Raspberry Pi has 1000 MB of memory", result.stderr)
            self.assertIn("2 GB or more is recommended", result.stderr)
            self.assertTrue((target / "compose.yaml").is_file())
        with self.subTest(case="64-bit with enough memory is quiet"):
            target = self.root / "install-pi-enough"
            result = self.run_script(
                "--dir", str(target),
                "--management-port", "19104",
                extra_env={"STUB_ARCH": "aarch64", "STUB_CPUINFO": pi_cpuinfo, "STUB_MEM_KB": "4096000"},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("MB of memory", result.stderr)

    def test_macos_platform_detection(self):
        with self.subTest(case="installed but not started"):
            result = self.run_script(
                "--dir", str(self.root / "install-mac-stopped"),
                extra_env={"STUB_OS": "Darwin", "STUB_ARCH": "arm64", "STUB_DOCKER_MODE": "not-running"},
            )
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("Docker is installed but not running", result.stderr)
            self.assertIn("Docker Desktop, OrbStack or Colima", result.stderr)
        with self.subTest(case="apple silicon installs"):
            target = self.root / "install-mac"
            result = self.run_script(
                "--dir", str(target),
                "--management-port", "19105",
                extra_env={"STUB_OS": "Darwin", "STUB_ARCH": "arm64"},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Dashboard:  https://192.168.50.10:19105/", result.stdout)
            self.assertTrue((target / "compose.yaml").is_file())

    def test_wsl_counts_as_linux(self):
        target = self.root / "install-wsl"
        result = self.run_script(
            "--dir", str(target),
            "--management-port", "19106",
            extra_env={"STUB_CPUINFO": "model name : Intel(R) Core(TM) i7\nflags : Microsoft hypervisor", "STUB_MEM_KB": "8192000"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("Raspberry Pi", result.stderr)
        self.assertTrue((target / "compose.yaml").is_file())

    def test_dry_run_changes_nothing(self):
        target = self.root / "install-dry"
        result = self.run_script("--dir", str(target), "--dry-run")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Dry run: nothing was downloaded, created or started.", result.stdout)
        self.assertIn(f"Folder:    {target}", result.stdout)
        self.assertIn("Version:   latest", result.stdout)
        self.assertIn("compose.yaml, compose.management-tls.yaml", result.stdout)
        self.assertIn("Dashboard: https://192.168.50.10:9090/", result.stdout)
        self.assertIn("private network address 192.168.50.10", result.stdout)
        self.assertFalse(target.exists())
        log = self.log.read_text(encoding="utf-8")
        self.assertNotIn("compose.yaml", log)
        self.assertNotIn("docs/deployment.md", log)
        self.assert_no_calls("compose up")

    def test_failed_start_shows_log_and_retry(self):
        target = self.root / "install-start-fail"
        result = self.run_script("--dir", str(target), extra_env={"STUB_UP": "fail"})
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Aegis did not start or did not become healthy.", result.stderr)
        self.assertIn("pull access denied for aegis-waf", result.stderr)
        self.assertIn("aegis app log line", result.stderr)
        self.assertIn("Try again in", result.stderr)
        self.assertIn("docker compose up -d --wait", result.stderr)
        self.assertIn("docker compose logs app", result.stderr)
        self.assertTrue((target / "compose.yaml").is_file())
        self.assertTrue((target / "secrets" / "bootstrap_secret").is_file())
        self.assertEqual([p for p in target.rglob(".aegis-staging.*")], [])

    def test_duplicate_ports_are_refused(self):
        cases = (
            (("--http-port", "18085", "--https-port", "18085"), "18085", "--http-port and --https-port"),
            (("--http-port=18086", "--management-port=18086"), "18086", "--http-port and --management-port"),
            (("--https-port", "18447", "--management-port", "18447"), "18447", "--https-port and --management-port"),
        )
        for index, (args, port, pair) in enumerate(cases):
            with self.subTest(args=args):
                target = self.root / f"dup-{index}"
                result = self.run_script("--dir", str(target), *args, include_docker=False)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn(f"Port {port} is chosen for both {pair}", result.stderr)
                self.assertFalse(target.exists())

    def test_busy_port_replacement_skips_other_chosen_ports(self):
        with self.subTest(case="HTTP replacement skips the dashboard port"):
            result = self.run_script(
                "--dir", str(self.root / "install-busy-skip-http"),
                "--dry-run",
                "--management-port", "18080",
                extra_env={"STUB_BUSY_PORTS": "80"},
            )
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(
                "Dry run: would offer HTTP port 18081, HTTPS port 443 and dashboard port 18080",
                result.stdout,
            )
        with self.subTest(case="HTTPS replacement skips the HTTP port"):
            result = self.run_script(
                "--dir", str(self.root / "install-busy-skip-https"),
                "--dry-run",
                "--http-port", "18443",
                extra_env={"STUB_BUSY_PORTS": "443"},
            )
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn(
                "Dry run: would offer HTTP port 18443, HTTPS port 18444 and dashboard port 9090",
                result.stdout,
            )

    def test_wget_only_host_installs_and_checks_container_health(self):
        target = self.root / "install-wget"
        result = self.run_script(
            "--dir", str(target),
            "--management-port", "19107",
            omit=("curl",),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((target / "compose.yaml").is_file())
        env = self.read_env(target)
        self.assertEqual(env["COMPOSE_FILE"], "compose.yaml:compose.management-tls.yaml")
        values = self.check_secret_bundle(target)
        log = self.log.read_text(encoding="utf-8")
        self.assertIn("wget ", log)
        self.assertIn("/main/compose.yaml", log)
        self.assertNotIn(" -t ", log)
        self.assertNotIn("--no-check-certificate", log)
        self.assertNotIn("/readyz", log)
        self.assertIn("docker compose ps -q app", log)
        self.assertIn("docker inspect --format", log)
        env_log = self.env_log.read_text(encoding="utf-8")
        for value in values.values():
            self.assertNotIn(value, log)
            self.assertNotIn(value, env_log)

    def test_wget_only_host_reports_an_unhealthy_container(self):
        target = self.root / "install-wget-unhealthy"
        result = self.run_script(
            "--dir", str(target),
            "--management-port", "19108",
            extra_env={"STUB_HEALTH": "unhealthy", "STUB_SLEEP_ZERO": "1"},
            omit=("curl",),
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Aegis did not start or did not become healthy.", result.stderr)
        log = self.log.read_text(encoding="utf-8")
        self.assertNotIn("/readyz", log)
        self.assertIn("docker inspect --format", log)

    def test_wget_only_host_checks_http_readiness(self):
        target = self.root / "install-wget-http"
        result = self.run_script(
            "--dir", str(target),
            "--version", "v1.0.0-rc7",
            "--local-only",
            "--management-port", "19109",
            extra_env={"STUB_DOCS": "old"},
            omit=("curl",),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        log = self.log.read_text(encoding="utf-8")
        self.assertIn("http://127.0.0.1:19109/readyz", log)
        self.assertNotIn("--no-check-certificate", log)

    def test_compose_validation_accepts_a_newer_postgres_image(self):
        fixture = self.root / "compose-postgres-newer.yaml"
        fixture.write_text(
            (ROOT / "compose.yaml").read_text(encoding="utf-8").replace("postgres:18-alpine", "postgres:19-alpine"),
            encoding="utf-8",
        )
        target = self.root / "install-pg-newer"
        result = self.run_script(
            "--dir", str(target),
            "--management-port", "19110",
            extra_env={"STUB_COMPOSE_SOURCE": str(fixture)},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("postgres:19-alpine", (target / "compose.yaml").read_text(encoding="utf-8"))

    def test_compose_validation_refuses_a_file_without_postgres(self):
        fixture = self.root / "compose-no-postgres.yaml"
        fixture.write_text(
            (ROOT / "compose.yaml").read_text(encoding="utf-8").replace("postgres:18-alpine", "redis:7-alpine"),
            encoding="utf-8",
        )
        target = self.root / "install-no-pg"
        result = self.run_script(
            "--dir", str(target),
            "--management-port", "19111",
            extra_env={"STUB_COMPOSE_SOURCE": str(fixture)},
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("incomplete or is not an Aegis release file", result.stderr)
        self.assertFalse(target.exists())


    def precreate_secrets(self, target):
        secrets = Path(target) / "secrets"
        secrets.mkdir(parents=True)
        secrets.chmod(0o700)
        password = "ab" * 32
        values = {
            "postgres_password": password,
            "database_url": f"postgres://aegis_waf:{password}@db:5432/aegis_waf?sslmode=disable",
            "encryption_key": base64.b64encode(bytes(range(32))).decode(),
            "bootstrap_secret": "b" * 64,
        }
        for name, value in values.items():
            path = secrets / name
            path.write_text(value + "\n", encoding="utf-8")
            path.chmod(0o444)
        return values

    def test_docker_is_chosen_over_a_cluster_without_a_question(self):
        with self.subTest(case="default picks Docker when both exist"):
            target = self.root / "install-both"
            result = self.run_script(
                "--dir", str(target),
                "--management-port", "19120",
                include_kubectl=True,
                extra_env={"STUB_CLUSTER_KIND": "kubernetes"},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((target / "compose.yaml").is_file())
            self.assertIn(
                "To install into a Kubernetes, OKD or OpenShift cluster instead, run this command again with --target kubernetes, --target okd or --target openshift.",
                result.stdout,
            )
            self.assertNotIn("[y/N]", result.stdout + result.stderr)
            log = self.log.read_text(encoding="utf-8")
            self.assertIn("docker compose up -d --wait --wait-timeout 300", log)
            self.assertNotIn("kubectl apply", log)
            self.assertNotIn("kubectl create", log)
        with self.subTest(case="--target docker always means Docker"):
            target = self.root / "install-docker-target"
            result = self.run_script(
                "--dir", str(target),
                "--target", "docker",
                "--dry-run",
                "--management-port", "19121",
                include_kubectl=True,
                extra_env={"STUB_CLUSTER_KIND": "kubernetes"},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Files:     compose.yaml, compose.management-tls.yaml", result.stdout)
            self.assertNotIn("Target:", result.stdout)
            self.assertNotIn("Namespace:  aegis-waf", result.stdout)
            log = self.log.read_text(encoding="utf-8") if self.log.exists() else ""
            self.assertNotIn("kubectl ", log)

    def test_without_docker_but_with_a_cluster_explains_both_ways(self):
        for kind, option, label in (
            ("kubernetes", "--target kubernetes", "Kubernetes"),
            ("openshift", "--target okd or --target openshift", "OKD or OpenShift"),
        ):
            with self.subTest(kind=kind):
                target = self.root / f"install-nodocker-{kind}"
                result = self.run_script(
                    "--dir", str(target),
                    include_docker=False,
                    include_kubectl=True,
                    extra_env={"STUB_CLUSTER_KIND": kind},
                )
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("Docker is not installed", result.stderr)
                self.assertIn("https://docs.docker.com/get-started/get-docker/", result.stderr)
                self.assertIn(label, result.stderr)
                self.assertIn("test-context", result.stderr)
                self.assertIn(option, result.stderr)
                self.assertFalse(target.exists())
                log = self.log.read_text(encoding="utf-8")
                self.assertNotIn("kubectl apply", log)
                self.assertNotIn("kubectl create namespace", log)
                self.assertNotIn(" create secret generic", log)

    def test_docker_not_running_with_a_cluster_explains_both_ways(self):
        for mode, first_words in (
            ("not-running", "Docker is not running"),
            ("permission", "Your user cannot use Docker"),
        ):
            with self.subTest(mode=mode):
                target = self.root / f"install-docker-stopped-{mode}"
                result = self.run_script(
                    "--dir", str(target),
                    include_kubectl=True,
                    extra_env={
                        "STUB_DOCKER_MODE": mode,
                        "STUB_CLUSTER_KIND": "kubernetes",
                    },
                )
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(first_words, result.stderr)
                if mode == "not-running":
                    self.assertIn("Start Docker", result.stderr)
                self.assertIn("Kubernetes", result.stderr)
                self.assertIn("test-context", result.stderr)
                self.assertIn("--target kubernetes", result.stderr)
                self.assertFalse(target.exists())
                log = self.log.read_text(encoding="utf-8")
                self.assertNotIn("kubectl apply", log)
                self.assertNotIn("kubectl create namespace", log)
                self.assertNotIn(" create secret generic", log)

    def test_kubernetes_target_accepts_oc_when_kubectl_is_missing(self):
        target = self.root / "cluster-oc-only"
        result = self.run_script(
            "--dir", str(target),
            "--target", "kubernetes",
            "--yes",
            include_docker=False,
            include_oc=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Target:     Kubernetes", result.stdout)
        self.check_secret_bundle(target)
        log = self.log.read_text(encoding="utf-8")
        for expected in (
            "oc config current-context",
            "oc api-versions",
            "oc create namespace aegis-waf",
            "oc --namespace aegis-waf create secret generic aegis-waf-secrets --from-file=",
            "oc apply -k ",
        ):
            self.assertIn(expected, log)
        self.assertNotIn("new-project", log)
        with self.subTest(case="neither kubectl nor oc"):
            stopped = self.root / "cluster-no-cli"
            result = self.run_script(
                "--dir", str(stopped),
                "--target", "kubernetes",
                include_docker=False,
            )
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("Neither kubectl nor oc is installed", result.stderr)
            self.assertFalse(stopped.exists())

    def test_cluster_install_kubernetes_with_yes(self):
        target = self.root / "cluster-install"
        result = self.run_script(
            "--dir", str(target),
            "--target", "kubernetes",
            "--yes",
            include_docker=False,
            include_kubectl=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        for expected in (
            "Target:     Kubernetes",
            "Cluster:    test-cluster",
            "Context:    test-context",
            "Namespace:  aegis-waf",
            "Installing into namespace aegis-waf of cluster test-cluster.",
            "Dashboard:  http://localhost:9090/ (private; open it with port-forward)",
            "kubectl -n aegis-waf port-forward deployment/aegis-waf 9090:9090",
            "did not create a public address",
            "Keep a copy of",
        ):
            self.assertIn(expected, result.stdout)
        self.assertNotIn("[y/N]", result.stdout + result.stderr)
        values = self.check_secret_bundle(target)
        self.assertIn(f"Setup code: {values['bootstrap_secret']}", result.stdout)
        for name in ("kustomization.yaml", "app.yaml", "database.yaml", "network-policy.yaml"):
            self.assertTrue((target / "deploy" / "kubernetes" / name).is_file(), name)
        kustomization = (target / "deploy" / "kubernetes" / "kustomization.yaml").read_text(encoding="utf-8")
        self.assertIn("newTag: latest", kustomization)
        log = self.log.read_text(encoding="utf-8")
        for expected in (
            "kubectl config current-context",
            "kubectl api-versions",
            "kubectl auth can-i create deployments.apps --namespace aegis-waf",
            "kubectl create namespace aegis-waf",
            "kubectl --namespace aegis-waf create secret generic aegis-waf-secrets --from-file=",
            "kubectl apply -k ",
            "/deploy/kubernetes",
            "kubectl --namespace aegis-waf rollout status statefulset/aegis-waf-db --timeout=300s",
            "kubectl --namespace aegis-waf rollout status deployment/aegis-waf --timeout=300s",
        ):
            self.assertIn(expected, log)
        self.assertNotIn("new-project", log)
        env_log = self.env_log.read_text(encoding="utf-8")
        for value in values.values():
            self.assertNotIn(value, log)
            self.assertNotIn(value, env_log)

    def test_cluster_install_confirmation_no_and_yes(self):
        with self.subTest(case="answer no changes nothing"):
            target = self.root / "cluster-no"
            returncode, output = self.run_with_pty(
                ["--dir", str(target), "--target", "kubernetes"],
                b"no\n",
                include_docker=False,
                include_kubectl=True,
            )
            self.assertEqual(returncode, 1, output)
            self.assertIn("Cluster:    test-cluster", output)
            self.assertIn("Context:    test-context", output)
            self.assertIn("Namespace:  aegis-waf", output)
            self.assertIn("Install Aegis into namespace aegis-waf of cluster test-cluster? [y/N]", output)
            self.assertIn("Nothing was installed.", output)
            self.assertFalse(target.exists())
            log = self.log.read_text(encoding="utf-8")
            self.assertNotIn("kubectl apply", log)
            self.assertNotIn("kubectl create namespace", log)
            self.assertNotIn(" create secret generic", log)
            self.assertNotIn("deploy/", log)
        with self.subTest(case="answer yes installs"):
            target = self.root / "cluster-yes"
            returncode, output = self.run_with_pty(
                ["--dir", str(target), "--target", "kubernetes"],
                b"yes\n",
                include_docker=False,
                include_kubectl=True,
            )
            self.assertEqual(returncode, 0, output)
            self.assertIn("Install Aegis into namespace aegis-waf of cluster test-cluster? [y/N]", output)
            self.assertTrue((target / "deploy" / "kubernetes" / "app.yaml").is_file())
            self.check_secret_bundle(target)
            log = self.log.read_text(encoding="utf-8")
            self.assertIn("kubectl apply -k ", log)

    def test_cluster_install_without_terminal_or_yes_stops(self):
        target = self.root / "cluster-no-tty"
        result = self.run_script(
            "--dir", str(target),
            "--target", "kubernetes",
            include_docker=False,
            include_kubectl=True,
        )
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("no terminal to confirm the cluster install", result.stderr)
        self.assertIn("--yes", result.stderr)
        self.assertFalse(target.exists())
        log = self.log.read_text(encoding="utf-8")
        self.assertNotIn("kubectl apply", log)
        self.assertNotIn("kubectl create namespace", log)

    def test_cluster_install_okd_detection_and_assigned_ids(self):
        for target_name in ("okd", "openshift"):
            with self.subTest(target=target_name):
                target = self.root / f"cluster-{target_name}"
                result = self.run_script(
                    "--dir", str(target),
                    "--target", target_name,
                    "--yes",
                    include_docker=False,
                    include_oc=True,
                    extra_env={"STUB_CLUSTER_KIND": "openshift"},
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("Target:     OKD or OpenShift", result.stdout)
                self.assertIn("experimental", result.stdout)
                self.check_secret_bundle(target)
                for name in ("kustomization.yaml", "app.yaml", "database.yaml", "network-policy.yaml"):
                    self.assertTrue((target / "deploy" / "kubernetes" / name).is_file(), name)
                okd = (target / "deploy" / "okd" / "kustomization.yaml").read_text(encoding="utf-8")
                self.assertIn("../kubernetes", okd)
                self.assertIn("runAsUser", okd)
                self.assertIn("runAsGroup", okd)
                self.assertIn("fsGroup", okd)
                self.assertIn("op: remove", okd)
                log = self.log.read_text(encoding="utf-8")
                for expected in (
                    "oc api-versions",
                    "oc new-project aegis-waf",
                    "oc apply -k ",
                    "/deploy/okd",
                    "oc --namespace aegis-waf create secret generic aegis-waf-secrets --from-file=",
                ):
                    self.assertIn(expected, log)
                self.assertNotIn("kubectl ", log)

    def test_cluster_target_must_match_cluster_api_groups(self):
        cases = (
            ("kubernetes", "openshift", True, "OKD or OpenShift, not plain Kubernetes", "--target okd or --target openshift"),
            ("okd", "kubernetes", False, "is Kubernetes, not OKD or OpenShift", "--target kubernetes"),
            ("openshift", "kubernetes", False, "is Kubernetes, not OKD or OpenShift", "--target kubernetes"),
        )
        for index, (target_name, kind, with_oc, message, option) in enumerate(cases):
            with self.subTest(target=target_name, kind=kind):
                target = self.root / f"cluster-mismatch-{index}"
                result = self.run_script(
                    "--dir", str(target),
                    "--target", target_name,
                    "--yes",
                    include_docker=False,
                    include_kubectl=True,
                    include_oc=with_oc,
                    extra_env={"STUB_CLUSTER_KIND": kind},
                )
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(message, result.stderr)
                self.assertIn(option, result.stderr)
                self.assertFalse(target.exists())
                log = self.log.read_text(encoding="utf-8")
                self.assertNotIn("kubectl apply", log)
                self.assertNotIn("kubectl create namespace", log)
        with self.subTest(case="cluster unreachable"):
            result = self.run_script(
                "--dir", str(self.root / "cluster-unreachable"),
                "--target", "kubernetes",
                "--yes",
                include_docker=False,
                include_kubectl=True,
                extra_env={"STUB_CLUSTER_MODE": "unreachable"},
            )
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("Cannot reach the cluster in context", result.stderr)
        with self.subTest(case="no context"):
            result = self.run_script(
                "--dir", str(self.root / "cluster-no-context"),
                "--target", "kubernetes",
                "--yes",
                include_docker=False,
                include_kubectl=True,
                extra_env={"STUB_CLUSTER_CONTEXT": ""},
            )
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("No current cluster context is configured", result.stderr)

    def test_cluster_checks_rights_and_storage_before_changes(self):
        cases = (
            ({"STUB_DENY_RESOURCE": "namespaces"}, "cannot create the namespace aegis-waf"),
            ({"STUB_DENY_RESOURCE": "secrets"}, "cannot create secrets in namespace aegis-waf"),
            ({"STUB_NO_DEFAULT_STORAGE_CLASS": "1"}, "no default storage class"),
            ({"STUB_NAMESPACE_CREATE_FAIL": "1"}, "Could not create the namespace aegis-waf"),
        )
        for index, (extra, message) in enumerate(cases):
            with self.subTest(message=message):
                target = self.root / f"cluster-preflight-{index}"
                result = self.run_script(
                    "--dir", str(target),
                    "--target", "kubernetes",
                    "--yes",
                    include_docker=False,
                    include_kubectl=True,
                    extra_env=extra,
                )
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(message, result.stderr)
                log = self.log.read_text(encoding="utf-8")
                self.assertNotIn("kubectl apply", log)
                self.assertNotIn(" create secret generic", log)
                if "Could not create the namespace" in message:
                    self.assertTrue(target.exists())
                    self.assertTrue((target / "secrets" / "bootstrap_secret").is_file())
                else:
                    self.assertFalse(target.exists())
                    self.assertNotIn("kubectl create namespace", log)

    def test_cluster_refuses_when_storage_classes_cannot_be_listed(self):
        target = self.root / "cluster-storageclass-denied"
        result = self.run_script(
            "--dir", str(target),
            "--target", "kubernetes",
            "--yes",
            include_docker=False,
            include_kubectl=True,
            extra_env={"STUB_STORAGE_CLASS_DENIED": "1"},
        )
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("Could not list the storage classes", result.stderr)
        self.assertNotIn("has no default storage class", result.stderr)
        self.assertFalse(target.exists())
        log = self.log.read_text(encoding="utf-8")
        self.assertIn("kubectl get storageclass", log)
        self.assertNotIn("kubectl apply", log)
        self.assertNotIn("kubectl create", log)

    def test_cluster_okd_with_oc_requires_project_right(self):
        target = self.root / "cluster-okd-oc-denied"
        result = self.run_script(
            "--dir", str(target),
            "--target", "okd",
            "--yes",
            include_docker=False,
            include_oc=True,
            extra_env={"STUB_CLUSTER_KIND": "openshift", "STUB_DENY_RESOURCE": "projectrequests"},
        )
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("cannot create the project aegis-waf", result.stderr)
        self.assertFalse(target.exists())
        log = self.log.read_text(encoding="utf-8")
        self.assertIn("oc auth can-i create projectrequests", log)
        self.assertNotIn("auth can-i create namespaces", log)
        self.assertNotIn("new-project", log)
        self.assertNotIn("oc create namespace", log)
        self.assertNotIn("oc apply", log)

    def test_cluster_okd_with_kubectl_only_checks_namespace_rights(self):
        with self.subTest(case="refused when namespaces cannot be created"):
            target = self.root / "cluster-okd-kubectl-denied"
            result = self.run_script(
                "--dir", str(target),
                "--target", "okd",
                "--yes",
                include_docker=False,
                include_kubectl=True,
                extra_env={"STUB_CLUSTER_KIND": "openshift", "STUB_DENY_RESOURCE": "namespaces"},
            )
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("cannot create the namespace aegis-waf", result.stderr)
            self.assertFalse(target.exists())
            log = self.log.read_text(encoding="utf-8")
            self.assertIn("kubectl auth can-i create namespaces", log)
            self.assertNotIn("auth can-i create projectrequests", log)
            self.assertNotIn("kubectl apply", log)
            self.assertNotIn("kubectl create", log)
        with self.subTest(case="installs with the namespace right"):
            target = self.root / "cluster-okd-kubectl"
            result = self.run_script(
                "--dir", str(target),
                "--target", "okd",
                "--yes",
                include_docker=False,
                include_kubectl=True,
                extra_env={"STUB_CLUSTER_KIND": "openshift"},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            log = self.log.read_text(encoding="utf-8")
            self.assertIn("kubectl create namespace aegis-waf", log)
            self.assertNotIn("auth can-i create projectrequests", log)
            self.assertNotIn("new-project", log)

    def test_cluster_secret_uses_only_the_four_key_files(self):
        target = self.root / "cluster-secret-extra-files"
        self.precreate_secrets(target)
        secrets = target / "secrets"
        (secrets / "notes.txt").write_text("keep me local\n", encoding="utf-8")
        (secrets / ".DS_Store").write_text("junk\n", encoding="utf-8")
        result = self.run_script(
            "--dir", str(target),
            "--target", "kubernetes",
            "--yes",
            include_docker=False,
            include_kubectl=True,
            extra_env={"STUB_NAMESPACE_EXISTS": "1"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        log = self.log.read_text(encoding="utf-8")
        create_lines = [line for line in log.splitlines() if " create secret generic " in line]
        self.assertEqual(len(create_lines), 1, log)
        line = create_lines[0]
        self.assertEqual(line.count("--from-file="), 4, line)
        for name in ("postgres_password", "database_url", "encryption_key", "bootstrap_secret"):
            self.assertIn(f"--from-file={name}={secrets / name}", line)
        self.assertNotIn("notes.txt", line)
        self.assertNotIn(".DS_Store", line)

    def test_cluster_existing_installation_changes_nothing(self):
        target = self.root / "cluster-existing"
        first = self.run_script(
            "--dir", str(target),
            "--target", "kubernetes",
            "--yes",
            include_docker=False,
            include_kubectl=True,
            extra_env={"STUB_NAMESPACE_EXISTS": "1"},
        )
        self.assertEqual(first.returncode, 0, first.stderr)
        before = self.snapshot(target)
        self.log.write_text("", encoding="utf-8")
        second = self.run_script(
            "--dir", str(target),
            "--target", "kubernetes",
            "--yes",
            include_docker=False,
            include_kubectl=True,
            extra_env={"STUB_NAMESPACE_EXISTS": "1", "STUB_DEPLOYMENT_EXISTS": "1"},
        )
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertIn("already installed in namespace aegis-waf", second.stdout)
        self.assertIn("Nothing was changed.", second.stdout)
        self.assertIn("kubectl -n aegis-waf port-forward deployment/aegis-waf 9090:9090", second.stdout)
        self.assertIn("To update Aegis:", second.stdout)
        self.assertEqual(before, self.snapshot(target))
        log = self.log.read_text(encoding="utf-8")
        self.assertNotIn("curl ", log)
        self.assertNotIn("kubectl apply", log)
        self.assertNotIn("kubectl create ", log)
        self.assertNotIn("rollout", log)

    def test_cluster_existing_secret_and_local_keys_are_not_overwritten(self):
        target = self.root / "cluster-existing-secret"
        values = self.precreate_secrets(target)
        before = self.snapshot(target / "secrets")
        result = self.run_script(
            "--dir", str(target),
            "--target", "kubernetes",
            "--yes",
            include_docker=False,
            include_kubectl=True,
            extra_env={
                "STUB_NAMESPACE_EXISTS": "1",
                "STUB_SECRET_EXISTS": "1",
                "STUB_SECRET_DIR": str(target / "secrets"),
            },
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("key secret aegis-waf-secrets already exists", result.stdout)
        self.assertIn("its keys are kept unchanged", result.stdout)
        self.assertEqual(before, self.snapshot(target / "secrets"))
        for name, value in values.items():
            self.assertEqual((target / "secrets" / name).read_text(encoding="utf-8"), value + "\n")
        log = self.log.read_text(encoding="utf-8")
        self.assertNotIn(" create secret generic", log)
        self.assertIn("kubectl apply -k ", log)
        for value in values.values():
            self.assertNotIn(value, log)

    def test_cluster_existing_secret_without_local_keys_stops(self):
        target = self.root / "cluster-secret-no-keys"
        result = self.run_script(
            "--dir", str(target),
            "--target", "kubernetes",
            "--yes",
            include_docker=False,
            include_kubectl=True,
            extra_env={"STUB_NAMESPACE_EXISTS": "1", "STUB_SECRET_EXISTS": "1"},
        )
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("no copy of its keys is in", result.stderr)
        self.assertIn("Nothing was changed.", result.stderr)
        self.assertFalse(target.exists())
        log = self.log.read_text(encoding="utf-8")
        self.assertNotIn("kubectl apply", log)
        self.assertNotIn("kubectl create namespace", log)
        self.assertNotIn(" create secret generic", log)

    def test_cluster_existing_secret_must_match_local_keys(self):
        target = self.root / "cluster-secret-mismatch"
        self.precreate_secrets(target)
        other = self.root / "other-secrets"
        secrets_dir = other / "secrets"
        secrets_dir.mkdir(parents=True)
        for name in ("postgres_password", "database_url", "encryption_key", "bootstrap_secret"):
            (secrets_dir / name).write_text("different\n", encoding="utf-8")
        before = self.snapshot(target / "secrets")
        result = self.run_script(
            "--dir", str(target),
            "--target", "kubernetes",
            "--yes",
            include_docker=False,
            include_kubectl=True,
            extra_env={
                "STUB_NAMESPACE_EXISTS": "1",
                "STUB_SECRET_EXISTS": "1",
                "STUB_SECRET_DIR": str(secrets_dir),
            },
        )
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("does not match the keys in", result.stderr)
        self.assertIn("Nothing was changed.", result.stderr)
        self.assertEqual(before, self.snapshot(target / "secrets"))
        log = self.log.read_text(encoding="utf-8")
        self.assertNotIn("kubectl apply", log)
        self.assertNotIn(" create secret generic", log)

    def test_cluster_reuses_local_keys_when_secret_is_absent(self):
        target = self.root / "cluster-local-keys"
        values = self.precreate_secrets(target)
        before = self.snapshot(target / "secrets")
        result = self.run_script(
            "--dir", str(target),
            "--target", "kubernetes",
            "--yes",
            include_docker=False,
            include_kubectl=True,
            extra_env={"STUB_NAMESPACE_EXISTS": "1"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(before, self.snapshot(target / "secrets"))
        for name, value in values.items():
            self.assertEqual((target / "secrets" / name).read_text(encoding="utf-8"), value + "\n")
        log = self.log.read_text(encoding="utf-8")
        self.assertIn("--namespace aegis-waf create secret generic aegis-waf-secrets --from-file=", log)
        for value in values.values():
            self.assertNotIn(value, log)

    def test_cluster_dry_run_changes_nothing(self):
        target = self.root / "cluster-dry"
        result = self.run_script(
            "--dir", str(target),
            "--target", "kubernetes",
            "--dry-run",
            include_docker=False,
            include_kubectl=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        for expected in (
            "Dry run: nothing was downloaded, created or started.",
            "Target:    Kubernetes",
            "Cluster:   test-cluster",
            "Context:   test-context",
            "Namespace: aegis-waf",
            f"Folder:    {target}",
            "Version:   latest",
            "Files:     deploy/kubernetes",
            f"Image:     {IMAGE}:latest",
            "Dashboard: http://localhost:9090/ (private, through port-forward)",
        ):
            self.assertIn(expected, result.stdout)
        self.assertNotIn("[y/N]", result.stdout + result.stderr)
        self.assertFalse(target.exists())
        log = self.log.read_text(encoding="utf-8")
        self.assertNotIn("deploy/", log)
        self.assertNotIn("kubectl apply", log)
        self.assertNotIn("kubectl create namespace", log)

    def test_cluster_version_uses_matching_files_and_image_tag(self):
        target = self.root / "cluster-version"
        result = self.run_script(
            "--dir", str(target),
            "--target", "kubernetes",
            "--version", "v1.0.0-rc9",
            "--yes",
            include_docker=False,
            include_kubectl=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        log = self.log.read_text(encoding="utf-8")
        self.assertIn("/v1.0.0-rc9/deploy/kubernetes/app.yaml", log)
        self.assertIn("/v1.0.0-rc9/deploy/kubernetes/kustomization.yaml", log)
        self.assertNotIn("/main/deploy/", log)
        kustomization = (target / "deploy" / "kubernetes" / "kustomization.yaml").read_text(encoding="utf-8")
        self.assertIn("newTag: v1.0.0-rc9", kustomization)
        self.assertNotIn("newTag: latest", kustomization)

    def test_cluster_download_failure_or_broken_files_changes_nothing(self):
        cases = (
            ("fail", "Downloading https://"),
            ("empty", "is empty"),
            ("broken", "incomplete or are not an Aegis release"),
        )
        for mode, message in cases:
            with self.subTest(mode=mode):
                target = self.root / f"cluster-download-{mode}"
                result = self.run_script(
                    "--dir", str(target),
                    "--target", "kubernetes",
                    "--yes",
                    include_docker=False,
                    include_kubectl=True,
                    extra_env={"STUB_DEPLOY_MODE": mode},
                )
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(message, result.stderr)
                self.assertFalse(target.exists())
                log = self.log.read_text(encoding="utf-8")
                self.assertNotIn("kubectl apply", log)
                self.assertNotIn("kubectl create namespace", log)
                self.assertNotIn(" create secret generic", log)

    def test_cluster_options_refuse_docker_only_flags(self):
        for index, args in enumerate(
            (
                ("--target", "kubernetes", "--http-port", "18080"),
                ("--target", "kubernetes", "--https-port", "18443"),
                ("--target", "kubernetes", "--management-port", "19090"),
                ("--target", "kubernetes", "--local-only"),
            )
        ):
            with self.subTest(args=args):
                target = self.root / f"cluster-docker-flag-{index}"
                result = self.run_script(
                    "--dir", str(target),
                    *args,
                    "--yes",
                    include_docker=False,
                    include_kubectl=True,
                )
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertIn("apply to Docker", result.stderr)
                self.assertFalse(target.exists())

    def test_cluster_install_failure_shows_details(self):
        with self.subTest(case="apply failure"):
            target = self.root / "cluster-apply-fail"
            result = self.run_script(
                "--dir", str(target),
                "--target", "kubernetes",
                "--yes",
                include_docker=False,
                include_kubectl=True,
                extra_env={"STUB_APPLY_FAIL": "1"},
            )
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("Could not install the Aegis files", result.stderr)
            self.assertIn("error: apply failed", result.stderr)
        with self.subTest(case="rollout failure"):
            target = self.root / "cluster-rollout-fail"
            result = self.run_script(
                "--dir", str(target),
                "--target", "kubernetes",
                "--yes",
                include_docker=False,
                include_kubectl=True,
                extra_env={"STUB_ROLLOUT_FAIL": "1"},
            )
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("did not start or did not become ready", result.stderr)
            self.assertIn("aegis cluster log line", result.stderr)
            self.assertIn("Try again in", result.stderr)

    def test_cluster_installs_with_wget_only_host(self):
        target = self.root / "cluster-wget"
        result = self.run_script(
            "--dir", str(target),
            "--target", "kubernetes",
            "--yes",
            include_docker=False,
            include_kubectl=True,
            omit=("curl",),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((target / "deploy" / "kubernetes" / "app.yaml").is_file())
        log = self.log.read_text(encoding="utf-8")
        self.assertIn("wget ", log)
        self.assertIn("/main/deploy/kubernetes/app.yaml", log)
        self.assertNotIn(" -t ", log)
        self.assertNotIn("--no-check-certificate", log)


if __name__ == "__main__":
    unittest.main(verbosity=2)
