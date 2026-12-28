#!/usr/bin/env python3
"""Self-test for install.sh with stand-in docker, curl and network tools.

The script runs through the checks, port handling, downloaded files, key
creation, start-and-wait, existing installation handling and every negative
path without touching a real Docker daemon or the network.
"""
import base64
import fcntl
import hashlib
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
        if [ "${STUB_UP:-ok}" = "fail" ]; then
          echo "Error response from daemon: pull access denied for aegis-waf" >&2
          exit 1
        fi
        echo "Container aegis-db Healthy"
        echo "Container aegis-app Started"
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
if [ -n "${STUB_LOG:-}" ]; then printf 'wget %s\\n' "$*" >> "$STUB_LOG"; fi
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
case "$url" in
  *docs/deployment.md*)
    if [ "${STUB_DOCS:-auto}" = "old" ]; then
      text='MANAGEMENT_TLS true for stored certificates.'
    else
      text='Set MANAGEMENT_TLS=auto for HTTPS with the self-signed fallback.'
    fi
    if [ -n "$out" ] && [ "$out" != "-" ]; then
      printf '%s\\n' "$text" > "$out"
    else
      printf '%s\\n' "$text"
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
  *) exit 1 ;;
esac
"""

SLEEP_STUB = """
if [ "${STUB_SLEEP_ZERO:-}" = "1" ]; then exit 0; fi
exec @SLEEP@ "$@"
"""

CURL_STUB = """
if [ -n "${STUB_LOG:-}" ]; then printf 'curl %s\\n' "$*" >> "$STUB_LOG"; fi
out=""
url=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) out=$2; shift 2 ;;
    -*) shift ;;
    *) url=$1; shift ;;
  esac
done
case "$url" in
  *docs/deployment.md*)
    if [ "${STUB_DOCS:-auto}" = "old" ]; then
      printf 'MANAGEMENT_TLS true for stored certificates.\\n'
    else
      printf 'Set MANAGEMENT_TLS=auto for HTTPS with the self-signed fallback.\\n'
    fi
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
        exit 0
        ;;
      *)
        cp "$STUB_COMPOSE_SOURCE" "$out"
        exit 0
        ;;
    esac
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
        self.script_text = SCRIPT.read_text(encoding="utf-8")

    def write_stub(self, bin_dir, name, body):
        path = bin_dir / name
        path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
        path.chmod(0o755)

    def make_bin(self, include_docker=True, include_ip=True, include_ifconfig=False, omit=()):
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
        if include_ip:
            self.write_stub(bin_dir, "ip", IP_STUB)
        if include_ifconfig:
            self.write_stub(bin_dir, "ifconfig", IFCONFIG_STUB)
        return bin_dir

    def base_env(self, bin_dir, extra=None):
        env = {
            "PATH": str(bin_dir),
            "HOME": str(self.home),
            "TMPDIR": str(self.tmp),
            "LC_ALL": "C",
            "STUB_LOG": str(self.log),
            "STUB_ENV_LOG": str(self.env_log),
            "STUB_COMPOSE_SOURCE": str(self.fixture),
        }
        if extra:
            env.update(extra)
        return env

    def run_script(self, *args, extra_env=None, include_docker=True, include_ip=True, include_ifconfig=False, omit=(), timeout=60):
        env = self.base_env(self.make_bin(include_docker, include_ip, include_ifconfig, omit), extra_env)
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

    def test_last_line_starts_the_install(self):
        self.assertEqual(self.script_text.rstrip().splitlines()[-1], 'main "$@"')
        self.assertNotIn("export ", self.script_text)

    def test_help_lists_options(self):
        result = self.run_script("--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        for option in (
            "--dir",
            "--version",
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

    def test_old_version_needs_local_only(self):
        args = ("--version", "v1.0.0-rc7", "--management-port", "19095")
        with self.subTest(case="refused"):
            target = self.root / "install-old"
            result = self.run_script("--dir", str(target), *args, extra_env={"STUB_DOCS": "old"})
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("does not support automatic HTTPS", result.stderr)
            self.assertIn("--local-only", result.stderr)
            self.assertFalse(target.exists())
            log = self.log.read_text(encoding="utf-8")
            self.assertIn("/v1.0.0-rc7/docs/deployment.md", log)
            self.assertNotIn("/v1.0.0-rc7/compose.yaml", log)
        with self.subTest(case="local only"):
            target = self.root / "install-old-local"
            result = self.run_script("--dir", str(target), *args, "--local-only", extra_env={"STUB_DOCS": "old"})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((target / "compose.management-tls.yaml").exists())
            env = self.read_env(target)
            self.assertEqual(env["AEGIS_IMAGE"], f"{IMAGE}:v1.0.0-rc7")
            self.assertEqual(env["MANAGEMENT_PUBLISH"], "127.0.0.1:19095")
            self.assertNotIn("COMPOSE_FILE", env)
            self.assertIn("Dashboard:  http://localhost:19095/", result.stdout)
            self.assertNotIn("certificate warning", result.stdout)
            log = self.log.read_text(encoding="utf-8")
            self.assertIn("/v1.0.0-rc7/compose.yaml", log)
            self.assertIn("http://127.0.0.1:19095/readyz", log)
        with self.subTest(case="newer release supports auto"):
            target = self.root / "install-newer"
            result = self.run_script(
                "--dir", str(target), "--version", "v1.0.0-rc9", "--management-port", "19096", extra_env={"STUB_DOCS": "auto"}
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            env = self.read_env(target)
            self.assertEqual(env["AEGIS_IMAGE"], f"{IMAGE}:v1.0.0-rc9")
            self.assertEqual(env["COMPOSE_FILE"], "compose.yaml:compose.management-tls.yaml")
            log = self.log.read_text(encoding="utf-8")
            self.assertIn("/v1.0.0-rc9/docs/deployment.md", log)
            self.assertIn("/v1.0.0-rc9/compose.yaml", log)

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

    def run_with_pty(self, args, answer, extra_env=None):
        bin_dir = self.make_bin()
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
                result = self.run_script("--dir", str(target), extra_env={"STUB_CURL_MODE": mode})
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(message, result.stderr)
                self.assertFalse(target.exists())
                self.assert_no_calls("compose up")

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
        self.assertIn("To update Aegis:", second.stdout)
        self.assertIn("docker compose pull app", second.stdout)
        self.assertIn("Dashboard: https://192.168.50.10:19098/", second.stdout)
        self.assertEqual(before, self.snapshot(target))
        log = self.log.read_text(encoding="utf-8")
        self.assertNotIn("curl ", log)
        self.assertNotIn("compose up", log)
        self.assertEqual([p for p in target.rglob(".aegis-staging.*")], [])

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
        self.assert_no_calls("curl ")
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
