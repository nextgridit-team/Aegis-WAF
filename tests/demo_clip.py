#!/usr/bin/env python3
"""Record the short README clip of Aegis stopping an attack.

The clip is recorded from the real product in a throwaway installation: this
script builds the image from the current tree, starts PostgreSQL, Aegis and a
small made-up shop application on localhost ports 80, 443 and 9090, creates an
administrator and the Example Shop application, records a headed browser, and
encodes the clip as a GIF. Each theme gets its own fresh installation, so both
clips show the same two requests only; one still picture of the dashboard is
kept from the light recording. The visitor act and the dashboard act are
recorded separately, and the dashboard recording is cropped to the live traffic
table and enlarged, so the row, its reason and the matched rules stay readable
at phone width.

Only example.com and documentation addresses appear: the throwaway network uses
one of the documentation subnets, so the visitor address the dashboard shows is
a documentation address. Every step the clip shows is checked during the
recording (an ordinary request answers 200, the marked test request gets the
403 block page, the dashboard lists the stopped request with its reason), and
each produced GIF is measured before the run succeeds. The throwaway
installation is removed on exit.

Needs Docker with Compose v2, Node with the browser test dependencies
(`npm --prefix tests ci`), ffmpeg, ffprobe, openssl, Xvfb, a Docker daemon the
calling user may reach, and free localhost ports 80, 443 and 9090.
"""
from __future__ import annotations

import argparse
import base64
import errno
import hashlib
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import NamedTuple, NoReturn, Sequence

import test_networks

DEPENDENCIES: list[str] = []

ROOT = Path(__file__).resolve().parents[1]
BROWSER_SCRIPT = ROOT / "tests" / "demo_clip.cjs"
IMAGE = "aegis-waf:demo-clip"
PROJECT = "aegis-demo-clip"
NETWORK = "aegis-demo-clip-net"
HOSTNAME = "shop.example.com"
UPSTREAM_URL = "http://shop:3000"
THEMES = ("light", "dark")
PORTS = (80, 443, 9090)
DOCUMENTATION_SUBNETS = ("203.0.113.0/24", "198.51.100.0/24", "192.0.2.0/24")
WIDTH, HEIGHT = 800, 512
DASH_CROP_X, DASH_CROP_Y, DASH_CROP_WIDTH, DASH_CROP_HEIGHT = 250, 200, 485, 310
DASH_CROP = f"{DASH_CROP_X},{DASH_CROP_Y},{DASH_CROP_WIDTH},{DASH_CROP_HEIGHT}"
DASH_CROP_FILTER = (
    f"crop={DASH_CROP_WIDTH}:{DASH_CROP_HEIGHT}:{DASH_CROP_X}:{DASH_CROP_Y},"
    f"scale={WIDTH}:{HEIGHT}:flags=lanczos"
)
MIN_SECONDS, MAX_SECONDS = 10.0, 20.0
MAX_GIF_BYTES = 5_000_000
GIF_FILTER = (
    "fps=12,split[s0][s1];"
    "[s0]palettegen=max_colors=200:stats_mode=diff[p];"
    "[s1][p]paletteuse=dither=bayer:bayer_scale=3:diff_mode=rectangle"
)
REQUIRED_TOOLS = ("docker", "node", "ffmpeg", "ffprobe", "openssl", "Xvfb")

SHOP_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" href="data:,">
<title>Example Shop</title>
<style>
  :root { color-scheme: light dark; }
  * { box-sizing: border-box; }
  body { margin: 0; min-height: 100vh; display: grid; place-items: center;
    font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    background: #eef2f6; color: #16202b; }
  main { width: min(100% - 2rem, 34rem); background: #ffffff; border: 1px solid #d5dce4;
    border-radius: 14px; padding: 2.6rem 2.4rem; text-align: left; }
  .tag { margin: 0 0 0.5rem; font-size: 1.2rem; letter-spacing: 0.08em;
    text-transform: uppercase; color: #4a5a6a; font-weight: 700; }
  h1 { margin: 0 0 1rem; font-size: 2.6rem; line-height: 1.15; }
  p { margin: 0.7rem 0; font-size: 1.5rem; line-height: 1.45; color: #33414f; }
  .ok { margin-top: 1.4rem; padding-top: 1.1rem; border-top: 1px solid #e1e6ec;
    color: #14603a; font-weight: 600; }
  @media (prefers-color-scheme: dark) {
    body { background: #0d151a; color: #e7eef4; }
    main { background: #16232b; border-color: #2a3b46; }
    .tag { color: #9fb1bf; }
    p { color: #c4d2dc; }
    .ok { border-color: #2a3b46; color: #79d6a4; }
  }
</style>
</head>
<body>
<main>
  <p class="tag">Example Shop</p>
  <h1>Welcome to the shop</h1>
  <p>Browse the catalogue, check your basket and finish your order.</p>
  <p class="ok">The application answered this request.</p>
</main>
</body>
</html>
"""

SHOP_SERVER = """const http = require('http');
const body = %s;
http.createServer((req, res) => {
  const path = (req.url || '/').split('?')[0];
  if (path !== '/' && path !== '/index.html') {
    res.writeHead(404, {'Content-Type': 'text/html; charset=utf-8'});
    res.end('<!doctype html><title>Not found</title><h1>Not found</h1>');
    return;
  }
  res.writeHead(200, {'Content-Type': 'text/html; charset=utf-8'});
  res.end(body);
}).listen(3000, '0.0.0.0');
"""


class Result(NamedTuple):
    """Return matrix for fallible functions."""

    status: bool
    output: object = None
    error: str | None = None


class MediaInfo(NamedTuple):
    """Measured properties of one produced media file."""

    path: Path
    width: int
    height: int
    duration: float
    size: int


class StepError(Exception):
    """A recording step that could not finish."""


class FullHelpArgumentParser(argparse.ArgumentParser):
    """Usage errors print the full help."""

    def error(self, message: str) -> NoReturn:
        """Print the error and full help, then exit nonzero."""
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        self.print_help()
        sys.exit(2)


@dataclass(frozen=True)
class Options:
    """The command-line choices of one recording run."""

    image: str
    out: Path
    keep: bool


@dataclass
class XvfbProcess:
    """One Xvfb server started by this run on a private display number."""

    display: str
    process: subprocess.Popen[bytes]

    def stop(self) -> None:
        """Stop the server this run started."""
        stop_process(self.process)


@dataclass
class Session:
    """What one run has created so far, so cleanup can remove all of it."""

    options: Options
    stack: Path
    password: str
    image: str = ""
    spki: str = ""
    subnet: str = ""
    tried_subnets: set[str] = field(default_factory=set)
    started: bool = False
    xvfb: XvfbProcess | None = None


def merged_env(extra: dict[str, str] | None) -> dict[str, str] | None:
    """Return the inherited environment with the extra variables applied."""
    if extra is None:
        return None
    return {**os.environ, **extra}


def run(
    command: Sequence[str],
    cwd: Path = ROOT,
    timeout: int = 300,
    env: dict[str, str] | None = None,
    stdin_text: str | None = None,
) -> Result:
    """Run one command with a timeout and return its standard output, or the failure text."""
    try:
        done = subprocess.run(
            list(command),
            cwd=cwd,
            env=merged_env(env),
            input=stdin_text,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return Result(False, None, f"{command[0]} could not run: {exc}")
    if done.returncode != 0:
        lines = (done.stderr or done.stdout or "").strip().splitlines()[-8:]
        return Result(False, None, f"{' '.join(command[:2])} exited {done.returncode}: {' | '.join(lines)}")
    return Result(True, done.stdout.strip(), None)


def stream(command: Sequence[str], cwd: Path = ROOT, timeout: int = 300, env: dict[str, str] | None = None) -> Result:
    """Run one command with a timeout and its output on the terminal; return its exit status."""
    try:
        done = subprocess.run(list(command), cwd=cwd, env=merged_env(env), check=False, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        return Result(False, None, f"{command[0]} could not run: {exc}")
    if done.returncode != 0:
        return Result(False, None, f"{' '.join(command[:2])} exited {done.returncode}")
    return Result(True, None, None)


def need(result: Result) -> object:
    """Return a step's output, or stop the run with the step's error."""
    if not result.status:
        raise StepError(str(result.error))
    return result.output


def check_tools(tools: Sequence[str]) -> Result:
    """Fail when one of the required programs is not on PATH."""
    missing = [name for name in tools if shutil.which(name) is None]
    if missing:
        return Result(False, None, f"missing required programs: {', '.join(missing)}")
    return Result(True, None, None)


def busy_ports(ports: Sequence[int]) -> list[int]:
    """Return the localhost ports a listener already holds."""
    busy: list[int] = []
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                probe.bind(("127.0.0.1", port))
            except OSError as exc:
                if exc.errno == errno.EADDRINUSE:
                    busy.append(port)
    return busy


def preflight() -> Result:
    """Check the programs, browser dependencies, Docker daemon and ports a run needs."""
    present = check_tools(REQUIRED_TOOLS)
    if not present.status:
        return present
    if not (ROOT / "tests" / "node_modules" / "playwright").is_dir():
        return Result(False, None, "the browser test dependencies are missing; run: npm --prefix tests ci")
    compose = run(["docker", "compose", "version"], ROOT, 60)
    if not compose.status:
        return Result(False, None, f"Docker Compose v2 is not available: {compose.error}")
    busy = busy_ports(PORTS)
    if busy:
        return Result(False, None, f"localhost ports already in use: {', '.join(str(port) for port in busy)}")
    return Result(True, None, None)


def resolve_image(options: Options) -> Result:
    """Return the image to record from, building it from this tree unless one was named."""
    if options.image:
        found = run(["docker", "image", "inspect", "--format", "{{.Id}}", options.image], ROOT, 60)
        if not found.status:
            return Result(False, None, f"image {options.image} is not available: {found.error}")
        return Result(True, options.image, None)
    built = stream(["docker", "build", "-t", IMAGE, "."], ROOT, 1800)
    if not built.status:
        return built
    return Result(True, IMAGE, None)


def choose_documentation_subnet(exclude: set[str] | None = None) -> str:
    """Pick a free documentation subnet through the shared network helper."""
    return test_networks.pick_subnet(candidates=DOCUMENTATION_SUBNETS, exclude=exclude or ())


def pick_subnet() -> Result:
    """Return a documentation subnet no Docker network uses yet."""
    try:
        return Result(True, choose_documentation_subnet(), None)
    except RuntimeError as error:
        return Result(False, None, str(error))


def conflicts(candidate: str, used: Sequence[str]) -> bool:
    """Return True when a candidate subnet overlaps a subnet Docker already uses."""
    return test_networks.conflicts(candidate, used)


def clear_stale_network() -> Result:
    """Remove a network a crashed earlier run left behind, which would block the Compose start."""
    found = run(["docker", "network", "inspect", NETWORK], ROOT, 60)
    if not found.status:
        message = str(found.error)
        if "No such network" in message or "not found" in message:
            return Result(True, None, None)
        return found
    return run(["docker", "network", "rm", NETWORK], ROOT, 60)


def stack_override(image: str, subnet: str) -> str:
    """Return the Compose override that adds the made-up shop and pins the network."""
    return f"""services:
  app:
    image: {image}
    pull_policy: never
  shop:
    image: node:22-alpine
    restart: "no"
    command: ["node", "/shop/shop.js"]
    volumes:
      - ./shop.js:/shop/shop.js:ro
networks:
  default:
    name: {NETWORK}
    ipam:
      config:
        - subnet: {subnet}
"""


def prepare_stack(stack: Path, image: str, subnet: str) -> Result:
    """Write the throwaway installation folder and create its bootstrap secrets."""
    try:
        shutil.copyfile(ROOT / "compose.yaml", stack / "compose.yaml")
        (stack / "shop.js").write_text(SHOP_SERVER % json.dumps(SHOP_HTML), encoding="utf-8")
        (stack / "compose.demo.yaml").write_text(stack_override(image, subnet), encoding="utf-8")
        (stack / "scripts").mkdir(exist_ok=True)
        shutil.copyfile(ROOT / "scripts" / "bootstrap-secrets.py", stack / "scripts" / "bootstrap-secrets.py")
    except OSError as exc:
        return Result(False, None, f"cannot write the throwaway installation: {exc}")
    return run([sys.executable, str(stack / "scripts" / "bootstrap-secrets.py")], stack, 60)


def generate_certificate(stack: Path) -> Result:
    """Create a self-signed certificate for the example domain and return its public key pin."""
    certificate = stack / "certificate.pem"
    key = stack / "certificate.key"
    created = run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(certificate), "-days", "365",
            "-subj", f"/CN={HOSTNAME}",
            "-addext", f"subjectAltName=DNS:{HOSTNAME}",
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", "keyUsage=critical,digitalSignature,keyEncipherment",
            "-addext", "extendedKeyUsage=serverAuth",
        ],
        ROOT, 120,
    )
    if not created.status:
        return created
    return public_key_pin(certificate)


def public_key_pin(certificate: Path) -> Result:
    """Return the base64 SHA-256 pin of a certificate's public key."""
    extracted = run(["openssl", "x509", "-in", str(certificate), "-pubkey", "-noout"], ROOT, 60)
    if not extracted.status:
        return extracted
    body = [line.strip() for line in str(extracted.output).splitlines() if line.strip() and not line.startswith("-----")]
    try:
        der = base64.b64decode("".join(body), validate=True)
    except ValueError as exc:
        return Result(False, None, f"cannot decode the public key: {exc}")
    return Result(True, base64.b64encode(hashlib.sha256(der).digest()).decode(), None)


def compose_command(extra: Sequence[str]) -> list[str]:
    """Return one Compose command for the throwaway installation."""
    return ["docker", "compose", "-p", PROJECT, "-f", "compose.yaml", "-f", "compose.demo.yaml", *extra]


def stack_environment(image: str) -> dict[str, str]:
    """Return the Compose variables that publish the installation on localhost only."""
    return {
        "HTTP_PUBLISH": "127.0.0.1:80",
        "HTTPS_PUBLISH": "127.0.0.1:443",
        "MANAGEMENT_PUBLISH": "127.0.0.1:9090",
        "AEGIS_IMAGE": image,
    }


def start_stack(session: Session, image: str) -> Result:
    """Start the throwaway installation and wait until its services are ready."""
    result = Result(False, None, "no start attempted")
    for _ in range(5):
        result = stream(compose_command(["up", "-d", "--wait"]), session.stack, 900, stack_environment(image))
        if result.status or not test_networks.is_overlap_error(str(result.error)):
            return result
        try:
            session.subnet = choose_documentation_subnet(session.tried_subnets)
        except RuntimeError as error:
            return Result(False, None, str(error))
        session.tried_subnets.add(session.subnet)
        (session.stack / "compose.demo.yaml").write_text(
            stack_override(image, session.subnet), encoding="utf-8")
    return result


def stop_stack(session: Session) -> Result:
    """Stop the throwaway installation and delete its database volume and network."""
    return run(
        compose_command(["down", "-v", "--remove-orphans"]),
        session.stack, 300, stack_environment(session.image),
    )


def seed_application(session: Session) -> Result:
    """Create the administrator, the certificate and the Example Shop application through the dashboard."""
    try:
        setup_code = (session.stack / "secrets" / "bootstrap_secret").read_text(encoding="utf-8").strip()
    except OSError as exc:
        return Result(False, None, f"cannot read the setup code: {exc}")
    env = {
        "DEMO_PASSWORD": session.password,
        "DEMO_SETUP_CODE": setup_code,
        "DEMO_HOSTNAME": HOSTNAME,
        "DEMO_UPSTREAM_URL": UPSTREAM_URL,
        "DEMO_CERT_FILE": str(session.stack / "certificate.pem"),
        "DEMO_KEY_FILE": str(session.stack / "certificate.key"),
    }
    return stream(["node", str(BROWSER_SCRIPT), "setup"], ROOT, 300, env)


def stop_process(process: subprocess.Popen[bytes] | None) -> None:
    """Stop a child process this script started, when it is still running."""
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=10)


def start_xvfb() -> Result:
    """Start a private Xvfb server for the headed browser and return its handle."""
    binary = shutil.which("Xvfb")
    if binary is None:
        return Result(False, None, "Xvfb is not on PATH")
    for number in range(90, 120):
        if Path(f"/tmp/.X{number}-lock").exists():
            continue
        display = f":{number}"
        process = subprocess.Popen(
            [binary, display, "-screen", "0", f"{WIDTH}x{HEIGHT}x24", "-nolisten", "tcp"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        running = False
        try:
            running = wait_for_display(number, process)
            if running:
                return Result(True, XvfbProcess(display, process), None)
            if process.returncode is None:
                print(f"Xvfb {display} did not open its socket", file=sys.stderr)
            else:
                print(f"Xvfb {display} exited with status {process.returncode}", file=sys.stderr)
        finally:
            if not running:
                stop_process(process)
            process = None
    return Result(False, None, "no free X display number between :90 and :119")


def wait_for_display(number: int, process: subprocess.Popen[bytes]) -> bool:
    """Wait until the X server's socket exists, bounded to ten seconds."""
    for _ in range(50):
        if process.poll() is not None:
            return False
        if Path(f"/tmp/.X11-unix/X{number}").exists():
            return True
        time.sleep(0.2)
    return False


def record_theme(session: Session, theme: str) -> Result:
    """Record one theme and return the captured video file."""
    if session.xvfb is None:
        return Result(False, None, "no virtual display is running")
    env = {
        "DEMO_PASSWORD": session.password,
        "DEMO_OUT_DIR": str(session.stack / "raw"),
        "DEMO_DISPLAY": session.xvfb.display,
        "DEMO_WIDTH": str(WIDTH),
        "DEMO_HEIGHT": str(HEIGHT),
        "DEMO_CERT_SPKI": session.spki,
        "DEMO_DASH_CROP": DASH_CROP,
    }
    recorded = stream(["node", str(BROWSER_SCRIPT), "record", theme], ROOT, 300, env)
    if not recorded.status:
        return recorded
    raws: list[Path] = []
    for part in ("main", "dash"):
        raw = session.stack / "raw" / f"rec-{theme}-{part}.mkv"
        if not raw.is_file() or raw.stat().st_size == 0:
            return Result(False, None, f"the {theme} {part} recording left no video file")
        raws.append(raw)
    return Result(True, tuple(raws), None)


def install_and_record(session: Session, theme: str) -> Result:
    """Create a fresh installation, set it up, record one theme and take it down again."""
    started = start_stack(session, session.image)
    session.started = True
    if not started.status:
        return started
    seeded = seed_application(session)
    if not seeded.status:
        return seeded
    recorded = record_theme(session, theme)
    stopped = stop_stack(session)
    session.started = False
    if not recorded.status:
        return recorded
    return stopped


def probe_media(path: Path) -> Result:
    """Return the width, height, duration and size of one media file."""
    probed = run(
        ["ffprobe", "-v", "error", "-select_streams", "v:0", "-show_entries",
         "stream=width,height:format=duration,size", "-of", "json", str(path)],
        ROOT, 60,
    )
    if not probed.status:
        return probed
    try:
        data = json.loads(str(probed.output))
        stream_info, format_info = data["streams"][0], data["format"]
        info = MediaInfo(path, int(stream_info["width"]), int(stream_info["height"]),
                         float(format_info["duration"]), int(format_info["size"]))
    except (KeyError, IndexError, TypeError, ValueError, json.JSONDecodeError) as exc:
        return Result(False, None, f"cannot read the media info of {path.name}: {exc}")
    return Result(True, info, None)


def encode_gif(main_raw: Path, dash_raw: Path, target: Path) -> Result:
    """Encode the visitor and cropped dashboard recordings as one looping GIF."""
    graph = f"[1:v]{DASH_CROP_FILTER}[dash];[0:v][dash]concat=n=2:v=1:a=0,{GIF_FILTER}"
    encoded = run(
        ["ffmpeg", "-hide_banner", "-loglevel", "error", "-y",
         "-i", str(main_raw), "-i", str(dash_raw),
         "-filter_complex", graph, "-loop", "0", str(target)],
        ROOT, 600,
    )
    if not encoded.status:
        return encoded
    return Result(True, target, None)


def validate_gif(target: Path) -> Result:
    """Check one GIF against the README rules and return its measurements."""
    probed = probe_media(target)
    if not probed.status:
        return probed
    info = probed.output
    assert isinstance(info, MediaInfo)
    problems: list[str] = []
    if (info.width, info.height) != (WIDTH, HEIGHT):
        problems.append(f"is {info.width}x{info.height}, expected {WIDTH}x{HEIGHT}")
    if not MIN_SECONDS <= info.duration <= MAX_SECONDS:
        problems.append(f"lasts {info.duration:.1f} s, expected {MIN_SECONDS:.0f}-{MAX_SECONDS:.0f} s")
    if info.size > MAX_GIF_BYTES:
        problems.append(f"is {info.size} bytes, over {MAX_GIF_BYTES}")
    if problems:
        return Result(False, None, f"{target.name}: {'; '.join(problems)}")
    return Result(True, info, None)


def extract_poster(dash_raw: Path, target: Path) -> Result:
    """Save one still picture of the dashboard from the end of the light recording."""
    probed = probe_media(dash_raw)
    if not probed.status:
        return probed
    info = probed.output
    assert isinstance(info, MediaInfo)
    moment = max(0.0, info.duration - 1.5)
    extracted = run(
        ["ffmpeg", "-hide_banner", "-loglevel", "error", "-y", "-ss", f"{moment:.2f}",
         "-i", str(dash_raw), "-vf", DASH_CROP_FILTER, "-frames:v", "1", str(target)],
        ROOT, 120,
    )
    if not extracted.status:
        return extracted
    if not target.is_file() or target.stat().st_size == 0:
        return Result(False, None, f"the still picture {target.name} was not written")
    return Result(True, target, None)


def encode_outputs(session: Session, out: Path) -> Result:
    """Encode both themes and the still picture, and validate every produced file."""
    try:
        out.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return Result(False, None, f"cannot create the output folder: {exc}")
    measured: list[MediaInfo] = []
    for theme in THEMES:
        target = out / f"demo-clip-{theme}.gif"
        main_raw = session.stack / "raw" / f"rec-{theme}-main.mkv"
        dash_raw = session.stack / "raw" / f"rec-{theme}-dash.mkv"
        encoded = encode_gif(main_raw, dash_raw, target)
        if not encoded.status:
            return encoded
        checked = validate_gif(target)
        if not checked.status:
            return checked
        assert isinstance(checked.output, MediaInfo)
        measured.append(checked.output)
    poster = out / "demo-clip-poster.png"
    extracted = extract_poster(session.stack / "raw" / "rec-light-dash.mkv", poster)
    if not extracted.status:
        return extracted
    return Result(True, (measured, poster), None)


def report_outputs(measured: Sequence[MediaInfo], poster: Path) -> None:
    """Print the measured size, dimensions and duration of every produced file."""
    for info in measured:
        print(f"{info.path}: {info.width}x{info.height}, {info.duration:.1f} s, {info.size / 1024:.0f} KB")
    print(f"{poster}: {poster.stat().st_size / 1024:.0f} KB")


def cleanup(session: Session) -> None:
    """Stop what the run started and remove the throwaway installation unless asked to keep it."""
    if session.xvfb is not None:
        session.xvfb.stop()
    if session.started:
        try:
            ended = stop_stack(session)
        finally:
            session.started = False
            test_networks.cleanup_project(PROJECT)
        if not ended.status:
            print(f"warning: removing the throwaway installation failed: {ended.error}", file=sys.stderr)
    else:
        test_networks.cleanup_project(PROJECT)
    if session.options.keep:
        print(f"kept: {session.stack}")
    else:
        try:
            shutil.rmtree(session.stack)
        except OSError as exc:
            print(f"warning: cannot remove {session.stack}: {exc}", file=sys.stderr)
    session.password = ""


def produce(options: Options) -> int:
    """Build the throwaway installation, record both themes and validate the files."""
    session = Session(options=options, stack=Path(tempfile.mkdtemp(prefix="aegis-demo-clip-")), password=secrets.token_urlsafe(24))
    unregister = test_networks.register_cleanup(lambda: cleanup(session))
    try:
        need(preflight())
        need(clear_stale_network())
        session.image = str(need(resolve_image(options)))
        session.subnet = str(need(pick_subnet()))
        session.tried_subnets.add(session.subnet)
        need(prepare_stack(session.stack, session.image, session.subnet))
        session.spki = str(need(generate_certificate(session.stack)))
        session.xvfb = need(start_xvfb())
        for theme in THEMES:
            need(install_and_record(session, theme))
        measured, poster = need(encode_outputs(session, options.out))
        report_outputs(measured, poster)
    except (StepError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    finally:
        unregister()
        cleanup(session)
    return 0


def build_parser() -> FullHelpArgumentParser:
    """Build the command-line parser with documented options and examples."""
    parser = FullHelpArgumentParser(
        description=(
            "Record the README clip from a throwaway Aegis installation with a made-up shop, "
            "write the light and dark GIF files and a still picture, and remove the installation. "
            "Needs Docker with Compose v2, Node with the browser test dependencies, ffmpeg, ffprobe, "
            "openssl, Xvfb and free localhost ports 80, 443 and 9090."
        ),
        epilog=(
            "Examples:\n"
            "  python3 tests/demo_clip.py record\n"
            "  python3 tests/demo_clip.py record --out /tmp/aegis-demo-clip\n"
            "  python3 tests/demo_clip.py record --image aegis-waf:demo-clip\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("action", choices=("record",), help="The action to run: record builds the installation and records the clip")
    parser.add_argument("--image", default="", help="Record from this existing image instead of building aegis-waf:demo-clip from this tree")
    parser.add_argument("--out", default="", help="Folder for the clip files (default: docs/graphics)")
    parser.add_argument("--keep", action="store_true", help="Keep the throwaway installation folder and its recordings after the run")
    return parser


def parse_options(argv: Sequence[str] | None) -> Options:
    """Parse the command line into recording options; a bare run prints the full help."""
    parser = build_parser()
    if argv is None and len(sys.argv) == 1:
        parser.print_help()
        raise SystemExit(2)
    args = parser.parse_args(argv)
    out = Path(args.out).resolve() if args.out else ROOT / "docs" / "graphics"
    return Options(image=args.image, out=out, keep=args.keep)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the recorder and return the process exit code."""
    return produce(parse_options(argv))


if __name__ == "__main__":
    sys.exit(main())
