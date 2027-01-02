"""Choose explicit private ranges and clean up test Docker networks.

Docker's default address pools allow only about thirty bridge networks on one
machine. A busy host can therefore fail a test at once with "all predefined
address pools have been fully subnetted". Every harness that starts a Compose
project or creates a network gives it its own private /24 instead, passed in a
small Compose override file, and retries another range when Docker reports an
overlap. The helper also cleans a project's containers, networks and volumes
when the test ends, fails or is interrupted.

A fixed project name is shared with every installation on the host that uses
the same folder name, so a cleanup that names its own installation directory
(``owner_root``) removes only the resources whose Compose ownership labels
place them under that directory. A resource without those labels is kept.
"""
from __future__ import annotations

import contextlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import threading
from typing import Callable, Iterable, Sequence

PRIVATE_OCTETS = range(20, 220)
DOCUMENTATION_SUBNETS = ("198.51.100.0/24", "203.0.113.0/24", "192.0.2.0/24")
# Ranges a harness may use when the application under test rejects private or
# documentation addresses (the production feed fetcher only accepts public IPs).
PUBLIC_EXAMPLE_SUBNETS = ("93.184.216.0/24",)
OVERLAP_MARKERS = (
    "pool overlaps",
    "overlaps with other one",
    "all predefined address pools have been fully subnetted",
)
# Compose labels that name the project a resource belongs to and the files it
# was created from; they decide whether a scoped cleanup may remove it.
PROJECT_LABEL = "com.docker.compose.project"
WORKING_DIR_LABEL = "com.docker.compose.project.working_dir"
CONFIG_FILES_LABEL = "com.docker.compose.project.config_files"
RESOURCE_IDENTIFIER = {"container": "Id", "network": "Id", "volume": "Name"}

_lock = threading.Lock()
_cleanup_callbacks: list[Callable[[], None]] = []


def _execute_docker(arguments: Sequence[str], timeout: int = 60) -> subprocess.CompletedProcess[str]:
    """Run one Docker command and return its result, turning launch errors into a result."""
    try:
        return subprocess.run(
            ["docker", *arguments], text=True, capture_output=True, timeout=timeout, check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        return subprocess.CompletedProcess(["docker", *arguments], 1, "", str(error))


def gateway_address(subnet: str) -> str:
    """Return the first host address of an IPv4 subnet."""
    network = ipaddress.ip_network(subnet, strict=False)
    if network.version != 4 or network.num_addresses < 4:
        raise ValueError(f"not a usable IPv4 test subnet: {subnet}")
    return str(network.network_address + 1)


def conflicts(candidate: str, used: Iterable[str]) -> bool:
    """Return True when candidate overlaps any subnet in used."""
    wanted = ipaddress.ip_network(candidate, strict=False)
    for token in used:
        try:
            other = ipaddress.ip_network(token, strict=False)
        except ValueError:
            continue
        if wanted.overlaps(other):
            return True
    return False


def _inspected_subnets(text: str) -> set[str]:
    """Return the subnets named by one docker network inspect document."""
    try:
        data = json.loads(text)
    except (TypeError, ValueError):
        return set()
    if not isinstance(data, list):
        return set()
    return {
        str(config["Subnet"])
        for network in data
        for config in ((network.get("IPAM") or {}).get("Config") or [])
        if config.get("Subnet")
    }


def used_docker_subnets(execute: Callable[[Sequence[str], int], subprocess.CompletedProcess[str]] | None = None) -> set[str]:
    """Return every subnet already claimed by a Docker network on this host."""
    execute = execute or _execute_docker
    listed = execute(["network", "ls", "-q"], 60)
    identifiers = listed.stdout.split() if listed.returncode == 0 else []
    if not identifiers:
        return set()
    inspected = execute(["network", "inspect", *identifiers], 60)
    if inspected.returncode:
        return set()
    return _inspected_subnets(inspected.stdout)


def private_candidates() -> list[str]:
    """Return the private /24 ranges the helper hands out."""
    return [f"10.213.{octet}.0/24" for octet in PRIVATE_OCTETS]


def available_subnets(candidates: Sequence[str] | None = None, used: Iterable[str] | None = None) -> list[str]:
    """Return candidates that do not overlap any used subnet, without duplicates."""
    used_subnets = set(used or ())
    found: list[str] = []
    for subnet in candidates if candidates is not None else private_candidates():
        if subnet not in found and not conflicts(subnet, used_subnets):
            found.append(subnet)
    return found


def pick_subnet(
    *, candidates: Sequence[str] | None = None, used: Iterable[str] | None = None,
    exclude: Iterable[str] = (), execute: Callable[[Sequence[str], int], subprocess.CompletedProcess[str]] | None = None,
) -> str:
    """Pick a random free subnet; raise when every candidate is already used."""
    in_use = used_docker_subnets(execute) if used is None else set(used)
    in_use.update(exclude)
    pool = available_subnets(candidates, in_use)
    if not pool:
        raise RuntimeError("no free private /24 subnet is available for the test network")
    return secrets.choice(pool)


def is_overlap_error(text: str) -> bool:
    """Return True when Docker refused a subnet because it overlaps another network."""
    lowered = text.lower()
    return any(marker in lowered for marker in OVERLAP_MARKERS)


def create_network(
    name: str, *, execute: Callable[[Sequence[str], int], subprocess.CompletedProcess[str]] | None = None,
    candidates: Sequence[str] | None = None, attempts: int = 5,
) -> str:
    """Create a bridge network on a free private /24 and return the subnet."""
    execute = execute or _execute_docker
    tried: set[str] = set()
    last = ""
    for _ in range(attempts):
        subnet = pick_subnet(candidates=candidates, exclude=tried, execute=execute)
        tried.add(subnet)
        result = execute(["network", "create", "--subnet", subnet, name], 60)
        if result.returncode == 0:
            return subnet
        last = (result.stderr or result.stdout or "").strip()
        if not is_overlap_error(last):
            break
    raise RuntimeError(f"docker network create failed: {last}")


def _merge_override(target: dict[str, object], source: dict[str, object]) -> None:
    """Merge extra Compose sections into a network override document in place."""
    pending: list[tuple[dict[str, object], dict[str, object]]] = [(target, source)]
    while pending:
        current_target, current_source = pending.pop()
        for key, value in current_source.items():
            existing = current_target.get(key)
            if isinstance(existing, dict) and isinstance(value, dict):
                pending.append((existing, value))
            else:
                current_target[key] = value


def network_override(subnet: str, network: str = "default",
                     extra: dict[str, object] | None = None) -> dict:
    """Return a small Compose override document pinning one network's subnet.

    Extra Compose sections, such as a service's subnet-derived ipv4_address or
    extra_hosts, are merged into the same document so one rewrite refreshes
    them together with the subnet.
    """
    document: dict[str, object] = {"networks": {network: {"ipam": {"config": [{"subnet": subnet}]}}}}
    if extra:
        _merge_override(document, extra)
    return document


def rewrite_network_file(path: Path, network: str = "default",
                         candidates: Sequence[str] | None = None) -> str:
    """Rewrite a small Compose network override with another free subnet and return it."""
    target = Path(path)
    tried: set[str] = set()
    try:
        document = json.loads(target.read_text(encoding="utf-8"))
        for item in (document.get("networks", {}).get(network, {}).get("ipam", {}).get("config") or []):
            if item.get("subnet"):
                tried.add(str(item["subnet"]))
    except (OSError, ValueError, TypeError) as error:
        if target.exists():
            print(f"warning: could not read test network override {target}: {error}", file=sys.stderr)
    chosen = pick_subnet(candidates=candidates, exclude=tried)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(network_override(chosen, network), indent=2) + "\n", encoding="utf-8")
    return chosen


def compose_file(path: Path | str) -> list[str]:
    """Return the Compose arguments that add one override file."""
    return ["-f", str(path)]


def compose_environment(environment: dict[str, str] | None, network_path: Path | str,
                        *files: str) -> dict[str, str]:
    """Return an environment whose COMPOSE_FILE adds the network override last."""
    result = dict(environment or {})
    entries = [*files, str(network_path)]
    result["COMPOSE_FILE"] = ":".join(entries)
    return result


class ComposeNetwork:
    """Owns one Compose project's explicit subnet override file.

    extra(subnet), when given, returns Compose sections that depend on the
    chosen subnet (for example a service's ipv4_address or extra_hosts). They
    are written into the same override file, so a rewrite refreshes them with
    the subnet.
    """

    def __init__(
        self, project: str, directory: Path, *, subnet: str | None = None,
        network: str = "default", filename: str = "", candidates: Sequence[str] | None = None,
        execute: Callable[[Sequence[str], int], subprocess.CompletedProcess[str]] | None = None,
        extra: Callable[[str], dict[str, object]] | None = None,
    ) -> None:
        self.project = project
        self.directory = Path(directory)
        self.network = network
        self.candidates = candidates
        self.execute = execute or _execute_docker
        self.extra = extra
        self._tried: set[str] = set()
        selected = subnet or pick_subnet(candidates=candidates, execute=self.execute)
        self._tried.add(selected)
        self.subnet = selected
        self.path = self.directory / (filename or f"network-{project}.json")
        self.write()
        self._unregister = register_cleanup(self.cleanup)

    def cleanup(self) -> list[str]:
        """Remove this project's resources created from this object's directory and unregister."""
        self._unregister()
        return cleanup_project(self.project, self.execute, owner_root=self.directory)

    @property
    def gateway(self) -> str:
        """Return the gateway address of the current subnet."""
        return gateway_address(self.subnet)

    def write(self) -> Path:
        """Write the override file for the current subnet."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        extra = self.extra(self.subnet) if self.extra is not None else None
        document = network_override(self.subnet, self.network, extra)
        self.path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
        return self.path

    def rewrite(self, *, exclude: Iterable[str] = ()) -> str:
        """Pick another free subnet, rewrite the override file and return it."""
        self.subnet = pick_subnet(
            candidates=self.candidates, exclude=[*self._tried, *exclude], execute=self.execute)
        self._tried.add(self.subnet)
        self.write()
        return self.subnet

    def retry(self, call: Callable[[], object], *, attempts: int = 5) -> object:
        """Run call(); when it reports an overlapping subnet, rewrite this override and retry."""
        return retry_on_overlap(call, self.rewrite, attempts=attempts)


def retry_on_overlap(call: Callable[[], object], rewrite: Callable[[], object], *, attempts: int = 5) -> object:
    """Retry call() on a Docker subnet overlap after rewrite() chooses another range."""
    last_error: BaseException | None = None
    last_result: object | None = None
    for attempt in range(attempts):
        try:
            result = call()
        except Exception as error:  # noqa: BLE001 - a command wrapper raises its own error type.
            if not is_overlap_error(str(error)):
                raise
            last_error = error
        else:
            text = f"{getattr(result, 'stderr', '')}\n{getattr(result, 'stdout', '')}"
            if getattr(result, "returncode", 0) == 0 or not is_overlap_error(text):
                return result
            last_result = result
        if attempt + 1 < attempts:
            rewrite()
    detail = last_error if last_error is not None else getattr(last_result, "stderr", "")
    raise RuntimeError(f"docker reported an overlapping network subnet after {attempts} attempts: {detail}")


def _is_under(path: Path, root: Path) -> bool:
    """Return True when path is root itself or a directory below it."""
    try:
        path.resolve().relative_to(root.resolve())
    except (OSError, ValueError):
        return False
    return True


def _ownership_paths(labels: dict[str, object]) -> list[Path]:
    """Return the directories a resource's Compose ownership labels name."""
    working = str(labels.get(WORKING_DIR_LABEL) or "").strip()
    paths = [Path(working)] if working else []
    for entry in str(labels.get(CONFIG_FILES_LABEL) or "").split(","):
        name = entry.strip()
        if not name:
            continue
        path = Path(name)
        if not path.is_absolute() and working:
            path = Path(working) / path
        paths.append(path)
    return paths


def owned_by(labels: object, project: str, owner_root: Path | str) -> bool:
    """Return True when Compose labels prove a resource came from owner_root."""
    if not isinstance(labels, dict) or labels.get(PROJECT_LABEL) != project:
        return False
    root = Path(owner_root)
    return any(_is_under(path, root) for path in _ownership_paths(labels))


def _inspect_items(result: subprocess.CompletedProcess[str]) -> list[dict]:
    """Return the resource documents one docker inspect answered; empty when unreadable."""
    if result.returncode:
        return []
    try:
        data = json.loads(result.stdout)
    except (TypeError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    return [item for item in data if isinstance(item, dict)]


def _labels_from_item(kind: str, item: dict) -> tuple[str, object]:
    """Return one inspected resource's identifier and its labels."""
    identifier = str(item.get(RESOURCE_IDENTIFIER[kind]) or "")
    labels = (item.get("Config") or {}).get("Labels") if kind == "container" else item.get("Labels")
    return identifier, labels


def _resource_labels(kind: str, identifiers: Sequence[str],
                     execute: Callable[[Sequence[str], int], subprocess.CompletedProcess[str]]) -> dict[str, object]:
    """Return the labels Docker reports per resource identifier; empty when unreadable."""
    if not identifiers:
        return {}
    arguments = ["inspect", *identifiers] if kind == "container" else [kind, "inspect", *identifiers]
    found: dict[str, object] = {}
    for item in _inspect_items(execute(arguments, 60)):
        identifier, labels = _labels_from_item(kind, item)
        if identifier:
            found[identifier] = labels
    return found


def _listed_resources(kind: str, label: str,
                      execute: Callable[[Sequence[str], int], subprocess.CompletedProcess[str]]) -> list[str]:
    """Return the identifiers of the Docker resources that carry one label filter."""
    command = ["ps", "-aq"] if kind == "container" else [kind, "ls", "-q"]
    listed = execute([*command, "--filter", label], 60)
    return listed.stdout.split() if listed.returncode == 0 else []


def _owned_resources(kind: str, identifiers: Sequence[str], project: str, owner_root: Path | str,
                     execute: Callable[[Sequence[str], int], subprocess.CompletedProcess[str]]) -> list[str]:
    """Keep only the identifiers whose Compose ownership labels place them under owner_root."""
    labels = _resource_labels(kind, identifiers, execute)
    return [identifier for identifier in identifiers
            if owned_by(labels.get(identifier), project, owner_root)]


def cleanup_project(
    project: str, execute: Callable[[Sequence[str], int], subprocess.CompletedProcess[str]] | None = None,
    *, owner_root: Path | str | None = None,
) -> list[str]:
    """Remove the containers, networks and volumes labelled for one Compose project.

    With owner_root, a resource is removed only when its Compose ownership
    labels place its files under that directory, so a fixed project name such
    as the documented default aegis-waf leaves another installation on the same
    host alone. A resource without readable ownership labels is kept.
    """
    execute = execute or _execute_docker
    label = f"label={PROJECT_LABEL}={project}"
    removed: list[str] = []
    for kind in ("container", "network", "volume"):
        identifiers = _listed_resources(kind, label, execute)
        if owner_root is not None:
            identifiers = _owned_resources(kind, identifiers, project, owner_root, execute)
        if not identifiers:
            continue
        if kind == "container":
            execute(["rm", "-f", *identifiers], 120)
        else:
            execute([kind, "rm", *identifiers], 120)
        removed.extend(identifiers)
    return removed


def cleanup_resources(names: Iterable[str], *, containers: Iterable[str] = (), volumes: Iterable[str] = ()) -> None:
    """Remove named containers, networks and volumes best-effort."""
    container_names = [name for name in containers if name]
    if container_names:
        _execute_docker(["rm", "-f", *container_names], 120)
    volume_names = [name for name in volumes if name]
    if volume_names:
        _execute_docker(["volume", "rm", "-f", *volume_names], 120)
    for name in names:
        if name:
            _execute_docker(["network", "rm", name], 60)


def _run_cleanups() -> None:
    """Run every registered cleanup once, reporting failures without stopping."""
    with _lock:
        callbacks = list(reversed(_cleanup_callbacks))
    for callback in callbacks:
        try:
            callback()
        except Exception as error:  # noqa: BLE001 - a signal cleanup runs every callback.
            print(f"warning: test network cleanup failed: {error}", file=sys.stderr)


def _signal_handler(signum: int, _frame: object) -> None:
    """Run registered cleanups, then leave with the original signal."""
    _run_cleanups()
    signal.signal(signum, signal.SIG_DFL)
    os.kill(os.getpid(), signum)


def _install_signal_handlers() -> None:
    """Install the one termination handler used by registered cleanups."""
    if threading.current_thread() is not threading.main_thread():
        return
    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        if signal.getsignal(signum) is _signal_handler:
            continue
        try:
            signal.signal(signum, _signal_handler)
        except (OSError, ValueError):
            continue


def register_cleanup(callback: Callable[[], None]) -> Callable[[], None]:
    """Register cleanup on interruption and return a function that removes it."""
    with _lock:
        _cleanup_callbacks.append(callback)
    _install_signal_handlers()

    def unregister() -> None:
        with _lock:
            if callback in _cleanup_callbacks:
                _cleanup_callbacks.remove(callback)

    return unregister


@contextlib.contextmanager
def cleanup_scope(callback: Callable[[], None]):
    """Run callback on normal exit and on termination signals."""
    unregister = register_cleanup(callback)
    try:
        yield callback
    finally:
        unregister()
        callback()
