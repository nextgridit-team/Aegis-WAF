#!/usr/bin/env python3
"""Discover and run the browser suites in a fixed order.

A suite is any `tests/*-ui.cjs` file, any `tests/*-ui/` folder with a
`suite.cjs` entry, or any `tests/*.cjs` file whose `aegis-browser-suite` header
declares it. The optional header is a JSON comment near the top of the file:

    /* aegis-browser-suite: {"name": "applications", "needs": {"port": true}} */

`needs.port` allocates a free loopback port and exports BROWSER_SUITE_PORT;
`needs.fixture` names a repository path (or a list of paths) exported as
BROWSER_SUITE_FIXTURE (or BROWSER_SUITE_FIXTURES) and checked before the suite
starts. Suites run in sorted name order. A Playwright file that neither
registers nor carries a skip reason, a skipped `*-ui.cjs` suite, a duplicate
name or an empty suite set fails the discovery check so a suite cannot be lost.
"""
import argparse
import json
import os
import re
import socket
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_TESTS_DIR = Path(__file__).resolve().parent
DEFAULT_TIMEOUT_SECONDS = 600
UI_SUFFIX = "-ui.cjs"
UI_FOLDER_SUFFIX = "-ui"
HEADER = re.compile(r"/\*\s*aegis-browser-suite\s*:?\s*(\{.*?\})\s*\*/", re.DOTALL)
HEADER_LIMIT = 65536
PLAYWRIGHT = re.compile(r"""require\s*\(\s*["']playwright["']\s*\)""")


@dataclass(frozen=True)
class Suite:
    """One discovered browser suite and the requirements stated in its file."""

    name: str
    path: Path
    cwd: Path
    needs: dict[str, object] = field(default_factory=dict)
    timeout: int = DEFAULT_TIMEOUT_SECONDS


def parse_json_object(text: str, label: str) -> tuple[dict[str, object], list[str]]:
    """Parse one JSON object, returning its mapping and any problem text."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as error:
        return {}, [f"{label}: invalid JSON: {error}"]
    if not isinstance(data, dict):
        return {}, [f"{label}: must be a JSON object"]
    return data, []


def parse_file_metadata(path: Path) -> tuple[dict[str, object], list[str]]:
    """Read the optional aegis-browser-suite JSON header from one file."""
    try:
        text = path.read_text(encoding="utf-8")[:HEADER_LIMIT]
    except OSError as error:
        return {}, [f"{path}: cannot read suite header: {error}"]
    match = HEADER.search(text)
    if match is None:
        return {}, []
    data, problems = parse_json_object(match.group(1), f"{path}: aegis-browser-suite header")
    return data, problems


def valid_timeout(value: object) -> bool:
    """Return whether a declared timeout is a positive whole number of seconds."""
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def validate_metadata(data: dict[str, object], label: str) -> list[str]:
    """Return a problem for every malformed known field in a suite header."""
    problems: list[str] = []
    for key in ("name", "skip", "entry"):
        value = data.get(key)
        if key in data and (not isinstance(value, str) or not value.strip()):
            problems.append(f"{label}: {key} must be a non-empty string")
    if "needs" in data and not isinstance(data["needs"], dict):
        problems.append(f"{label}: needs must be a JSON object")
    if "timeout" in data and not valid_timeout(data["timeout"]):
        problems.append(f"{label}: timeout must be a positive whole number of seconds")
    return problems


def suite_name(metadata: dict[str, object], fallback: str) -> str:
    """Return the declared suite name, or the filename-derived fallback."""
    name = metadata.get("name")
    return name.strip() if isinstance(name, str) else fallback


def looks_like_suite(path: Path) -> bool:
    """Return whether a CJS file looks like a browser suite without a header."""
    try:
        text = path.read_text(encoding="utf-8")[:HEADER_LIMIT]
    except OSError:
        return False
    return bool(PLAYWRIGHT.search(text))


def discover_file(path: Path) -> tuple[Suite | None, list[str]]:
    """Discover one suite from a top-level CJS file and its header."""
    metadata, problems = parse_file_metadata(path)
    problems.extend(validate_metadata(metadata, str(path)))
    if problems:
        return None, problems
    is_ui = path.name.endswith(UI_SUFFIX)
    skip = metadata.get("skip")
    if skip is not None:
        if is_ui:
            return None, [f"{path}: a *-ui.cjs suite cannot declare skip"]
        return None, []
    if not is_ui and not metadata:
        if looks_like_suite(path):
            return None, [
                f"{path}: uses Playwright but is neither a *-ui.cjs suite nor "
                "declared in an aegis-browser-suite header"
            ]
        return None, []
    fallback = path.stem[: -len("-ui")] if is_ui else path.stem
    needs = metadata.get("needs", {})
    timeout = metadata.get("timeout", DEFAULT_TIMEOUT_SECONDS)
    suite = Suite(
        name=suite_name(metadata, fallback),
        path=path.resolve(),
        cwd=path.parent.resolve(),
        needs=dict(needs) if isinstance(needs, dict) else {},
        timeout=int(timeout) if isinstance(timeout, int) else DEFAULT_TIMEOUT_SECONDS,
    )
    return suite, []


def inside(path: Path, folder: Path) -> bool:
    """Return whether a resolved path sits at or below a folder."""
    try:
        path.relative_to(folder)
    except ValueError:
        return False
    return True


def load_folder_descriptor(path: Path) -> tuple[dict[str, object], list[str]]:
    """Read a folder suite's optional suite.json descriptor."""
    descriptor = path / "suite.json"
    if not descriptor.is_file():
        return {}, []
    try:
        text = descriptor.read_text(encoding="utf-8")
    except OSError as error:
        return {}, [f"{descriptor}: cannot read suite descriptor: {error}"]
    data, problems = parse_json_object(text, str(descriptor))
    return data, problems


def folder_entry(
    path: Path, metadata: dict[str, object]
) -> tuple[Path | None, list[str]]:
    """Resolve a folder suite's entry file inside its own directory."""
    entry_name = metadata.get("entry", "suite.cjs")
    entry = path / str(entry_name)
    if not entry.is_file():
        return None, [f"{path}: folder suite has no {entry_name} entry file"]
    if not inside(entry.resolve(), path.resolve()):
        return None, [f"{path}: folder suite entry escapes the suite folder"]
    return entry, []


def discover_folder(path: Path) -> tuple[Suite | None, list[str]]:
    """Discover one folder suite (`tests/<name>-ui/`) and its entry file."""
    metadata, problems = load_folder_descriptor(path)
    problems.extend(validate_metadata(metadata, str(path)))
    if metadata.get("skip") is not None:
        problems.append(f"{path}: a *-ui folder suite cannot declare skip")
    entry, entry_problems = folder_entry(path, metadata)
    problems.extend(entry_problems)
    if problems or entry is None:
        return None, problems
    header, header_problems = parse_file_metadata(entry)
    if header_problems:
        return None, header_problems
    merged = {**header, **metadata}
    problems = validate_metadata(merged, str(entry))
    if problems:
        return None, problems
    needs = merged.get("needs", {})
    timeout = merged.get("timeout", DEFAULT_TIMEOUT_SECONDS)
    suite = Suite(
        name=suite_name(merged, path.name[: -len(UI_FOLDER_SUFFIX)]),
        path=entry.resolve(),
        cwd=path.resolve(),
        needs=dict(needs) if isinstance(needs, dict) else {},
        timeout=int(timeout) if isinstance(timeout, int) else DEFAULT_TIMEOUT_SECONDS,
    )
    return suite, []


def discover_entry(path: Path) -> tuple[Suite | None, list[str]]:
    """Return the suite and problems for one directory entry, if it is a suite."""
    if path.is_file() and path.suffix == ".cjs":
        suite, problems = discover_file(path)
        return suite, problems
    if path.is_dir() and path.name.endswith(UI_FOLDER_SUFFIX):
        suite, problems = discover_folder(path)
        return suite, problems
    return None, []


def duplicate_problems(suites: list[Suite]) -> list[str]:
    """Return one problem for each duplicate suite name."""
    seen: dict[str, Path] = {}
    problems: list[str] = []
    for suite in suites:
        if suite.name in seen:
            problems.append(
                f"duplicate browser suite name {suite.name!r}: "
                f"{seen[suite.name]} and {suite.path}"
            )
        else:
            seen[suite.name] = suite.path
    return problems


def discover_suites(tests_dir: Path) -> tuple[list[Suite], list[str]]:
    """Discover every browser suite under tests_dir and every discovery problem."""
    if not tests_dir.is_dir():
        return [], [f"tests directory not found: {tests_dir}"]
    suites: list[Suite] = []
    problems: list[str] = []
    for path in sorted(tests_dir.iterdir()):
        suite, entry_problems = discover_entry(path)
        problems.extend(entry_problems)
        if suite is not None:
            suites.append(suite)
    problems.extend(duplicate_problems(suites))
    if not suites:
        problems.append(f"no browser suites found under {tests_dir}")
    return sorted(suites, key=lambda item: (item.name, str(item.path))), problems


def allocate_port() -> int:
    """Reserve and release one free loopback TCP port for a suite."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


def apply_port_need(needs: dict[str, object], env: dict[str, str]) -> list[str]:
    """Export BROWSER_SUITE_PORT when a suite asks for its own port."""
    if "port" not in needs or needs["port"] is False:
        return []
    value = needs["port"]
    if value is True:
        port = allocate_port()
    elif isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 65535:
        port = value
    else:
        return ["needs.port must be true or a TCP port number"]
    env["BROWSER_SUITE_PORT"] = str(port)
    return []


def fixture_paths(raw: object, root: Path) -> tuple[list[Path], list[str]]:
    """Resolve declared fixture paths inside the repository root."""
    if isinstance(raw, str):
        values = [raw]
    elif isinstance(raw, list) and all(isinstance(item, str) and item.strip() for item in raw):
        values = list(raw)
    else:
        return [], ["needs.fixture must be a path or a list of paths"]
    resolved: list[Path] = []
    problems: list[str] = []
    for value in values:
        candidate = (root / value).resolve()
        try:
            candidate.relative_to(root.resolve())
        except ValueError:
            problems.append(f"needs.fixture path escapes the repository: {value}")
            continue
        if not candidate.exists():
            problems.append(f"needs.fixture path not found: {value}")
            continue
        resolved.append(candidate)
    return resolved, problems


def apply_fixture_need(needs: dict[str, object], env: dict[str, str], root: Path) -> list[str]:
    """Check declared fixtures and export their paths to the suite."""
    if "fixture" not in needs:
        return []
    raw = needs["fixture"]
    paths, problems = fixture_paths(raw, root)
    if problems:
        return problems
    if isinstance(raw, str):
        env["BROWSER_SUITE_FIXTURE"] = str(paths[0])
    else:
        env["BROWSER_SUITE_FIXTURES"] = json.dumps([str(path) for path in paths])
    return []


def suite_environment(suite: Suite, root: Path) -> tuple[dict[str, str], list[str]]:
    """Build the child environment for one suite and report invalid needs."""
    env = dict(os.environ)
    env["BROWSER_SUITE_NAME"] = suite.name
    if suite.needs:
        env["BROWSER_SUITE_NEEDS"] = json.dumps(suite.needs, sort_keys=True)
    problems = apply_port_need(suite.needs, env)
    problems.extend(apply_fixture_need(suite.needs, env, root))
    return env, problems


def run_suite(suite: Suite, root: Path) -> int:
    """Run one suite with a bounded timeout, returning its process status."""
    print(f"::group::tests suite {suite.name}", flush=True)
    try:
        env, problems = suite_environment(suite, root)
        if problems:
            for problem in problems:
                print(f"{suite.name}: {problem}", file=sys.stderr, flush=True)
            return 1
        try:
            result = subprocess.run(
                ["node", str(suite.path)],
                cwd=suite.cwd,
                env=env,
                timeout=suite.timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            print(
                f"{suite.name}: timed out after {suite.timeout} seconds",
                file=sys.stderr,
                flush=True,
            )
            return 1
        except OSError as error:
            print(f"{suite.name}: could not start node: {error}", file=sys.stderr, flush=True)
            return 1
        return result.returncode if result.returncode > 0 else (0 if result.returncode == 0 else 1)
    finally:
        print("::endgroup::", flush=True)


def select_suites(
    suites: list[Suite], requested: list[str]
) -> tuple[list[Suite], list[str]]:
    """Return suites in fixed order, filtered by requested names when present."""
    if not requested:
        return suites, []
    by_name = {suite.name: suite for suite in suites}
    unknown = [name for name in requested if name not in by_name]
    if unknown:
        return [], [f"unknown browser suite name: {name}" for name in unknown]
    wanted = set(requested)
    return [suite for suite in suites if suite.name in wanted], []


def run_suites(suites: list[Suite], root: Path, requested: list[str]) -> int:
    """Run selected suites in the fixed order and stop at the first failure."""
    chosen, problems = select_suites(suites, requested)
    for problem in problems:
        print(f"browser suites: {problem}", file=sys.stderr, flush=True)
    if problems:
        return 1
    if not chosen:
        print("browser suites: no suites selected", file=sys.stderr, flush=True)
        return 1
    for suite in chosen:
        status = run_suite(suite, root)
        if status != 0:
            return status
    print(f"PASS: {len(chosen)} browser suites passed", flush=True)
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line parser for the browser suite runner."""
    parser = argparse.ArgumentParser(
        description="Discover and run the tests/*-ui.cjs browser suites.",
        epilog=(
            "Examples:\n"
            "  python3 tests/browser_suites.py run\n"
            "  python3 tests/browser_suites.py run applications policies\n"
            "  python3 tests/browser_suites.py --list\n"
            "  python3 tests/browser_suites.py --check"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "command", nargs="?", choices=("run",), default="run", help="action to perform"
    )
    parser.add_argument("names", nargs="*", help="optional suite names to run")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--list", action="store_true", help="list suite names and paths")
    action.add_argument("--check", action="store_true", help="only validate discovery")
    parser.add_argument(
        "--tests-dir",
        type=Path,
        default=DEFAULT_TESTS_DIR,
        help="directory holding the browser suites (default: tests/)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the requested action and return the process exit code."""
    if len(sys.argv) == 1 and argv is None:
        build_parser().print_help()
        return 0
    arguments = sys.argv[1:] if argv is None else argv
    args = build_parser().parse_args(arguments)
    assert args.command == "run"
    tests_dir = args.tests_dir.resolve()
    suites, problems = discover_suites(tests_dir)
    if problems:
        for problem in problems:
            print(f"browser suites: {problem}", file=sys.stderr)
        return 1
    if args.list:
        for suite in suites:
            print(f"{suite.name}\t{suite.path.relative_to(tests_dir)}")
        return 0
    if args.check:
        print(f"browser suites: {len(suites)} suites discover cleanly")
        return 0
    return run_suites(suites, tests_dir.parent, args.names)


if __name__ == "__main__":
    sys.exit(main())
