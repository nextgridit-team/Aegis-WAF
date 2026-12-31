#!/usr/bin/env python3
"""Check repository documentation links, heading anchors and picture links.

The checker reads the README, root guides and every Markdown file under docs/.
It reports a relative link whose target is missing, a heading anchor that does
not exist on the target page, and any picture under docs/ that no documentation
page links. External URLs are not fetched.

It also refuses a prose line longer than 600 characters in the management API
reference (docs/management-api/ and docs/agent-access.md), outside table rows
and fenced code blocks: those files keep one sentence per line so that changes
to different sentences do not collide in git.

It also refuses a README sentence that names a specific version as a finished
release, because such a sentence goes stale when the next release is published.
"""
import argparse
import re
import sys
from pathlib import Path
from typing import NamedTuple, NoReturn
from urllib.parse import unquote

DEPENDENCIES: list[str] = []

ROOT_DOCUMENTS = ("README.md", "CONTRIBUTING.md", "SECURITY.md", "NOTICE.md")
PICTURE_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp")
LONG_LINE_LIMIT = 600
LONG_LINE_FILES = ("docs/agent-access.md",)
LONG_LINE_PREFIXES = ("docs/management-api/",)
FENCE = re.compile(r"^\s*(```|~~~)")
HEADING = re.compile(r"^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
EXPLICIT_ANCHOR = re.compile(r"<a\s+(?:id|name)=\"([^\"]+)\"", re.I)
LINK = re.compile(
    r"!?\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)"
)
HTML_TARGET = re.compile(r"(?:src|href|srcset)\s*=\s*[\"']([^\"']+)[\"']", re.I)
INLINE_CODE = re.compile(r"`[^`\n]*`")
EXTERNAL = ("http://", "https://", "mailto:", "tel:", "data:")
VERSION_OPTION = re.compile(
    r"--version\s+`?v?\d+(?:\.\d+){0,2}(?:-[0-9A-Za-z]+)?[^\s`]*`?"
)
VERSION_MENTION = re.compile(
    r"\bv?\d+\.\d+\.\d+(?:-[0-9A-Za-z]+)?\b"
    r"|\bv?\d+\.\d+\b"
    r"|\bv\d+\b"
    r"|\b[Vv]ersion\s+\d+(?:\.\d+)*\b"
)
RELEASE_WORD = re.compile(
    r"\breleas(?:e|ed|es|ing)\b|\bfinished\b|\bcurrent\s+stable\b|\bstable\s+build\b",
    re.I,
)
SENTENCE_BREAK = re.compile(r"(?<=[.!?])\s+")


class Result(NamedTuple):
    """Return matrix for fallible functions."""

    status: bool
    output: object = None
    error: str | None = None


class FullHelpArgumentParser(argparse.ArgumentParser):
    """Usage errors print the full help."""

    def error(self, message: str) -> NoReturn:
        """Print the error and full help, then exit nonzero."""
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        self.print_help()
        sys.exit(2)


def github_slug(text: str) -> str:
    """Return GitHub's heading anchor slug for one heading text."""
    plain = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", text)
    plain = re.sub(r"<[^>]+>", "", plain)
    plain = plain.replace("`", "").replace("**", "").replace("__", "")
    plain = plain.strip().lower()
    chars = [ch for ch in plain if ch.isalnum() or ch in " _-"]
    return "".join(chars).replace(" ", "-")


def anchors_for(path: Path) -> set[str]:
    """Return heading anchors and explicit HTML anchors defined in a file."""
    anchors: set[str] = set()
    counts: dict[str, int] = {}
    in_fence = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if FENCE.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        explicit = EXPLICIT_ANCHOR.search(line)
        if explicit:
            anchors.add(explicit.group(1))
        match = HEADING.match(line)
        if not match:
            continue
        base = github_slug(match.group(2))
        seen = counts.get(base, 0)
        counts[base] = seen + 1
        anchors.add(base if seen == 0 else f"{base}-{seen}")
    return anchors


def documentation_files(root: Path) -> list[Path]:
    """Return the Markdown files in the documentation check set."""
    files = [root / name for name in ROOT_DOCUMENTS if (root / name).is_file()]
    docs = root / "docs"
    if docs.is_dir():
        files.extend(sorted(docs.rglob("*.md")))
    return files


def link_targets(line: str) -> list[str]:
    """Extract relative link, image and HTML targets from one Markdown line."""
    cleaned = INLINE_CODE.sub("", line)
    targets = [match.group(1) for match in LINK.finditer(cleaned)]
    for match in HTML_TARGET.finditer(cleaned):
        raw = match.group(1)
        targets.extend(part.strip().split()[0] for part in raw.split(",") if part.strip())
    return targets


def resolve_target(source: Path, target: str, root: Path) -> Result:
    """Resolve one relative target to a path and optional fragment."""
    if not target or target.startswith(EXTERNAL):
        return Result(True, None, None)
    file_part, _, fragment = target.partition("#")
    decoded_path = unquote(file_part)
    decoded_fragment = unquote(fragment)
    destination = source if not decoded_path else (source.parent / decoded_path).resolve()
    try:
        destination.relative_to(root)
    except ValueError:
        return Result(False, None, f"target escapes the repository: {target}")
    if not destination.exists():
        return Result(False, None, f"missing target {target}")
    return Result(True, (destination, decoded_fragment, target), None)


def check_target(
    source: Path,
    target: str,
    root: Path,
    anchor_cache: dict[Path, set[str]],
    linked_pictures: set[Path],
) -> list[str]:
    """Check one link target and record a linked picture destination."""
    result = resolve_target(source, target, root)
    if not result.status:
        return [str(result.error)]
    if result.output is None:
        return []
    destination, fragment, raw = result.output
    if destination.is_file() and destination.suffix.lower() in PICTURE_SUFFIXES:
        linked_pictures.add(destination.resolve())
    if not fragment or destination.suffix != ".md":
        return []
    if destination not in anchor_cache:
        anchor_cache[destination] = anchors_for(destination)
    if fragment not in anchor_cache[destination]:
        return [f"missing anchor {raw}"]
    return []


def line_limit(path: Path, root: Path) -> int | None:
    """Return the prose line length limit that applies to one file, if any."""
    try:
        relative = path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return None
    if relative in LONG_LINE_FILES or relative.startswith(LONG_LINE_PREFIXES):
        return LONG_LINE_LIMIT
    return None


def long_line_problems(path: Path, number: int, line: str, limit: int | None) -> list[str]:
    """Report one line that exceeds its file's prose length limit."""
    if limit is None or line.lstrip().startswith("|") or len(line) <= limit:
        return []
    return [f"{path}:{number}: line has {len(line)} characters (limit {limit})"]


def release_claim_problems(path: Path, number: int, line: str) -> list[str]:
    """Report a README sentence that names a specific version as a release."""
    cleaned = VERSION_OPTION.sub("--version", line)
    problems: list[str] = []
    for sentence in SENTENCE_BREAK.split(cleaned):
        if VERSION_MENTION.search(sentence) and RELEASE_WORD.search(sentence):
            problems.append(
                f"{path}:{number}: names a specific version in a release sentence; "
                "use 'the newest finished release' and link to releases/latest"
            )
    return problems


def check_markdown(
    path: Path,
    root: Path,
    anchor_cache: dict[Path, set[str]],
    linked_pictures: set[Path],
) -> list[str]:
    """Check one Markdown file and record linked picture targets."""
    problems: list[str] = []
    limit = line_limit(path, root)
    is_readme = path.resolve() == (root / "README.md").resolve()
    in_fence = False
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if FENCE.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        for target in link_targets(line):
            for problem in check_target(path, target, root, anchor_cache, linked_pictures):
                problems.append(f"{path}:{number}: {problem}")
        problems.extend(long_line_problems(path, number, line, limit))
        if is_readme:
            problems.extend(release_claim_problems(path, number, line))
    return problems


def picture_files(root: Path) -> list[Path]:
    """Return every picture file stored under docs/."""
    docs = root / "docs"
    if not docs.is_dir():
        return []
    return sorted(
        path
        for path in docs.rglob("*")
        if path.is_file() and path.suffix.lower() in PICTURE_SUFFIXES
    )


def run_check(root: Path) -> Result:
    """Check documentation links, anchors and pictures under one root."""
    if not root.is_dir():
        raise FileNotFoundError(f"documentation root is not a directory: {root}")
    files = documentation_files(root)
    if not files:
        return Result(False, None, f"no documentation Markdown files found under {root}")
    anchor_cache: dict[Path, set[str]] = {}
    linked_pictures: set[Path] = set()
    problems: list[str] = []
    for path in files:
        problems.extend(check_markdown(path, root, anchor_cache, linked_pictures))
    for picture in picture_files(root):
        if picture.resolve() not in linked_pictures:
            problems.append(f"{picture}: unlinked picture (no documentation page links it)")
    if problems:
        return Result(False, problems, None)
    assert linked_pictures or not picture_files(root), "every linked picture was collected"
    return Result(
        True,
        f"checked {len(files)} documentation files: no broken links, missing anchors or unlinked pictures",
        None,
    )


def build_parser() -> FullHelpArgumentParser:
    """Build the command-line parser with documented options and examples."""
    parser = FullHelpArgumentParser(
        description="Check relative documentation links, heading anchors and picture links.",
        epilog=(
            "Examples:\n"
            "  %(prog)s --root .\n"
            "  %(prog)s --root /path/to/Aegis-WAF"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--root",
        required=True,
        help="Repository root containing README.md and docs/",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the checker and return the process exit code."""
    parser = build_parser()
    if argv is None and len(sys.argv) == 1:
        parser.print_help()
        return 2
    args = parser.parse_args(argv)
    try:
        result = run_check(Path(args.root).resolve())
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if not result.status:
        for problem in result.output or []:
            print(problem)
        print(f"{len(result.output or [])} documentation problem(s)")
        return 1
    print(result.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
