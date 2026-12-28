#!/usr/bin/env python3
"""Assemble the CHANGELOG.md from per-change fragments in changelog.d/.

A fragment is one markdown file named `<issue>-<slug>.md` (or
`legacy-<slug>.md` for pre-workflow entries) holding YAML-like front matter
(`category`, `title`) and the entry body verbatim. `check` validates the
fragment set, `preview` renders the would-be Unreleased section to stdout,
and `assemble <version>` moves the fragments into a dated CHANGELOG.md
section in one deterministic order, so the file is assembled, never
hand-merged. CI fails PRs that edit CHANGELOG.md directly outside a release
branch.
"""
import argparse
import datetime
import re
import sys
from pathlib import Path
from typing import NamedTuple, NoReturn

# D1: stdlib only.
DEPENDENCIES = []

# The issue number comes from the fragment filename; `legacy-` marks the
# pre-workflow entries migrated from CHANGELOG.md itself.
FRAGMENT_NAME = re.compile(r"^(?P<issue>[0-9]+|legacy)-(?P<slug>[a-z0-9][a-z0-9-]*)\.md$")
VERSION = re.compile(r"^v?[0-9]+\.[0-9]+\.[0-9]+$")
CATEGORIES = ("Added", "Changed", "Fixed", "Security", "Upgrade note")
LEGACY_KEY = "legacy"


class Result(NamedTuple):
    """F2: the return matrix for fallible functions."""

    status: bool
    output: object = None
    error: str | None = None


class FullHelpArgumentParser(argparse.ArgumentParser):
    """B2: any usage error prints the full help."""

    def error(self, message: str) -> NoReturn:
        """Print the error, then the full help, and exit nonzero."""
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        self.print_help()
        sys.exit(2)


class Fragment(NamedTuple):
    """One validated changelog fragment."""

    path: Path
    category: str
    title: str
    issue: str | None  # None for legacy entries
    slug: str
    body: str


def build_parser() -> FullHelpArgumentParser:
    """Build the CLI parser with documented options and examples."""
    parser = FullHelpArgumentParser(
        description="Assemble CHANGELOG.md from changelog.d/ fragments.",
        epilog=(
            "Examples:\n"
            "  %(prog)s check\n"
            "  %(prog)s preview\n"
            "  %(prog)s assemble v0.1.1\n"
            "  %(prog)s assemble v0.1.1 --date 2026-12-22\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check", help="validate every fragment in changelog.d/")
    sub.add_parser("preview", help="render the Unreleased section to stdout")
    assemble = sub.add_parser("assemble", help="fold the fragments into a dated CHANGELOG.md section")
    assemble.add_argument("version", help="version being released, for example v0.1.1")
    assemble.add_argument("--date", default=None,
                          help="release date, YYYY-MM-DD (default: today)")
    return parser


def parse_front_matter(text: str, path: Path) -> Result:
    """Parse the `---`-fenced front matter (category, title) of a fragment."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return Result(False, None, f"{path}: must start with a `---` front-matter fence")
    fields: dict[str, str] = {}
    for index, line in enumerate(lines[1:], start=1):
        if line.strip() == "---":
            if "category" not in fields or "title" not in fields:
                return Result(False, None, f"{path}: front matter needs `category` and `title`")
            return Result(True, (fields, "\n".join(lines[index + 1:])), None)
        match = re.match(r"^(category|title): (.*)$", line)
        if not match:
            return Result(False, None, f"{path}:{index + 1}: expected `category: …` or `title: …`")
        fields[match.group(1)] = match.group(2).strip()
    return Result(False, None, f"{path}: front matter is not closed with a `---` fence")


def load_fragment(path: Path) -> Result:
    """Validate one fragment file and return it as a Fragment."""
    match = FRAGMENT_NAME.match(path.name)
    if not match:
        return Result(False, None,
                      f"{path.name}: name must be `<issue>-<slug>.md` (or `legacy-<slug>.md`)")
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        return Result(False, None, f"cannot read {path}: {exc}")
    parsed = parse_front_matter(text, path)
    if not parsed.status:
        return parsed
    fields, body = parsed.output  # type: ignore[misc]
    category = fields["category"]
    title = fields["title"]
    if category not in CATEGORIES:
        return Result(False, None,
                      f"{path.name}: category {category!r} must be one of: {', '.join(CATEGORIES)}")
    if not title:
        return Result(False, None, f"{path.name}: title must not be empty")
    if not body.strip():
        return Result(False, None, f"{path.name}: entry body must not be empty")
    issue = match.group("issue")
    return Result(True, Fragment(path, category, title,
                                 None if issue == LEGACY_KEY else issue,
                                 match.group("slug"), body.rstrip("\n")), None)


def load_fragments(root: Path) -> Result:
    """Load and order every fragment in changelog.d/ (README.md excluded)."""
    directory = root / "changelog.d"
    if not directory.is_dir():
        return Result(False, None, f"{directory} does not exist")
    fragments: list[Fragment] = []
    for path in sorted(directory.iterdir()):
        if path.name == "README.md" or not path.is_file():
            continue
        loaded = load_fragment(path)
        if not loaded.status:
            return loaded
        fragments.append(loaded.output)  # type: ignore[arg-type]
    # Categories in canonical order, newest issue first inside a category,
    # legacy entries (no issue to order by) after the numbered ones.
    fragments.sort(key=lambda f: (
        CATEGORIES.index(f.category),
        LEGACY_KEY if f.issue is None else "",
        0 if f.issue is None else -int(f.issue),
        f.slug,
    ))
    return Result(True, fragments, None)


def render_section(header: str, fragments: list[Fragment]) -> str:
    """Render the markdown section for the given fragments."""
    lines = [f"## {header}", ""]
    for category in CATEGORIES:
        entries = [f for f in fragments if f.category == category]
        if not entries:
            continue
        lines.append(f"### {category}")
        lines.append("")
        for fragment in entries:
            suffix = f" (#{fragment.issue})" if fragment.issue else ""
            lines.append(f"#### {fragment.title}{suffix}")
            lines.append("")
            lines.append(fragment.body)
            lines.append("")
    return "\n".join(lines).rstrip("\n") + "\n"


def cmd_check(root: Path) -> int:
    """Validate every fragment; returns the process exit code."""
    loaded = load_fragments(root)
    if not loaded.status:
        print(f"error: {loaded.error}", file=sys.stderr)
        return 1
    print(f"changelog: {len(loaded.output)} fragment(s) valid")  # type: ignore[arg-type]
    return 0


def cmd_preview(root: Path) -> int:
    """Render the Unreleased section without touching any file."""
    loaded = load_fragments(root)
    if not loaded.status:
        print(f"error: {loaded.error}", file=sys.stderr)
        return 1
    sys.stdout.write(render_section("Unreleased", loaded.output))  # type: ignore[arg-type]
    return 0


def replace_unreleased(changelog_text: str, replacement: str, root: Path) -> Result:
    """Replace the exact `## Unreleased` pointer section of CHANGELOG.md.

    Only the untitled pointer heading matches — a titled
    `## Unreleased — <title> (#N)` section is never an assembly target, so a
    half-migrated file fails the assembly instead of being consumed here.
    """
    lines = changelog_text.splitlines(keepends=True)
    start = next((i for i, line in enumerate(lines)
                  if line.rstrip("\r\n") == "## Unreleased"), None)
    if start is None:
        return Result(False, None,
                       f"{root / 'CHANGELOG.md'} has no `## Unreleased` pointer section to assemble into")
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")), len(lines))
    return Result(True, "".join(lines[:start]) + replacement + "".join(lines[end:]), None)


def resolve_release(version: str, date: str | None) -> Result:
    """Validate the version tag and the (optional) release date."""
    if not VERSION.match(version):
        return Result(False, None, f"version {version!r} must look like v0.1.1")
    resolved = date or datetime.date.today().isoformat()
    try:
        datetime.date.fromisoformat(resolved)
    except ValueError as exc:
        return Result(False, None, f"invalid --date {date!r}: {exc}")
    return Result(True, (version, resolved), None)


def write_assembly(changelog: Path, replacement: str) -> Result:
    """Write the assembled CHANGELOG.md (fragments are consumed separately)."""
    try:
        changelog.write_text(replacement, encoding="utf-8")
    except OSError as exc:
        return Result(False, None, str(exc))
    return Result(True, None, None)


def consume_fragments(fragments: list[Fragment]) -> Result:
    """Unlink the fragment files an assembly has folded into CHANGELOG.md."""
    try:
        for fragment in fragments:
            fragment.path.unlink()
    except OSError as exc:
        return Result(False, None, str(exc))
    return Result(True, None, None)


def already_assembled(root: Path, tag: str) -> bool:
    """Whether the released commit already carries its dated section, with no pointer left."""
    try:
        text = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    except OSError:
        return False
    dated = re.search(rf"^## {re.escape(tag)} — \d{{4}}-\d{{2}}-\d{{2}}$", text, re.MULTILINE)
    return bool(dated) and not re.search(r"^## Unreleased$", text, re.MULTILINE)


def cmd_assemble(root: Path, version: str, date: str | None) -> int:
    """Fold the fragments into a dated CHANGELOG.md section and delete them."""
    release = resolve_release(version, date)
    if not release.status:
        print(f"error: {release.error}", file=sys.stderr)
        return 1
    tag, day = release.output  # type: ignore[misc]
    loaded = load_fragments(root)
    if not loaded.status:
        print(f"error: {loaded.error}", file=sys.stderr)
        return 1
    fragments: list[Fragment] = loaded.output  # type: ignore[assignment]
    if not fragments and already_assembled(root, tag):
        print(f"changelog: {tag} is already assembled")
        return 0
    if not fragments:
        print("error: changelog.d/ has no fragments; nothing to assemble for "
              f"{version}", file=sys.stderr)
        return 1
    changelog = root / "CHANGELOG.md"
    try:
        text = changelog.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"error: cannot read {changelog}: {exc}", file=sys.stderr)
        return 1
    updated = replace_unreleased(text, render_section(f"{tag} — {day}", fragments), root)
    if not updated.status:
        print(f"error: {updated.error}", file=sys.stderr)
        return 1
    # JPL-5 pre-write validation: the dated section is present and the pointer
    # it replaced is gone, checked on the assembled string BEFORE anything is
    # written, so a failed assembly never consumes a fragment or mutates the
    # changelog. Titled `## Unreleased — …` sections are not matched here (or
    # by replace_unreleased); a half-migrated file fails early instead.
    replacement = updated.output
    assert isinstance(replacement, str)  # narrow the Result payload for the checks below
    header = f"## {tag} — {day}"
    if header not in replacement or re.search(r"^## Unreleased$", replacement, re.MULTILINE):
        print(f"error: assembled text failed its pre-write check for {changelog}",
              file=sys.stderr)
        return 1
    written = write_assembly(changelog, replacement)
    if not written.status:
        print(f"error: {written.error}", file=sys.stderr)
        return 1
    # Post-write check on disk, before the fragments are consumed: the dated
    # section is there and no Unreleased pointer remains.
    try:
        on_disk = changelog.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"error: cannot re-read {changelog}: {exc}", file=sys.stderr)
        return 1
    if header not in on_disk or re.search(r"^## Unreleased$", on_disk, re.MULTILINE):
        print(f"error: post-write check failed for {changelog}; fragments kept",
              file=sys.stderr)
        return 1
    consumed = consume_fragments(fragments)
    if not consumed.status:
        print(f"error: {consumed.error}", file=sys.stderr)
        return 1
    print(f"changelog: assembled {len(fragments)} fragment(s) into {version}")
    return 0


def main(argv: list | None = None) -> int:
    """Run the tool; returns the process exit code."""
    parser = build_parser()
    if argv is None and len(sys.argv) == 1:  # B1: no args -> help
        parser.print_help()
        return 2
    args = parser.parse_args(argv)
    root = Path(__file__).resolve().parents[1]
    if args.command == "check":
        return cmd_check(root)
    if args.command == "preview":
        return cmd_preview(root)
    return cmd_assemble(root, args.version, args.date)


if __name__ == "__main__":
    sys.exit(main())
