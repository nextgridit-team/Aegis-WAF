#!/usr/bin/env python3
"""Assemble the CHANGELOG.md from per-change fragments in changelog.d/.

A fragment is one markdown file named `<issue>-<slug>.md` (or
`legacy-<slug>.md` for pre-workflow entries) holding YAML-like front matter
(`category`, `title`) and the entry body verbatim. `check` validates the
fragment set, `preview` renders the would-be Unreleased section to stdout,
and `assemble <version>` adds the fragments as a dated CHANGELOG.md section
below the retained Unreleased pointer in one deterministic order, so the
file is assembled, never hand-merged. CI fails PRs that edit CHANGELOG.md
directly outside a release branch.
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


RELEASE_HEADING = re.compile(
    r"^## v?(?P<major>[0-9]+)\.(?P<minor>[0-9]+)\.(?P<patch>[0-9]+)(?:-rc(?P<rc>[0-9]+))?"
)
DATED_HEADING = re.compile(r"^## (?P<date>[0-9]{4}-[0-9]{2}-[0-9]{2}) — ")


def release_order_key(heading_line: str) -> tuple[tuple[int, int, int, int, int], str]:
    """Order a release heading newest first: version first, then its date."""
    line = heading_line.rstrip("\r\n")
    match = RELEASE_HEADING.match(line)
    if match:
        rc = match.group("rc")
        version = (
            int(match.group("major")),
            int(match.group("minor")),
            int(match.group("patch")),
            0 if rc is not None else 1,
            int(rc) if rc else 0,
        )
        dated = re.search(r" — ([0-9]{4}-[0-9]{2}-[0-9]{2})$", line)
        return version, dated.group(1) if dated else ""
    dated_heading = DATED_HEADING.match(line)
    if dated_heading:
        return (0, 0, 0, 0, 0), dated_heading.group("date")
    return (0, 0, 0, 0, 0), ""


def find_heading_start(lines: list[str], heading: str) -> int:
    """Return the index of an exact heading line, or -1 when absent."""
    for index, line in enumerate(lines):
        if line.rstrip("\r\n") == heading:
            return index
    return -1


def release_insert_index(lines: list[str], end: int,
                         new_key: tuple[tuple[int, int, int, int, int], str]) -> int:
    """Return the index before the first older release heading, or the end."""
    for index in range(end, len(lines)):
        if lines[index].startswith("## ") and release_order_key(lines[index]) < new_key:
            return index
    return len(lines)


def join_release_sections(head: str, block: str, tail: str) -> str:
    """Join a new release section between the retained pointer and older text."""
    if not head.endswith("\n\n"):
        head += "\n"
    if not block.endswith("\n"):
        block += "\n"
    if tail and not block.endswith("\n\n"):
        block += "\n"
    return head + block + tail


def has_release_section(changelog_text: str, tag: str) -> bool:
    """Whether changelog text already carries a dated section heading for this tag."""
    pattern = rf"^## {re.escape(tag)} — [0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}$"
    return re.search(pattern, changelog_text, re.MULTILINE) is not None


def insert_release_section(changelog_text: str, section: str, tag: str, day: str,
                           root: Path) -> Result:
    """Insert a dated release section below the exact `## Unreleased` pointer.

    The pointer and its explanation stay in place; the new section goes above
    older releases so a newer release never lands below an older one. Only
    the untitled pointer heading matches — a titled
    `## Unreleased — <title> (#N)` section is never an assembly target, so a
    half-migrated file fails the assembly instead of being consumed here. A
    version is assembled once: a dated section for the same tag already in
    the file is refused, so a second assembly never writes a duplicate.
    """
    if has_release_section(changelog_text, tag):
        return Result(False, None,
                      f"{root / 'CHANGELOG.md'} already carries a dated section for {tag}")
    lines = changelog_text.splitlines(keepends=True)
    start = find_heading_start(lines, "## Unreleased")
    if start < 0:
        return Result(False, None,
                       f"{root / 'CHANGELOG.md'} has no `## Unreleased` pointer section to assemble into")
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")), len(lines))
    new_key = release_order_key(f"## {tag} — {day}")
    insert_at = release_insert_index(lines, end, new_key)
    head = "".join(lines[:insert_at])
    block = section if section.endswith("\n") else section + "\n"
    return Result(True, join_release_sections(head, block, "".join(lines[insert_at:])), None)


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
    """Whether CHANGELOG.md already carries a dated section for exactly this tag."""
    try:
        text = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    except OSError:
        return False
    return has_release_section(text, tag)


def empty_assembly_result(root: Path, tag: str, version: str) -> int:
    """Accept an already assembled tag, otherwise refuse an empty fragment set."""
    if already_assembled(root, tag):
        print(f"changelog: {tag} is already assembled")
        return 0
    print("error: changelog.d/ has no fragments; nothing to assemble for "
          f"{version}", file=sys.stderr)
    return 1


def assembly_valid(text: str, header: str) -> bool:
    """Whether assembled text keeps one Unreleased pointer and one dated header."""
    pointer = re.findall(r"^## Unreleased$", text, re.MULTILINE)
    dated = re.findall(rf"^{re.escape(header)}$", text, re.MULTILINE)
    return dated == [header] and pointer == ["## Unreleased"]


def read_changelog(changelog: Path) -> Result:
    """Read CHANGELOG.md as UTF-8, returning its text or the OS error."""
    try:
        return Result(True, changelog.read_text(encoding="utf-8"), None)
    except OSError as exc:
        return Result(False, None, str(exc))


def assemble_changelog(root: Path, tag: str, day: str,
                       fragments: list[Fragment]) -> Result:
    """Insert, validate and write the assembled changelog for one release."""
    changelog = root / "CHANGELOG.md"
    read = read_changelog(changelog)
    if not read.status:
        return Result(False, None, f"cannot read {changelog}: {read.error}")
    assert isinstance(read.output, str)
    updated = insert_release_section(read.output, render_section(f"{tag} — {day}", fragments),
                                     tag, day, root)
    if not updated.status:
        return updated
    # JPL-5 pre-write validation: the dated section is present and the
    # Unreleased pointer remains exactly once, checked on the assembled string
    # BEFORE anything is written, so a failed assembly never consumes a
    # fragment or mutates the changelog. Titled `## Unreleased — …` sections
    # are not matched here (or by insert_release_section); a half-migrated
    # file fails early instead.
    header = f"## {tag} — {day}"
    if not assembly_valid(updated.output, header):
        return Result(False, None, f"assembled text failed its pre-write check for {changelog}")
    written = write_assembly(changelog, updated.output)
    if not written.status:
        return written
    # Post-write check on disk, before the fragments are consumed: the dated
    # section is there and the Unreleased pointer remains exactly once.
    reread = read_changelog(changelog)
    if not reread.status:
        return Result(False, None, f"cannot re-read {changelog}: {reread.error}")
    if not assembly_valid(reread.output, header):
        return Result(False, None,
                      f"post-write check failed for {changelog}; fragments kept")
    return Result(True, None, None)


def cmd_assemble(root: Path, version: str, date: str | None) -> int:
    """Add the fragments as a dated CHANGELOG.md section and delete them."""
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
    if not fragments:
        return empty_assembly_result(root, tag, version)
    assembled = assemble_changelog(root, tag, day, fragments)
    if not assembled.status:
        print(f"error: {assembled.error}", file=sys.stderr)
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
