#!/usr/bin/env python3
"""Render the markdown release notes for one Aegis-WAF version tag.

The notes state the database schema version and sealed recovery-cache format
that ship in the tagged code (extracted from the repository sources, so they
cannot drift), point at the documented upgrade order, and carry the
copy-pasteable cosign verification commands for the release image and the
rule-feed assets. The release workflow writes this output to the GitHub
Release body.

`--prerelease` carries the release kind from the resolver output, exactly
`true` (release candidate) or `false` (final release); the notes never decide
it from the tag text. A candidate's notes say it is for testing, not for
production, and that it publishes no `release/` branch and no assembled
changelog.
"""
import argparse
import re
import sys
from pathlib import Path
from typing import NamedTuple, NoReturn

# D1: stdlib only.
DEPENDENCIES = []
PRERELEASE_VALUES = ("true", "false")


class ReleaseIdentity(NamedTuple):
    """F4: the validated values the notes render from."""

    tag: str
    image: str
    schema: int
    snapshot: int
    prerelease: str
    about: str = ""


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


def build_parser() -> FullHelpArgumentParser:
    """Build the CLI parser with documented options and examples."""
    parser = FullHelpArgumentParser(
        description="Render markdown release notes for one Aegis-WAF version tag.",
        epilog=(
            "Examples:\n"
            "  %(prog)s --tag v0.1.0 --prerelease false\n"
            "  %(prog)s --tag v1.0.0-rc1 --prerelease true\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--tag", required=True,
                        help="Version tag being released, for example v0.1.0 or v1.0.0-rc1")
    parser.add_argument("--prerelease", default="",
                        help="Release kind from the resolver output: exactly true (candidate) or false (final)")
    parser.add_argument("--image", default="ghcr.io/nextgridit-team/aegis-waf",
                        help="Container image reference the release publishes (default: %(default)s)")
    return parser


def extract_schema_version(root: Path) -> Result:
    """Read the highest 'Version N' migration comment from schema.sql."""
    try:
        text = (root / "internal/app/schema.sql").read_text(encoding="utf-8")
    except OSError as exc:
        return Result(False, None, f"cannot read schema.sql: {exc}")
    versions = [int(m) for m in re.findall(r"^-- Version (\d+):", text, re.MULTILINE)]
    if not versions:
        return Result(False, None, "no schema version markers found in schema.sql")
    return Result(True, max(versions), None)


def extract_snapshot_format(root: Path) -> Result:
    """Read the sealed snapshot-cache format constant from snapshot_cache.go."""
    try:
        text = (root / "internal/app/snapshot_cache.go").read_text(encoding="utf-8")
    except OSError as exc:
        return Result(False, None, f"cannot read snapshot_cache.go: {exc}")
    match = re.search(r"snapshotCacheFormat = (\d+)", text)
    if not match:
        return Result(False, None, "snapshot cache format constant not found")
    return Result(True, int(match.group(1)), None)


def verify_block(identity: str, issuer: str, image_tag: str) -> str:
    """Compose the shared verification section for one release image tag."""
    return f"""### Verify this release

```sh
cosign verify --certificate-identity-regexp '{identity}' --certificate-oidc-issuer '{issuer}' {image_tag}
```

Download `community-rules.zip` and `community-rules.zip.bundle` from this release's assets, then:

```sh
cosign verify-blob --bundle community-rules.zip.bundle --certificate-identity-regexp '{identity}' --certificate-oidc-issuer '{issuer}' community-rules.zip
```

The official community rule feed verifies the `signature` object inside `release.json` in-process against the same identity and the pinned Sigstore Fulcio root; custom catalogue URLs are surfaced as untrusted sources.
"""


def read_about(root: Path, tag: str) -> Result:
    """Read the written text of a release, docs/releases/<version>.md, when it has one.

    A candidate shows the text of the final release it prepares.
    """
    path = root / "docs/releases" / f"{tag.split('-rc')[0]}.md"
    if not path.exists():
        return Result(True, "", None)
    try:
        return Result(True, path.read_text(encoding="utf-8").strip() + "\n\n", None)
    except OSError as exc:
        return Result(False, None, f"cannot read {path.name}: {exc}")


def render(release: ReleaseIdentity) -> str:
    """Compose the release-notes markdown for a final release or a candidate."""
    about = release.about
    identity = r"^https://github\.com/nextgridit-team/Aegis-WAF/\.github/workflows/release\.yml@refs/tags/"
    issuer = "https://token.actions.githubusercontent.com"
    facts = (
        f"## Aegis-WAF {release.tag}\n\n"
        f"- Database schema version: **{release.schema}**; sealed recovery-cache format: **{release.snapshot}**\n"
        f"- Image: `{release.image}:{release.tag}` (this build also publishes an immutable "
        "`sha-<commit>-<run-id>-<attempt>` tag)\n\n"
    )
    verify = verify_block(identity, issuer, f"{release.image}:{release.tag}")
    if release.prerelease == "true":
        if about:
            about = f"The text planned for the final release:\n\n{about}"
        return facts + CANDIDATE_NOTICE.format(tag=release.tag) + "\n" + about + verify
    return facts + about + FINAL_UPGRADE.format(tag=release.tag) + "\n" + verify


CANDIDATE_NOTICE = """**This is a release candidate for testing, not for production.**

A release candidate runs the whole release pipeline as a practice run: the same
gates, image build, signing, verification and evidence as a final release. It is
published as a GitHub pre-release. It does not assemble the changelog, publishes
no `release/{tag}` branch and moves neither of the image tags `stable` and
`latest`. The final release moves `stable`; `latest` always follows main.
"""

FINAL_UPGRADE = """### Upgrade order

Back up PostgreSQL and the external encryption key, then update every serving replica following [docs/updating.md](https://github.com/nextgridit-team/Aegis-WAF/blob/{tag}/docs/updating.md) before adopting new features. Pin the version tag or its digest for production; `stable` is the newest finished release, and `latest` follows main, is rebuilt every night and is not a version.
"""


def parse_prerelease(value: str) -> Result:
    """Accept only the resolver's exact output: 'true' or 'false'."""
    if value not in PRERELEASE_VALUES:
        return Result(
            False,
            None,
            f"--prerelease must be exactly 'true' or 'false' (got {value!r}); "
            "the release kind comes from the resolver output, not from the tag text",
        )
    return Result(True, value, None)


def main(argv: list | None = None) -> int:
    """Run the tool; returns the process exit code."""
    parser = build_parser()
    if argv is None and len(sys.argv) == 1:  # B1: no args -> help
        parser.print_help()
        return 2
    args = parser.parse_args(argv)
    kind = parse_prerelease(args.prerelease)
    if not kind.status:
        print(f"error: {kind.error}", file=sys.stderr)
        return 1
    root = Path(__file__).resolve().parents[1]
    schema = extract_schema_version(root)
    if not schema.status:
        print(f"error: {schema.error}", file=sys.stderr)
        return 1
    snapshot = extract_snapshot_format(root)
    if not snapshot.status:
        print(f"error: {snapshot.error}", file=sys.stderr)
        return 1
    about = read_about(root, args.tag)
    if not about.status:
        print(f"error: {about.error}", file=sys.stderr)
        return 1
    release = ReleaseIdentity(
        args.tag, args.image, schema.output, snapshot.output, kind.output, about.output  # type: ignore[arg-type]
    )
    print(render(release))
    return 0


if __name__ == "__main__":
    sys.exit(main())
