#!/usr/bin/env python3
"""Verify that a published image digest names every expected platform.

The published tag is one OCI image index for Linux/amd64 and Linux/arm64.
Signing and release evidence name the index digest, so this check refuses a
digest that is not an index, lacks a requested platform, carries an unexpected
platform, or whose platform manifests do not record the expected source
revision label. It only reads the registry through the local docker client.
"""
import argparse
import json
import re
import subprocess
import sys
from typing import NamedTuple, NoReturn, Sequence

IMAGE_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._/-]*@sha256:[0-9a-f]{64}\Z")
REVISION_PATTERN = re.compile(r"^[0-9a-f]{40}\Z")
DIGEST_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}\Z")
PLATFORM_PATTERN = re.compile(r"^linux/[a-z0-9]+(?:/v[0-9]+)?\Z")
REVISION_TEMPLATE = '{{ index .Image.Config.Labels "org.opencontainers.image.revision" }}'
DOCKER_TIMEOUT = 120


class Result(NamedTuple):
    """Return matrix for fallible functions."""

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


def docker_output(arguments: Sequence[str]) -> Result:
    """Run one bounded docker command and return its standard output."""
    try:
        completed = subprocess.run(
            ["docker", *arguments],
            capture_output=True,
            text=True,
            timeout=DOCKER_TIMEOUT,
            check=False,
        )
    except (subprocess.SubprocessError, OSError) as exc:
        return Result(False, None, f"docker {arguments[0]} {arguments[1]} failed: {exc}")
    if completed.returncode:
        detail = completed.stderr.strip().splitlines()
        reason = detail[0] if detail else f"exit status {completed.returncode}"
        return Result(False, None, f"docker {arguments[0]} {arguments[1]} failed: {reason}")
    return Result(True, completed.stdout, None)


def inspect_index(image: str) -> Result:
    """Read and decode the OCI image index at one immutable digest."""
    raw = docker_output(["buildx", "imagetools", "inspect", "--raw", image])
    if not raw.status:
        return raw
    try:
        index = json.loads(raw.output)
    except (TypeError, ValueError) as exc:
        return Result(False, None, f"image index is not valid JSON: {exc}")
    if not isinstance(index, dict) or not isinstance(index.get("manifests"), list):
        return Result(False, None, "image digest does not name an OCI image index")
    media_type = index.get("mediaType")
    expected = (
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
    )
    if media_type not in expected:
        return Result(False, None, f"image digest is not an OCI image index (media type {media_type!r})")
    return Result(True, index, None)


def platform_name(operating_system: str, architecture: str, variant: str) -> str:
    """Return the platform name, folding the default arm64 v8 variant into arm64."""
    if architecture == "arm64" and variant == "v8":
        return f"{operating_system}/{architecture}"
    if variant:
        return f"{operating_system}/{architecture}/{variant}"
    return f"{operating_system}/{architecture}"


def manifest_platform(entry: dict) -> Result:
    """Return (platform name, digest) for one manifest entry, or None for attestations."""
    platform = entry.get("platform")
    if not isinstance(platform, dict):
        return Result(False, None, "image index manifest has no platform")
    operating_system = platform.get("os")
    architecture = platform.get("architecture")
    if operating_system == "unknown" or architecture == "unknown":
        return Result(True, None, None)
    if not operating_system or not architecture:
        return Result(False, None, "image index manifest has an incomplete platform")
    # Registry descriptors often spell the default arm64 architecture as
    # linux/arm64/v8; platform_name treats that canonical variant as arm64.
    name = platform_name(operating_system, architecture, str(platform.get("variant") or ""))
    digest = entry.get("digest")
    if not isinstance(digest, str) or not DIGEST_PATTERN.match(digest):
        return Result(False, None, f"platform {name} has a malformed manifest digest")
    return Result(True, (name, digest), None)


def platform_digests(index: dict) -> Result:
    """Map each real platform in an index to its manifest digest."""
    entries = index.get("manifests")
    assert isinstance(entries, list), "validated indexes carry a manifest list"
    platforms: dict[str, str] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            return Result(False, None, "image index contains a malformed manifest entry")
        parsed = manifest_platform(entry)
        if not parsed.status:
            return parsed
        if parsed.output is None:
            continue
        name, digest = parsed.output
        if name in platforms:
            return Result(False, None, f"image index repeats platform {name}")
        platforms[name] = digest
    if not platforms:
        return Result(False, None, "image index names no platforms")
    return Result(True, platforms, None)


def manifest_revision(repository: str, digest: str) -> Result:
    """Read the source revision label from one platform manifest."""
    inspected = docker_output(
        ["buildx", "imagetools", "inspect", f"{repository}@{digest}", "--format", REVISION_TEMPLATE]
    )
    if not inspected.status:
        return inspected
    revision = inspected.output.strip()
    if not REVISION_PATTERN.match(revision):
        return Result(False, None, f"manifest {digest} has no source revision label")
    return Result(True, revision, None)


def validate_inputs(args: argparse.Namespace) -> Result:
    """Reject malformed image, revision or platform arguments."""
    if not IMAGE_PATTERN.match(args.image):
        return Result(False, None, f"--image must be a repository@sha256 digest reference: '{args.image}'")
    if not REVISION_PATTERN.match(args.revision):
        return Result(False, None, f"--revision must be a 40-character commit id: '{args.revision}'")
    requested = list(dict.fromkeys(args.platform))
    if not requested:
        return Result(False, None, "give at least one --platform, for example linux/amd64")
    for platform in requested:
        if not PLATFORM_PATTERN.match(platform):
            return Result(False, None, f"--platform is not a linux platform name: '{platform}'")
    return Result(True, requested, None)


def check_platform_set(found: dict, requested: Sequence[str]) -> Result:
    """Require exactly the requested platforms, with no missing or extra entry."""
    missing = sorted(set(requested) - set(found))
    if missing:
        return Result(False, None, f"image index lacks required platforms: {', '.join(missing)}")
    unexpected = sorted(set(found) - set(requested))
    if unexpected:
        return Result(False, None, f"image index carries unexpected platforms: {', '.join(unexpected)}")
    return Result(True, None, None)


def check_index(image: str, revision: str, requested: Sequence[str]) -> Result:
    """Verify platforms, exact platform set and source revision labels."""
    index = inspect_index(image)
    if not index.status:
        return index
    assert isinstance(index.output, dict), "inspect_index returns a decoded index"
    platforms = platform_digests(index.output)
    if not platforms.status:
        return platforms
    assert isinstance(platforms.output, dict), "platform_digests returns a digest map"
    found = platforms.output
    exact = check_platform_set(found, requested)
    if not exact.status:
        return exact
    repository = image.rsplit("@", 1)[0]
    for platform in requested:
        label = manifest_revision(repository, found[platform])
        if not label.status:
            return Result(False, None, f"{platform}: {label.error}")
        if label.output != revision:
            return Result(
                False,
                None,
                f"{platform} records source revision {label.output}, expected {revision}",
            )
    return Result(True, [f"{platform}={found[platform]}" for platform in requested], None)


def build_parser() -> FullHelpArgumentParser:
    """Build the CLI parser with documented options and examples."""
    parser = FullHelpArgumentParser(
        description=(
            "Verify that an immutable image index covers every expected platform "
            "and that each platform manifest records the same source revision."
        ),
        epilog=(
            "Example:\n"
            "  %(prog)s --image ghcr.io/nextgridit-team/aegis-waf@sha256:<digest> \\\n"
            "    --revision <commit> --platform linux/amd64 --platform linux/arm64\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--image", required=True, help="image index reference pinned by sha256 digest")
    parser.add_argument("--revision", required=True, help="expected org.opencontainers.image.revision value")
    parser.add_argument(
        "--platform",
        action="append",
        default=[],
        help="required platform, repeat for each (for example linux/amd64 and linux/arm64)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the index check and return the process exit code."""
    parser = build_parser()
    if argv is None and len(sys.argv) == 1:
        parser.print_help()
        return 2
    args = parser.parse_args(argv)
    valid = validate_inputs(args)
    if not valid.status:
        print(f"check-image-index: {valid.error}", file=sys.stderr)
        return 2
    assert isinstance(valid.output, list), "validated inputs return the platform list"
    checked = check_index(args.image, args.revision, valid.output)
    if not checked.status:
        print(f"check-image-index: {checked.error}", file=sys.stderr)
        return 1
    assert isinstance(checked.output, list), "a passing check returns platform digests"
    print(
        f"Verified {args.image}: {', '.join(checked.output)}; "
        f"every platform records source revision {args.revision}."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
