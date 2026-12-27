#!/usr/bin/env python3
"""Resolve and record the single commit a named release publishes.

A named release is one tag commit. The published image, the packaged community
rules, the signed descriptor and the descriptor branch written back for review
must all come from the same commit, so the release workflow resolves the tag once
here and every later job is bound to the resolved SHA instead of the ref that
happened to trigger the run.

Two modes:

  resolve   validate a supported version tag and print the commit it names
  evidence  record the expected source SHA, the image digest and the artifact
            hashes for that release

A release tag is `v<major>.<minor>.<patch>` (a final release) or
`v<major>.<minor>.<patch>-rc<N>` (a release candidate, N a whole number from 1
without leading zeros). Every other suffix is refused. The resolver classifies
the tag once and writes `prerelease=true|false`; every later job and step reads
that output and none of them decides the release kind again from the tag text.
A final release publishes a normal GitHub release, a `release/vX.Y.Z` branch
and the assembled changelog; a candidate is a GitHub pre-release with none of
those, so the tag, the branch name and the cosign certificate ref still agree.
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

# \Z, not $: $ also matches before a trailing newline, and no input here may
# carry one.
_VERSION = r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
TAG_PATTERN = re.compile(rf"^{_VERSION}(?:-rc(?:[1-9][0-9]*))?\Z")
CANDIDATE_PATTERN = re.compile(rf"^{_VERSION}-rc(?:[1-9][0-9]*)\Z")
SHA_PATTERN = re.compile(r"^[0-9a-f]{40}\Z")
DIGEST_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}\Z")
IMAGE_PATTERN = re.compile(r"^[a-z0-9.\-]+(/[a-z0-9.\-_]+)*\Z")
PLATFORM_PATTERN = re.compile(r"^linux/[a-z0-9]+(?:/v[0-9]+)?\Z")
KIND_VALUES = ("true", "false")


def git(repo, *args):
    return subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True)


def fail(message):
    print(f"release-manifest: {message}", file=sys.stderr)
    return 1


def release_kind(tag):
    """Return the prerelease output for a tag that already passed TAG_PATTERN.

    'true' for a release candidate (vX.Y.Z-rcN) and 'false' for a final
    release; this is the one decision every later job and step reads.
    """
    return "true" if CANDIDATE_PATTERN.match(tag) else "false"


def resolve(args):
    """Return the one commit named by --tag, or refuse."""
    tag = args.tag
    if not tag:
        return fail("no release tag given; a release is published by pushing a v<major>.<minor>.<patch> tag")
    if not TAG_PATTERN.match(tag):
        return fail(
            f"'{tag}' is not a supported release tag: expected v<major>.<minor>.<patch>, "
            "optionally with -rc<number> for a release candidate and no leading zeros "
            "(for example v0.1.0 or v1.0.0-rc1)"
        )
    prerelease = release_kind(tag)
    repo = str(Path(args.repo))
    if args.fetch_remote:
        fetched = git(repo, "fetch", "--no-tags", "--depth=1", args.fetch_remote, f"refs/tags/{tag}:refs/tags/{tag}")
        if fetched.returncode != 0:
            return fail(f"could not fetch tag '{tag}' from '{args.fetch_remote}': {fetched.stderr.strip()}")
    ref = git(repo, "rev-parse", "--verify", "--quiet", f"refs/tags/{tag}")
    if ref.returncode != 0 or not ref.stdout.strip():
        if git(repo, "rev-parse", "--verify", "--quiet", f"refs/heads/{tag}").stdout.strip():
            return fail(f"'{tag}' is a branch, not a tag; a release needs the tag")
        return fail(f"no tag named '{tag}' in this repository; push the tag before releasing")
    object_sha = ref.stdout.strip()
    kind = git(repo, "cat-file", "-t", object_sha).stdout.strip()
    if kind not in ("commit", "tag"):
        return fail(f"tag '{tag}' points to a {kind or 'missing object'}, not a commit")
    commit = object_sha
    if kind == "tag":
        peeled = git(repo, "rev-parse", "--verify", "--quiet", f"{object_sha}^{{commit}}")
        if peeled.returncode != 0 or not peeled.stdout.strip():
            return fail(f"annotated tag '{tag}' does not peel to a commit")
        commit = peeled.stdout.strip()
    if not SHA_PATTERN.match(commit):
        return fail(f"tag '{tag}' resolved to an unexpected object '{commit}'")
    if args.expect_head:
        head = git(repo, "rev-parse", "--verify", "--quiet", "HEAD")
        head_sha = head.stdout.strip()
        if not head_sha:
            return fail("no checked-out commit to compare the tag against")
        if head_sha != commit:
            return fail(
                f"tag '{tag}' names commit {commit} but the checked-out commit is {head_sha}; "
                "refusing to publish a release whose image, rules and descriptor would come from different revisions"
            )
    evidence = {
        "schema_version": 1,
        "tag": tag,
        "prerelease": prerelease == "true",
        "commit_sha": commit,
        "tag_object_type": kind,
        "tag_object_sha": object_sha if kind == "tag" else None,
        "expected_head": args.expect_head,
    }
    if args.write_evidence:
        path = Path(args.write_evidence)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n")
    if args.write_output:
        with open(args.write_output, "a", encoding="utf-8") as output:
            output.write(f"tag={tag}\nsha={commit}\nprerelease={prerelease}\n")
    print(f"tag={tag}")
    print(f"sha={commit}")
    print(f"prerelease={prerelease}")
    label = "release candidate" if prerelease == "true" else "final release"
    print(f"Resolved {tag} to {commit} ({'annotated' if kind == 'tag' else 'lightweight'} tag, {label})")
    return 0


def validate_evidence_args(args: argparse.Namespace) -> str | None:
    """Return the first invalid evidence argument message, or None when valid."""
    if args.prerelease not in KIND_VALUES:
        return (
            f"--prerelease must be exactly 'true' or 'false' (got '{args.prerelease}'); "
            "the release kind comes from the resolver output, not from the tag text"
        )
    for label, value, pattern in (
        ("--tag", args.tag, TAG_PATTERN),
        ("--source-sha", args.source_sha, SHA_PATTERN),
        ("--digest", args.digest, DIGEST_PATTERN),
    ):
        if not value or not pattern.match(value):
            return f"{label} is missing or malformed: '{value}'"
    if not IMAGE_PATTERN.match(args.image):
        return f"--image is not a registry repository name: '{args.image}'"
    platforms = sorted(set(args.platform))
    if not platforms:
        return "record at least one --platform, for example linux/amd64 and linux/arm64"
    for platform in platforms:
        if not PLATFORM_PATTERN.match(platform):
            return f"--platform is not a linux platform name: '{platform}'"
    return None


def evidence(args):
    """Record the identities of one release candidate, or refuse."""
    problem = validate_evidence_args(args)
    if problem:
        return fail(problem)
    platforms = sorted(set(args.platform))
    assert platforms, "validated evidence arguments name at least one platform"
    artifacts = {}
    for item in args.artifact:
        path = Path(item)
        if not path.is_file():
            return fail(f"release artifact '{item}' is missing from the workspace")
        data = path.read_bytes()
        artifacts[path.name] = {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
    if not artifacts:
        return fail("record at least one release artifact hash")
    identity_base = args.identity or f"https://github.com/{args.repository}/.github/workflows/release.yml@refs/tags/{args.tag}"
    record = {
        "schema_version": 1,
        "tag": args.tag,
        "prerelease": args.prerelease == "true",
        "source_sha": args.source_sha,
        "image": f"{args.image}@{args.digest}",
        "image_digest": args.digest,
        "platforms": platforms,
        "signature_identity": identity_base,
        "artifacts": artifacts,
    }
    path = Path(args.output)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(json.dumps(record, indent=2, sort_keys=True))
    print(f"Recorded {args.tag} at {args.source_sha} ({args.image}@{args.digest})")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    subcommands = parser.add_subparsers(dest="mode", required=True)

    resolve_parser = subcommands.add_parser("resolve", help="resolve a version tag to its one commit")
    resolve_parser.add_argument("--tag", default="", help="release tag, for example v0.1.0")
    resolve_parser.add_argument("--repo", default=".", help="git worktree to resolve in")
    resolve_parser.add_argument("--fetch-remote", default="", help="fetch the tag from this remote first")
    resolve_parser.add_argument(
        "--expect-head",
        action="store_true",
        help="require the checked-out commit to be the tag commit (tag-push binding)",
    )
    resolve_parser.add_argument("--write-output", default="", help="append tag/sha/prerelease to this GITHUB_OUTPUT file")
    resolve_parser.add_argument("--write-evidence", default="", help="write the resolution record here")
    resolve_parser.set_defaults(handler=resolve)

    evidence_parser = subcommands.add_parser("evidence", help="record the release's expected identities")
    evidence_parser.add_argument("--tag", default="")
    evidence_parser.add_argument(
        "--prerelease",
        default="",
        help="release kind from the resolver output: exactly true (candidate) or false (final)",
    )
    evidence_parser.add_argument("--source-sha", default="")
    evidence_parser.add_argument("--image", default="ghcr.io/nextgridit-team/aegis-waf")
    evidence_parser.add_argument("--digest", default="")
    evidence_parser.add_argument(
        "--platform",
        action="append",
        default=[],
        help="image platform covered by the digest, repeat for each (for example linux/amd64 and linux/arm64)",
    )
    evidence_parser.add_argument("--repository", default="nextgridit-team/Aegis-WAF")
    evidence_parser.add_argument("--identity", default="", help="override the recorded cosign identity")
    evidence_parser.add_argument("--artifact", action="append", default=[], help="release artifact to hash")
    evidence_parser.add_argument("--output", default="release-evidence/release-evidence.json")
    evidence_parser.set_defaults(handler=evidence)

    args = parser.parse_args()
    return args.handler(args)


if __name__ == "__main__":
    sys.exit(main())
