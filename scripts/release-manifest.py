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

Only `v<major>.<minor>.<patch>` is a release tag. Pre-release and build suffixes
are refused: the workflow publishes a normal GitHub release (never a
pre-release) whose tag also names the descriptor branch and the cosign
certificate ref, and a suffix would make those disagree with the release page.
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
TAG_PATTERN = re.compile(r"^v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z")
SHA_PATTERN = re.compile(r"^[0-9a-f]{40}\Z")
DIGEST_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}\Z")
IMAGE_PATTERN = re.compile(r"^[a-z0-9.\-]+(/[a-z0-9.\-_]+)*\Z")


def git(repo, *args):
    return subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True)


def fail(message):
    print(f"release-manifest: {message}", file=sys.stderr)
    return 1


def resolve(args):
    """Return the one commit named by --tag, or refuse."""
    tag = args.tag
    if not tag:
        return fail("no release tag given; a release is published by pushing a v<major>.<minor>.<patch> tag")
    if not TAG_PATTERN.match(tag):
        return fail(
            f"'{tag}' is not a supported release tag: expected v<major>.<minor>.<patch> "
            "with no pre-release or build suffix (for example v0.1.0)"
        )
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
            output.write(f"tag={tag}\nsha={commit}\n")
    print(f"tag={tag}")
    print(f"sha={commit}")
    print(f"Resolved {tag} to {commit} ({'annotated' if kind == 'tag' else 'lightweight'} tag)")
    return 0


def evidence(args):
    """Record the identities of one release candidate, or refuse."""
    for label, value, pattern in (
        ("--tag", args.tag, TAG_PATTERN),
        ("--source-sha", args.source_sha, SHA_PATTERN),
        ("--digest", args.digest, DIGEST_PATTERN),
    ):
        if not value or not pattern.match(value):
            return fail(f"{label} is missing or malformed: '{value}'")
    if not IMAGE_PATTERN.match(args.image):
        return fail(f"--image is not a registry repository name: '{args.image}'")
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
        "source_sha": args.source_sha,
        "image": f"{args.image}@{args.digest}",
        "image_digest": args.digest,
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
    resolve_parser.add_argument("--write-output", default="", help="append tag/sha to this GITHUB_OUTPUT file")
    resolve_parser.add_argument("--write-evidence", default="", help="write the resolution record here")
    resolve_parser.set_defaults(handler=resolve)

    evidence_parser = subcommands.add_parser("evidence", help="record the candidate's expected identities")
    evidence_parser.add_argument("--tag", default="")
    evidence_parser.add_argument("--source-sha", default="")
    evidence_parser.add_argument("--image", default="ghcr.io/nextgridit-team/aegis-waf")
    evidence_parser.add_argument("--digest", default="")
    evidence_parser.add_argument("--repository", default="nextgridit-team/Aegis-WAF")
    evidence_parser.add_argument("--identity", default="", help="override the recorded cosign identity")
    evidence_parser.add_argument("--artifact", action="append", default=[], help="release artifact to hash")
    evidence_parser.add_argument("--output", default="release-evidence/release-evidence.json")
    evidence_parser.set_defaults(handler=evidence)

    args = parser.parse_args()
    return args.handler(args)


if __name__ == "__main__":
    sys.exit(main())
