#!/usr/bin/env python3
"""Publish the Aegis WAF Helm chart as a signed OCI artifact.

The release process runs this script for a final release. It packages the
chart with the version from Chart.yaml (the chart version is its own),
refuses to replace an already published version with different content, pushes
it to the OCI registry beside the image, signs the pushed digest with cosign
and verifies that signature under the release workflow identity.
"""
import argparse
import hashlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath
from typing import NoReturn

DEFAULT_IDENTITY = r"^https://github\.com/nextgridit-team/Aegis-WAF/\.github/workflows/release\.yml@refs/tags/"
OIDC_ISSUER = "https://token.actions.githubusercontent.com"
SEMVER = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
CHART_NAME = re.compile(r"^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$")
PUSH_DIGEST = re.compile(r"Digest:\s*(sha256:[0-9a-f]{64})")
REGISTRY = re.compile(r"^[A-Za-z0-9.-]+(?::[0-9]+)?/[A-Za-z0-9._/-]+$")
ABSENT_MARKERS = ("not found", "404", "name unknown", "manifest unknown")
COMMAND_TIMEOUT_SECONDS = 300


class PublishError(RuntimeError):
    """A failure that stops the publication with a clear message."""


class FullHelpArgumentParser(argparse.ArgumentParser):
    """Usage errors print the full help."""

    def error(self, message: str) -> NoReturn:
        """Print the message and the full help, then exit nonzero."""
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        self.print_help()
        sys.exit(2)


def run_command(args: list[str], timeout: int = COMMAND_TIMEOUT_SECONDS) -> subprocess.CompletedProcess:
    """Run one bounded command and return its completed process."""
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
    except (subprocess.SubprocessError, OSError) as error:
        raise PublishError(f"cannot run {args[0]}: {error}") from error


def require_success(result: subprocess.CompletedProcess, action: str) -> str:
    """Return combined output or raise when the command failed."""
    output = (result.stdout or "") + (result.stderr or "")
    if result.returncode != 0:
        raise PublishError(f"{action} failed (exit {result.returncode}):\n{output.strip()}")
    return output


def read_chart_identity(chart: Path) -> tuple[str, str]:
    """Read and validate the chart name and version from Chart.yaml."""
    path = chart / "Chart.yaml"
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise PublishError(f"cannot read {path}: {error}") from error
    fields = {}
    for line in text.splitlines():
        match = re.match(r"^(name|version):\s*(\S+)\s*$", line)
        if match:
            fields[match.group(1)] = match.group(2).strip("\"'")
    name = fields.get("name", "")
    version = fields.get("version", "")
    if not CHART_NAME.match(name):
        raise PublishError(f"Chart.yaml name {name!r} is not a valid chart name")
    if not SEMVER.match(version):
        raise PublishError(f"Chart.yaml version {version!r} is not a semantic version")
    return name, version


def hash_tree(root: Path) -> str:
    """Return one digest over every regular file path and content in a tree."""
    digest = hashlib.sha256()
    count = 0
    for path in sorted(root.rglob("*")):
        if path.name == ".helmignore" and path.parent == root:
            continue
        if path.is_symlink():
            raise PublishError(f"chart contains a symbolic link: {path}")
        if not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        digest.update(relative.encode("utf-8"))
        digest.update(b"\x00")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
        count += 1
    if count == 0:
        raise PublishError(f"no files found under {root}")
    return digest.hexdigest()


def extract_archive(archive: Path, destination: Path) -> None:
    """Extract a chart archive, refusing absolute paths, traversal and links."""
    destination.mkdir(parents=True, exist_ok=True)
    try:
        with tarfile.open(archive, "r:gz") as bundle:
            members = bundle.getmembers()
            for member in members:
                relative = PurePosixPath(member.name)
                if relative.is_absolute() or ".." in relative.parts:
                    raise PublishError(f"archive member {member.name!r} escapes the chart directory")
                if member.issym() or member.islnk() or member.isdev():
                    raise PublishError(f"archive member {member.name!r} is a link or device")
            bundle.extractall(destination, members=members, filter="data")
    except (OSError, tarfile.TarError) as error:
        raise PublishError(f"cannot extract {archive}: {error}") from error


def published_tree(archive: Path, workdir: Path) -> Path:
    """Extract the published archive and return its chart source directory."""
    extracted = workdir / "existing-tree"
    extract_archive(archive, extracted)
    entries = [entry for entry in extracted.iterdir() if entry.is_dir()]
    if len(entries) != 1 or not (entries[0] / "Chart.yaml").is_file():
        raise PublishError(f"published archive {archive.name} does not contain one chart directory")
    return entries[0]


def check_existing(helm: str, oci: str, name: str, version: str, local_digest: str, workdir: Path) -> bool:
    """Return True when this version is already published with equal content."""
    destination = workdir / "existing"
    destination.mkdir(parents=True, exist_ok=True)
    result = run_command([helm, "pull", oci, "--version", version, "--destination", str(destination)])
    if result.returncode != 0:
        output = ((result.stdout or "") + (result.stderr or "")).lower()
        if any(marker in output for marker in ABSENT_MARKERS):
            return False
        raise PublishError(
            "cannot read the published chart; refusing to guess whether the version exists:\n"
            + (result.stdout or "") + (result.stderr or "")
        )
    archives = sorted(destination.glob(f"{name}-{version}.tgz"))
    if len(archives) != 1:
        raise PublishError(f"helm pull returned {len(archives)} archives for {name}-{version}")
    existing_digest = hash_tree(published_tree(archives[0], workdir))
    if existing_digest == local_digest:
        print(f"Chart {name} version {version} is already published with the same content; nothing to publish.")
        return True
    raise PublishError(
        f"chart {name} version {version} is already published with different content; "
        "bump the version in Chart.yaml before releasing"
    )


def package_chart(helm: str, chart: Path, name: str, version: str, workdir: Path) -> Path:
    """Package the chart and return the archive path."""
    destination = workdir / "package"
    if destination.exists():
        shutil.rmtree(destination)
    destination.mkdir(parents=True)
    require_success(run_command([helm, "package", str(chart), "--destination", str(destination)]), "helm package")
    archive = destination / f"{name}-{version}.tgz"
    if not archive.is_file():
        raise PublishError(f"helm package did not create {archive}")
    return archive


def push_and_sign(helm: str, cosign: str, archive: Path, oci_base: str, reference: str, identity: str) -> None:
    """Push the chart, sign its digest and verify the signature."""
    push_output = require_success(run_command([helm, "push", str(archive), oci_base]), "helm push")
    match = PUSH_DIGEST.search(push_output)
    if match is None:
        raise PublishError(f"helm push output did not name the chart digest:\n{push_output.strip()}")
    digest = match.group(1)
    signed_reference = f"{reference}@{digest}"
    require_success(run_command([cosign, "sign", "--yes", signed_reference]), "cosign sign")
    require_success(
        run_command([
            cosign, "verify",
            "--certificate-identity-regexp", identity,
            "--certificate-oidc-issuer", OIDC_ISSUER,
            signed_reference,
        ]),
        "cosign verify",
    )
    print(f"Published {signed_reference} and verified its cosign signature.")


def publish(chart: Path, registry: str, identity: str, workdir: Path | None) -> int:
    """Publish one chart version; return 0 on success."""
    registry = registry.rstrip("/")
    if not REGISTRY.match(registry):
        raise PublishError(f"registry {registry!r} must look like ghcr.io/owner/repository")
    if not chart.is_dir():
        raise PublishError(f"chart directory {chart} does not exist")
    name, version = read_chart_identity(chart)
    oci_base = f"oci://{registry}"
    oci = f"{oci_base}/{name}"
    reference = f"{registry}/{name}"
    local_digest = hash_tree(chart)
    helm = "helm"
    cosign = "cosign"
    temporary = None
    if workdir is None:
        temporary = tempfile.TemporaryDirectory(prefix="aegis-helm-publish-")
        target = Path(temporary.name)
    else:
        target = workdir
        target.mkdir(parents=True, exist_ok=True)
    try:
        if check_existing(helm, oci, name, version, local_digest, target):
            return 0
        archive = package_chart(helm, chart, name, version, target)
        push_and_sign(helm, cosign, archive, oci_base, reference, identity)
        return 0
    finally:
        if temporary is not None:
            temporary.cleanup()


def main(argv: list[str] | None = None) -> int:
    """Parse arguments and publish the chart."""
    parser = FullHelpArgumentParser(description=__doc__)
    parser.add_argument("--chart", default="deploy/helm/aegis-waf", help="chart directory")
    parser.add_argument("--registry", default="ghcr.io/nextgridit-team/aegis-waf-chart",
                        help="OCI registry path without scheme (ghcr.io/owner/repository)")
    parser.add_argument("--identity", default=DEFAULT_IDENTITY, help="cosign certificate identity regexp")
    parser.add_argument("--workdir", help="working directory for downloaded and packaged files")
    args = parser.parse_args(argv)
    try:
        return publish(Path(args.chart), args.registry, args.identity,
                       Path(args.workdir) if args.workdir else None)
    except PublishError as error:
        print(f"publish-helm-chart: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
