#!/usr/bin/env python3
"""Reject changed rule bytes without an increasing per-rule/release revision.

Also refuses a change that replaces a published feed channel descriptor with
an unsigned one, or with a schema that channel does not serve.
"""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any

OLD_CHANNEL = 'rules/community/release.json'
NEW_CHANNEL = 'rules/community/release-v5.json'
OLD_SCHEMAS = (3, 4)
NEW_SCHEMAS = (5,)
METADATA = {'rules/community/manifest.json', OLD_CHANNEL, NEW_CHANNEL, 'rules/community/selection.json'}


def valid_signature(document: dict[str, Any]) -> bool:
    """Report whether a descriptor carries a structurally complete release signature."""
    signature = document.get('signature')
    if not isinstance(signature, dict):
        return False
    return (
        signature.get('algorithm') == 'cosign-keyless-v1'
        and isinstance(signature.get('certificate'), str)
        and bool(signature.get('certificate'))
        and isinstance(signature.get('value'), str)
        and bool(signature.get('value'))
        and isinstance(signature.get('integrated_time_ms'), int)
        and not isinstance(signature.get('integrated_time_ms'), bool)
        and signature['integrated_time_ms'] > 0
    )


def release_identity(document: dict[str, Any]) -> dict[str, Any]:
    """Return the descriptor fields that identify a release, without its signature."""
    return {key: value for key, value in document.items() if key != 'signature'}


def read_head_descriptor(root: Path, relative: str) -> tuple[bytes, dict[str, Any]]:
    """Read and parse a head-channel descriptor, refusing a missing or malformed file."""
    path = root / relative
    try:
        raw = path.read_bytes()
        document = json.loads(raw)
    except (OSError, ValueError) as error:
        raise SystemExit(f'{relative}: channel descriptor is unreadable: {error}')
    if not isinstance(document, dict):
        raise SystemExit(f'{relative}: channel descriptor must be a JSON object')
    return raw, document


def validate_package_hash(root: Path, relative: str, document: dict[str, Any]) -> None:
    """Require the channel descriptor's package file to exist and match its digest."""
    package = document.get('package')
    if not isinstance(package, dict) or not isinstance(package.get('path'), str):
        raise SystemExit(f'{relative}: channel descriptor must name a package')
    path = (root / relative).parent / package['path']
    if not path.resolve().is_relative_to((root / relative).parent.resolve()):
        raise SystemExit(f'{relative}: channel package must stay in the channel directory')
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise SystemExit(f'{relative}: channel package is unreadable: {error}')
    if len(raw) != package.get('size_bytes') or hashlib.sha256(raw).hexdigest() != package.get('sha256'):
        raise SystemExit(f'{relative}: channel package does not match its descriptor')


def base_bytes(root: Path, base: str, relative: str) -> bytes:
    """Return a path's bytes at the base commit, or empty bytes when it did not exist."""
    result = subprocess.run(['git', 'cat-file', '-e', f'{base}:{relative}'], cwd=root, capture_output=True, timeout=120)
    if result.returncode != 0:
        return b''
    return subprocess.check_output(['git', 'show', f'{base}:{relative}'], cwd=root, timeout=120)


def validate_channel(root: Path, base: str, relative: str, schemas: tuple[int, ...], signed_on_change: bool) -> None:
    """Validate one channel descriptor, refusing an unsigned or wrong-schema replacement."""
    raw, document = read_head_descriptor(root, relative)
    schema = document.get('schema_version')
    if schema not in schemas:
        raise SystemExit(f'{relative}: channel does not serve schema {schema}; allowed {schemas}')
    if 'signature' in document and not valid_signature(document):
        raise SystemExit(f'{relative}: channel descriptor carries a malformed signature')
    validate_package_hash(root, relative, document)
    old = base_bytes(root, base, relative)
    if not old or old == raw:
        return
    try:
        previous = json.loads(old)
    except ValueError:
        previous = None
    previous_served = isinstance(previous, dict) and previous.get('schema_version') in schemas
    if signed_on_change and previous_served and not valid_signature(document):
        raise SystemExit(f'{relative}: a change cannot replace a published channel descriptor with an unsigned one')
    previous_package = previous.get('package') if isinstance(previous, dict) else None
    if not signed_on_change and isinstance(previous, dict) and valid_signature(previous) and not valid_signature(document):
        if (
            isinstance(previous_package, dict)
            and isinstance(document.get('package'), dict)
            and previous_package.get('sha256') == document['package'].get('sha256')
        ):
            raise SystemExit(f'{relative}: a published descriptor cannot lose its signature without a new package')


def main() -> int:
    """Run the revision and channel checks; return the process exit code."""
    parser = argparse.ArgumentParser()
    parser.add_argument('--base-ref', default='')
    parser.add_argument('--pr', action='store_true', help='source-only PR mode: the release artifacts are regenerated centrally after merge, so an untouched release descriptor may legitimately lag the sources')
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    base = args.base_ref
    if not base or set(base) == {'0'}:
        print('No comparison base supplied; current format is checked by package/Go validation.')
        return 0
    # Resolve to an immutable commit before using the ref in git object expressions.
    base = subprocess.check_output(['git', 'rev-parse', '--verify', '--end-of-options', base + '^{commit}'], cwd=root, text=True).strip()
    validate_channel(root, base, OLD_CHANNEL, OLD_SCHEMAS, True)
    validate_channel(root, base, NEW_CHANNEL, NEW_SCHEMAS, False)
    paths = subprocess.check_output(['git', 'ls-tree', '-r', '--name-only', base, 'rules/community'], cwd=root, text=True).splitlines()
    old_rules = {name for name in paths if name.endswith('.json') and name not in METADATA}
    new_rules = {file.relative_to(root).as_posix() for file in (root / 'rules/community').rglob('*.json')} - METADATA
    changed = old_rules != new_rules
    # The curated default selection is publisher source too: changing it changes
    # what following policies adopt, so it requires a release revision bump.
    old_selection = subprocess.check_output(['git', 'show', base + ':rules/community/selection.json'], cwd=root, timeout=120) if 'rules/community/selection.json' in paths else b''
    selection_file = root / 'rules/community/selection.json'
    changed = changed or old_selection != (selection_file.read_bytes() if selection_file.exists() else b'')
    # Detection pack files (issue #149) change the shipped package like rules do.
    old_detections = {name for name in paths if name.endswith('.conf')}
    new_detections = {file.relative_to(root).as_posix() for file in (root / 'rules/community/detections').rglob('*.conf')}
    changed = changed or old_detections != new_detections
    for name in sorted(old_detections & new_detections):
        if subprocess.check_output(['git', 'show', base + ':' + name], cwd=root) != (root / name).read_bytes():
            changed = True
    for name in sorted(old_rules & new_rules):
        old_bytes = subprocess.check_output(['git', 'show', base + ':' + name], cwd=root)
        new_bytes = (root / name).read_bytes()
        if new_bytes == old_bytes:
            continue
        old, new = json.loads(old_bytes), json.loads(new_bytes)
        if old['id'] != new['id']:
            raise SystemExit(f'{name}: keep the stable ID; add a separate file for a new rule')
        if type(new.get('revision')) is not int or new['revision'] <= old['revision']:
            raise SystemExit(f'{name}: changed bytes require a higher revision than {old["revision"]}')
        changed = True
    old_path = NEW_CHANNEL if NEW_CHANNEL in paths else (OLD_CHANNEL if OLD_CHANNEL in paths else 'rules/community/manifest.json')
    old_release = json.loads(subprocess.check_output(['git', 'show', base + ':' + old_path], cwd=root))
    release = json.loads((root / NEW_CHANNEL).read_text())
    # Signing an already built descriptor adds a signature without changing
    # the release it describes, so it needs no new revision.
    release_changed = release_identity(release) != release_identity(old_release)
    # Source-only PRs (issue #402) commit rule sources without the regenerated
    # artifacts; the community feed rebuild PR refreshes them after merge. On such
    # PRs the release-revision requirement is deferred; main, release and PRs that
    # do touch the descriptor keep the full requirement.
    deferred = args.pr and not release_changed
    if (changed or release_changed) and release['revision'] <= old_release['revision'] and not deferred:
        raise SystemExit('Rule/package changes require a higher release revision; regenerate it.')
    if deferred and changed:
        print('PASS: existing rule IDs are stable; release regeneration deferred to the community feed rebuild')
    else:
        print('PASS: existing rule IDs are stable and changed files increase revisions')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
