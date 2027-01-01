#!/usr/bin/env python3
"""Build/check a small release descriptor and an archive of individual rules."""
import argparse
import hashlib
import io
import json
import re
import stat
import zipfile
from pathlib import Path
from typing import Any

RULE_ID = re.compile(r'[A-Za-z0-9_.-]{1,64}')
PER_POLICY_SELECTION_CAP = 100
OLD_CHANNEL_SCHEMAS = (3, 4)
OLD_CHANNEL_PACKAGE = 'community-rules.zip'


def validate_old_channel(folder: Path) -> None:
    """Check the frozen schema-3/4 published channel stays a valid release."""
    descriptor_path = folder / 'release.json'
    try:
        document = json.loads(descriptor_path.read_text())
    except (OSError, ValueError) as error:
        raise SystemExit(f'published channel release.json is unreadable: {error}')
    if not isinstance(document, dict) or document.get('schema_version') not in OLD_CHANNEL_SCHEMAS:
        raise SystemExit('published channel release.json must stay a schema 3 or 4 release')
    if 'selection' in document:
        raise SystemExit('published channel release.json cannot carry a schema-5 selection')
    package = document.get('package')
    if not isinstance(package, dict) or package.get('path') != OLD_CHANNEL_PACKAGE:
        raise SystemExit(f'published channel release.json must name {OLD_CHANNEL_PACKAGE}')
    try:
        raw = (folder / OLD_CHANNEL_PACKAGE).read_bytes()
    except OSError as error:
        raise SystemExit(f'published channel package is unreadable: {error}')
    if len(raw) != package.get('size_bytes') or hashlib.sha256(raw).hexdigest() != package.get('sha256'):
        raise SystemExit('published channel package does not match its release descriptor')
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            names = archive.namelist()
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError) as error:
        raise SystemExit(f'published channel package is invalid: {error}')
    rules = [name for name in names if name.startswith('rules/') and name.endswith('.json')]
    detections = [name for name in names if name.startswith('detections/')]
    declared_detections = (package.get('detections') or {}).get('file_count', 0)
    if 'selection.json' in names or len(rules) != package.get('rule_count') or len(detections) != declared_detections:
        raise SystemExit('published channel package members do not match its release descriptor')


def parse_args() -> argparse.Namespace:
    """Parse the build, check and source-only flags."""
    parser = argparse.ArgumentParser()
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--sources', action='store_true', help='with --check: validate the rule sources and that the artifacts would build, without requiring the committed artifacts to be fresh')
    parsed = parser.parse_args()
    if parsed.sources and not parsed.check:
        parser.error('--sources only applies to --check')
    return parsed


def validate_retirement_fields(rule_id: str, rule: dict[str, Any]) -> None:
    """Reject retirement fields with the wrong JSON type."""
    deprecated_by = rule.get('deprecated_by', '')
    supersedes = rule.get('supersedes', [])
    if not isinstance(deprecated_by, str) or not isinstance(supersedes, list):
        raise SystemExit(f'{rule_id}: retirement fields have invalid types')
    if any(not isinstance(item, str) for item in supersedes):
        raise SystemExit(f'{rule_id}: retirement fields have invalid types')


def validate_deprecated_by(rule_id: str, successor: str, rules: dict[str, dict[str, Any]]) -> None:
    """Check one deprecated_by link and its inverse supersedes entry."""
    if not RULE_ID.fullmatch(successor) or successor == rule_id:
        raise SystemExit(f'{rule_id}: deprecated_by must name another rule')
    if successor not in rules:
        raise SystemExit(f'{rule_id}: deprecated_by names a rule missing from this release: {successor}')
    next_id = rules[successor].get('deprecated_by', '')
    if next_id:
        raise SystemExit(f'{rule_id}: retirement chain: {rule_id} -> {successor} -> {next_id}')
    if rule_id not in rules[successor].get('supersedes', []):
        raise SystemExit(f'{rule_id}: deprecated_by/supersedes mismatch: {rule_id} and {successor}')


def validate_supersedes(rule_id: str, supersedes: list[str], rules: dict[str, dict[str, Any]]) -> None:
    """Check one supersedes list against the named rules' deprecated_by."""
    if len(set(supersedes)) != len(supersedes):
        raise SystemExit(f'{rule_id}: supersedes lists a rule twice')
    for old in supersedes:
        if not RULE_ID.fullmatch(old) or old == rule_id:
            raise SystemExit(f'{rule_id}: supersedes must name other rules')
        if old not in rules:
            raise SystemExit(f'{rule_id}: supersedes names a rule missing from this release: {old}')
        if rules[old].get('deprecated_by', '') != rule_id:
            raise SystemExit(f'{rule_id}: supersedes/deprecated_by mismatch: {old} and {rule_id}')


def validate_retirement(rules: dict[str, dict[str, Any]]) -> None:
    """Prove release retirement metadata is typed, present and symmetric."""
    for rule_id, rule in rules.items():
        validate_retirement_fields(rule_id, rule)
    for rule_id, rule in rules.items():
        deprecated_by = rule.get('deprecated_by', '')
        supersedes = rule.get('supersedes', [])
        if not deprecated_by and not supersedes:
            continue
        if rule.get('schema_version') != 2:
            raise SystemExit(f'{rule_id}: retirement metadata requires rule schema_version 2')
        if deprecated_by:
            validate_deprecated_by(rule_id, deprecated_by, rules)
        validate_supersedes(rule_id, supersedes, rules)


def read_selection_document(path: Path) -> dict[str, Any]:
    """Read the curated selection document and check its shape."""
    if not path.exists():
        raise SystemExit('Provide rules/community/selection.json with the curated default selection')
    try:
        document = json.loads(path.read_text())
    except (OSError, ValueError) as error:
        raise SystemExit(f'selection.json is not a valid JSON document: {error}')
    if not isinstance(document, dict):
        raise SystemExit('selection.json must be a JSON object')
    if not isinstance(document.get('recommended'), list) or not isinstance(document.get('rationale'), str):
        raise SystemExit('selection.json requires a recommended list and a rationale')
    if not document['rationale'].strip():
        raise SystemExit('selection.json requires a non-empty rationale')
    return document


def validate_recommended_ids(recommended: list[Any], rules: dict[str, dict[str, Any]]) -> None:
    """Check the recommended IDs exist, are unique and are not retired."""
    if not 1 <= len(recommended) <= PER_POLICY_SELECTION_CAP:
        overflow = max(0, len(recommended) - PER_POLICY_SELECTION_CAP)
        raise SystemExit(
            f'Recommended selection carries {len(recommended)} rules; following policies are capped at '
            f'{PER_POLICY_SELECTION_CAP} rules per policy ({overflow} over).'
        )
    if any(not isinstance(item, str) or not RULE_ID.fullmatch(item) for item in recommended) or len(set(recommended)) != len(recommended):
        raise SystemExit('Recommended selection requires unique valid rule IDs')
    for entry in recommended:
        if entry not in rules:
            raise SystemExit(f'Recommended selection names a rule missing from this release: {entry}')
        if rules[entry].get('deprecated_by'):
            raise SystemExit(f'Recommended selection includes a retired rule: {entry}')


def load_selection(path: Path, rules: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Load and validate the publisher-curated default selection."""
    document = read_selection_document(path)
    recommended = document['recommended']
    validate_recommended_ids(recommended, rules)
    return {'recommended': recommended, 'rationale': document['rationale'].strip()}


def active_rule_count(rules: dict[str, dict[str, Any]]) -> int:
    """Count the rules a following all-available policy would select."""
    return sum(1 for rule in rules.values() if not rule.get('deprecated_by'))


args = parse_args()
root = Path(__file__).resolve().parents[1]
folder = root / 'rules/community'
release = folder / 'release-v5.json'
package = folder / 'community-rules-v5.zip'
selection_path = folder / 'selection.json'
validate_old_channel(folder)
files = {}
RULES: dict[str, dict[str, Any]] = {}
for file in sorted(folder.rglob('*.json')):
    if file in {folder / 'manifest.json', folder / 'release.json', release, selection_path}:
        continue
    if file.is_symlink():
        raise SystemExit('Rule symlinks are not supported')
    raw = file.read_bytes()
    rule = json.loads(raw)
    if file.stem != rule['id'] or len(raw) > 65536:
        raise SystemExit(f'{file}: require matching stable ID and at most 64 KiB')
    files['rules/' + file.relative_to(folder).as_posix()] = raw
    RULES[rule['id']] = rule
rule_count = len(files)
if rule_count > 2000:
    raise SystemExit('Release exceeds the 2000-entry catalogue limit')
validate_retirement(RULES)
selection = load_selection(selection_path, RULES)
# The curated selection ships inside the archive so the release signature over
# the package bytes also signs the selection a following policy adopts.
files['selection.json'] = (json.dumps(selection, indent=2) + '\n').encode()
active_count = active_rule_count(RULES)
if active_count > PER_POLICY_SELECTION_CAP:
    raise SystemExit(
        f'Release carries {active_count} active rules; following policies select the active '
        f'catalogue and are capped at {PER_POLICY_SELECTION_CAP} rules per policy '
        f'({active_count - PER_POLICY_SELECTION_CAP} over). Retire rules with a successor '
        'before publishing a larger release.'
    )
# Detection packs (issue #149): SecLang files under detections/ ship as a new
# feed artifact type. They follow the Go-side caps exactly (internal/app/
# detection_pack.go): at most 32 files, 64 KiB each, lowercase kebab names.
detection_files = {}
for file in sorted((folder / 'detections').rglob('*.conf')):
    if file.is_symlink():
        raise SystemExit('Detection symlinks are not supported')
    name = file.name
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]*\.conf', name):
        raise SystemExit(f'{file}: detection file names must be lowercase kebab-case .conf names')
    raw = file.read_bytes()
    if len(raw) > 64 * 1024:
        raise SystemExit(f'{file}: detection files are capped at 64 KiB')
    if b'SecRule' not in raw and b'SecAction' not in raw:
        raise SystemExit(f'{file}: detection files must contain SecRule directives')
    detection_files['detections/' + file.relative_to(folder / 'detections').as_posix()] = raw
detection_count = len(detection_files)
if detection_count > 32:
    raise SystemExit('Detection pack exceeds the 32-file cap')
files.update(detection_files)
files['LICENSE'] = (root / 'rules/community/LICENSE').read_bytes()
files['LICENSES/nuclei-templates.txt'] = (root / 'third_party_licenses/nuclei-templates.txt').read_bytes()
if sum(map(len, files.values())) > 8 * 1024 * 1024:
    raise SystemExit('Expanded package exceeds 8 MiB')


# Reuse a matching archive so unchanged source checks do not depend on the
# producer's zlib version. New archives use fixed ordering, timestamps and modes.
def archive_matches(raw: bytes) -> bool:
    """Report whether raw is an archive of the current files."""
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            if archive.namelist() != sorted(files):
                return False
            for member in archive.infolist():
                if member.file_size != len(files[member.filename]) or member.file_size > 65536:
                    return False
                if archive.read(member) != files[member.filename]:
                    return False
            return True
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError):
        return False


raw = package.read_bytes() if package.exists() else b''
if not archive_matches(raw):
    if args.check and not args.sources:
        raise SystemExit('Package is stale; run python3 scripts/build-rule-feed.py')
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, content in sorted(files.items()):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, content, compresslevel=9)
    raw = buffer.getvalue()
if len(raw) > 8 * 1024 * 1024:
    raise SystemExit('Package exceeds 8 MiB')
old = json.loads(release.read_text()) if release.exists() else None
legacy = json.loads((folder / 'manifest.json').read_text()) if (folder / 'manifest.json').exists() else {'revision': 0}
version = old['revision'] if old else legacy['revision'] + 1
new = {
    'schema_version': 5,
    'name': 'Aegis community mitigation rules',
    'revision': version,
    'package': {'path': package.name, 'sha256': hashlib.sha256(raw).hexdigest(), 'rule_count': rule_count, 'size_bytes': len(raw)},
    'selection': selection,
}
if detection_count:
    # Schema 5 keeps the schema-4 detection-pack field optional so a release
    # may carry a detection pack beside its curated selection.
    new['package']['detections'] = {'file_count': detection_count}
# A release signature covers the package bytes and survives regeneration while
# those bytes are unchanged; a changed package drops it until the release
# workflow signs the new archive.
signature = old.get('signature') if old else None
if signature is not None:
    if (not isinstance(signature, dict) or signature.get('algorithm') != 'cosign-keyless-v1'
            or not isinstance(signature.get('certificate'), str) or not isinstance(signature.get('value'), str)
            or not isinstance(signature.get('integrated_time_ms'), int) or isinstance(signature.get('integrated_time_ms'), bool)):
        raise SystemExit('Existing release signature is malformed; remove it and re-sign the release')
    if old['package']['sha256'] == new['package']['sha256']:
        new['signature'] = signature
if old and new != old:
    new['revision'] += 1
text = json.dumps(new, indent=2) + '\n'
if args.check and args.sources:
    # Source-only PR mode (issue #402): sources validated above and the bytes
    # built below prove the artifacts would build; the committed artifacts are
    # regenerated centrally after merge, so their freshness is not required here.
    print(f'PASS: sources valid; rebuild would produce release {new["revision"]}, {rule_count} individual rules, {len(selection["recommended"])} recommended, {detection_count} detection files, {len(raw)} archive bytes')
elif args.check:
    if not release.exists() or release.read_text() != text:
        raise SystemExit('Release descriptor is stale; run python3 scripts/build-rule-feed.py')
    print(f'PASS: release {new["revision"]}, {rule_count} individual rules, {len(selection["recommended"])} recommended, {detection_count} detection files, {len(raw)} archive bytes')
else:
    package.write_bytes(raw)
    release.write_text(text)
    print(f'Release {new["revision"]}: {rule_count} individual rules, {len(selection["recommended"])} recommended; {detection_count} detection files; {len(text)} descriptor bytes; {len(raw)} archive bytes')
