#!/usr/bin/env python3
"""Resolve the community rule feed channel a release publishes into."""
import argparse
import json
from pathlib import Path

CHANNELS = {
    3: ('rules/community/release.json', 'rules/community/community-rules.zip'),
    4: ('rules/community/release.json', 'rules/community/community-rules.zip'),
    5: ('rules/community/release-v5.json', 'rules/community/community-rules-v5.zip'),
}


def parse_args() -> argparse.Namespace:
    """Parse the output-file and optional root options."""
    parser = argparse.ArgumentParser(description='Resolve the community rule feed channel for this release.')
    parser.add_argument('--write-output', required=True, help='append descriptor, package and schema GitHub outputs to this file')
    parser.add_argument('--root', default='', help='repository root (defaults to this script parent)')
    return parser.parse_args()


def build_descriptor(root: Path) -> Path:
    """Return the descriptor this tree builds for its release."""
    new_channel = root / 'rules/community/release-v5.json'
    if new_channel.exists():
        return new_channel
    return root / 'rules/community/release.json'


def main() -> int:
    """Write the resolved channel paths to the output file; return the process exit code."""
    args = parse_args()
    root = Path(args.root).resolve() if args.root else Path(__file__).resolve().parents[1]
    descriptor = build_descriptor(root)
    try:
        document = json.loads(descriptor.read_text())
    except (OSError, ValueError) as error:
        raise SystemExit(f'community release descriptor is unreadable: {error}')
    schema = document.get('schema_version') if isinstance(document, dict) else None
    if schema not in CHANNELS:
        raise SystemExit(f'community release descriptor schema {schema} has no feed channel')
    channel_descriptor, channel_package = CHANNELS[schema]
    with Path(args.write_output).open('a', encoding='utf-8') as output:
        output.write(f'descriptor={channel_descriptor}\n')
        output.write(f'package={channel_package}\n')
        output.write(f'schema={schema}\n')
    print(f'Community feed channel for schema {schema}: {channel_descriptor} and {channel_package}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
