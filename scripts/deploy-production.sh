#!/bin/sh
# Deploy the production Compose stack with a digest-pinned image.
#
# AEGIS_IMAGE must name an explicit, digest-pinned image reference
# (image@sha256:<64 hex characters>). The script refuses anything else —
# a tag or "latest" — so a recreate or upgrade only ever happens when the
# operator deliberately changes the digest. Extra arguments are forwarded to
# "docker compose up" (for example --force-recreate on an upgrade).
#
# See docs/deployment.md, "Production deployment with a pinned digest".
set -eu

usage=$(cat <<'EOF'
Usage: AEGIS_IMAGE=<image@sha256:<digest>> scripts/deploy-production.sh [up args...]

Deploys compose.production.yaml with the digest-pinned AEGIS_IMAGE, refusing
to start without one. Run it from your deployment directory (the repository
root, like the quickstart) so Compose finds the secrets directory and keeps
the project identity. Extra arguments are forwarded to "docker compose up"
after "-d" (for example --force-recreate or --wait).

Examples:
  AEGIS_IMAGE=ghcr.io/nextgridit-team/aegis-waf@sha256:<digest> scripts/deploy-production.sh
  AEGIS_IMAGE=ghcr.io/nextgridit-team/aegis-waf@sha256:<digest> scripts/deploy-production.sh --force-recreate
EOF
)

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
    printf '%s\n' "$usage"
    exit 0
fi

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
compose_file="$script_dir/../compose.production.yaml"
image="${AEGIS_IMAGE:-}"

if [ -z "$image" ]; then
    echo "error: AEGIS_IMAGE is not set; it must name a digest-pinned image reference (image@sha256:<digest>)" >&2
    printf '%s\n' "$usage" >&2
    exit 2
fi

digest="${image##*@sha256:}"
if [ "$digest" = "$image" ] || [ "${#digest}" -ne 64 ] \
    || [ -n "$(printf '%s' "$digest" | tr -d '0-9a-f')" ]; then
    echo "error: AEGIS_IMAGE must be pinned by digest (image@sha256:<64 hex characters>); refusing \"$image\"" >&2
    printf '%s\n' "$usage" >&2
    exit 2
fi

exec docker compose -f "$compose_file" --project-directory . up -d "$@"
