#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <release-artifact> [additional-artifact ...]" >&2
  exit 2
fi

manifest="${FAEDRA_MANIFEST_PATH:-SHA256SUMS}"
: > "$manifest"
for file in "$@"; do
  [[ -f "$file" ]] || { echo "Missing release artifact: $file" >&2; exit 2; }
  sha256sum "$file" >> "$manifest"
done
sha256sum --check "$manifest"
echo "Release manifest written: $manifest"
echo "Sign it with scripts/sign_release.sh after reviewing the artifact list."
