#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
release="$root/release"
status=0

if [[ ! -d "$release" ]]; then
  echo "release/ directory not found." >&2
  exit 1
fi

for zipfile in "$release"/*.zip; do
  [[ -e "$zipfile" ]] || continue
  listing="$(unzip -l "$zipfile")"
  if ! grep -qE '[[:space:]]pyproject\.toml$' <<<"$listing"; then
    echo "FAIL: $zipfile has no pyproject.toml at its root." >&2
    status=1
  fi
done

if [[ ! -f "$release/SHA256SUMS.txt" ]]; then
  echo "FAIL: release/SHA256SUMS.txt is missing." >&2
  exit 1
fi

(
  cd "$release"
  # Tolerate CRLF from older Windows builds.
  tmp_sums="$(mktemp)"
  trap 'rm -f "$tmp_sums"' EXIT
  tr -d '\r' < SHA256SUMS.txt > "$tmp_sums"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "$tmp_sums"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -c "$tmp_sums"
  else
    echo "sha256sum or shasum is required to verify checksums." >&2
    exit 1
  fi
) || status=1

if [[ "$status" -eq 0 ]]; then
  echo "Release artifacts are consistent."
fi
exit "$status"
