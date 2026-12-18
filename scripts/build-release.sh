#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

version="${1:-1.0.0}"
release="$root/release"
staging="$release/staging"
mkdir -p "$release"
rm -rf "$staging"
mkdir -p "$staging"

clean_stage() {
  find "$1" -type d -name __pycache__ -prune -exec rm -rf {} +
  find "$1" -type d -name '*.egg-info' -prune -exec rm -rf {} +
  find "$1" -type f -name '*.pyc' -delete
}

source_stage="$staging/memoryguard-$version"
mkdir -p "$source_stage"
for item in src tests scripts docs examples Dockerfile docker-compose.yml .env.example .dockerignore .gitignore pyproject.toml README.md CHANGELOG.md; do
  [[ -e "$item" ]] && cp -R "$item" "$source_stage/"
done
clean_stage "$source_stage"
rm -f "$release/memoryguard-$version-source.zip"
(cd "$source_stage" && zip -qr "$release/memoryguard-$version-source.zip" .)

docker_stage="$staging/memoryguard-$version-docker"
mkdir -p "$docker_stage"
for item in src tests scripts docs examples Dockerfile docker-compose.yml .env.example .dockerignore pyproject.toml README.md CHANGELOG.md; do
  [[ -e "$item" ]] && cp -R "$item" "$docker_stage/"
done
clean_stage "$docker_stage"
rm -f "$release/memoryguard-$version-docker.zip"
(cd "$docker_stage" && zip -qr "$release/memoryguard-$version-docker.zip" .)

if [[ -f var/attack-report.json ]]; then
  cp var/attack-report.json "$release/attack-report.json"
fi

rm -rf "$staging"

(
  cd "$release"
  if command -v sha256sum >/dev/null 2>&1; then
    hash_cmd() { sha256sum "$1"; }
  elif command -v shasum >/dev/null 2>&1; then
    hash_cmd() { shasum -a 256 "$1"; }
  else
    echo "sha256sum or shasum is required to write checksums." >&2
    exit 1
  fi
  tmp_sums="$(mktemp)"
  for name in "memoryguard-$version-source.zip" "memoryguard-$version-docker.zip" attack-report.json; do
    [[ -f "$name" ]] && hash_cmd "$name" >> "$tmp_sums"
  done
  mv "$tmp_sums" SHA256SUMS.txt
)
ls -lh "$release"
