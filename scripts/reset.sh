#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

confirmed=false
no_start=false
native=false
docker_mode=false
for arg in "$@"; do
  case "$arg" in
    --yes) confirmed=true ;;
    --no-start) no_start=true ;;
    --native) native=true ;;
    --docker) docker_mode=true ;;
    *)
      echo "Unknown option: $arg" >&2
      echo "Usage: scripts/reset.sh --yes [--native|--docker] [--no-start]" >&2
      exit 2
      ;;
  esac
done

if [[ "$native" == true && "$docker_mode" == true ]]; then
  echo "Use either --native or --docker, not both." >&2
  exit 2
fi

if [[ "$confirmed" != true ]]; then
  echo "This deletes every memory, tenant, API key, audit event and policy setting."
  echo "Run with --yes to confirm."
  exit 2
fi

database="var/memoryguard.db"
if [[ -f .env ]]; then
  env_database="$(grep -E '^MEMORYGUARD_DATABASE_PATH=' .env | tail -n 1 | cut -d= -f2- | tr -d '\r')"
  # A quoted value is valid in .env; strip the quotes before using it as a path.
  env_database="$(printf '%s' "$env_database" | sed -e "s/^'//" -e "s/'$//" -e 's/^"//' -e 's/"$//')"
  [[ -n "$env_database" ]] && database="$env_database"
fi

# A local database means a native install. Docker installs keep the database in a volume.
use_docker=false
if [[ "$docker_mode" == true ]]; then
  use_docker=true
elif [[ "$native" == true ]]; then
  use_docker=false
elif [[ ! -f "$database" ]] && command -v docker >/dev/null 2>&1; then
  use_docker=true
fi

if [[ "$use_docker" == true ]]; then
  if ! command -v docker >/dev/null 2>&1; then
    echo "Docker is required for a Docker reset." >&2
    exit 1
  fi
  docker compose down -v
  if [[ "$no_start" != true ]]; then
    docker compose up -d
    echo "Reset complete. The administrator was recreated from .env."
  else
    echo "Reset complete. Start the stack with 'docker compose up -d'."
  fi
else
  if [[ ! -f "$database" ]]; then
    echo "No local database found at $database. Prove --native or --docker." >&2
    exit 1
  fi
  rm -f "$database" "$database-wal" "$database-shm"
  database_dir="$(dirname "$database")"
  if [[ -n "$database_dir" && "$database_dir" != "." && "$database_dir" != "/" && "$database" != ":memory:" ]]; then
    rm -f "$database_dir/demo-api-keys.json"
  elif [[ "$database" == ":memory:" ]]; then
    echo "MEMORYGUARD_DATABASE_PATH is :memory:; nothing to delete." >&2
    exit 1
  fi
  echo "Removed the local database at $database. Run 'memoryguard init' to recreate it."
fi
