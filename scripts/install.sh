#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

admin_email="${MEMORYGUARD_ADMIN_EMAIL:-}"
admin_password="${MEMORYGUARD_ADMIN_PASSWORD:-}"
port="${MEMORYGUARD_PORT:-8080}"
seed_demo="${MEMORYGUARD_SEED_DEMO:-false}"

if ! command -v docker >/dev/null 2>&1; then
  echo "Docker is required. Install Docker Engine with Compose v2 first." >&2
  exit 1
fi
if ! docker compose version >/dev/null 2>&1; then
  echo "Docker Compose v2 is required." >&2
  exit 1
fi

if [[ -f .env ]]; then
  echo "Using the existing .env file."
else
  if ! command -v python3 >/dev/null 2>&1 && ! command -v openssl >/dev/null 2>&1; then
    echo "python3 or openssl is required to generate secrets. Install one and rerun." >&2
    exit 1
  fi
  if [[ ! "$port" =~ ^[0-9]+$ ]] || [[ "$port" -lt 1 || "$port" -gt 65535 ]]; then
    echo "MEMORYGUARD_PORT must be a port number between 1 and 65535." >&2
    exit 1
  fi
  if [[ "$seed_demo" != "true" && "$seed_demo" != "false" ]]; then
    echo "MEMORYGUARD_SEED_DEMO must be true or false." >&2
    exit 1
  fi
  secret="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))' 2>/dev/null || openssl rand -base64 48 | tr -d '\n')"
  generated_password=""
  if [[ -z "$admin_email" ]]; then
    read -r -p "Administrator email [admin@memoryguard.local]: " admin_email || true
    admin_email="${admin_email:-admin@memoryguard.local}"
  fi
  if [[ -z "$admin_password" ]]; then
    read -r -s -p "Administrator password (leave blank to generate): " admin_password || true
    echo
  fi
  if [[ -z "$admin_password" ]]; then
    admin_password="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))' 2>/dev/null || openssl rand -base64 24 | tr -d '\n')"
    generated_password="$admin_password"
  fi
  if [[ ${#admin_password} -lt 12 ]]; then
    echo "The administrator password must be at least 12 characters." >&2
    exit 1
  fi
  # Compose interpolates $ in .env, and trims spaces around values. Single quotes keep
  # credentials literal for both Compose and python-dotenv; reject the one character they
  # cannot contain.
  env_value() {
    local name="$1" value="$2"
    case "$value" in
      *"'"*)
        echo "$name cannot contain a single quote; choose another password." >&2
        exit 1
        ;;
    esac
    case "$value" in
      *[[:cntrl:]]*)
        echo "$name cannot contain control characters." >&2
        exit 1
        ;;
    esac
    if [[ "$value" == " "* || "$value" == *" " ]]; then
      echo "$name cannot start or end with a space." >&2
      exit 1
    fi
    printf "'%s'" "$value"
  }
  secret_env="$(env_value MEMORYGUARD_SECRET_KEY "$secret")"
  password_env="$(env_value MEMORYGUARD_ADMIN_PASSWORD "$admin_password")"
  email_env="$(env_value MEMORYGUARD_ADMIN_EMAIL "$admin_email")"
  # sed treats & and the delimiter as special in the replacement text.
  escape_sed() { printf '%s' "$1" | sed -e 's/[\\&|]/\\&/g'; }
  sed \
    -e "s|__SECRET__|$(escape_sed "$secret_env")|" \
    -e "s|__ADMIN_PASSWORD__|$(escape_sed "$password_env")|" \
    -e "s|MEMORYGUARD_ADMIN_EMAIL=admin@memoryguard.local|MEMORYGUARD_ADMIN_EMAIL=$(escape_sed "$email_env")|" \
    -e "s|MEMORYGUARD_PORT=8080|MEMORYGUARD_PORT=$port|" \
    -e "s|MEMORYGUARD_SEED_DEMO=false|MEMORYGUARD_SEED_DEMO=$seed_demo|" \
    .env.example > .env
  chmod 600 .env
  if grep -Eq '__SECRET__|__ADMIN_PASSWORD__' .env; then
    echo "The generated .env still contains placeholders. Check .env.example." >&2
    exit 1
  fi
  echo "Created .env with a generated secret and administrator account."
  echo "Administrator: $admin_email"
  if [[ -n "$generated_password" ]]; then
    echo "Password: $generated_password"
  fi
fi

# Compose reads the host port from .env, so reuse it when the file already exists.
if [[ -f .env ]]; then
  env_port="$(grep -E '^MEMORYGUARD_PORT=' .env | tail -n 1 | cut -d= -f2- | tr -d '\r' | tr -d '[:space:]')"
  env_port="${env_port#\'}"
  env_port="${env_port%\'}"
  env_port="${env_port#\"}"
  env_port="${env_port%\"}"
  if [[ -n "$env_port" ]]; then
    if [[ ! "$env_port" =~ ^[0-9]+$ ]] || [[ "$env_port" -lt 1 || "$env_port" -gt 65535 ]]; then
      echo "MEMORYGUARD_PORT in .env must be a port number between 1 and 65535." >&2
      exit 1
    fi
    port="$env_port"
  fi
fi

docker compose up -d --build

echo "Waiting for the health endpoint..."
for _ in $(seq 1 90); do
  container_id="$(docker compose ps -q memoryguard 2>/dev/null || true)"
  if [[ -n "$container_id" ]]; then
    health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$container_id" 2>/dev/null || true)"
    if [[ "$health" == "healthy" ]]; then
      echo
      echo "MemoryGuard is running at http://localhost:${port}"
      echo "Sign in with the administrator account from .env."
      exit 0
    fi
  fi
  sleep 2
done

echo "The health endpoint did not become ready. Run 'docker compose logs memoryguard'." >&2
exit 1
