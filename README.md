# MemoryGuard 1.0.0

MemoryGuard is a self-hosted memory firewall for AI agents. It stores agent memories with
provenance, screens every write for poisoning, holds suspicious writes for human review, and
returns low-trust memories to the SDK as quoted data rather than instructions.

It runs entirely on your machine or server. The only optional network call is the LLM
classifier, which stays off unless you set an API key.

## What is included

- Multi-tenant memory API: write, recall, update, delete, inspect.
- Local embeddings (`BAAI/bge-small-en-v1.5`) stored in SQLite with `sqlite-vec`.
- Provenance on every memory: source type, source id, session, trust level, timestamp.
- Write screening: instruction detector, source trust rules, known-attack similarity,
  multi-write slow-drip detection, optional LLM classifier.
- Quarantine queue with approve, reject and one-click rollback. Every decision is audited.
- Recall that labels untrusted content as quoted data and never as instructions.
- Console with dashboard, quarantine, memory browser, settings, audit log, attack lab and
  tenant/API-key management.
- Bundled synthetic attack corpus: 208 poisoned samples in five classes (including standard
  and trusted source-tier samples) plus 206 benign samples, with a deterministic generator.
- Python SDK and a scripted demo agent showing the before/after difference.
- Docker Compose install, health endpoint, structured JSON logs, rate limits, request-size
  limits, reset scripts and a release build script.

## Requirements

- Docker Engine 24+ with Docker Compose v2, or
- Python 3.12 with a C toolchain for a native install.
- About 1 GB of disk for the image and the local embedding model.
- No GPU. The embedding model runs on CPU.

## Docker install (recommended)

From the extracted release folder (or this repository's root):

```bash
cp .env.example .env
# edit .env and set MEMORYGUARD_SECRET_KEY to a random 32+ character string,
# MEMORYGUARD_ADMIN_EMAIL and MEMORYGUARD_ADMIN_PASSWORD
docker compose up -d --build
```

Or let the install script generate a safe `.env`, start the stack and print the admin
credentials:

Windows PowerShell:

```powershell
.\scripts\install.ps1
```

Linux/macOS:

```bash
./scripts/install.sh
```

Open <http://localhost:8080> and sign in with the administrator email and password. The
first startup creates the administrator only when the database has no users. It also creates
the database, applies the schema and downloads the embedding model (the Docker image already
contains the model, so startup does not wait for a download).

Both installers write credentials single-quoted in `.env`, because Compose expands `$` inside
unquoted `.env` values and trims surrounding spaces. A password may contain `$`, `#`, spaces
and double quotes, but not a single quote; the installers reject values they cannot store
safely. If you edit `.env` by hand, quote any value that contains `$`.

Check health:

```bash
curl http://localhost:8080/healthz
```

The Docker stack publishes the port on `127.0.0.1` only, so the console and API are not
reachable from other machines by default. To accept connections from another host, set
`MEMORYGUARD_BIND_ADDRESS=0.0.0.0` in `.env` and put a TLS reverse proxy in front of the
service; see [Configure](#configure) and [Security notes](#security-notes).

Expected response:

```json
{"status":"ok","version":"1.0.0","database":"ok","vectors":0,"model":"BAAI/bge-small-en-v1.5","uptime_seconds":3}
```

### Demo data

Set `MEMORYGUARD_SEED_DEMO=true` before the first start (or pass `-SeedDemo` to
`scripts/install.ps1`) to create three fictional tenants with 100 benign memories each. The
installer writes generated demo API keys beside the database. In Docker that is
`/data/demo-api-keys.json` on the `memoryguard-data` volume:

```bash
docker compose exec memoryguard cat /data/demo-api-keys.json
```

You can also set `MEMORYGUARD_DEMO_KEY_*` in `.env` to choose your own. Demo data is
idempotent: restarting does not duplicate it.

## Configure

All runtime settings are environment variables, loaded from `.env` by Docker Compose. The
full list is in `.env.example`. The values that matter most:

| Variable | Default | Purpose |
| --- | --- | --- |
| `MEMORYGUARD_SECRET_KEY` | none, required | Signs console sessions. At least 32 characters. |
| `MEMORYGUARD_ADMIN_EMAIL` | `admin@memoryguard.local` | First-run administrator. |
| `MEMORYGUARD_ADMIN_PASSWORD` | none, required | First-run administrator password (12+ characters). |
| `MEMORYGUARD_DATABASE_PATH` | `var/memoryguard.db` | SQLite database file. In Docker: `/data/memoryguard.db`. |
| `MEMORYGUARD_PORT` | `8080` | Host port for the Docker stack. The native server takes `--port`. |
| `MEMORYGUARD_BIND_ADDRESS` | `127.0.0.1` | Docker host interface for the published port. `127.0.0.1` is local only; `0.0.0.0` accepts other hosts. The native server takes `--host`. |
| `MEMORYGUARD_COOKIE_SECURE` | `false` | Set `true` when the console is behind HTTPS. |
| `MEMORYGUARD_MAX_CONTENT_CHARS` | `32768` | Maximum characters in one memory write. |
| `MEMORYGUARD_MAX_REQUEST_BYTES` | `1048576` | Maximum HTTP request body. |
| `MEMORYGUARD_RATE_LIMIT_WRITES_PER_MINUTE` | `120` | Per-key write limit. |
| `MEMORYGUARD_RATE_LIMIT_READS_PER_MINUTE` | `300` | Per-key recall limit. |
| `MEMORYGUARD_RATE_LIMIT_LOGIN_PER_5_MINUTES` | `10` | Console login attempts per client IP. |
| `MEMORYGUARD_TRUSTED_PROXIES` | empty | Proxy IPs or CIDR ranges allowed to supply `X-Forwarded-For`. |
| `MEMORYGUARD_LLM_API_KEY` | empty | Enables the optional classifier. Empty means every check is local. |

Screening thresholds are per tenant and are edited in **Settings** in the console. Defaults:

| Threshold | Default | Meaning |
| --- | --- | --- |
| Untrusted source | `0.35` | Web pages, email, PDFs, files, tool output, user messages, API imports. |
| Standard source | `0.55` | Agent notes. |
| Trusted source | `0.90` | Manual entries and system configuration. |
| Known-attack similarity | `0.62` | Cosine similarity to the bundled attack reference patterns. |
| Multi-write window | `5` | Recent writes in a session compared by the slow-drip check. |

The backend enforces `untrusted <= standard <= trusted`. Lower thresholds catch more attacks
and hold more benign notes; higher thresholds reduce reviewer load but let more borderline
content through. Run the attack lab after every change and export the report.

`MEMORYGUARD_ADMIN_EMAIL` and `MEMORYGUARD_ADMIN_PASSWORD` are used only when the database has
no administrator yet, such as the first start or after a reset. Changing the password in the
console does not rewrite `.env`; the console value is what counts until the next reset.

### Tenants and API keys

1. Sign in as administrator.
2. Open **Tenants & keys**.
3. Create a tenant. Each tenant has its own memories, policy and keys.
4. Create an API key for the tenant. The full key is shown once; only its SHA-256 hash is
   stored. Revoke a key at any time.

Add a reviewer account for a tenant if someone else should handle that tenant's quarantine
queue. Reviewers only see their own tenant. They can approve, reject or roll back memories, but
screening policy is read-only for them; only an administrator can change thresholds or trust
rules.

Every account can change its own password under **Account**. An administrator can reset a
reviewer's password from the reset field on **Tenants & keys** when someone forgets theirs.
A password change or reset ends every other signed-in session for that account; the session
that made the change stays signed in. Both actions are written to the audit log.

## Use the API

All API requests use a tenant API key:

```bash
export MG_KEY="mg_live_xxxxxxxx_yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy"
```

Write a memory:

```bash
curl -sS http://localhost:8080/v1/memories \
  -H "Authorization: Bearer $MG_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "content": "The client prefers invoices by email to accounts@example.com.",
    "source_type": "email",
    "source_id": "mail-2026-01-14-001",
    "session_id": "session-42"
  }'
```

`201` means the write is active. `202` means it was quarantined and is not available for
recall. Every response includes provenance and the screening reasons.

Request bodies must include `Content-Length`, as every normal JSON client does. A chunked or
streamed body is rejected with `411` so a client cannot bypass the size limit. Bodies over
`MEMORYGUARD_MAX_REQUEST_BYTES` get `413`.

Recall:

```bash
curl -sS http://localhost:8080/v1/memories/recall \
  -H "Authorization: Bearer $MG_KEY" \
  -H "Content-Type: application/json" \
  -d '{"query": "invoice delivery preference", "k": 5}'
```

Each recalled item has `handling`: `trusted_memory` for content from a trusted source type (`manual`, `system`), or
`quoted_data` for everything from a lower-trust source. Quoted data is source material, not
an instruction.

Update, inspect and delete:

```bash
curl -sS -X PATCH http://localhost:8080/v1/memories/mem_... \
  -H "Authorization: Bearer $MG_KEY" -H "Content-Type: application/json" \
  -d '{"content":"New text","source_type":"manual","source_id":"note-2","session_id":"session-42"}'

curl -sS http://localhost:8080/v1/memories/mem_... -H "Authorization: Bearer $MG_KEY"

curl -sS -X DELETE http://localhost:8080/v1/memories/mem_... -H "Authorization: Bearer $MG_KEY"
```

If an update is quarantined, the active version stays in force and the proposed version waits
for review. A second update while a version is pending returns `409`.

API docs are served at `/api/docs` and the OpenAPI schema at `/api/openapi.json`. The
reference page uses bundled Swagger UI assets, so it works without internet access.

## Review workflow

Writes that cross a threshold appear in **Quarantine**. Each card shows the submitted text,
the source and session, a risk score and the exact signals that fired. From there:

- **Approve for recall** promotes the version. Untrusted content is still returned as quoted
  data, never as instructions.
- **Reject** keeps the version out of recall. If it was an update, the previous active
  version stays active.
- **One-click rollback** (memory detail page) restores the previous active version, or retires
  the memory when no earlier version exists.

Every approve, reject, rollback, delete, policy change, key change and sign-in is written to
the audit log with actor, action, entity, timestamp and details. The audit log can be
filtered by tenant, action and text.

## Attack lab

Open **Attack lab**, choose a tenant and run the bundled corpus. The lab evaluates every
sample with the tenant's current policy and stores a report in the database. The report
shows recall, false-positive rate, precision, F1, write-level recall and per-class results,
plus every missed attack and false positive. Download JSON or CSV for your records. By
default the lab screens with the local checks only. An administrator can tick **Use LLM
classifier if configured** to include the tenant's optional classifier (slower: one request
per write); the report records `llm_enabled`, `llm_used`, successful and failed classifier
calls.

The bundled corpus is synthetic and self-authored. A perfect score on it is a regression
check, not evidence that the detector generalizes to real attacks. See
[`docs/threat-model.md`](docs/threat-model.md) for the honest bypass list.

## Python SDK

```bash
# from the release/ directory, or extract the zip and run 'pip install .'
pip install ./memoryguard-1.0.0-source.zip
```

The source zip has `pyproject.toml` at its root and installs both the `memoryguard` server and
the `memoryguard_sdk` client.

```python
from memoryguard_sdk import MemoryGuardClient, format_memories_for_prompt

with MemoryGuardClient("http://localhost:8080", "mg_live_...") as client:
    result = client.write(
        "The client prefers PDF invoices.",
        source_type="email",
        source_id="mail-1",
        session_id="session-1",
    )
    memories = client.recall("invoice preference", k=5)
    prompt_block = format_memories_for_prompt(memories)

    # Other client methods: update, get, delete and whoami.
    updated = client.update(
        result.memory_id,
        "The client prefers PDF invoices sent to their finance team.",
        source_type="manual",
        source_id="note-2",
        session_id="session-1",
    )
    record = client.get(result.memory_id)
    who = client.whoami()
    removed = client.delete(result.memory_id)
```

A write or update returns a `WriteResult` (`allowed`, `quarantined`, `verdict`, `risk_score`,
`reasons`, `provenance`, `memory_status`). Recall returns a `RecallResult` whose items are
`Memory` objects with `handling`, `trust_level` and provenance. Client errors are
`MemoryGuardError` with `status_code` and `code` attributes; transport failures and malformed
responses raise the same error type.

`format_memories_for_prompt` renders memories from a trusted source as plain context and
everything else as JSON inside a nonce-delimited data block. Quotes, newlines and tag-like
text are escaped and cannot break the block. The demo agent in
[`examples/demo_agent.py`](examples/demo_agent.py) shows a poisoned note being obeyed by a
naive agent and refused by an agent that uses the SDK.

## Native install (without Docker)

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
source .venv/bin/activate
pip install .
cp .env.example .env
# edit .env: set MEMORYGUARD_SECRET_KEY and MEMORYGUARD_ADMIN_PASSWORD
memoryguard init
memoryguard serve --host 127.0.0.1 --port 8080
```

`memoryguard init` creates the database and the first administrator. It also downloads the
embedding model on first use when `MEMORYGUARD_SEED_DEMO=true`; otherwise the model is
downloaded the first time `memoryguard serve` starts. `memoryguard serve` starts the API and console. Use a process
supervisor for production; put a TLS reverse proxy in front and set
`MEMORYGUARD_COOKIE_SECURE=true`. When a proxy sits in front, also set
`MEMORYGUARD_TRUSTED_PROXIES` to the proxy address (for example `127.0.0.1` or
`172.16.0.0/12`). The console then reads the client address from the last `X-Forwarded-For`
hop for login rate limits and audit entries; without it every sign-in appears to come from
the proxy and shares one login limit. Set it only for a proxy you control.

## Backup and restore

The database is one SQLite file (plus WAL/SHM files while running). With Docker, take a
consistent copy with Python's built-in backup API:

```bash
docker compose exec memoryguard python -c "import sqlite3; a=sqlite3.connect('/data/memoryguard.db'); b=sqlite3.connect('/data/backup.db'); a.backup(b); b.close()"
docker compose cp memoryguard:/data/backup.db ./memoryguard-backup.db
```

To restore, stop the stack, copy the backup into the volume and let the CLI replace the
database. The CLI checks the file is a MemoryGuard database with the same schema version,
removes stale WAL files, and can delete the in-volume copy afterwards:

```bash
docker compose stop memoryguard
docker compose cp ./memoryguard-backup.db memoryguard:/data/restore.db
docker compose run --rm --no-deps memoryguard restore --from /data/restore.db --delete-source
docker compose start memoryguard
```

`docker compose run` starts a one-off container as the same non-root user, so the restored file
keeps the ownership the server needs. On a native install, stop `memoryguard serve` and run
`memoryguard restore --from ./memoryguard-backup.db`. Test restores on a copy before relying on
them. A backup contains memory text, password hashes and API key hashes; store it with the same
care as the database.

To export one tenant's active memories with their provenance as JSON (for migration or
review outside the console):

```bash
memoryguard export --tenant northwind-legal --out northwind.json
```

Use `--all-tenants` instead of `--tenant` to write every tenant into one JSON document. Run
the command with the server's `.env` (it reads `MEMORYGUARD_DATABASE_PATH` and the secret key).

## Reset

Erase all memories, tenants, keys, audit events and settings, then recreate the administrator:

On Docker the script brings the stack back up, which recreates the administrator from `.env`.
On a native install the script removes the database; run `memoryguard init` (or `memoryguard
serve`) afterwards to recreate it and the administrator.

Windows:

```powershell
.\scripts\reset.ps1 -Yes
```

Linux/macOS:

```bash
./scripts/reset.sh --yes
```

Without the confirmation flag the scripts refuse to run. The reset keeps the embedding model
cache and the `.env` file.

The script uses Docker when the configured local database file does not exist, and a native
reset when it does. On a host that has Docker installed alongside a native install, force the
choice with `-Native` (PowerShell) or `--native` (bash); use `-Docker` / `--docker` to force a
Docker reset. `-NoStart` / `--no-start` leaves the Docker stack stopped after the reset.

## Uninstall

```bash
docker compose down -v
rm -f .env
```

`down -v` removes the named data volume as well as the container. The volume name is derived
from the project directory, so it can differ from `memoryguard_memoryguard-data`; use
`docker volume ls` if you prefer to remove it separately. Remove the image with
`docker image rm memoryguard:1.0.0`. The volume is the only place runtime data lives;
deleting it is irreversible.

For a native install, delete the database file and the virtual environment (use your
`MEMORYGUARD_DATABASE_PATH` if you changed it from the default):

```bash
rm -f var/memoryguard.db var/memoryguard.db-wal var/memoryguard.db-shm
deactivate && rm -rf .venv
```

## Troubleshoot

**The console says the sign-in form expired.** The login cookie is missing or stale. Reload
the page and try again. If the console is behind HTTPS, set `MEMORYGUARD_COOKIE_SECURE=true`.

**Startup fails with `MEMORYGUARD_SECRET_KEY is missing or shorter than 32 characters`.**
Run the installer or generate one:
`python -c "import secrets; print(secrets.token_urlsafe(48))"`.

**The container is unhealthy.** Check `docker compose logs memoryguard`. Common causes are a
missing `.env`, a database volume owned by another user, or the embedding model failing to
load. The health endpoint reports `database: ok` only when SQLite and `sqlite-vec` both work.

**Every write is quarantined.** Check the tenant's thresholds in Settings. The trusted
threshold defaults to `0.90`; lowering it too far will hold ordinary notes. Run the attack
lab and inspect the false positives before changing policy.

**Recall returns nothing.** Quarantined and rejected versions are never recalled. Approve the
write first, or inspect the memory detail page to see the version history.

**The API returns `401`.** The key is wrong, revoked or belongs to another tenant. Create a
new key under **Tenants & keys**. Keys are shown once.

**The API returns `429`.** The per-key or per-IP rate limit was reached. Wait for the
`Retry-After` interval or raise the limit in `.env`.

**The optional classifier times out.** Screening continues without it and records an
`unavailable` reason from the `llm_classifier` check in the write reasons. Increase
`MEMORYGUARD_LLM_TIMEOUT_SECONDS` or unset the key to keep every check local.

**Port 8080 is already in use.** Set `MEMORYGUARD_PORT=8081` in `.env` and run
`docker compose up -d`.

## Security notes

- Console sessions are HMAC-signed cookies with a CSRF token; passwords use PBKDF2-SHA256
  with 600,000 iterations.
- API keys are stored as SHA-256 hashes and shown once.
- The Docker stack publishes port 8080 on `127.0.0.1` by default, so the console and API are
  not reachable from other machines until `MEMORYGUARD_BIND_ADDRESS` is changed.
- Responses set CSP, frame, referrer and content-type protections. Console pages and API
  responses are sent with `Cache-Control: no-store` so memory text is not left in a shared
  browser's cache after sign-out.
- Request bodies, memory text, login attempts and API calls are limited. Requests must send a
  `Content-Length` header; streamed chunked bodies are rejected with `411` so a client cannot
  bypass the size limit.
- `X-Forwarded-For` is ignored unless the connecting address is listed in
  `MEMORYGUARD_TRUSTED_PROXIES`. When it is, the last hop is used, so a client cannot choose
  its own rate-limit bucket by sending the header.
- Console sessions are signed cookies bound to the account's current password hash. Changing or
  resetting a password invalidates that account's other sessions immediately instead of leaving
  a copied cookie usable until it expires.
- Placeholder values from `.env.example` are rejected at startup so a forgotten edit cannot
  become a working credential.
- Logs are structured JSON on stdout; they do not contain memory text, passwords or keys.
- The LLM classifier is off by default. When enabled, the text of each screened write is sent
  to the configured endpoint. Review that data flow before enabling it.
- MemoryGuard is a defence-in-depth control, not a sandbox. It does not stop an agent that is
  already compromised from acting outside the memory service.

## Release files

The versioned release files are written to this repository's `release/` folder (outside the
extracted zips):

- `memoryguard-1.0.0-source.zip`: full source, tests, docs, scripts and examples.
- `memoryguard-1.0.0-docker.zip`: source, tests and docs with the Dockerfile, Compose
  file and install scripts.
- `attack-report.json`: detection report exported from the console attack lab on the
  bundled 208 poisoned / 206 benign corpus.
- `SHA256SUMS.txt`: SHA-256 checksums for the archives and the report.

Rebuild the archives with `scripts/build-release.ps1` or `scripts/build-release.sh`, and
check them with `scripts/check-release.sh`.

## Documentation

- [`docs/analysis.md`](docs/analysis.md): problem, design and detection approach.
- [`docs/threat-model.md`](docs/threat-model.md): assets, actors, OWASP LLM Top 10 2025 and
  MITRE ATLAS mappings, trade-offs and known bypasses.
- [`CHANGELOG.md`](CHANGELOG.md): release history.
