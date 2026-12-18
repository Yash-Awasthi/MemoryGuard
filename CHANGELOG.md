# Changelog

All notable changes to MemoryGuard are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses semantic
versioning.

## [1.0.0] - 2026-12-16

### Added

- Multi-tenant memory API with write, recall, update, inspect and delete endpoints, plus
  provenance and version history on every response.
- SQLite storage with `sqlite-vec` cosine search, tenant partitioning and local
  `BAAI/bge-small-en-v1.5` embeddings.
- Write-time screening: weighted instruction detector, source trust rules, contrastive
  known-attack similarity, slow-drip multi-write detection and an optional LLM classifier.
- Text normalisation and decoding views: hidden HTML, zero-width binary, confusables, base64
  (including one nested level), hex, URL encoding, HTML entities, ROT13 and reversed text.
- Quarantine queue with approve, reject and one-click rollback, with an audit event for every
  decision.
- Recall handling that labels low-trust content as quoted data; Python SDK with safe prompt
  formatting and a nonce-delimited JSON data block.
- Console with login, dashboard, quarantine, memory browser and detail, settings, audit log,
  attack lab and tenant/API-key/reviewer management. Dashboard charts are inline SVG/CSS.
- Self-hosted API reference at `/api/docs` with bundled Swagger UI assets, so it works
  offline.
- Bundled synthetic corpus: 208 poisoned samples (52 direct instructions, 36 hidden
  instructions, 40 fake policy updates, 40 encoded payloads, 40 slow-drip attacks) plus 206
  benign samples and a deterministic generator.
- Attack lab that runs the corpus, stores reports, reports recall/precision/FPR/F1 and
  per-class results, and exports JSON and CSV.
- Docker Compose install, prefetched embedding model, health endpoint, structured JSON logs,
  per-key rate limits, request-size limits, first-run administrator and reset scripts.
- `memoryguard restore --from` replaces the database with a validated backup of the same schema
  version, removes stale WAL files and keeps the non-root file ownership used by the container.
- Account management: every user can change their own password, and administrators can reset a
  reviewer's password. Both actions are audit-logged and end the account's other sessions, so a
  stolen console cookie stops working after a password change.
- Python SDK, scripted demo agent and release build scripts.
- Documentation: README, analysis, threat model with OWASP LLM Top 10 2025 and MITRE ATLAS
  mappings, threshold trade-offs and known bypasses.

### Security

- PBKDF2-SHA256 password hashing with 600,000 iterations.
- HMAC-signed HttpOnly session cookies with SameSite=Lax, plus a short-lived SameSite=Strict
  login cookie and a CSRF token on every console POST.
- Tenant API keys stored as SHA-256 hashes, shown once and revocable.
- CSP, frame, referrer and content-type protections; generic login errors; login rate limit.
- Reset scripts choose native or Docker mode from the configured local database instead of
  the presence of the `docker` command, so a native install on a host with Docker is not
  mistaken for a container stack. `-Native`/`--native` and `-Docker`/`--docker` force a mode.
- The Linux installer waits on the container health status instead of requiring `curl` on the
  host.
- Both installers store credentials in `.env` as single-quoted values and reject ones they
  cannot store safely, so a password containing `$`, `#`, spaces or double quotes is not
  truncated by Compose interpolation. The PowerShell installer also writes `.env` without a
  byte-order mark. Reset scripts accept quoted `MEMORYGUARD_DATABASE_PATH` values.
- `MEMORYGUARD_TRUSTED_PROXIES` lets the console take the client address from the last
  `X-Forwarded-For` hop when the connection comes from a configured proxy. Without it, every
  sign-in behind a reverse proxy shared one login rate limit and audit entries showed the
  proxy address. The header is ignored for untrusted peers.
- The Compose file publishes the service on `127.0.0.1` by default instead of every
  interface. `MEMORYGUARD_BIND_ADDRESS=0.0.0.0` exposes it to other hosts.
- Console pages and API responses carry `Cache-Control: no-store` so memories are not retained
  in a shared browser cache after sign-out.
- Reviewer accounts are read-only for screening policy; only administrators can save or reset
  thresholds and trust rules.
- Request body and memory text limits, with chunked bodies rejected so the size cap cannot be
  bypassed; `.env.example` placeholders are rejected at startup; per-key read/write rate
  limits.
- `/v1` rejects negative `Content-Length`; `Settings` rejects non-positive limits and
  non-finite LLM timeouts; rate limiting with a non-positive limit returns 429 instead of
  crashing; `safe_next_url` strips control characters and rejects tab-split redirects;
  password hashes with absurd iteration counts are rejected; `normalize_settings` clamps
  out-of-range thresholds and windows.
- A quarantined write's slow-drip history keeps decided versions so deleting a memory no
  longer resets the multi-write check. Approve, reject and rollback updates are conditional on
  the expected status and reject concurrent reviews; tenant, key and settings writes commit
  atomically with their audit events; the backup validator requires every table.
- The SDK raises `MemoryGuardError` for non-JSON or malformed responses and quotes memory ids
  in paths. The console scopes audit actions to the tenant, clamps out-of-range page numbers
  and decodes the logout cookie with matching attributes.
- The LLM classifier is off by default and failure-tolerant. The normaliser caps hex and
  zero-width decoding and the total view count, and detects unquoted inline `style` hiding.
  The classifier wraps transport failures and rejects oversized responses.
- Console approve, reject, rollback, delete, attack-lab, tenant, key and reviewer handlers
  redirect with an error message when a service rejects an action instead of rendering a raw
  error page. Login keeps the `next` target after a failed sign-in; the settings reset button
  asks for confirmation and skips form validation.
- Attack-lab "previous run" compares the run stored immediately before the current one, even
  when both share a timestamp.
- Release archives use the same flat layout on both platforms, so
  `pip install ./memoryguard-1.0.0-source.zip` works. Both zips omit `egg-info` metadata,
  `__pycache__` and `.pyc` files.

### Known limitations

- The detector is lexical and similarity-based. Paraphrases, other languages, novel encodings,
  long-range slow drip and compromised trusted sources can bypass it. See the threat model.
- The bundled corpus is synthetic and self-authored; its score is a regression check, not
  evidence of real-world generalization.
- The SQLite database is not encrypted at rest. Protect the host and the volume.
- Rate limiting is in-process and intended for a single-container deployment.
