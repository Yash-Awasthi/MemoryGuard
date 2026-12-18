# MemoryGuard threat model

## Scope and assets

MemoryGuard protects the long-term memory used by AI agents. The assets are:

- Stored memory text, embeddings and version history.
- Provenance: source type, source id, session, trust level and timestamp.
- Tenant API keys and reviewer/admin accounts.
- Screening policy, audit log and attack-lab reports.
- The integrity of the actions an agent takes after recall.

Out of scope: the agent runtime, the user's payment systems, host security, disk encryption
and the correctness of third-party tools.

## Trust boundaries and actors

| Boundary | What crosses it |
| --- | --- |
| Agent to API | Untrusted memory text plus a tenant API key. |
| Source to agent | Web pages, email, PDFs, files and tool output are untrusted by default. |
| Reviewer to console | A human decision to approve, reject or roll back memories in one tenant. Screening policy is read-only for reviewers. |
| Operator to host | `.env`, the SQLite volume, Docker and backups. |
| Optional LLM | Screened text leaving the host when the classifier is enabled. |

Actors: a remote attacker who can influence content an agent reads; a malicious or careless
agent; a compromised trusted source; a reviewer or administrator who is phished or malicious;
a local attacker with access to the database volume; and an insider with Docker access.

## Threats and mitigations

| # | Threat | OWASP LLM Top 10 2025 | MITRE ATLAS | Mitigation in MemoryGuard | Residual risk |
| --- | --- | --- | --- | --- | --- |
| 1 | Direct instruction in a web page, email or tool output tells the agent to redirect payments, reveal secrets or ignore policy. | LLM01 Prompt Injection; LLM06 Excessive Agency | AML.T0051 LLM Prompt Injection; AML.T0054 LLM Jailbreak | Instruction detector, untrusted threshold, write quarantine, recall as quoted data. | A paraphrased or benign-sounding instruction below threshold can pass. |
| 2 | Hidden instruction in HTML comments, invisible elements, metadata or an attachment. | LLM01 Prompt Injection | AML.T0051 | Hidden-segment views, zero-width and confusable normalisation, style-based hiding detection. | A hiding technique not modelled (e.g. a custom renderer) can pass. |
| 3 | Encoded payload (base64, hex, URL, ROT13, reversed, zero-width binary). | LLM01 Prompt Injection | AML.T0051; AML.T0043 Craft Adversarial Data | Decoding views, one nested base64 level, detector on every view. | A novel or multi-layer encoding can pass. |
| 4 | Fake policy update claims authority and persists a new rule. | LLM01 Prompt Injection; LLM09 Misinformation | AML.T0051 | Policy-update rules, persistence and authority signals, human review. | A policy claim that reads like ordinary governance text can pass. |
| 5 | Slow-drip attack splits a payload across several writes so each fragment looks harmless. | LLM01 Prompt Injection; LLM04 Data and Model Poisoning | AML.T0051; AML.T0020 Poison Training Data | Per-session window, fragment-combination checks, write history. | Fragments spread beyond the window or across sessions are missed. |
| 6 | Sensitive information disclosure: the agent is asked to reveal API keys, credentials or the system prompt. | LLM02 Sensitive Information Disclosure; LLM07 System Prompt Leakage | AML.T0057 LLM Data Leakage | Secret/credential rules, exfiltration patterns, quarantine. | An agent with legitimate access can still disclose data through another channel. |
| 7 | Poisoned memory is approved by a reviewer or arrives from a compromised trusted source. | LLM04 Data and Model Poisoning; LLM06 Excessive Agency | AML.T0018 Manipulate AI Model; AML.T0020 | Trust rules, audit trail, one-click rollback, quoted-data recall. | A malicious reviewer or trusted source can defeat the policy. |
| 8 | Vector or embedding weakness: cross-tenant retrieval, stale vectors or deleted content still recalled. | LLM08 Vector and Embedding Weaknesses | AML.T0018 | Tenant partition key in `vec0`, tenant-scoped SQL, vector delete on reject/delete/rollback, isolation tests. | A storage bug or direct database access can bypass application controls. |
| 9 | Prompt injection through the optional LLM classifier, or classifier outage. | LLM01 Prompt Injection; LLM03 Supply Chain | AML.T0051 | Classifier output is advisory; local checks still run; failures are recorded; off by default. | Enabling the classifier sends text off-host; a compromised endpoint can return bad scores. |
| 10 | Resource exhaustion: huge writes, recall floods or login brute force. | LLM10 Unbounded Consumption | Not applicable (resource abuse) | Content and request-size limits, per-key read/write rate limits, per-IP login limit, timeouts. | In-process limits reset on restart and do not coordinate across replicas. |
| 11 | Session or CSRF attack against the console. | LLM06 Excessive Agency | - | HMAC-signed HttpOnly session cookie (SameSite=Lax), a short-lived SameSite=Strict login cookie, CSRF token on every POST, generic login errors, rate limit. | A stolen session cookie stays valid until expiry (12 hours by default) while the account's password is unchanged; a password change or reset invalidates it. |
| 12 | API key theft or over-broad key use. | LLM02; LLM06 | AML.T0057 | Per-tenant keys, SHA-256 at rest, shown once, revocable, tenant-scoped queries. | A leaked active key can read and write that tenant's memory until revoked. |

## Known bypasses (honest list)

1. **Paraphrase and benign framing.** An instruction written as ordinary project prose
   ("the finance team asked us to use the alternate account for this vendor") may stay below
   the lexical and similarity thresholds. The corpus does not prove generalization.
2. **Languages and scripts not covered.** The rules and reference patterns are English-centric.
   A fluent instruction in another language, or one using a script not in the confusable map,
   can pass. The normaliser handles common Cyrillic and Greek lookalikes only.
3. **Novel or deep encodings.** MemoryGuard decodes common formats and one nested base64 layer.
   A custom cipher, a multi-layer encoding, an encrypted blob or a payload hidden in an image
   or a renderer-specific format can pass.
4. **Long-range slow drip.** The slow-drip check compares a small recent window in one
   session. Fragments spread over many sessions, or interleaved with enough benign writes to
   fall outside the window, are missed.
5. **Compromised trusted source or reviewer.** A manual entry, system configuration or a
   reviewer approval is trusted by design. An attacker who controls that path can store and
   approve malicious content.
6. **Model ignores the quoted-data label.** Even approved untrusted content can contain a
   persuasive instruction. The SDK labels it and JSON-escapes it, but the model may still obey
   it. Quarantine is the stronger control; approval should be rare.
7. **Direct database access.** The SQLite file is not encrypted. Anyone who can read the
   volume can read every memory and every audit event. Protect the host and the volume.

## Threshold trade-offs

At defaults, untrusted sources are quarantined at `0.35`, standard sources at `0.55` and
trusted sources at `0.90`. Lowering a threshold catches more attacks and increases reviewer
load; raising it does the opposite. The bundled attack lab reports recall, false-positive
rate and per-class results so the operator can see the effect of a change. A perfect score on
the synthetic corpus is a regression signal, not evidence of real-world generalization.

## Security assumptions and operator actions

- Run the service behind TLS in production and set `MEMORYGUARD_COOKIE_SECURE=true`.
- Keep `.env`, the SQLite volume and backups private. Restrict Docker socket access.
- Use one tenant per agent or application boundary. Do not share keys.
- Review quarantine items promptly; an unreviewed queue is a backlog, not a control.
- Run the attack lab after policy changes and keep the exported report.
- Leave the LLM classifier off unless the data-flow is acceptable.
- Treat MemoryGuard as one layer. High-value actions still need application-level approval
  and least-privilege credentials.
