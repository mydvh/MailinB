# MailinB — Delivery Plan

MailinB is a multi-project SMTP mail trap written in Go. Applications send mail to it over
SMTP; nothing is ever delivered to real recipients. Every project has its own isolated
mail store, its own shared webmail login and its own SMTP credentials.

## Decisions (agreed)

| Topic | Decision |
|---|---|
| Approach | Build from scratch in Go (no fork). Reuse proven libraries for SMTP and MIME. |
| Name | MailinB |
| UI language | English |
| Credentials | **Separate**: one shared *web* username/password per project (for members), and one or more *SMTP* credentials per project (for applications). |
| Mail → project routing | By SMTP AUTH credential. Unauthenticated mail is rejected. |
| Mailbox | A mailbox is an envelope recipient address (`RCPT TO`) inside a project. |
| Retention | Global, set by `MAILINB_RETENTION_DAYS` (0 = keep forever). |
| First deployment | VM with Docker Compose, outside Kubernetes. Kubernetes (StatefulSet + PVC) later. |
| Storage | SQLite (WAL) for metadata + raw `.eml` files on disk, all under one data directory (Docker volume now, PVC later). |

## Architecture

```
 Apps (dev/staging) ──SMTP + AUTH (project SMTP credential)──► ┌──────────────────────────┐
                                                               │ mailinb (single binary)  │
 Project members ──HTTP(S) login (project web credential)────► │  ├ smtpd   (go-smtp)      │
                                                               │  ├ web UI  (html/template)│
 Operators ──`mailinb project …` CLI (docker compose exec)───► │  ├ admin CLI              │
                                                               │  ├ retention worker       │
                                                               │  └ store: SQLite + .eml   │
                                                               └────────────┬─────────────┘
                                                                            ▼
                                                               /data (Docker volume / PVC)
```

Tenant isolation rule: every store method that reads or changes mail takes the project ID
from the authenticated session or SMTP credential — never from the URL or form. There are
automated tests that try cross-project access through the store and through HTTP.

---

## Phase 1 — MVP (VM / Docker Compose)

Goal: teams can point their dev/staging apps at MailinB and check mail in a per-project webmail.

Scaffolded in this repository:

- [x] Go module, config from environment (`MAILINB_*`), structured logging (slog)
- [x] SQLite store with embedded migrations; raw messages stored as `.eml` files
- [x] SMTP server: `AUTH PLAIN` / `AUTH LOGIN`, optional STARTTLS, size and recipient limits,
      rejects mail without authentication, brute-force limiter per client IP
- [x] Web UI: login per project, mailbox list (with unread counters), message list with
      search and pagination, message view (HTML / Text / Headers / Raw), attachment download,
      `.eml` download, delete message, delete all messages of a mailbox / project
- [x] HTML mail rendered in a sandboxed iframe with a strict CSP (no scripts, no remote content)
- [x] Session cookies (HttpOnly, SameSite, Secure when served over HTTPS), CSRF tokens,
      Origin check, login rate limiting, security headers
- [x] Admin CLI: `project create|list|reset-web-password|disable|enable|delete`,
      `smtp-cred create|list|revoke`, `retention run`
- [x] Retention worker driven by `MAILINB_RETENTION_DAYS` / `MAILINB_RETENTION_INTERVAL`
- [x] Dockerfile (distroless, non-root, static binary), `docker-compose.yml`, `.env.example`
- [x] Tests: password hashing, store isolation, SMTP end-to-end, HTTP isolation

Remaining to close Phase 1:

- [ ] Deploy to the VM; put the web UI behind a TLS reverse proxy (Caddy / Nginx) on a DNS name
- [ ] Decide the public SMTP port on the VM (e.g. host `2525` or `587` → container `2525`) and firewall rules
- [ ] Optional STARTTLS certificate for SMTP (`MAILINB_SMTP_TLS_CERT` / `MAILINB_SMTP_TLS_KEY`)
- [ ] Onboard 1–2 pilot projects; write the internal how-to (SMTP settings per framework)
- [ ] Backup job on the VM: nightly `sqlite3 .backup` + tar of `blobs/` to off-host storage

Exit criteria: pilot projects receive mail; members of project A cannot see anything of project B;
retention removes old mail; data survives container restarts and image upgrades.

Estimate: ~1 week after scaffold (hardening, VM setup, pilot feedback).

## Phase 2 — Usability and automation

- [ ] REST API (`/api/v1/messages`, `/api/v1/messages/{id}`, raw, attachments, delete) with
      per-project API tokens — main use: E2E tests reading OTP / verification mails
- [ ] Live updates in the web UI (Server-Sent Events) — new mail appears without refresh
- [ ] Full-text search with SQLite FTS5 (subject, addresses, text body)
- [x] Admin web UI (super-admin login from env, optional IP allowlist): projects, credentials, usage
- [ ] Per-project overrides: retention days, max messages, max storage
- [ ] "Mark all read", keyboard navigation, mobile layout polish
- [x] Option to load remote images per message (off by default)
- [x] Inline previews of attached images (raster types sniffed from content; SVG and others download only)
- [ ] Prometheus `/metrics` (messages received, SMTP auth failures, storage size)
- [ ] Audit log table (admin actions are already logged as structured log lines)

Estimate: ~2 weeks.

## Phase 3 — Kubernetes

- [ ] Helm chart: StatefulSet (1 replica) + PVC (`volumeClaimTemplates`), Services for SMTP and HTTP,
      Ingress with cert-manager TLS, Secret/ConfigMap, NetworkPolicy, ServiceMonitor
- [ ] SMTP exposure: ClusterIP for in-cluster apps; LoadBalancer / ingress-nginx TCP service for others
- [ ] Backups: VolumeSnapshot or CronJob (`sqlite3 .backup` + blobs → S3); optional Litestream
- [ ] Migration runbook VM → K8s (stop, copy `/data`, start; DNS switch)

Estimate: ~1 week.

## Phase 4 — Optional

- [ ] Several inboxes per project (e.g. `dev`, `staging`), each with its own SMTP credentials
- [ ] SSO (OIDC) with personal accounts and project membership, replacing shared web passwords
- [ ] HTML compatibility / broken-link / spam-score checks
- [ ] Postgres + S3 storage backends for HA (multiple replicas)
- [ ] "Release" a trapped message to a real SMTP relay (allow-listed recipients only)

## Risks and notes

- SQLite + one data volume means **one replica**. Acceptable for a trap; Phase 4 removes the limit.
- SMTP AUTH without TLS sends credentials in clear text. Default allows it for internal networks
  (`MAILINB_SMTP_ALLOW_INSECURE_AUTH=true`); enable STARTTLS when the SMTP port is reachable from
  untrusted networks.
- The web password is shared by all members of a project; rotate it with
  `mailinb project reset-web-password` when people leave (this signs everybody out).
- A message sent to several recipients is stored once and appears in every recipient's mailbox;
  deleting it removes it from all of them.
