# MailinB

MailinB is a multi-project SMTP mail trap. Applications in dev/staging send mail to it over SMTP;
nothing is delivered to real recipients. Each project has:

- its own **SMTP credentials** (for applications) — mail is filed into the project that owns the credential;
- one shared **webmail login** (for project members) — members see only their project's mailboxes and messages.

A *mailbox* is a recipient address (`RCPT TO`) inside a project.

Operators manage projects and credentials in the **web admin** (`/admin`) or with the CLI.

See [docs/PLAN.md](docs/PLAN.md) for the architecture and delivery phases.

## Quick start (VM, Docker Compose)

The image is built by GitHub Actions and published to `ghcr.io/mydvh/mailinb`
(`latest` = master, `1.2.3` = release tag `v1.2.3`, `sha-xxxxxxx` = a commit; amd64 and arm64).
On the VM only `docker-compose.yml` and `.env` are needed:

```sh
cp .env.example .env          # adjust MAILINB_RETENTION_DAYS etc.; pin MAILINB_VERSION for production
docker compose pull
docker compose up -d
# (from a source checkout you can build locally instead: docker compose up -d --build)

# Either use the web admin (see "Web admin" below) or the CLI.
# Create a project; the generated web password is printed once.
docker compose exec mailinb mailinb project create --slug shop --name "Shop"

# Create an SMTP credential for the project's applications.
docker compose exec mailinb mailinb smtp-cred create --project shop --label staging
```

- SMTP: `<vm-host>:2525`, AUTH PLAIN or LOGIN with the SMTP credential.
- Webmail: `http://127.0.0.1:8025` on the VM. Publish it through a TLS reverse proxy, e.g. Caddy:

  ```
  mailinb.example.com {
      reverse_proxy 127.0.0.1:8025
  }
  ```
  and set `MAILINB_TRUST_PROXY=true` so login rate limiting sees real client IPs.

Data (SQLite database + `.eml` files) lives in the `mailinb-data` volume, mounted at `/data`.

## Web admin

The admin UI at `https://<host>/admin` lists projects with usage (messages, storage, last mail) and lets
you create projects, rename them, reset the webmail password, disable/enable or delete them, and
create or revoke SMTP credentials. Passwords are shown once, right after they are generated.

It is off until an admin password is configured. Store a hash rather than the password:

```sh
read -rs PW && printf '%s\n' "$PW" | docker compose run --rm -T mailinb admin hash-password; unset PW
# prints: MAILINB_ADMIN_PASSWORD_HASH='$argon2id$...'  -> paste into .env (keep the single quotes)
docker compose up -d
```

Optionally restrict it to known networks with `MAILINB_ADMIN_ALLOWED_IPS` (other clients get 404).
Admin actions are written to the log as `"msg":"admin action"` with the admin, action, project and IP.

## Application settings

| Setting | Value |
|---|---|
| Host | VM DNS name / IP |
| Port | `2525` (or what `MAILINB_SMTP_PUBLISH` maps) |
| Username / password | from `mailinb smtp-cred create` |
| Auth | PLAIN or LOGIN |
| Encryption | none, or STARTTLS when `MAILINB_SMTP_TLS_CERT` is set |

Mail sent without authentication is rejected with `530`.

## Admin CLI

Run inside the container: `docker compose exec mailinb mailinb <command>`.

| Command | Purpose |
|---|---|
| `project create --slug S [--name N] [--web-user U] [--web-password P]` | Create a project (password generated if omitted) |
| `project list` | List projects with counts |
| `project reset-web-password --slug S` | New web password; signs all members out |
| `project disable --slug S` / `enable` | Block / allow login and incoming mail |
| `project delete --slug S [--yes]` | Delete a project and all its mail |
| `smtp-cred create --project S [--label L]` | New SMTP credential (password printed once) |
| `smtp-cred list --project S` | List credentials and last use |
| `smtp-cred revoke --username U` | Revoke a credential |
| `retention run` | Run the retention cleanup now |
| `admin hash-password` | Hash a web admin password (reads stdin) |

## Configuration

All settings are environment variables; see [.env.example](.env.example).

| Variable | Default | Meaning |
|---|---|---|
| `MAILINB_DATA_DIR` | `./data` (`/data` in the image) | Database and message files |
| `MAILINB_RETENTION_DAYS` | `7` | Delete messages older than N days; `0` keeps forever |
| `MAILINB_RETENTION_INTERVAL` | `1h` | How often retention runs |
| `MAILINB_SMTP_ADDR` | `:2525` | SMTP listen address |
| `MAILINB_SMTP_HOSTNAME` | `mailinb.local` | SMTP greeting name |
| `MAILINB_SMTP_MAX_MESSAGE_BYTES` | `26214400` | Max message size |
| `MAILINB_SMTP_MAX_RECIPIENTS` | `100` | Max recipients per message |
| `MAILINB_SMTP_ALLOW_INSECURE_AUTH` | `true` | Allow AUTH without TLS |
| `MAILINB_SMTP_TLS_CERT` / `_KEY` | – | Enable STARTTLS |
| `MAILINB_SMTP_PUBLIC_PORT` | port of `MAILINB_SMTP_ADDR` | SMTP port shown to admins |
| `MAILINB_ADMIN_USERNAME` | `admin` | Web admin login |
| `MAILINB_ADMIN_PASSWORD_HASH` | – | argon2id hash from `mailinb admin hash-password` (enables `/admin`) |
| `MAILINB_ADMIN_PASSWORD` | – | Plain admin password, ≥ 12 chars (alternative to the hash) |
| `MAILINB_ADMIN_SESSION_TTL` | `4h` | Admin session lifetime |
| `MAILINB_ADMIN_ALLOWED_IPS` | – | IPs/CIDRs allowed to use `/admin` |
| `MAILINB_HTTP_ADDR` | `:8025` | Webmail listen address |
| `MAILINB_SESSION_TTL` | `12h` | Webmail session lifetime |
| `MAILINB_COOKIE_SECURE` | `auto` | `auto`, `true` or `false` |
| `MAILINB_TRUST_PROXY` | `false` | Use the last `X-Forwarded-For` entry as client IP |
| `MAILINB_LOG_LEVEL` / `_FORMAT` | `info` / `json` | Logging |

## Development

Requires Go 1.26+ (or use the `golang:1.27-alpine` image).

```sh
go install github.com/mydvh/MailinB/cmd/mailinb@latest   # binary only

go test ./...
MAILINB_LOG_FORMAT=text go run ./cmd/mailinb serve
```

### CI/CD

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs on pushes to `master`, tags `v*` and pull requests:

1. **Lint and test** — `gofmt`, `go vet`, `go test -race`.
2. **Build and push image** — multi-arch (`linux/amd64`, `linux/arm64`) build pushed to GHCR.
   Pull requests build the image but do not push it.

Release: `git tag v0.1.0 && git push origin v0.1.0` → image tags `0.1.0` and `0.1`.

Without a local Go toolchain:

```sh
docker run --rm -v "$PWD:/src" -w /src golang:1.27-alpine go test ./...
```

### Layout

```
cmd/mailinb/          entry point: serve + admin CLI
internal/config/      MAILINB_* environment
internal/store/       SQLite + .eml blobs; every mail query is scoped by project ID
internal/smtpd/       SMTP server (go-smtp), AUTH PLAIN/LOGIN → project
internal/mailparse/   MIME parsing (enmime)
internal/web/         webmail + /admin: sessions, CSRF, templates, sandboxed HTML view
internal/retention/   periodic cleanup
internal/projects/    project/credential operations shared by CLI and web admin
internal/auth/        argon2id hashing, generated secrets, rate limiter
internal/e2e/         SMTP + HTTP tests, including cross-project isolation
```

### Backup (VM)

Stop-free backup of the volume:

```sh
docker run --rm -v mailinb_mailinb-data:/data -v "$PWD:/backup" alpine \
  sh -c 'apk add -q sqlite && sqlite3 /data/mailinb.db ".backup /backup/mailinb.db" && tar czf /backup/blobs.tgz -C /data blobs'
```
