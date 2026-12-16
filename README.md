<p align="center">
<img src="assets/little-cedar-group.png" alt="Little Cedar Group" width="220" />
</p>

# acme-estate

[![CI](https://github.com/littlecedar/acme-estate/actions/workflows/ci.yml/badge.svg)](https://github.com/littlecedar/acme-estate/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/go-1.22%2B-00ADD8?logo=go)](go.mod)
[![License: AGPL v3](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)

**Health checks for an [acme-proxy](https://github.com/esnet/acme-proxy) deployment, in one command.**

`acme-estate` asks an acme-proxy admin listener four questions and turns the answers into findings with a severity:

- Is the service up?
- Is its database reachable?
- Which certificates expire soon?
- Have any background jobs failed?

It exits non-zero when something needs attention, so you can run it from a systemd timer, cron or a CI job and get alerted before a certificate lapses.

```console
$ acme-estate check
checking https://acme-admin.example.internal:3001
signing in as viewer
[HIGH] expiring certificate for wiki.example.internal expires in 5 day(s)
[MODERATE] expiring certificate for git.example.internal expires in 12 day(s)
findings=2 failed=true failOn=low expiringWindowDays=14 expiringTotal=2 hiddenSuperseded=3
```

## Why

An internal ACME endpoint removes the need to open port 80 or hand out DNS API keys, but it also becomes something you have to watch. If renewals start failing quietly, you find out when a service's certificate expires. `acme-estate` is a small, read-only check that catches that early.

It only talks to the **admin listener**. It never needs your public ACME directory, CA keys, EAB secrets or database files.

## What it checks

| Check | Admin endpoint | Finding kind | Severity |
|---|---|---|---|
| Service is up | `GET /health` | `health` | critical |
| Database is reachable | `GET /ready` | `ready` | critical |
| Certificates expiring soon | `GET /api/expiring` | `expiring` | by days left: ≤3 critical, ≤7 high, ≤14 moderate, else low |
| Failed background jobs | `GET /api/jobs?status=failed` | `job_failed` | high |
| Audit failures over a limit (opt-in) | `GET /api/audit?outcome=failure` | `audit_failures` | moderate |

`/health` and `/ready` are checked first and need no login. If either fails, the tool reports it and skips the signed-in checks.

Certificates that have already been replaced by a newer order are hidden by default (`--hide-superseded`).

## Install

With Go 1.22 or newer:

```bash
go install github.com/littlecedar/acme-estate/cmd/acme-estate@latest
```

The binary is placed in `$(go env GOPATH)/bin`, usually `~/go/bin`.

Or build from source:

```bash
git clone https://github.com/littlecedar/acme-estate.git
cd acme-estate
go build -o acme-estate ./cmd/acme-estate
```

## Quick start

1. Create a dedicated admin account with the **viewer** role for monitoring.
2. Set the connection details:

   ```bash
   export ACME_ESTATE_BASE_URL=http://127.0.0.1:3001
   export ACME_ESTATE_USERNAME=viewer
   read -rsp 'Password: ' ACME_ESTATE_PASSWORD && export ACME_ESTATE_PASSWORD; echo
   ```

   Or copy [`.env.example`](.env.example) to `.env`, fill it in, and load it with `set -a; . ./.env; set +a`.

3. Run the check:

   ```bash
   acme-estate check
   ```

For a step-by-step walkthrough, see [TESTING.md](TESTING.md).

## Configuration

Settings come from environment variables, so passwords never appear on the command line.

| Variable | Required | Description |
|---|---|---|
| `ACME_ESTATE_BASE_URL` | yes | Admin listener URL, e.g. `http://127.0.0.1:3001` |
| `ACME_ESTATE_USERNAME` | for signed-in checks | Operator username (use a viewer account) |
| `ACME_ESTATE_PASSWORD` | for signed-in checks | Operator password |
| `ACME_ESTATE_MFA_CODE` | if the account has MFA | One-time TOTP or recovery code, for manual runs |
| `ACME_ESTATE_INSECURE_SKIP_VERIFY` | no | `true` skips TLS verification. Lab use only. |

Username and password are not needed if you only run `--health` and `--ready`.

## Usage

```bash
# Everything, with defaults: 14-day window, fail on any finding
acme-estate check

# Alert only on high or critical problems, with a 30-day window
acme-estate check --expiring-in 30 --fail-on high

# Machine-readable output for scripts and dashboards
acme-estate check --json

# Just the findings, nothing else
acme-estate check --quiet

# Liveness only, no login
acme-estate check --expiring=false --failed-jobs=false
```

### Flags

| Flag | Default | Description |
|---|---|---|
| `--expiring-in N` | `14` | Expiry window in days |
| `--fail-on LEVEL` | `low` | Exit 1 if any finding is at or above `none`, `info`, `low`, `moderate`, `high` or `critical` |
| `--hide-superseded` | `true` | Hide certificates already replaced by a newer order. Use `--hide-superseded=false` to show them. |
| `--health`, `--ready` | `true` | Probe `/health` and `/ready` |
| `--expiring` | `true` | Check expiring certificates |
| `--failed-jobs` | `true` | Check failed background jobs |
| `--audit-failure-limit N` | `0` (off) | Report when audit failure events exceed `N` |
| `--json` | `false` | Print one JSON report to stdout |
| `--quiet` | `false` | Print findings only |

To turn a check off, use `=false`, for example `--failed-jobs=false`.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Check completed and nothing met `--fail-on` |
| `1` | At least one finding met `--fail-on` |
| `2` | Usage, configuration, login or connection error |

### JSON output

```json
{
  "findings": [
    {
      "severity": "high",
      "kind": "expiring",
      "summary": "certificate for wiki.example.internal expires in 5 day(s)",
      "details": {
        "certSerial": "4a1f",
        "notAfter": "2026-12-20T00:00:00Z",
        "orderId": "ord-7f2c",
        "profile": "internal"
      }
    }
  ],
  "findingCount": 1,
  "failed": true,
  "failOn": "low",
  "expiringDays": 14,
  "expiringTotal": 1,
  "expiringHidden": 3
}
```

`authSkipped: true` appears when `/health` or `/ready` failed and the signed-in checks were skipped.

## Running on a schedule

The admin listener is usually bound to loopback or a management network, so run the check on a host that can reach it.

- **systemd timer:** [`examples/systemd/`](examples/systemd/) has a oneshot service and a daily timer that read credentials from a root-owned `EnvironmentFile`.
- **GitHub Actions:** [`examples/github-estate-check.yml`](examples/github-estate-check.yml) runs a daily check on a self-hosted runner, using repository secrets.
- **Ansible / MASH hosts:** [`examples/mash-notes.md`](examples/mash-notes.md) has notes for hosts managed with [mash-playbook](https://github.com/mother-of-all-self-hosting/mash-playbook).

## Security notes

- Use a **viewer** account. The tool only reads.
- Keep credentials in environment variables, a `0640` `EnvironmentFile`, or your CI secret store. `.env` is gitignored.
- Don't expose the admin listener on the same public entrypoint as ACME traffic.
- `ACME_ESTATE_INSECURE_SKIP_VERIFY=true` is for lab self-signed certificates only.
- Only point this tool at deployments you are allowed to operate.

## Development

```bash
go test -race ./...
go vet ./...
gofmt -l .
```

Set the version at build time:

```bash
go build -ldflags "-X main.version=v0.1.0" -o acme-estate ./cmd/acme-estate
```

Project layout:

```text
cmd/acme-estate/    CLI entry point and flags
internal/config/    environment loading
internal/client/    admin API client: session, CSRF, paging
internal/check/     checks, severities and --fail-on
examples/           systemd, GitHub Actions and MASH notes
```

Issues and pull requests are welcome.

## License

[GNU Affero General Public License v3.0 or later](LICENSE).
