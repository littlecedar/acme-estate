# Testing acme-estate

This guide walks you through installing `acme-estate`, pointing it at an acme-proxy admin listener, and checking that it reports what you expect. It takes about 10 minutes.

## What you need

- A Linux or macOS machine that can reach the acme-proxy **admin** listener. This is often the acme-proxy host itself, where the listener is on `127.0.0.1:3001`.
- **Go 1.22 or newer.** Check with `go version`. If it's missing, install it from <https://go.dev/dl/>.
- An admin account with the **viewer** role. Ask your acme-proxy administrator for one. Don't use a full admin account for testing.

## 1. Install

```bash
go install github.com/littlecedar/acme-estate/cmd/acme-estate@latest
```

Make sure the Go bin folder is on your `PATH`, then confirm the install:

```bash
export PATH="$PATH:$(go env GOPATH)/bin"
acme-estate version
```

You should see `acme-estate` followed by a version number.

## 2. Tell it where to connect

Replace the URL and username with the ones you were given:

```bash
export ACME_ESTATE_BASE_URL=http://127.0.0.1:3001
export ACME_ESTATE_USERNAME=viewer
read -rsp 'Password: ' ACME_ESTATE_PASSWORD && export ACME_ESTATE_PASSWORD; echo
```

The last line asks for the password without showing it or saving it in your shell history.

If your account uses MFA, also set a current code just before each run:

```bash
read -rp 'MFA code: ' ACME_ESTATE_MFA_CODE && export ACME_ESTATE_MFA_CODE
```

## 3. Run the tests

Run each command, then check the result against the **Expected** column. After any command, `echo $?` shows its exit code.

| # | Command | Expected |
|---|---|---|
| 1 | `acme-estate check --expiring=false --failed-jobs=false` | Checks only `/health` and `/ready`, with no login. A healthy server prints `findings=0 failed=false` and exits `0`. |
| 2 | `acme-estate check` | Prints `signing in as ...`, then one line per expiring certificate or failed job, then a summary line. Exits `0` if nothing was found, `1` if anything was. |
| 3 | `acme-estate check --expiring-in 90 --fail-on none` | Shows more certificates (90-day window) but always exits `0`. |
| 4 | `acme-estate check --hide-superseded=false` | Can show certificates that were already renewed. The `hiddenSuperseded` count in step 2 tells you how many to expect. |
| 5 | `acme-estate check --json` | Prints a JSON report. Confirm it's valid with `acme-estate check --json \| python3 -m json.tool`. |
| 6 | `acme-estate check --quiet` | Prints only the finding lines, with no progress or summary. |

### Error cases

These should fail cleanly, with a clear message and exit code `2`:

| # | Command | Expected |
|---|---|---|
| 7 | `ACME_ESTATE_PASSWORD=wrong acme-estate check` | `check: login: ...` |
| 8 | `ACME_ESTATE_BASE_URL= acme-estate check` | `config: ACME_ESTATE_BASE_URL is required` |
| 9 | `acme-estate check --fail-on urgent` | `invalid --fail-on "urgent"` |

This one should report the problem as a finding, with exit code `1`:

| # | Command | Expected |
|---|---|---|
| 10 | `ACME_ESTATE_BASE_URL=http://127.0.0.1:1 acme-estate check` | `[CRITICAL] health ...` and `[CRITICAL] ready ...`, then `skipped authenticated checks` |

## 4. Report back

For each test, note whether it matched. If something didn't, send:

- the test number and the exact command
- the full output (remove any hostnames you don't want shared)
- the output of `acme-estate version`

Never include your password or MFA code. The tool doesn't print them, so its output is safe to share once you've checked the hostnames.

## Clean up

```bash
unset ACME_ESTATE_BASE_URL ACME_ESTATE_USERNAME ACME_ESTATE_PASSWORD ACME_ESTATE_MFA_CODE
rm "$(go env GOPATH)/bin/acme-estate"
```
