# Running beside a MASH-managed host

[MASH](https://github.com/mother-of-all-self-hosting/mash-playbook) orchestrates Docker services (often with Traefik). acme-proxy may sit on that same estate as your internal ACME endpoint.

These notes are generic — no hostnames, credentials, or inventory paths from a private deploy.

## Reachability

- Prefer checking from the **same host** (or same Docker network) as the admin listener so `ACME_ESTATE_BASE_URL=http://127.0.0.1:3001` (or the container service name) works without exposing admin publicly.
- If admin is loopback-only, run `acme-estate` via systemd timer on that host, or SSH from a bastion and run the binary there.
- Do **not** publish the admin port on the Traefik entrypoint used for public ACME traffic.

## Secrets

Keep operator passwords out of `vars.yml` committed to git. Use Ansible Vault, a secrets manager, or a root-owned `EnvironmentFile` as in `examples/systemd/`.

## Operator account

Create a dedicated admin user with the **viewer** role for monitoring. Avoid recycling a human `admin` account for timers/CI.

## Optional: wire into playbook ops

A thin wrapper role can:

1. Install the `acme-estate` binary (release artifact or `go install`)
2. Template `/etc/acme-estate/env` from vaulted variables
3. Install the systemd unit + timer from `examples/systemd/`

That role belongs in your **private** ops playbooks, not in this public repo.
