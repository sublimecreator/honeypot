# Honeypot on Google Cloud

A one-page website on a small **Compute Engine** VM with its own public IP, so
bots can find it. Every request becomes one line in **Cloud Logging**, and an
alert emails you when a burst arrives. Deploy it, leave it about a week, save the
log, then tear it down.

## Before you start

- A Google Cloud **project** with billing linked (your **$50 coupon**).
- Run everything in **Google Cloud Shell**: <https://shell.cloud.google.com>.

Point Cloud Shell at your project first:

```bash
gcloud config set project YOUR_PROJECT_ID
```

## Usage

```bash
git clone https://github.com/sublimecreator/honeypot.git
cd honeypot/gcp
less Makefile        # read it before you run it
make deploy          # alerts go to the account you are signed in with
```

| Command | What it does |
|---|---|
| `make deploy` | Create everything. Safe to run again |
| `make url` | Show the web address |
| `make test` | Send 10 requests for missing pages, to trigger the alert |
| `make status` | Show the VM and the alert email |
| `make logs` | Show the latest 25 requests |
| `make top` | Show the most-probed paths |
| `make export` | Save every request to `honeypot-logs.json` |
| `make stop` | Delete the VM (keeps the logs in Cloud Logging) |
| `make teardown` | Delete the VM, firewall rule, metric and alert |

Options: `make deploy EMAIL=you@example.com ZONE=us-central1-b`.

## What it creates

| Piece | What it does |
|---|---|
| VM `honeypot` | `e2-micro`, Debian, with an external IP. Runs `site.py` on port 80 as a locked-down `systemd` service |
| Firewall rule `honeypot-web` | Allows inbound TCP 80 to the VM's tag, so the Internet can reach it |
| Cloud Logging log `honeypot` | One structured entry per request. The VM writes them with its own service account |
| Log metric `honeypot_requests` + alert `honeypot-burst` | Emails you when there are more than 5 requests in 5 minutes |

## Cost

`e2-micro` is in Google Cloud's Always Free tier in `us-west1`, `us-central1` and
`us-east1` (the default zone here is `us-west1-b`). The external IP carries a small
charge (a few cents a day), so a one-week run costs under a dollar against your
coupon. `make stop` or `make teardown` ends it.

Nobody logs in to the VM, and the log lives in Cloud Logging, not on the disk, so
`make stop` removes the VM while `make logs`, `make top` and `make export` keep
working.
