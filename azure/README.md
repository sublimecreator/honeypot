# Honeypot on Microsoft Azure

A one-page website on a small **Azure VM** with its own public IP, so bots can
find it. Every request becomes one line of JSON in **Azure Storage**, and an
alert emails you when a burst arrives. Deploy it, leave it about a week, save the
log, then tear it down.

## Before you start

- An **Azure for Students** subscription (the $100 `.edu` credit, no card).
- Run everything in **Azure Cloud Shell** (Bash): <https://shell.azure.com>.

Check you are in the right subscription first:

```bash
az account show --query "{subscription:name, user:user.name}" -o table
```

## Usage

```bash
git clone https://github.com/sublimecreator/honeypot.git
cd honeypot/azure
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
| `make stop` | Delete the VM and its IP (keeps the logs in Storage) |
| `make teardown` | Delete the resource group, including the logs |

Options: `make deploy EMAIL=you@example.com REGION=westus2`.

## What it creates

Everything goes in one resource group, `cs458-honeypot-vm`, so one delete removes
it all.

| Piece | What it does |
|---|---|
| VM `honeypot` | Ubuntu, with a public IP. Runs `site.py` on port 80 as a locked-down `systemd` service |
| Network security group rule | Allows inbound TCP 80, so the Internet can reach it |
| Storage account + `logs` container | One JSON line per request, one file per day. The VM holds an append-only SAS token, so it can add to the log but not read or delete it |
| Action group + metric alert `honeypot-burst` | Emails you when there are more than 5 requests in 5 minutes |

Nobody logs in to the VM, and the log lives in Storage, not on the disk, so
`make stop` removes the VM while `make logs`, `make top` and `make export` keep
working.
