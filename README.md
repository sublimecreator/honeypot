# honeypot

A tiny website that exists only to be found and probed by bots. You deploy it to Azure, leave it running, and study the attack traffic it collects.

Written for CS458 Web Security at Southern Oregon University, but it works in any Azure subscription.

## What it creates

Everything goes in one resource group, `cs458-honeypot`.

| Piece | What it does |
|---|---|
| Container app `honeypot` | Runs `site.py`. `GET /` returns one page; everything else returns `404`. It sleeps when nobody is visiting |
| Log Analytics workspace `honeypot-logs` | Stores one line of JSON per request, for 90 days |
| Alert `honeypot-burst` | Emails you when there are more than 5 requests in 5 minutes |

## Usage

In [Azure Cloud Shell](https://shell.azure.com) (Bash):

```bash
git clone https://github.com/sublimecreator/honeypot.git
cd honeypot
less Makefile        # read it before you run it
make deploy          # alerts go to the account you're signed in with
```

| Command | What it does |
|---|---|
| `make deploy` | Create everything. Safe to run again |
| `make url` | Show the web address |
| `make test` | Send 10 requests for missing pages, to trigger the alert |
| `make status` | Show the site, log retention and alert email |
| `make logs` | Show the latest 25 requests |
| `make top` | Show the most-probed paths |
| `make export` | Save every request to `honeypot-logs.json` |
| `make teardown` | Delete everything, including the logs |

Options: `make deploy EMAIL=you@example.com REGION=westus2`.

Azure emails you a link to verify your address the first time. You won't get alerts until you click it.

## Cost

Designed to stay inside Azure's monthly free allowances. Container Apps includes 180,000 vCPU-seconds free, which is about 200 hours awake at this size, and the site sleeps when nobody is visiting. Keep an eye on your budget anyway, and run `make teardown` when you're done.

## Rules

Don't scan, probe or attack any address that shows up in your logs. A bot that attacked you gives you no permission to attack back, and many of these addresses are other people's compromised machines.
