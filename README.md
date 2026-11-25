# honeypot

A tiny website for Google Cloud Run that exists only to be found and probed by bots. You deploy it, leave it running, and study the attack traffic it collects.

Written for CS458 Web Security at Southern Oregon University, but it works in any Google Cloud project.

## What it creates

| Piece | What it does |
|---|---|
| Cloud Run service `honeypot` | Serves one page at `/`. Every other path returns `404`; `POST /` returns `405` |
| Log-based metric `honeypot_warnings` | Counts request logs with severity `WARNING`. Cloud Run gives every 4xx response that severity |
| Alert policy + email channel | Emails you when there are more than 5 warnings in 60 seconds, a burst no human visitor makes |
| Log retention: 90 days | Raises the project's `_Default` log bucket from 30 to 90 days, so a term's worth of logs survives |

The service runs at most one instance with 256 MB of memory. A site this small, with this little traffic, should stay within Cloud Run's free tier. Retention beyond 30 days is billed per GiB, and a honeypot logs kilobytes.

## Usage

In [Google Cloud Shell](https://shell.cloud.google.com), with your project selected:

```bash
git clone https://github.com/sublimecreator/honeypot.git
cd honeypot
less honeypot.sh                     # read it before you run it
bash honeypot.sh deploy              # alerts go to your gcloud account's email
```

| Command | What it does |
|---|---|
| `bash honeypot.sh deploy [email]` | Deploy everything. The email defaults to your gcloud account |
| `bash honeypot.sh test` | Send 10 requests for missing pages, to trigger the alert |
| `bash honeypot.sh status` | Show the URL, metric, alert and log retention |
| `bash honeypot.sh logs [n]` | Show the last *n* requests (default 25) |
| `bash honeypot.sh export` | Save every request log to `honeypot-logs.json` |
| `bash honeypot.sh teardown` | Delete everything this script created and reset retention to 30 days |

Set `REGION` to deploy somewhere other than `us-west1`, e.g. `REGION=us-central1 bash honeypot.sh deploy`.

## Rules

Don't scan, probe or attack any address that shows up in your logs. A bot that attacked you gives you no permission to attack back, and many of these addresses are other people's compromised machines.
