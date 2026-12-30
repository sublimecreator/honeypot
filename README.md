# CS458 honeypot

A tiny website that exists only to be found and probed by bots. You deploy it to
the cloud, leave it running for about a week, and study the attack traffic it
collects. Written for CS458 Web Security at Southern Oregon University.

Both versions deploy a small **virtual machine with its own public IP address**,
serve one page at `/` (and a `404` for everything else), write one line per
request to the cloud's logging service, and email you when more than 5 requests
arrive in 5 minutes. The public IP is the point: bots find hosts by scanning IP
ranges, so a VM with its own address gets probed within hours. A service behind a
shared load balancer and a hostname only (App Engine, Cloud Run, Azure Container
Apps) is never found, which is why both options use a VM.

## Pick your cloud

| Option | Folder | Use it if |
|---|---|---|
| **Google Cloud** | [`gcp/`](gcp/) | You have a GCP project and a coupon (the CS458 default) |
| **Microsoft Azure** | [`azure/`](azure/) | You are using Azure for Students instead |

Open the folder for your cloud and follow its `README.md`. Each is self-contained:
a `Makefile` you run in that cloud's browser Cloud Shell, plus the site and its
first-boot script.
