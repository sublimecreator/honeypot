# CS458 honeypot on Google Cloud: a small VM with its own IP address.
# Run it in Google Cloud Shell (Bash).
#
#   make deploy     create everything (takes a few minutes)
#   make url        show the honeypot's web address
#   make test       send 10 bad requests, to trigger the alert email
#   make status     show what's running
#   make logs       show the latest requests
#   make top        show the most-probed paths
#   make export     save every request to honeypot-logs.json
#   make stop       delete the VM but keep the logs, so it stops costing money
#   make teardown   delete everything
#
# Make prints each gcloud command before running it. Options:
#   make deploy EMAIL=you@example.com ZONE=us-central1-b

SHELL := /bin/bash

PROJECT ?= $(shell gcloud config get-value project 2>/dev/null)
ZONE    ?= us-west1-b
MACHINE ?= e2-micro
EMAIL   ?= $(shell gcloud config get-value account 2>/dev/null)
NAME     = honeypot

IP = $$(gcloud compute instances describe $(NAME) --zone $(ZONE) --format='get(networkInterfaces[0].accessConfigs[0].natIP)' 2>/dev/null)
LOGREAD = gcloud logging read 'logName="projects/$(PROJECT)/logs/honeypot"' --freshness=90d --order=desc --limit=1000 --format=json

.PHONY: help check deploy apis firewall vm metric alert url test status logs top export stop teardown

help:
	@sed -n '4,15p' Makefile | sed 's/^# \{0,1\}//'

check:
	@[ -n "$(PROJECT)" ] || { echo "No project set. Run: gcloud config set project YOUR_PROJECT_ID"; exit 1; }
	@[[ "$(EMAIL)" == *@*.* ]] || { echo "Set an address for alerts: make deploy EMAIL=you@example.com"; exit 1; }

deploy: check apis firewall vm metric alert
	@echo
	@echo "Your honeypot is live at http://$(IP)/  (give it 2 minutes to start)"
	@echo "Confirm the alert email if Google Cloud asks, then run: make test"

# Turn on the services we use.
apis:
	gcloud services enable compute.googleapis.com logging.googleapis.com monitoring.googleapis.com -q

# Let the Internet reach the website on port 80, and nothing else.
firewall:
	@gcloud compute firewall-rules describe honeypot-web >/dev/null 2>&1 \
	  && echo "firewall rule honeypot-web already exists" \
	  || gcloud compute firewall-rules create honeypot-web --allow tcp:80 \
	       --target-tags honeypot --source-ranges 0.0.0.0/0 --direction INGRESS -q

# The VM. Its first-boot script is startup.sh, with site.py packed inside. The VM
# writes each request to Cloud Logging using its own service account; nobody logs
# in to it. e2-micro in a free-tier zone keeps the cost near zero.
vm:
	@set -e -o pipefail; umask 077; tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	if gcloud compute instances describe $(NAME) --zone $(ZONE) >/dev/null 2>&1; then \
	  echo "VM $(NAME) already exists"; exit 0; fi; \
	{ echo '#!/bin/bash'; echo "SITE_B64='$$(base64 -w0 site.py)'"; cat startup.sh; } > "$$tmp/startup.sh"; \
	echo "gcloud compute instances create $(NAME) --zone $(ZONE) --machine-type $(MACHINE) ..."; \
	gcloud compute instances create $(NAME) --zone $(ZONE) --machine-type $(MACHINE) \
	  --image-family debian-12 --image-project debian-cloud \
	  --tags honeypot --scopes logging-write,monitoring-write \
	  --metadata-from-file startup-script="$$tmp/startup.sh" -q

# Count honeypot requests, for the alert.
metric:
	@gcloud logging metrics describe honeypot_requests >/dev/null 2>&1 \
	  && echo "log metric honeypot_requests already exists" \
	  || gcloud logging metrics create honeypot_requests \
	       --description="Honeypot requests" \
	       --log-filter='logName="projects/$(PROJECT)/logs/honeypot"' -q

# Email you when there are more than 5 requests in 5 minutes.
alert:
	@ch=$$(gcloud beta monitoring channels list --filter='displayName="honeypot-email"' --format='value(name)' 2>/dev/null | head -1); \
	if [ -z "$$ch" ]; then \
	  ch=$$(gcloud beta monitoring channels create --display-name="honeypot-email" --type=email \
	        --channel-labels=email_address="$(EMAIL)" --format='value(name)'); fi; \
	if gcloud alpha monitoring policies list --filter='displayName="honeypot-burst"' --format='value(name)' 2>/dev/null | grep -q .; then \
	  echo "alert policy honeypot-burst already exists"; exit 0; fi; \
	tmp=$$(mktemp); \
	printf '%s' '{"displayName":"honeypot-burst","combiner":"OR","conditions":[{"displayName":"more than 5 requests in 5 minutes","conditionThreshold":{"filter":"metric.type=\"logging.googleapis.com/user/honeypot_requests\" resource.type=\"global\"","aggregations":[{"alignmentPeriod":"300s","perSeriesAligner":"ALIGN_SUM"}],"comparison":"COMPARISON_GT","thresholdValue":5,"duration":"0s","trigger":{"count":1}}}],"notificationChannels":["'"$$ch"'"]}' > "$$tmp"; \
	gcloud alpha monitoring policies create --policy-from-file="$$tmp" -q; rm -f "$$tmp"

url:
	@echo "http://$(IP)/"

test:
	@ip=$(IP); [ -n "$$ip" ] || { echo "No honeypot found. Run: make deploy"; exit 1; }; \
	for i in $$(seq 1 10); do \
	  curl -s -m 10 -o /dev/null -w "%{http_code} /test-probe-$$i\n" "http://$$ip/test-probe-$$i"; \
	done; \
	echo "You should get an alert email within about 10 minutes."

status:
	@gcloud compute instances describe $(NAME) --zone $(ZONE) \
	  --format='table(name,status,machineType.basename(),networkInterfaces[0].accessConfigs[0].natIP)' 2>/dev/null \
	  || echo "No VM. Run: make deploy"
	@echo "Alerts go to: $(EMAIL)"

logs:
	@$(LOGREAD) | python3 logs.py latest

top:
	@$(LOGREAD) | python3 logs.py top

export:
	@$(LOGREAD) | python3 logs.py export
	@echo "In Cloud Shell, download it with: cloudshell download honeypot-logs.json"

# Delete the VM (its IP goes with it). Logs stay in Cloud Logging, so make logs,
# make top and make export still work.
stop:
	-gcloud compute instances delete $(NAME) --zone $(ZONE) -q
	@echo "The honeypot is off. Your logs are safe: make logs, make top and make export still work."

# Delete the VM, firewall rule, metric and alert. Log entries already written stay
# in Cloud Logging until their retention expires.
teardown:
	-gcloud compute instances delete $(NAME) --zone $(ZONE) -q
	-gcloud compute firewall-rules delete honeypot-web -q
	-gcloud logging metrics delete honeypot_requests -q
	-gcloud alpha monitoring policies list --filter='displayName="honeypot-burst"' --format='value(name)' 2>/dev/null | xargs -r -I{} gcloud alpha monitoring policies delete {} -q
	-gcloud beta monitoring channels list --filter='displayName="honeypot-email"' --format='value(name)' 2>/dev/null | xargs -r -I{} gcloud beta monitoring channels delete {} -q --force
	@echo "Deleted. Any log entries already written expire on their own."
