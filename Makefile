# CS458 honeypot on Azure. Run it in Azure Cloud Shell (Bash).
#
#   make deploy     create everything (takes a few minutes)
#   make url        show the honeypot's web address
#   make test       send 10 bad requests, to trigger the alert email
#   make status     show what's running
#   make logs       show the latest requests
#   make top        show the most-probed paths
#   make export     save every request to honeypot-logs.json
#   make teardown   delete everything
#
# Make prints each Azure command before running it, so you can see what it does.
# Options:  make deploy EMAIL=you@example.com REGION=westus2

SHELL := /bin/bash

RG     ?= cs458-honeypot
NAME   := honeypot
LOGS   := honeypot-logs
IMAGE  := mcr.microsoft.com/azurelinux/base/python:3.12
DAYS   := 90

# Alerts go to the account you're signed in with, unless you set EMAIL.
EMAIL  ?= $(shell az account show --query user.name -o tsv | sed 's/^live.com.//')

# Azure for Students only allows a few regions, listed in a policy. Use the first
# one, or westus2 if there's no such policy.
REGION ?= $(shell r=$$(az policy assignment list --query "[].parameters.listOfAllowedLocations.value[] | [0]" -o tsv 2>/dev/null); echo $${r:-westus2})

HOST         = $$(az containerapp show -g $(RG) -n $(NAME) --query properties.configuration.ingress.fqdn -o tsv)
WORKSPACE_ID = $$(az monitor log-analytics workspace show -g $(RG) -n $(LOGS) --query customerId -o tsv)
QUERY        = az monitor log-analytics query -w "$(WORKSPACE_ID)" -t P$(DAYS)D

.PHONY: help deploy check-email providers group workspace environment site alert url test status logs top export teardown

help:
	@sed -n '3,14p' Makefile | sed 's/^# \{0,1\}//'

deploy: check-email providers group workspace environment site alert
	@echo
	@echo "Your honeypot is live at https://$(HOST)/"
	@echo "Azure will email $(EMAIL) a link to verify the address. Click it, then run: make test"

check-email:
	@[[ "$(EMAIL)" == *@*.* ]] || { echo "Set an address for alerts: make deploy EMAIL=you@example.com"; exit 1; }

# Turn on the Azure services we use. New subscriptions start with them off.
providers:
	az provider register -n Microsoft.App --wait
	az provider register -n Microsoft.OperationalInsights --wait
	az provider register -n Microsoft.Insights --wait

# A resource group holds everything, so one delete removes it all.
group:
	az group create -n $(RG) -l $(REGION) -o none

# Where the logs go. The default is 30 days, which is shorter than the term.
workspace:
	az monitor log-analytics workspace create -g $(RG) -n $(LOGS) --retention-time $(DAYS) -o none

# The place containers run. It sends everything they print to the workspace.
# The workspace key is a secret, so it's looked up here and never printed.
environment:
	az containerapp env create -g $(RG) -n honeypot-env --logs-destination log-analytics \
	  --logs-workspace-id "$(WORKSPACE_ID)" \
	  --logs-workspace-key "$$(az monitor log-analytics workspace get-shared-keys -g $(RG) -n $(LOGS) --query primarySharedKey -o tsv)" \
	  -o none

# The website: a Python container. The code in site.py is passed in as the SITE
# variable, and Python runs it. With min-replicas 0 the site sleeps when nobody
# is visiting, which keeps it free.
site:
	az containerapp create -g $(RG) -n $(NAME) --environment honeypot-env --image $(IMAGE) \
	  --cpu 0.25 --memory 0.5Gi --min-replicas 0 --max-replicas 1 \
	  --ingress external --target-port 8080 \
	  --env-vars SITE="$$(cat site.py)" \
	  --command python3 --args="-cimport os; exec(os.environ['SITE'])" \
	  -o none

# Email you when there are more than 5 requests in 5 minutes. Nobody has a reason
# to visit this site, so a burst like that is almost certainly a bot.
alert:
	az monitor action-group create -g $(RG) -n honeypot-email --short-name honeypot \
	  --action email owner "$(EMAIL)" -o none
	az monitor metrics alert create -g $(RG) -n honeypot-burst \
	  --description "Honeypot: more than 5 requests in 5 minutes" \
	  --scopes "$$(az containerapp show -g $(RG) -n $(NAME) --query id -o tsv)" \
	  --condition "total Requests > 5" \
	  --window-size 5m --evaluation-frequency 1m --severity 3 \
	  --action "$$(az monitor action-group show -g $(RG) -n honeypot-email --query id -o tsv)" \
	  -o none

url:
	@echo "https://$(HOST)/"

test:
	@host=$(HOST); [[ -n "$$host" ]] || { echo "No honeypot found. Run: make deploy"; exit 1; }; \
	for i in {1..10}; do \
	  curl -s -m 60 -o /dev/null -w "%{http_code} /test-probe-$$i\n" "https://$$host/test-probe-$$i"; \
	done
	@echo "You should get an alert email within about 10 minutes."

status:
	az containerapp show -g $(RG) -n $(NAME) --query "{site:name, state:properties.runningStatus, host:properties.configuration.ingress.fqdn}" -o table
	az monitor log-analytics workspace show -g $(RG) -n $(LOGS) --query "{logs:name, days:retentionInDays}" -o table
	az monitor action-group show -g $(RG) -n honeypot-email --query "{alerts:name, email:emailReceivers[0].emailAddress}" -o table

logs:
	$(QUERY) --analytics-query "$$(cat queries/requests.kql) | take 25" -o table

top:
	$(QUERY) --analytics-query "$$(cat queries/top.kql)" -o table

export:
	$(QUERY) --analytics-query "$$(cat queries/requests.kql)" -o json > honeypot-logs.json
	@echo "$$(grep -c '"status"' honeypot-logs.json) requests saved. To download: download honeypot-logs.json"

teardown:
	@echo "This deletes the honeypot AND its logs. Run 'make export' first if you still need them."
	az group delete -n $(RG)
