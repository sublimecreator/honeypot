# CS458 honeypot on Azure: a small VM with its own IP address.
# Run it in Azure Cloud Shell (Bash).
#
#   make deploy     create everything (takes a few minutes)
#   make url        show the honeypot's web address
#   make test       send 10 bad requests, to trigger the alert email
#   make status     show what's running
#   make logs       show the latest requests
#   make top        show the most-probed paths
#   make export     save every request to honeypot-logs.json
#   make stop       remove the VM but keep the logs, so it stops costing money
#   make teardown   delete everything, including the logs
#
# Make prints each Azure command before running it, so you can see what it does.
# Options:  make deploy EMAIL=you@example.com REGION=westus2

SHELL := /bin/bash

RG     ?= cs458-honeypot-vm
SIZE   ?= Standard_B2ats_v2

# Storage names must be unique in all of Azure, so build one from your subscription.
STORE  = $(eval STORE := hp$(shell echo "$$(az account show --query id -o tsv)$(RG)" | sha256sum | cut -c1-16))$(STORE)

# Alerts go to the account you're signed in with, unless you set EMAIL.
EMAIL  ?= $(shell az account show --query user.name -o tsv | sed 's/^live.com.//')

# Azure for Students only allows a few regions, listed in a policy. Use the first
# one, or westus2 if there's no such policy.
REGION ?= $(shell r=$$(az policy assignment list --query "[].parameters.listOfAllowedLocations.value[] | [0]" -o tsv 2>/dev/null); echo $${r:-westus2})

IP      = $$(az vm show -d -g $(RG) -n honeypot --query publicIps -o tsv)
KEY     = $$(az storage account keys list -g $(RG) -n $(STORE) --query "[0].value" -o tsv)

.PHONY: help deploy check-email providers group storage vm web alert url test status logs top export stop teardown fetch

help:
	@sed -n '4,16p' Makefile | sed 's/^# \{0,1\}//'

deploy: check-email providers group storage vm web alert
	@echo
	@echo "Your honeypot is live at http://$(IP)/  (give it 2 minutes to start)"
	@echo "Azure will email $(EMAIL) a link to verify the address. Click it, then run: make test"

check-email:
	@[[ "$(EMAIL)" == *@*.* ]] || { echo "Set an address for alerts: make deploy EMAIL=you@example.com"; exit 1; }

# Turn on the Azure services we use. New subscriptions start with them off.
providers:
	az provider register -n Microsoft.Compute --wait
	az provider register -n Microsoft.Network --wait
	az provider register -n Microsoft.Storage --wait
	az provider register -n Microsoft.Insights --wait

# A resource group holds everything, so one delete removes it all.
group:
	az group create -n $(RG) -l $(REGION) -o none

# Where the logs go. It's private: nobody can read it without your account.
storage:
	az storage account create -g $(RG) -n $(STORE) --sku Standard_LRS --min-tls-version TLS1_2 --allow-blob-public-access false -o none
	@az storage container create --account-name $(STORE) --account-key "$(KEY)" -n logs -o none

# The VM. Its first-boot script is setup.sh, with site.py packed inside.
# The VM gets a SAS token that can only add to the log, not read or delete it.
# Nobody logs in to this machine, so its SSH key is thrown away.
vm:
	@set -e -o pipefail; umask 077; tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	sas=$$(az storage container generate-sas --account-name $(STORE) --account-key "$(KEY)" -n logs \
	  --permissions ac --https-only --expiry $$(date -u -d '+120 days' +%Y-%m-%dT%H:%MZ) -o tsv); \
	{ echo '#!/bin/bash'; echo "LOG_URL='https://$(STORE).blob.core.windows.net/logs?$$sas'"; \
	  echo "SITE='$$(base64 -w0 site.py)'"; cat setup.sh; } > "$$tmp/first-boot.sh"; \
	ssh-keygen -q -t rsa -b 3072 -N '' -f "$$tmp/key"; \
	echo "az vm create -g $(RG) -n honeypot --size $(SIZE) --image Ubuntu2404 ..."; \
	az vm create -g $(RG) -n honeypot --size $(SIZE) --image Ubuntu2404 \
	  --storage-sku Standard_LRS --os-disk-delete-option Delete --nic-delete-option Delete \
	  --public-ip-sku Standard --nsg honeypot-nsg --nsg-rule NONE \
	  --admin-username azureuser --ssh-key-values "$$tmp/key.pub" \
	  --custom-data "$$tmp/first-boot.sh" -o none

# Let the Internet reach the website, and nothing else on the machine.
web:
	az network nsg rule create -g $(RG) --nsg-name honeypot-nsg -n web --priority 100 \
	  --access Allow --protocol Tcp --destination-port-ranges 80 -o none

# Email you when there are more than 5 requests in 5 minutes. Each request adds one
# line to the log, so count the lines being added ("AppendBlock").
alert:
	az monitor action-group create -g $(RG) -n honeypot-email --short-name honeypot \
	  --action email owner "$(EMAIL)" -o none
	az monitor metrics alert create -g $(RG) -n honeypot-burst \
	  --description "Honeypot: more than 5 requests in 5 minutes" \
	  --scopes "$$(az storage account show -g $(RG) -n $(STORE) --query id -o tsv)/blobServices/default" \
	  --condition "total Transactions > 5 where ApiName includes AppendBlock" \
	  --window-size 5m --evaluation-frequency 1m --severity 3 \
	  --action "$$(az monitor action-group show -g $(RG) -n honeypot-email --query id -o tsv)" \
	  -o none

url:
	@echo "http://$(IP)/"

test:
	@ip=$(IP); [[ -n "$$ip" ]] || { echo "No honeypot found. Run: make deploy"; exit 1; }; \
	for i in {1..10}; do \
	  curl -s -m 10 -o /dev/null -w "%{http_code} /test-probe-$$i\n" "http://$$ip/test-probe-$$i"; \
	done
	@echo "You should get an alert email within about 10 minutes."

status:
	az vm show -d -g $(RG) -n honeypot --query "{vm:name, state:powerState, ip:publicIps, size:hardwareProfile.vmSize}" -o table
	az monitor action-group show -g $(RG) -n honeypot-email --query "{alerts:name, email:emailReceivers[0].emailAddress}" -o table

# Copy the log files here, into logs/.
fetch:
	@mkdir -p logs
	@az storage blob download-batch --account-name $(STORE) --account-key "$(KEY)" -s logs -d logs --overwrite --no-progress -o none

logs: fetch
	@python3 logs.py latest

top: fetch
	@python3 logs.py top

export: fetch
	@python3 logs.py export

# A stopped VM still pays for its disk and IP address, so remove all three. The logs
# are in the storage account, not on the VM, so they stay.
stop:
	az vm delete -g $(RG) -n honeypot --yes -o none
	az network public-ip delete -g $(RG) -n honeypotPublicIP
	@echo "The honeypot is off. Your logs are safe: make logs, make top and make export still work."
	@echo "When your report is done, run: make teardown"

teardown:
	@echo "This deletes the honeypot AND its logs. Run 'make export' first if you still need them."
	az group delete -n $(RG)
