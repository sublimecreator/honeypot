#!/usr/bin/env bash
# CS458 Web Security: honeypot on Google Cloud Run.
#
# Deploys a tiny site that does nothing but get probed by bots. It also sets up:
#   - a log-based metric counting Cloud Run request logs with severity WARNING (4xx)
#   - an alert that emails you when there are more than 5 in 60 seconds
#   - 90-day log retention, so the logs survive until the session 19 analysis
#
# Run it in Google Cloud Shell, in the project you made for this class:
#   bash honeypot.sh deploy [email]   deploy everything (email defaults to your gcloud account)
#   bash honeypot.sh test             send 10 bad requests to trigger the alert
#   bash honeypot.sh status           show the URL, metric and alert
#   bash honeypot.sh logs [n]         show the last n probes (default 25)
#   bash honeypot.sh export           save every request log to honeypot-logs.json
#   bash honeypot.sh teardown         delete everything this script created
#
# Source: https://github.com/sublimecreator/honeypot

set -euo pipefail

SERVICE="honeypot"
REGION="${REGION:-us-west1}"
METRIC="honeypot_warnings"
POLICY_NAME="CS458 honeypot: more than 5 warnings in 60s"
CHANNEL_NAME="CS458 honeypot alerts"
RETENTION_DAYS=90
WORKDIR="${HOME}/.cs458-honeypot"

die()  { echo "ERROR: $*" >&2; exit 1; }
info() { echo "==> $*"; }

project() {
  local p
  p="$(gcloud config get-value project 2>/dev/null || true)"
  [[ -n "$p" && "$p" != "(unset)" ]] || die "no project set. Run: gcloud config set project YOUR_PROJECT_ID"
  echo "$p"
}

# `gcloud monitoring policies` was alpha-only for years; use GA if this gcloud has it.
policies_cmd() {
  if gcloud monitoring policies --help >/dev/null 2>&1; then echo "gcloud monitoring policies"
  else echo "gcloud alpha monitoring policies"; fi
}
channels_cmd() {
  if gcloud monitoring channels --help >/dev/null 2>&1; then echo "gcloud monitoring channels"
  else echo "gcloud beta monitoring channels"; fi
}

log_filter() {
  local p="$1"
  printf '%s' "resource.type=\"cloud_run_revision\" AND resource.labels.service_name=\"${SERVICE}\" AND logName=\"projects/${p}/logs/run.googleapis.com%2Frequests\""
}

# Cloud Run gives a service two URLs; the newer, deterministic one is listed first in
# the run.googleapis.com/urls annotation, and it's the one `gcloud run deploy` prints.
service_url() {
  local urls
  urls="$(gcloud run services describe "$SERVICE" --region "$REGION" \
    --format='value(metadata.annotations."run.googleapis.com/urls")' 2>/dev/null || true)"
  if [[ "$urls" == '["'* ]]; then
    urls="${urls#\[\"}"
    echo "${urls%%\"*}"
  else
    gcloud run services describe "$SERVICE" --region "$REGION" --format='value(status.url)' 2>/dev/null || true
  fi
}

write_app() {
  rm -rf "$WORKDIR"
  mkdir -p "$WORKDIR"
  cat > "$WORKDIR/requirements.txt" <<'EOF'
flask==3.0.3
gunicorn==22.0.0
EOF
  # Cloud Run's Python buildpack runs `gunicorn main:app` when gunicorn is listed.
  cat > "$WORKDIR/main.py" <<'EOF'
"""CS458 honeypot. One page; every other path is a 404 that Cloud Run logs as WARNING."""
from flask import Flask

app = Flask(__name__)

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Welcome</title></head>
<body style="font-family: system-ui, sans-serif; max-width: 40rem; margin: 4rem auto;">
<h1>Welcome</h1>
<p>This site is under construction.</p>
</body></html>"""


@app.get("/")
def index():
    return PAGE
EOF
  cat > "$WORKDIR/Procfile" <<'EOF'
web: gunicorn --bind :$PORT --workers 1 --threads 4 main:app
EOF
}

cmd_deploy() {
  local p email url channel policy_file pc cc
  p="$(project)"
  email="${1:-$(gcloud config get-value account 2>/dev/null)}"
  [[ "$email" == *@* ]] || die "give an email address: bash honeypot.sh deploy you@example.com"
  info "Project: $p   Region: $REGION   Alerts to: $email"

  info "Enabling APIs (first time takes a minute)"
  gcloud services enable run.googleapis.com cloudbuild.googleapis.com \
    artifactregistry.googleapis.com logging.googleapis.com monitoring.googleapis.com --quiet

  info "Writing the app to $WORKDIR"
  write_app

  info "Deploying to Cloud Run (builds a container; takes 2-4 minutes)"
  gcloud run deploy "$SERVICE" --source "$WORKDIR" --region "$REGION" \
    --allow-unauthenticated --max-instances 1 --memory 256Mi --cpu 1 --quiet
  url="$(service_url)"

  info "Creating log-based metric $METRIC (Cloud Run marks 4xx responses as WARNING)"
  local filter
  filter="$(log_filter "$p") AND severity=WARNING"
  if gcloud logging metrics describe "$METRIC" >/dev/null 2>&1; then
    gcloud logging metrics update "$METRIC" --log-filter="$filter" --quiet
  else
    gcloud logging metrics create "$METRIC" \
      --description="CS458 honeypot: Cloud Run requests with severity WARNING" \
      --log-filter="$filter" --quiet
  fi

  info "Keeping logs for $RETENTION_DAYS days (the default is 30, which is shorter than the term)"
  gcloud logging buckets update _Default --location=global \
    --retention-days="$RETENTION_DAYS" --quiet \
    || echo "    WARNING: could not change log retention. Run 'bash honeypot.sh export' every few weeks instead."

  pc="$(policies_cmd)"; cc="$(channels_cmd)"
  info "Creating email notification channel"
  channel="$($cc list --filter="displayName=\"$CHANNEL_NAME\"" --format='value(name)' 2>/dev/null | head -n1)"
  if [[ -z "$channel" ]]; then
    channel="$($cc create --display-name="$CHANNEL_NAME" --type=email \
      --channel-labels=email_address="$email" --format='value(name)')"
  fi

  info "Creating alert policy: more than 5 warnings in 60 seconds"
  if [[ -n "$($pc list --filter="displayName=\"$POLICY_NAME\"" --format='value(name)' 2>/dev/null)" ]]; then
    echo "    (already exists; leaving it alone)"
  else
    policy_file="$(mktemp)"
    cat > "$policy_file" <<EOF
{
  "displayName": "${POLICY_NAME}",
  "combiner": "OR",
  "conditions": [{
    "displayName": "honeypot WARNING requests > 5 per 60s",
    "conditionThreshold": {
      "filter": "metric.type=\"logging.googleapis.com/user/${METRIC}\" AND resource.type=\"cloud_run_revision\"",
      "aggregations": [{
        "alignmentPeriod": "60s",
        "perSeriesAligner": "ALIGN_SUM",
        "crossSeriesReducer": "REDUCE_SUM"
      }],
      "comparison": "COMPARISON_GT",
      "thresholdValue": 5,
      "duration": "0s",
      "trigger": {"count": 1}
    }
  }],
  "notificationChannels": ["${channel}"],
  "alertStrategy": {"autoClose": "1800s"}
}
EOF
    $pc create --policy-from-file="$policy_file" --quiet
    rm -f "$policy_file"
  fi

  echo
  info "Done. Your honeypot is live at: $url"
  echo "    Next: wait about 2 minutes, then run 'bash honeypot.sh test' to check the alert email."
}

cmd_test() {
  local url
  url="$(service_url)"; [[ -n "$url" ]] || die "no honeypot deployed. Run: bash honeypot.sh deploy"
  info "Sending 10 requests for pages that don't exist to $url"
  for i in $(seq 1 10); do
    curl -s -o /dev/null -w "    %{http_code} /test-probe-$i\n" "$url/test-probe-$i"
  done
  echo "    You should get an alert email within about 5 minutes."
}

cmd_status() {
  local p pc
  p="$(project)"; pc="$(policies_cmd)"
  echo "Project:  $p"
  echo "URL:      $(service_url)"
  echo "Metric:   $(gcloud logging metrics describe "$METRIC" --format='value(name)' 2>/dev/null || echo 'missing')"
  echo "Alert:    $($pc list --filter="displayName=\"$POLICY_NAME\"" --format='value(displayName)' 2>/dev/null || echo 'missing')"
  echo "Log retention (days): $(gcloud logging buckets describe _Default --location=global --format='value(retentionDays)' 2>/dev/null || echo '?')"
}

cmd_logs() {
  local p n="${1:-25}"
  p="$(project)"
  gcloud logging read "$(log_filter "$p")" --limit="$n" --freshness=90d \
    --format='table(timestamp, httpRequest.status, httpRequest.requestMethod, httpRequest.requestUrl, httpRequest.userAgent)'
}

cmd_export() {
  local p out="honeypot-logs.json"
  p="$(project)"
  info "Exporting up to 90 days of request logs to $out"
  gcloud logging read "$(log_filter "$p")" --freshness=90d --format=json > "$out"
  echo "    $(grep -c '"insertId"' "$out" || true) entries written. Download with: cloudshell download $out"
}

cmd_teardown() {
  local p pc cc name
  p="$(project)"; pc="$(policies_cmd)"; cc="$(channels_cmd)"
  echo "This deletes the honeypot service, its alert, metric and notification channel in $p."
  echo "Export your logs first if you still need them (bash honeypot.sh export)."
  read -r -p "Type 'delete' to continue: " answer
  [[ "$answer" == "delete" ]] || die "cancelled"

  for name in $($pc list --filter="displayName=\"$POLICY_NAME\"" --format='value(name)' 2>/dev/null); do
    $pc delete "$name" --quiet
  done
  for name in $($cc list --filter="displayName=\"$CHANNEL_NAME\"" --format='value(name)' 2>/dev/null); do
    $cc delete "$name" --quiet
  done
  info "Deleting metric, service and container images"
  gcloud logging metrics delete "$METRIC" --quiet 2>/dev/null || true
  gcloud run services delete "$SERVICE" --region "$REGION" --quiet 2>/dev/null || true
  gcloud artifacts repositories delete cloud-run-source-deploy --location "$REGION" --quiet 2>/dev/null || true

  # `gcloud run deploy --source` also uploads the source zip to this bucket.
  local src="gs://run-sources-${p}-${REGION}"
  info "Deleting uploaded source from $src"
  gcloud storage rm -r "${src}/services/${SERVICE}/" --quiet 2>/dev/null || true
  if [[ -z "$(gcloud storage ls "$src" 2>/dev/null)" ]]; then
    gcloud storage buckets delete "$src" --quiet 2>/dev/null || true
  fi

  info "Resetting log retention to 30 days"
  gcloud logging buckets update _Default --location=global --retention-days=30 --quiet 2>/dev/null || true
  rm -rf "$WORKDIR"
  info "Teardown complete."
}

case "${1:-}" in
  deploy)   shift; cmd_deploy "$@" ;;
  test)     cmd_test ;;
  status)   cmd_status ;;
  logs)     shift; cmd_logs "$@" ;;
  export)   cmd_export ;;
  teardown) cmd_teardown ;;
  *) sed -n '2,17p' "$0"; exit 1 ;;
esac
