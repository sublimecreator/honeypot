# Runs once, as root, when the VM first starts. The Makefile puts two lines above
# this one: LOG_URL (where to save the log) and SITE (site.py, base64-encoded).
mkdir -p /opt/honeypot
base64 -d <<< "$SITE" > /opt/honeypot/site.py
(umask 077; echo "LOG_URL=$LOG_URL" > /etc/honeypot.env)

# Run the site as a throwaway user that can't change anything on the machine.
cat > /etc/systemd/system/honeypot.service <<'UNIT'
[Unit]
Description=Honeypot website
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/bin/python3 /opt/honeypot/site.py 80
EnvironmentFile=/etc/honeypot.env
DynamicUser=yes
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
ProtectSystem=strict
ProtectHome=yes
NoNewPrivileges=yes
MemoryMax=300M
Restart=always

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now honeypot
