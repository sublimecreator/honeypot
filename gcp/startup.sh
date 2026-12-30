# GCE startup script body. The Makefile prepends two lines: a shebang and
# SITE_B64 (site.py, base64-encoded). Runs as root on first boot.
mkdir -p /opt/honeypot
base64 -d <<< "$SITE_B64" > /opt/honeypot/site.py

# Run the site as a throwaway user that can't change anything on the machine.
cat > /etc/systemd/system/honeypot.service <<'UNIT'
[Unit]
Description=Honeypot website
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/bin/python3 /opt/honeypot/site.py 80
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
