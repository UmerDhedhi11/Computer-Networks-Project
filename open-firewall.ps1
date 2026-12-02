# Run this in an Administrator PowerShell on BOTH Windows laptops before 2-PC mode
# Allows the VXLAN router tunnel (UDP 4789) and optional Web UI access (TCP 8080) over Wi-Fi/LAN.
New-NetFirewallRule -DisplayName "CN-Mail-Lab VXLAN (UDP 4789)" -Direction Inbound -Protocol UDP -LocalPort 4789 -Action Allow -Profile Any -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName "CN-Mail-Lab Web UI (TCP 8080)" -Direction Inbound -Protocol TCP -LocalPort 8080 -Action Allow -Profile Any -ErrorAction SilentlyContinue
Write-Host "Firewall rules added for UDP 4789 (VXLAN transit) and TCP 8080 (Web UI)."
