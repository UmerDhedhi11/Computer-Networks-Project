#!/usr/bin/env bash
# Live proof-of-concept: captures DNS/SMTP/STARTTLS/IMAP while running the whole scenario.
# Output: results/pcaps/*.pcapng and results/poc_transcript.txt
set -uo pipefail
cd "$(dirname "$0")/.."
OUT=results/pcaps; mkdir -p "$OUT"
EX="python3 /opt/lab/client/experiments.py"
CL="python3 /opt/lab/client/smtp_client.py"

cap_start() {  # container ip filter file
  local ifc; ifc=$(docker exec "$1" bash /opt/lab/docker/iface_of.sh "$2")
  docker exec -d "$1" sh -c "dumpcap -q -i $ifc -f '$3' -w /tmp/$4 2>/dev/null"
}
cap_stop() { docker exec "$1" pkill -INT dumpcap 2>/dev/null || true; }
cap_get()  { sleep 1; docker cp "$1:/tmp/$2" "$OUT/$2"; }

docker exec client-alpha $EX clear >/dev/null
cap_start dns        10.12.1.53  "port 53"                                   dns.pcapng
cap_start alpha-mail 10.12.1.10  "port 25 or port 53"                        alpha_mail.pcapng
cap_start beta-mail  10.12.2.10  "port 25 or port 143 or port 993 or port 53" beta_mail_all.pcapng
cap_start r1         10.12.12.1  "tcp or udp or icmp"                        transit_r1.pcapng
sleep 2

{
echo "### 1. legitimate message: client-alpha -> alpha-mail -> (MX lookup, SMTP+STARTTLS) -> beta-mail"
docker exec client-alpha $CL --host 10.12.1.10 --mail-from alice@alpha.lab --rcpt bob@beta.lab --subject "POC legitimate" -v 2>&1
sleep 3
echo; echo "### 2. recipient reads it with IMAP + STARTTLS (143), then IMAPS (993)"
docker exec client-beta python3 /opt/lab/client/imap_check.py --host 10.12.2.10 --mode starttls --last 1
docker exec client-beta python3 /opt/lab/client/imap_check.py --host 10.12.2.10 --mode ssl --last 1
echo; echo "### 3. direct SMTP to beta-mail with STARTTLS across both routers (shows TLS negotiation)"
docker exec client-alpha $CL --host 10.12.2.10 --starttls --mail-from probe@probe.lab --rcpt bob@beta.lab --subject "POC starttls" -v 2>&1
echo; echo "### 4. spoofed sender from unauthorised host 10.12.1.99 (MAIL FROM ceo@alpha.lab)"
docker exec spoofer $EX auth --scenario spoof --count 1 --out /results/raw_poc
echo; echo "### 5. DKIM-tampered replay from the same host"
docker exec spoofer $EX auth --scenario tampered --count 1 --out /results/raw_poc
echo; echo "### 6. what the recipient sees (look at Received-SPF and Authentication-Results)"
docker exec client-beta python3 /opt/lab/client/imap_check.py --host 10.12.2.10 --mode ssl --last 6
} 2>&1 | tee results/poc_transcript.txt

sleep 2
for c in dns alpha-mail beta-mail r1; do cap_stop $c; done
cap_get dns dns.pcapng; cap_get alpha-mail alpha_mail.pcapng; cap_get beta-mail beta_mail_all.pcapng; cap_get r1 transit_r1.pcapng

# split the beta capture per protocol (tshark writes pcapng)
sp() { docker exec client-alpha tshark -r "/results/pcaps/$1" -Y "$2" -w "/results/pcaps/$3" 2>/dev/null; }
sp beta_mail_all.pcapng "tcp.port==25 or tcp.port==53"         smtp_starttls.pcapng
sp beta_mail_all.pcapng "tcp.port==143 or tcp.port==993"       imap.pcapng
echo; echo "pcapng files:"; ls -la "$OUT"
