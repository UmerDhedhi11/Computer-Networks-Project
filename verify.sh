#!/usr/bin/env bash
# Evidence for: routing tables, traceroute, DNS MX/A/TXT, open ports, STARTTLS. Saved to results/verify.txt
cd "$(dirname "$0")/.."
{
echo "##### $(date) #####"
echo; echo "=== Routing tables ==="
for c in r1 r2; do echo "--- $c"; docker exec $c ip -4 route; docker exec $c sysctl net.ipv4.ip_forward; done
echo "--- client-alpha"; docker exec client-alpha ip -4 route
echo "--- client-beta";  docker exec client-beta ip -4 route
echo; echo "=== Reachability ==="
docker exec client-alpha ping -c 3 -q 10.12.2.10
docker exec client-beta  ping -c 3 -q 10.12.1.10
echo; echo "=== traceroute alpha client -> beta-mail (expect 10.12.1.1, 10.12.12.2, 10.12.2.10) ==="
docker exec client-alpha traceroute -n 10.12.2.10
echo; echo "=== traceroute beta client -> alpha-mail ==="
docker exec client-beta traceroute -n 10.12.1.10
echo; echo "=== DNS (queried from client-beta, i.e. across the routers) ==="
for d in alpha.lab beta.lab; do
  echo "--- $d"
  docker exec client-beta dig @10.12.1.53 +noall +answer MX  $d
  docker exec client-beta dig @10.12.1.53 +noall +answer A   mail.$d
  docker exec client-beta dig @10.12.1.53 +noall +answer TXT $d
  docker exec client-beta dig @10.12.1.53 +noall +answer TXT mail._domainkey.$d
done
echo; echo "=== Ports ==="
for h in 10.12.1.10 10.12.2.10; do for p in 25 143 993; do
  docker exec client-alpha nc -zv -w2 $h $p 2>&1; done; done
echo; echo "=== STARTTLS on SMTP (beta-mail) ==="
docker exec client-alpha bash -c "openssl s_client -starttls smtp -connect 10.12.2.10:25 -brief </dev/null 2>&1 | head -12"
echo; echo "=== STARTTLS on IMAP (beta-mail:143) ==="
docker exec client-alpha bash -c "openssl s_client -starttls imap -connect 10.12.2.10:143 -brief </dev/null 2>&1 | head -12"
} 2>&1 | tee results/verify.txt
