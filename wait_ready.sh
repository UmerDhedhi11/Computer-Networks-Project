#!/usr/bin/env bash
# Wait until both mail servers answer on SMTP (25), IMAP (143) and IMAPS (993).
for i in $(seq 1 60); do
  ok=1
  for h in 10.12.1.10 10.12.2.10; do
    for p in 25 143 993; do
      docker exec client-alpha nc -z -w1 $h $p 2>/dev/null || ok=0
    done
  done
  [ $ok = 1 ] && { echo "mail servers ready"; exit 0; }
  sleep 2
done
echo "timeout: check 'docker logs alpha-mail' / 'docker logs beta-mail'"; exit 1
