#!/usr/bin/env bash
# Generate a DKIM key pair per domain and publish the public key as a DNS TXT record (dns/dkim.conf).
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p keys/alpha keys/beta dns
: > dns/dkim.conf
for d in alpha beta; do
  [ -f keys/$d/mail.private ] || openssl genrsa -out keys/$d/mail.private 2048 2>/dev/null
  chmod 644 keys/$d/mail.private        # mounted read-only; copied and locked down inside the container
  pub=$(openssl rsa -in keys/$d/mail.private -pubout -outform DER 2>/dev/null | openssl base64 -A)
  txt="v=DKIM1; k=rsa; p=${pub}"
  # TXT strings are limited to 255 bytes, so split into 200-char pieces
  chunks=$(printf '%s' "$txt" | fold -w 200 | sed 's/.*/"&"/' | paste -sd, -)
  echo "txt-record=mail._domainkey.${d}.lab,${chunks}" >> dns/dkim.conf
done
echo "wrote dns/dkim.conf and keys/{alpha,beta}/mail.private"
