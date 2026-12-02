#!/bin/bash
# Configure and start Postfix + OpenDKIM + Dovecot (+ policyd-spf) for $DOMAIN.
set -euo pipefail
: "${DOMAIN:?}" "${MYNETWORKS:?}" "${INTERNAL_HOSTS:?}"
H="mail.${DOMAIN}"
CRT=/etc/ssl/certs/lab-mail.crt
KEY=/etc/ssl/private/lab-mail.key

echo "[mail] users"
for u in alice bob; do
  id "$u" >/dev/null 2>&1 || useradd -m -s /usr/sbin/nologin "$u"
  echo "$u:labpass" | chpasswd
done

echo "[mail] self-signed TLS certificate for $H"
[ -f "$CRT" ] || openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout "$KEY" -out "$CRT" -subj "/CN=$H" -addext "subjectAltName=DNS:$H" 2>/dev/null
chmod 600 "$KEY"

echo "[mail] OpenDKIM"
mkdir -p /etc/opendkim/keys /run/opendkim
cp /keys/mail.private /etc/opendkim/keys/mail.private
chown -R opendkim:opendkim /etc/opendkim /run/opendkim
chmod 600 /etc/opendkim/keys/mail.private
cat > /etc/opendkim.conf <<CONF
Syslog              no
UMask               002
Mode                sv
Domain              ${DOMAIN}
Selector            mail
KeyFile             /etc/opendkim/keys/mail.private
Canonicalization    relaxed/simple
SignatureAlgorithm  rsa-sha256
Socket              inet:8891@127.0.0.1
PidFile             /run/opendkim/opendkim.pid
UserID              opendkim
InternalHosts       ${INTERNAL_HOSTS}
AlwaysAddARHeader   yes
RequireSafeKeys     no
${DNS:+Nameservers         ${DNS}}
CONF
opendkim -x /etc/opendkim.conf

echo "[mail] policyd-spf (SPF is recorded in headers, not enforced, so pass/fail can be measured)"
mkdir -p /etc/postfix-policyd-spf-python
cat > /etc/postfix-policyd-spf-python/policyd-spf.conf <<'CONF'
debugLevel = 1
defaultSeedOnly = 1
HELO_reject = False
Mail_From_reject = False
PermError_reject = False
TempError_Defer = False
skip_addresses = 127.0.0.0/8,::ffff:127.0.0.0/104,::1
CONF

echo "[mail] Postfix"
echo "$DOMAIN" > /etc/mailname
postconf -e \
  "myhostname=$H" "mydomain=$DOMAIN" 'myorigin=$mydomain' \
  'mydestination=$myhostname, $mydomain, localhost' \
  "mynetworks=127.0.0.0/8 ${MYNETWORKS}" \
  inet_interfaces=all inet_protocols=ipv4 \
  'home_mailbox=Maildir/' 'mailbox_command=' \
  maillog_file=/var/log/mail.log \
  "smtpd_tls_cert_file=$CRT" "smtpd_tls_key_file=$KEY" \
  smtpd_tls_security_level=may smtp_tls_security_level=may \
  smtpd_tls_loglevel=1 smtp_tls_loglevel=1 smtpd_tls_received_header=yes \
  'smtpd_milters=inet:127.0.0.1:8891' 'non_smtpd_milters=$smtpd_milters' \
  milter_default_action=accept milter_protocol=6 \
  'smtpd_recipient_restrictions=permit_mynetworks, reject_unauth_destination, check_policy_service unix:private/policyd-spf' \
  'policyd-spf_time_limit=3600'
grep -q '^postlog' /etc/postfix/master.cf || echo 'postlog unix-dgram n - n - 1 postlogd' >> /etc/postfix/master.cf
grep -q '^policyd-spf' /etc/postfix/master.cf || cat >> /etc/postfix/master.cf <<'CONF'
policyd-spf  unix  -  n  n  -  0  spawn
    user=policyd-spf argv=/usr/bin/policyd-spf
CONF
postconf -F '*/*/chroot=n'      # no chroot: simpler DNS/TLS inside containers
touch /var/log/mail.log /var/log/dovecot.log
newaliases || true
postfix check || true
postfix start

echo "[mail] Dovecot (IMAP 143 with STARTTLS, 993 implicit TLS)"
cat > /etc/dovecot/local.conf <<CONF
protocols = imap
listen = *
mail_location = maildir:~/Maildir
ssl = required
ssl_cert = <${CRT}
ssl_key = <${KEY}
disable_plaintext_auth = yes
auth_mechanisms = plain login
log_path = /var/log/dovecot.log
auth_verbose = yes
CONF
dovecot

echo "[mail] ready: $H"
exec tail -F /var/log/mail.log /var/log/dovecot.log
