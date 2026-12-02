# syntax=docker/dockerfile:1
FROM ubuntu:22.04 AS tools
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      iproute2 iputils-ping traceroute tcpdump tshark procps dnsutils netcat-openbsd \
      openssl python3 dnsmasq-base ca-certificates curl less \
    && rm -rf /var/lib/apt/lists/*

FROM tools AS mail
RUN echo "postfix postfix/main_mailer_type select Internet Site" | debconf-set-selections \
 && echo "postfix postfix/mailname string localhost" | debconf-set-selections \
 && apt-get update && apt-get install -y --no-install-recommends \
      postfix postfix-policyd-spf-python opendkim opendkim-tools \
      dovecot-core dovecot-imapd \
    && rm -rf /var/lib/apt/lists/* \
 && (id policyd-spf >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin policyd-spf)
