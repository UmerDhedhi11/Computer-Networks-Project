# Local Mail System: SMTP/IMAP with DNS MX, SPF/DKIM and Protocol Traces
CS-3001 Computer Networks, Fall 2026 – Project 12
Group: Umer Dhedhi (24k-0592), Saad Tauseef (24k-0997), Maarij Ahmed (24k-0550)

> Template. `[[…]]` = you must fill in from your own runs. Target 6–10 pages. Delete this note.

## 1. Introduction and objectives
Email delivery depends on DNS (to find the destination mail server), SMTP (server-to-server transfer) and IMAP (mailbox access); misconfiguration or sender spoofing breaks reliability and trust. We built two mail domains, `alpha.lab` and `beta.lab`, on a routed Docker lab, traced a message end to end, configured SPF and DKIM and compared legitimate vs spoofed mail, and measured latency, command RTTs, throughput and TLS overhead.

## 2. Architecture
[[Insert architecture diagram: subnets, IPs, ports, devices, protocol flows – start from the mermaid diagram in README.md.]]
* Subnets: Alpha LAN 10.12.1.0/24, Beta LAN 10.12.2.0/24, transit 10.12.12.0/29 (a /29 instead of the proposed /30 because Docker reserves one address per bridge network).
* Routers R1 and R2 are Linux containers with IP forwarding and static routes; [[paste routing tables and traceroute from results/verify.txt]].
* Services: dnsmasq (DNS), Postfix (MTA), Dovecot (IMAP), OpenDKIM (DKIM sign/verify), postfix-policyd-spf-python (SPF check).
* Isolation: Docker networks are `internal`, so no spoofed mail can leave the host.

## 3. Protocol walkthrough (with evidence)
### 3.1 DNS
MX records `alpha.lab → mail.alpha.lab`, `beta.lab → mail.beta.lab` (pref 10); A records for the hosts; TXT records for SPF (`v=spf1 ip4:<server> -all`) and DKIM (`mail._domainkey.<domain>`). [[Screenshot of `dig` output and of the DNS exchange in Wireshark; explain query/response fields, UDP/53.]]
### 3.2 SMTP and STARTTLS
[[Annotated screenshot of EHLO, MAIL FROM, RCPT TO, DATA, QUIT with reply codes; the STARTTLS command, 220 reply, TLS ClientHello/ServerHello; explain why the client re-sends EHLO after TLS.]]
### 3.3 IMAP
[[Screenshot: port 143 STARTTLS vs port 993 implicit TLS; LOGIN/SELECT/FETCH visible only before encryption.]]
### 3.4 SPF and DKIM
SPF checks that the connecting IP is authorised by the envelope-sender domain's TXT record. DKIM verifies a signature over selected headers and the body using the public key in `selector._domainkey.<domain>`. [[Explain the three scenarios and show the headers.]]

## 4. Implementation notes
Raw-socket SMTP client (`smtp_client.py`) – command timing, TLS through `ssl.MemoryBIO` for exact byte counts; IMAP via `imaplib`; automation in `experiments.py`; RTT control with `tc netem` (rtt/2 per router). [[Anything you changed or fixed.]]

## 5. Methodology
Conditions: RTT 0, 50, 100 ms (three conditions); ≥3 runs each; mean and standard deviation across runs; packet traces kept. Metric definitions: see README §5. [[Copy/adapt.]] Limitations: mtime resolution (one kernel tick), single host (containers share CPU and clock), netem delays are constant (no jitter/loss), SPF recorded not enforced.

## 6. Results
[[Paste tables from results/summary.md and figures from results/figures/.]]
### 6.1 Delivery latency
### 6.2 SMTP command RTTs
### 6.3 Load test (1,000 messages per run)
### 6.4 STARTTLS overhead
### 6.5 SPF/DKIM outcomes

## 7. Discussion
[[Interpret: expected number of round trips on the delivery path vs measured latency slope; why STARTTLS adds ≈2 RTT + bytes; throughput vs RTT (connection caching, concurrency); why spoof gives spf=fail/dkim=none and tamper gives dkim=fail; what DMARC would add; what changes in production (public DNS, PTR, TLS certificates, enforcement).]]

## 8. Conclusion and future work
[[Short.]] Possible extensions: DMARC, DANE/MTA-STS, SMTP submission on 587 with auth, packet loss/jitter in netem, dynamic routing (OSPF).

## 9. Team contributions
| Member | Contribution |
|---|---|
| Umer Dhedhi | [[actual contribution]] |
| Saad Tauseef | [[actual contribution]] |
| Maarij Ahmed | [[actual contribution]] |

## 10. AI-use disclosure
[[Copy from AI_DISCLOSURE.md.]]

## References
[[RFC 5321 (SMTP), RFC 3207 (STARTTLS), RFC 3501 (IMAP4rev1), RFC 1035 (DNS), RFC 7208 (SPF), RFC 6376 (DKIM), Postfix/Dovecot/OpenDKIM docs.]]
