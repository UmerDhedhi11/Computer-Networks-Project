# CS-3001 Computer Networks – Project 12: Local Mail System (SMTP/IMAP, DNS MX, SPF/DKIM, traces)

A two-domain mail system (`alpha.lab`, `beta.lab`) running in Docker over a routed lab
(2 routers, 3 subnets, static routes). Everything is local, free, and isolated (the Docker networks are
`internal`, so the spoofing tests cannot leave your machine).

> **Status – read this first.** The Python client, experiment harness and analysis were tested offline against
> mock SMTP servers (`make selftest`). The Docker/Postfix/Dovecot/OpenDKIM/dnsmasq configuration was **written
> but not run** (it was authored in an environment without Docker). Expect to spend some time on a first-run
> debugging pass – see *Troubleshooting*. Everything you hand in (traces, numbers, screenshots) has to come from
> *your* runs.

## 1. Architecture

```mermaid
flowchart LR
  subgraph ALPHA["Alpha LAN 10.12.1.0/24"]
    CA["client-alpha .20<br/>SMTP client / runner"]
    SP["spoofer .99<br/>unauthorised host"]
    DNS["dns .53<br/>dnsmasq MX/A/TXT"]
    AM["alpha-mail .10<br/>Postfix+Dovecot+OpenDKIM+SPF"]
  end
  subgraph BETA["Beta LAN 10.12.2.0/24"]
    BM["beta-mail .10<br/>Postfix+Dovecot+OpenDKIM+SPF"]
    CB["client-beta .20<br/>IMAP client"]
  end
  CA & SP & DNS & AM --- R1["R1<br/>.1 / 10.12.12.1"]
  R1 ---|"transit 10.12.12.0/29<br/>(tc netem delay)"| R2["R2<br/>10.12.12.2 / .1"]
  R2 --- BM & CB
```

| Node | IPv4 | Role | Ports |
|---|---|---|---|
| Alpha LAN | 10.12.1.0/24 | alpha domain + DNS | – |
| R1 (Alpha side / transit side) | 10.12.1.1 / 10.12.12.1 | router; route to Beta LAN via 10.12.12.2 | – |
| dns (dnsmasq) | 10.12.1.53 | MX, A, TXT (SPF, DKIM) for both domains | UDP/TCP 53 |
| alpha-mail | 10.12.1.10 | Postfix + Dovecot + OpenDKIM + policyd-spf | 25, 143, 993 |
| client-alpha | 10.12.1.20 | SMTP test client, experiment runner (only host allowed to relay via alpha-mail) | – |
| spoofer | 10.12.1.99 | unauthorised host for spoofing tests (not in alpha.lab SPF) | – |
| Transit | 10.12.12.0/29 | R1–R2 link (**/29 instead of /30**, see note) | – |
| R2 (transit side / Beta side) | 10.12.12.2 / 10.12.2.1 | router; route to Alpha LAN via 10.12.12.1 | – |
| Beta LAN | 10.12.2.0/24 | beta domain | – |
| beta-mail | 10.12.2.10 | Postfix + Dovecot + OpenDKIM + policyd-spf | 25, 143, 993 |
| client-beta | 10.12.2.20 | IMAP client | – |

*Why /29:* Docker puts its own gateway address on every bridge network (we use 10.12.12.6). A /30 only has two
usable addresses, which both routers need. The proposal allows address adjustments; mention it in the report.

**Message flow:** client-alpha → (TCP/25) alpha-mail, which signs with OpenDKIM → DNS MX lookup for `beta.lab`
(UDP/53 → dns) → SMTP + STARTTLS (TCP/25) through R1–R2 → beta-mail checks SPF (policyd-spf) and DKIM (OpenDKIM),
adds `Received-SPF` / `Authentication-Results` → Maildir of `bob` → IMAP (TCP/143+STARTTLS or TCP/993) from client-beta.

Accounts on both servers: `alice` / `bob`, password `labpass` (lab only!).

## 2. Requirements and quick start

* Linux host (Ubuntu 22.04/24.04 recommended), Docker Engine + Compose v2, `openssl`, Python 3.
* `sudo modprobe sch_netem` – needed for `tc netem`. (Docker Desktop on Windows/macOS and some WSL2 kernels do not ship netem; use an Ubuntu VM.)
* Wireshark on the host, for annotated screenshots. `pip install matplotlib` for the figures.
* 10.12.0.0/16 must not clash with a VPN/LAN you use; otherwise change the addresses consistently in `docker-compose.yml` and `dns/dnsmasq.conf`.

```bash
make selftest      # offline check of the SMTP client (no Docker)
make up            # keys -> build -> start lab -> wait for ports
make verify        # routing tables, traceroute, DNS MX/A/TXT, ports, STARTTLS -> results/verify.txt
make poc           # live scenario + packet captures -> results/pcaps/*.pcapng, results/poc_transcript.txt
make experiments   # RTT 0/50/100 ms x 3 runs of every experiment -> results/summary.md, CSVs, figures
make own           # (sudo) take ownership of root-written result files
make down          # stop;  make reset  also deletes mailboxes
```

### Webmail UIs & Cisco-Style Network Simulator

In single-PC mode (`make up` / `docker compose up -d`), two separate web clients are exposed automatically:
- **Alpha Mailbox (`alice@alpha.lab`):** `http://localhost:8081/` (Simulator & Logs at `http://localhost:8081/simulator`)
- **Beta Mailbox (`bob@beta.lab`):** `http://localhost:8082/` (Simulator & Logs at `http://localhost:8082/simulator`)

Each UI uses `client/smtp_client.py` (raw TCP sockets + STARTTLS) to send mail, `imaplib` (port 993 SSL or 143 + STARTTLS) to read mail with SPF/DKIM inspection badges, and queries live routing/DNS/netem telemetry from every container for the interactive topology simulator.

### Two-PC Distributed Mode (over Wi-Fi / Phone Hotspot)

To run `alpha.lab` on **PC 1** and `beta.lab` on **PC 2** with real traffic crossing Wi-Fi through a VXLAN `r1 ↔ r2` transit link (`10.12.12.0/29`):

1. Connect **both PCs to the same Wi-Fi or mobile hotspot** and note each PC's Wi-Fi IPv4 (`ipconfig` / `ip a`).
2. On Windows, open an Administrator PowerShell on **both PCs** and run:
   ```powershell
   .\scripts\open-firewall.ps1
   ```
3. On **PC 1 (Alpha)**, generate DKIM keys once and start the Alpha stack (`docker-compose.alpha.yml`):
   ```bash
   bash scripts/gen_keys.sh
   bash scripts/start_alpha.sh <PC2_WIFI_IP>
   ```
   Copy the generated `keys/` folder and `dns/dkim.conf` to **PC 2** (e.g., via USB/zip) so both servers share the exact same DKIM key records.
4. On **PC 2 (Beta)**, start the Beta stack (`docker-compose.beta.yml`):
   ```bash
   bash scripts/start_beta.sh <PC1_WIFI_IP>
   ```
5. Open `http://localhost:8080` on **PC 1** (Alpha UI) and `http://localhost:8080` on **PC 2** (Beta UI). Emails sent between `alice@alpha.lab` and `bob@beta.lab` travel across `alpha-mail -> r1 -> VXLAN (UDP 4789 over Wi-Fi) -> r2 -> beta-mail`, with full DNS MX/A/TXT, STARTTLS, SPF, and DKIM verification.

## 3. Proposal → what implements it

| Proposal item | Where |
|---|---|
| Two domains, delivery between them | `docker-compose.yml`, `docker/mail-start.sh` |
| Routed topology, static routes, traceroute | compose `ROUTES`, `scripts/verify.sh` (→ `results/verify.txt`) |
| DNS MX/A/TXT + verify | `dns/dnsmasq.conf`, `scripts/gen_keys.sh` (DKIM TXT), `scripts/verify.sh` (`dig`) |
| Raw-socket SMTP client, EHLO/MAIL/RCPT/DATA/QUIT + STARTTLS | `client/smtp_client.py` |
| IMAP retrieval (imaplib; 143+STARTTLS and 993) | `client/imap_check.py` |
| SPF + DKIM, legit vs spoofed | `docker/mail-start.sh` (policyd-spf, OpenDKIM), `experiments.py auth` |
| Packet captures (.pcapng) | `scripts/poc.sh` (dumpcap inside the containers) |
| tc netem RTT | `scripts/set_rtt.sh` |
| Metrics (latency, command RTT, throughput, TLS overhead, auth rates) | `client/experiments.py` + `client/analyze.py` |
| 3 conditions × ≥3 runs, mean ± spread | `scripts/run_all.sh` (RTT 0, 50, 100 ms; 3 runs) |

The course compliance text asks for **at least three network conditions**; the proposal table only listed RTT
0 and 100 ms, so `run_all.sh` adds 50 ms. Say so in the report.

## 4. Live-demo script (≈5 min)

```bash
make up && make verify | less                                  # topology, routes, DNS, STARTTLS
docker exec client-alpha python3 /opt/lab/client/smtp_client.py --host 10.12.1.10 \
   --mail-from alice@alpha.lab --rcpt bob@beta.lab -v         # SMTP dialogue, per-command timing
docker exec client-beta  python3 /opt/lab/client/imap_check.py --host 10.12.2.10 --mode ssl   # mail arrived (note Received-SPF + dkim=pass)
docker exec spoofer python3 /opt/lab/client/experiments.py auth --scenario spoof --count 1 --out /tmp
docker exec client-beta  python3 /opt/lab/client/imap_check.py --host 10.12.2.10 --mode ssl --last 2   # spf=Fail, dkim=none
scripts/set_rtt.sh 100                                         # add delay, re-send, show higher latency
docker logs -f dns                                             # live DNS queries (MX/TXT lookups)
```

Useful live: `docker exec alpha-mail tail -f /var/log/mail.log` (SMTP + TLS lines), `docker exec beta-mail tail -f /var/log/mail.log`.

## 5. How each metric is measured (put this in the report's methodology)

* **Delivery latency** – t0 = instant the client sends the end-of-DATA marker to alpha-mail; arrival = `mtime` of the Maildir file on beta-mail (the mailbox volume is mounted in the runner; all containers share the host kernel clock). Includes queueing, DKIM signing, MX lookup, TCP+TLS setup to beta-mail, SPF/DKIM checks and local delivery. Resolution ≈ one kernel tick (4–10 ms). 20 messages per run.
* **SMTP command RTT** – client-alpha talks directly to beta-mail:25 (so the traffic crosses both routers and the netem delay), STARTTLS on; time from sending a command to receiving the last line of its reply. 10 transactions per run.
* **Load test** – 1000 messages, 4 parallel submission sessions to alpha-mail; *delivered msgs/s* = delivered ÷ (last arrival − first submission); mean/p95 latency per message.
* **STARTTLS overhead** – plain vs STARTTLS transactions interleaved; handshake time and *bytes on the TCP stream* (TLS is driven through `ssl.MemoryBIO` so encrypted bytes are counted exactly; IP/TCP headers excluded).
* **Authentication** – `legit` (via alpha-mail, signed, sent from its SPF-authorised IP), `spoof` (spoofer → beta-mail, `MAIL FROM:<ceo@alpha.lab>`), `tampered` (copy of a genuine DKIM-signed message with a changed body). Results are read from `Received-SPF` and OpenDKIM's `Authentication-Results`. SPF is *recorded, not enforced* (`Mail_From_reject = False`) so pass/fail can be counted; mention that a production server would reject on `-all`.
* netem: `rtt/2` is added on each router's transit interface, so one round trip across the transit link sees `rtt` ms. Intra-LAN hops (client→alpha-mail) are not delayed.

Expected shape of results (use it as a sanity check, not as data): delivery latency and per-command RTT grow roughly
linearly with RTT (the delivery path has several round trips: TCP, EHLO, STARTTLS, TLS handshake, EHLO, MAIL, RCPT, DATA);
STARTTLS costs about 2 extra RTTs (STARTTLS command + handshake) plus a re-EHLO and a few KB; spoof → `spf=fail`, tampered → `dkim=fail`.

## 6. Wireshark filters for the annotated screenshots

Open the files in `results/pcaps/` and screenshot + annotate (arrows/boxes for endpoints, ports, the key field):

| Evidence | File | Display filter |
|---|---|---|
| DNS MX/A/TXT answers | `dns.pcapng` | `dns.qry.name contains "beta.lab"` , `dns.qry.type == 15` (MX), `== 16` (TXT) |
| SMTP commands | `smtp_starttls.pcapng` | `smtp` (look at EHLO, MAIL FROM, RCPT TO, DATA, 250 replies) |
| STARTTLS negotiation | `smtp_starttls.pcapng` | `smtp.req.command == "STARTTLS" \|\| tls.handshake` |
| IMAP | `imap.pcapng` | `imap \|\| tls` (port 143: `STARTTLS` then TLS; port 993: TLS from the first byte) |
| Routing / transit | `transit_r1.pcapng` | `ip.addr==10.12.12.0/29`; traceroute: `icmp.type==11` |

SPF/DKIM headers are visible in the IMAP output (`results/poc_transcript.txt`) and in `docker exec beta-mail cat /home/bob/Maildir/new/*`.

## 7. Troubleshooting (likely first-run problems)

| Symptom | Check |
|---|---|
| `make up` stalls in `wait_ready.sh` | `docker logs beta-mail` – the `[mail] …` lines show how far `mail-start.sh` got; `docker exec beta-mail postfix check`, `doveconf -n` |
| `tc: RTNETLINK … No such file` | `sudo modprobe sch_netem` on the host |
| Cross-LAN ping fails | `docker exec r1 sysctl net.ipv4.ip_forward` (must be 1); `docker exec client-alpha ip route`; `scripts/verify.sh` |
| Mail stuck in queue | `docker exec alpha-mail postqueue -p`; `docker exec alpha-mail dig +short MX beta.lab` (resolv.conf must point to 10.12.1.53); `/var/log/mail.log` |
| `dkim=none` on legit mail | `docker exec alpha-mail pgrep opendkim`; `postconf smtpd_milters`; client must be 10.12.1.20 (`INTERNAL_HOSTS`) |
| `dkim=fail` / `permerror` on legit mail | `dig @10.12.1.53 TXT mail._domainkey.alpha.lab` must return the complete key (if the key pair was regenerated: `make down`, `make keys`, `make up` so DNS and the mail servers get the same key) |
| `spf=none` instead of pass/fail | `docker exec beta-mail pgrep -f policyd-spf`; `grep policyd-spf /etc/postfix/master.cf` |
| IMAP login fails | user `bob`, password `labpass`; use `--mode starttls` or `--mode ssl`; `/var/log/dovecot.log` |
| Load test shows lost messages | raise `--timeout`, check `postqueue -p`; lower `--workers` |
| `permission denied` when deleting `results/raw` | `make own` |

## 8. What you still have to do yourselves

1. Run everything, fix configuration issues, keep the real `.pcapng` files and `results/verify.txt`.
2. Take and annotate the screenshots (section 6).
3. Write the 6–10 page report: start from `report/REPORT_TEMPLATE.md`, paste numbers from `results/summary.md`, and **explain** the results (why latency grows with RTT, why STARTTLS adds ~N RTTs, what SPF/DKIM actually verify).
4. Fill in `AI_DISCLOSURE.md` truthfully per your course policy, and be able to explain every file in a live demo.
