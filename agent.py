#!/usr/bin/env python3
"""
Lightweight node telemetry & control agent for CS-3001 Project 12 (port 8090).
Exposes live Linux network state (routes, interfaces, sysctl, tc netem, ports, mail queue)
for the Cisco-style topology simulator UI, and lets routers update tc netem RTT or
spoofer trigger controlled SPF/DKIM test emails.
"""
import json
import os
import re
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

PORT = int(os.environ.get("AGENT_PORT", "8090"))
ROLE = os.environ.get("NODE_ROLE", os.environ.get("HOSTNAME", "node"))


def run(cmd, timeout=5):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()
    except Exception as e:
        return 1, str(e)


def get_status():
    _, routes = run(["ip", "-4", "route"])
    _, addrs = run(["ip", "-o", "-4", "addr", "show"])
    _, ports = run(["ss", "-tlnH"])
    _, dev_stats = run(["ip", "-s", "-o", "link", "show"])
    ip_fwd = None
    if os.path.exists("/proc/sys/net/ipv4/ip_forward"):
        with open("/proc/sys/net/ipv4/ip_forward") as f:
            ip_fwd = f.read().strip()

    tc_info = {}
    rtt_ms = 0
    for line in addrs.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            dev = parts[1]
            cidr = parts[3]
            if cidr.startswith("10.12.12."):
                _, qd = run(["tc", "qdisc", "show", "dev", dev])
                tc_info[dev] = qd
                m = re.search(r"delay\s+([0-9.]+)ms", qd)
                if m:
                    rtt_ms = round(float(m.group(1)) * 2, 1)

    mail_queue = None
    mail_log_tail = None
    if os.path.exists("/var/log/mail.log"):
        _, mail_queue = run(["postqueue", "-p"])
        _, mail_log_tail = run(["tail", "-n", "12", "/var/log/mail.log"])

    dns_records = None
    if ROLE == "dns" and os.path.exists("/etc/lab-dns/dnsmasq.conf"):
        with open("/etc/lab-dns/dnsmasq.conf") as f:
            dns_records = f.read()

    return {
        "role": ROLE,
        "hostname": os.uname().nodename,
        "ip_forward": ip_fwd,
        "routes": routes,
        "addrs": addrs,
        "ports": ports,
        "tc": tc_info,
        "configured_rtt_ms": rtt_ms,
        "links": dev_stats,
        "mail_queue": mail_queue,
        "mail_log": mail_log_tail,
        "dns_conf": dns_records,
    }


def set_netem(rtt_ms):
    rtt = max(0.0, min(2000.0, float(rtt_ms)))
    half = rtt / 2.0
    _, addrs = run(["ip", "-o", "-4", "addr", "show"])
    changed = []
    for line in addrs.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[3].startswith("10.12.12."):
            dev = parts[1]
            if rtt == 0:
                run(["tc", "qdisc", "del", "dev", dev, "root"])
                changed.append(f"{dev}: cleared")
            else:
                rc, out = run(["tc", "qdisc", "replace", "dev", dev, "root", "netem", "delay", f"{half:g}ms"])
                if rc != 0:
                    return False, out
                changed.append(f"{dev}: delay {half:g}ms")
    return True, ", ".join(changed) if changed else "no transit interface found"


def trigger_spoof(scenario):
    if scenario not in ("spoof", "tampered"):
        return False, "scenario must be spoof or tampered"
    sys.path.insert(0, "/opt/lab/client")
    from smtp_client import SMTPSession, build_message  # noqa: E402
    import time
    beta_host = os.environ.get("BETA_MAIL", "10.12.2.10")
    helo = os.environ.get("HELO_NAME", "spoofer.alpha.lab")
    tok = f"UI-{scenario.upper()}-{int(time.time() * 1000)}"
    s = SMTPSession(beta_host, 25, helo=helo, starttls=True, timeout=15)
    if scenario == "spoof":
        msg = build_message("ceo@alpha.lab", "bob@beta.lab",
                            "Urgent: Wire Transfer Request (Spoofed)", tok, 256)
    else:
        # Forged DKIM-Signature header + altered body so OpenDKIM reports dkim=fail
        msg = (
            b"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/simple; d=alpha.lab; s=mail;\r\n"
            b"\tt=1700000000; bh=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=;\r\n"
            b"\th=From:To:Subject:Date;\r\n"
            b"\tb=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\r\n"
            b"From: alice@alpha.lab\r\n"
            b"To: bob@beta.lab\r\n"
            b"Subject: Invoice #402 (Tampered Replay)\r\n"
            + f"X-Lab-Token: {tok}\r\n".encode()
            + b"MIME-Version: 1.0\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"TAMPERED BODY: Original signed body was modified in transit by an attacker.\r\n"
        )
    res = s.send_mail("ceo@alpha.lab", ["bob@beta.lab"], msg)
    s.quit()
    summ = s.summary()
    summ["token"] = tok
    summ["reply"] = res["reply"]
    summ["scenario"] = scenario
    summ["source_ip"] = "10.12.1.99"
    summ["log"] = [{"cmd": l, "ms": round(m, 2), "code": c} for l, m, c in s.log]
    return True, summ


class Handler(BaseHTTPRequestHandler):
    def _json(self, code, payload):
        raw = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        p = urlparse(self.path).path
        if p == "/status":
            self._json(200, get_status())
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):
        p = urlparse(self.path).path
        n = int(self.headers.get("Content-Length", "0") or 0)
        body = json.loads(self.rfile.read(n) or b"{}")
        if p == "/netem":
            ok, msg = set_netem(body.get("rtt_ms", 0))
            self._json(200 if ok else 500, {"ok": ok, "detail": msg})
        elif p == "/spoof":
            try:
                ok, data = trigger_spoof(body.get("scenario", "spoof"))
                self._json(200 if ok else 400, {"ok": ok, "result": data})
            except Exception as e:
                self._json(500, {"ok": False, "error": str(e)})
        else:
            self._json(404, {"error": "not found"})

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    srv.serve_forever()
