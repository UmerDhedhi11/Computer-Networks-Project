#!/usr/bin/env python3
"""
Webmail UI (/) + Network Simulator & Protocol Logs (/simulator) for CS-3001 Project 12.
Runs inside client-alpha (port 8080) and client-beta (port 8080).
Uses real raw-socket SMTP (smtp_client.py), real IMAP (imaplib), and live node telemetry.
"""
import contextlib
import email
import email.policy
import email.utils
import imaplib
import io
import json
import mimetypes
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, "/opt/lab/client")
from smtp_client import SMTPSession  # noqa: E402

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
PORT = int(os.environ.get("UI_PORT", "8080"))
UI_ROLE = os.environ.get("UI_ROLE", "alpha")  # alpha | beta
DOMAIN = os.environ.get("DOMAIN", "alpha.lab" if UI_ROLE == "alpha" else "beta.lab")
DEFAULT_USER = os.environ.get("DEFAULT_USER", "alice" if UI_ROLE == "alpha" else "bob")
LOCAL_MAIL = os.environ.get("LOCAL_MAIL", "10.12.1.10" if UI_ROLE == "alpha" else "10.12.2.10")
PEER_MAIL = os.environ.get("PEER_MAIL", "10.12.2.10" if UI_ROLE == "alpha" else "10.12.1.10")
HELO_NAME = os.environ.get("HELO_NAME", f"client.{DOMAIN}")
DNS_IP = os.environ.get("DNS", "10.12.1.53")
LAB_MODE = os.environ.get("LAB_MODE", "single-pc")
PEER_PC_IP = os.environ.get("PEER_PC_IP", "")

NODE_AGENTS = {
    "r1": "10.12.1.1",
    "dns": "10.12.1.53",
    "alpha-mail": "10.12.1.10",
    "spoofer": "10.12.1.99",
    "r2": "10.12.2.1",
    "beta-mail": "10.12.2.10",
}

LOG_LOCK = threading.Lock()
SMTP_LOGS = []  # newest first, max 50


def add_log(entry):
    with LOG_LOCK:
        SMTP_LOGS.insert(0, entry)
        del SMTP_LOGS[50:]


def run_cmd(cmd, timeout=8):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()
    except Exception as e:
        return 1, str(e)


def http_json(url, method="GET", payload=None, timeout=1.5):
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


def local_ipv4():
    _, out = run_cmd(["ip", "-o", "-4", "addr", "show"])
    for line in out.splitlines():
        if "10.12." in line:
            return line.split()[3].split("/")[0]
    return "10.12.1.20" if UI_ROLE == "alpha" else "10.12.2.20"


def build_user_message(mail_from, rcpt, subject, body_text, token):
    hdr = [
        f"From: {mail_from}",
        f"To: {rcpt}",
        f"Subject: {subject}",
        f"Date: {email.utils.formatdate(localtime=False)}",
        f"Message-ID: <{token}@{DOMAIN}>",
        f"X-Lab-Token: {token}",
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=utf-8",
    ]
    clean_body = body_text.replace("\r\n", "\n").replace("\n", "\r\n")
    return ("\r\n".join(hdr) + "\r\n\r\n" + clean_body + "\r\n").encode("utf-8")


def parse_auth_headers(msg):
    spf_raw = str(msg.get("Received-SPF", "")).strip()
    spf_verdict = "none"
    if spf_raw:
        m = re.match(r"(\w+)", spf_raw)
        if m:
            spf_verdict = m.group(1).lower()

    ar_list = [str(v).strip() for v in msg.get_all("Authentication-Results", [])]
    ar_raw = "\n".join(ar_list)
    dkim_verdict = "none"
    for ar in ar_list:
        m = re.search(r"dkim=(\w+)", ar)
        if m:
            dkim_verdict = m.group(1).lower()
            break

    return spf_verdict, spf_raw, dkim_verdict, ar_raw


def extract_body(msg):
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain" and not part.get_filename():
                try:
                    return part.get_content()
                except Exception:
                    payload = part.get_payload(decode=True) or b""
                    return payload.decode("utf-8", "replace")
    try:
        return msg.get_content()
    except Exception:
        payload = msg.get_payload(decode=True) or b""
        return payload.decode("utf-8", "replace")


def fetch_inbox(user="bob", mode="ssl", limit=40):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    t0 = time.perf_counter()
    if mode == "ssl":
        M = imaplib.IMAP4_SSL(LOCAL_MAIL, 993, ssl_context=ctx, timeout=10)
        port = 993
    else:
        M = imaplib.IMAP4(LOCAL_MAIL, 143, timeout=10)
        M.starttls(ssl_context=ctx)
        port = 143
    M.login(user, "labpass")
    M.select("INBOX", readonly=True)
    _, ids = M.search(None, "ALL")
    id_list = ids[0].split()
    total_count = len(id_list)
    messages = []
    for mid in reversed(id_list[-limit:]):
        _, data = M.fetch(mid, "(RFC822)")
        raw = data[0][1]
        msg = email.message_from_bytes(raw, policy=email.policy.default)
        spf_v, spf_raw, dkim_v, ar_raw = parse_auth_headers(msg)
        received = [str(v) for v in msg.get_all("Received", [])]
        raw_hdrs = "\n".join(f"{k}: {v}" for k, v in msg.items())
        body_txt = extract_body(msg).strip()
        snippet = " ".join(body_txt.split())[:100]
        messages.append({
            "id": mid.decode(),
            "from": str(msg.get("From", "")),
            "to": str(msg.get("To", "")),
            "subject": str(msg.get("Subject", "(no subject)")),
            "date": str(msg.get("Date", "")),
            "token": str(msg.get("X-Lab-Token", "")),
            "body": body_txt,
            "snippet": snippet,
            "spf": spf_v,
            "spf_raw": spf_raw,
            "dkim": dkim_v,
            "auth_results": ar_raw,
            "has_dkim_sig": "DKIM-Signature" in msg,
            "received_hops": received,
            "raw_headers": raw_hdrs,
        })
    M.logout()
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
    return {
        "ok": True,
        "user": user,
        "domain": DOMAIN,
        "mail_server": LOCAL_MAIL,
        "port": port,
        "mode": mode,
        "count": total_count,
        "imap_ms": elapsed_ms,
        "messages": messages,
    }


def send_via_smtp(body):
    mail_from = body.get("mail_from") or f"{DEFAULT_USER}@{DOMAIN}"
    rcpt = (body.get("rcpt") or "").strip()
    if not rcpt:
        raise ValueError("Recipient address is required")
    subject = (body.get("subject") or "").strip() or "(no subject)"
    text = body.get("body") or ""
    use_starttls = bool(body.get("starttls", True))
    target_mode = body.get("target_mode", "local_mta")
    target_host = PEER_MAIL if target_mode == "direct_peer" else LOCAL_MAIL

    token = f"UI-{UI_ROLE.upper()}-{int(time.time() * 1000)}"
    raw_msg = build_user_message(mail_from, rcpt, subject, text, token)

    buf = io.StringIO()
    with contextlib.redirect_stderr(buf):
        sess = SMTPSession(target_host, 25, helo=HELO_NAME, starttls=use_starttls, timeout=15, verbose=True)
        res = sess.send_mail(mail_from, [rcpt], raw_msg)
        sess.quit()
    summ = sess.summary()
    entry = {
        "ok": True,
        "timestamp": time.strftime("%H:%M:%S"),
        "from": mail_from,
        "to": rcpt,
        "subject": subject,
        "token": token,
        "target_host": target_host,
        "target_mode": target_mode,
        "reply": res["reply"],
        "txn_ms": round(res["txn_ms"], 2),
        "total_ms": round(summ["total_ms"], 2),
        "bytes_total": summ["bytes_total"],
        "starttls": summ["starttls"],
        "tls_handshake_ms": round(summ["tls_handshake_ms"], 2) if summ["tls_handshake_ms"] else None,
        "tls_handshake_bytes": summ["tls_handshake_bytes"],
        "commands": [{"cmd": lbl, "ms": round(ms, 2), "code": code} for lbl, ms, code in sess.log],
        "transcript": buf.getvalue(),
    }
    add_log(entry)
    return entry


def check_tcp(ip, port, timeout=0.6):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def gather_topology():
    nodes = {}

    def fetch_one(name, ip):
        try:
            data = http_json(f"http://{ip}:8090/status", timeout=1.2)
            data["online"] = True
            data["ip"] = ip
            return name, data
        except Exception as e:
            return name, {"online": False, "ip": ip, "role": name, "error": str(e)}

    with ThreadPoolExecutor(max_workers=8) as ex:
        for name, data in ex.map(lambda kv: fetch_one(*kv), NODE_AGENTS.items()):
            nodes[name] = data

    _, my_routes = run_cmd(["ip", "-4", "route"])
    _, my_addrs = run_cmd(["ip", "-o", "-4", "addr", "show"])
    local_client_name = f"client-{UI_ROLE}"
    peer_client_name = "client-beta" if UI_ROLE == "alpha" else "client-alpha"
    peer_client_ip = "10.12.2.20" if UI_ROLE == "alpha" else "10.12.1.20"

    nodes[local_client_name] = {
        "online": True,
        "ip": local_ipv4(),
        "role": local_client_name,
        "routes": my_routes,
        "addrs": my_addrs,
        "ports": "8080 (Web UI)",
    }
    _, ping_rc_out = run_cmd(["ping", "-c", "1", "-W", "1", peer_client_ip], timeout=2)
    nodes[peer_client_name] = {
        "online": "1 received" in ping_rc_out or check_tcp(peer_client_ip, 8080),
        "ip": peer_client_ip,
        "role": peer_client_name,
        "ports": "8080 (Web UI)",
    }

    rtt = 0
    for rname in ("r1", "r2"):
        if nodes.get(rname, {}).get("online"):
            rtt = nodes[rname].get("configured_rtt_ms", 0)
            break

    return {
        "ok": True,
        "lab_mode": LAB_MODE,
        "viewer": UI_ROLE,
        "configured_rtt_ms": rtt,
        "nodes": nodes,
    }


def run_diag(body):
    action = body.get("action")
    target = (body.get("target") or "10.12.2.10").strip()
    if action == "ping":
        if not re.match(r"^[0-9.]+$", target):
            return {"ok": False, "error": "invalid IP"}
        rc, out = run_cmd(["ping", "-c", "4", "-W", "1", target], timeout=8)
        return {"ok": rc == 0, "action": "ping", "target": target, "output": out}
    if action == "traceroute":
        if not re.match(r"^[0-9.]+$", target):
            return {"ok": False, "error": "invalid IP"}
        rc, out = run_cmd(["traceroute", "-n", "-w", "1", "-m", "8", target], timeout=12)
        hops = re.findall(r"^\s*\d+\s+([0-9.]+)", out, re.M)
        return {"ok": rc == 0, "action": "traceroute", "target": target, "hops": hops, "output": out}
    if action == "dns":
        lines = []
        for dom in ("alpha.lab", "beta.lab"):
            lines.append(f"=== {dom} (@{DNS_IP}) ===")
            for rtype, qname in [("MX", dom), ("A", f"mail.{dom}"), ("TXT (SPF)", dom), ("TXT (DKIM)", f"mail._domainkey.{dom}")]:
                rt = rtype.split()[0]
                _, out = run_cmd(["dig", f"@{DNS_IP}", "+noall", "+answer", rt, qname], timeout=4)
                lines.append(f"[{rtype}] {out or '(no answer)'}")
        return {"ok": True, "action": "dns", "output": "\n".join(lines)}
    if action == "starttls":
        if not re.match(r"^[0-9.]+$", target):
            return {"ok": False, "error": "invalid IP"}
        port = int(body.get("port", 25))
        proto = "imap" if port == 143 else "smtp"
        cmd = ["bash", "-c", f"openssl s_client -starttls {proto} -connect {target}:{port} -brief </dev/null 2>&1 | head -16"]
        rc, out = run_cmd(cmd, timeout=6)
        return {"ok": rc == 0, "action": "starttls", "output": out}
    if action == "set_rtt":
        rtt = float(body.get("rtt_ms", 0))
        results = {}
        for rname in ("r1", "r2"):
            ip = NODE_AGENTS[rname]
            try:
                results[rname] = http_json(f"http://{ip}:8090/netem", method="POST", payload={"rtt_ms": rtt}, timeout=2.5)
            except Exception as e:
                results[rname] = {"ok": False, "error": str(e)}
        _, ping_out = run_cmd(["ping", "-c", "4", "-W", "1", PEER_MAIL], timeout=8)
        return {"ok": True, "action": "set_rtt", "rtt_ms": rtt, "routers": results, "ping_check": ping_out}
    return {"ok": False, "error": f"unknown action {action}"}


class AppHandler(BaseHTTPRequestHandler):
    def _send_json(self, code, payload):
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _serve_file(self, rel_path):
        full = os.path.normpath(os.path.join(STATIC_DIR, rel_path))
        if not full.startswith(STATIC_DIR) or not os.path.isfile(full):
            self.send_error(404)
            return
        ctype, _ = mimetypes.guess_type(full)
        with open(full, "rb") as f:
            data = f.read()
        self.send_response(200)
        self.send_header("Content-Type", ctype or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path in ("/", "/index.html"):
            return self._serve_file("index.html")
        if path in ("/simulator", "/simulator.html", "/logs"):
            return self._serve_file("simulator.html")
        if path.startswith("/static/"):
            return self._serve_file(path[len("/static/"):])
        if path == "/api/info":
            return self._send_json(200, {
                "role": UI_ROLE,
                "domain": DOMAIN,
                "default_user": DEFAULT_USER,
                "users": ["alice", "bob"],
                "local_ip": local_ipv4(),
                "local_mail": LOCAL_MAIL,
                "peer_mail": PEER_MAIL,
                "peer_domain": "beta.lab" if UI_ROLE == "alpha" else "alpha.lab",
                "default_rcpt": "bob@beta.lab" if UI_ROLE == "alpha" else "alice@alpha.lab",
                "dns_ip": DNS_IP,
                "helo": HELO_NAME,
                "lab_mode": LAB_MODE,
                "peer_pc_ip": PEER_PC_IP,
            })
        if path == "/api/inbox":
            qs = parse_qs(parsed.query)
            user = qs.get("user", [DEFAULT_USER])[0]
            mode = qs.get("mode", ["ssl"])[0]
            limit = int(qs.get("limit", ["40"])[0])
            try:
                return self._send_json(200, fetch_inbox(user=user, mode=mode, limit=limit))
            except Exception as e:
                return self._send_json(500, {"ok": False, "error": str(e)})
        if path == "/api/logs":
            with LOG_LOCK:
                return self._send_json(200, {"ok": True, "smtp_logs": list(SMTP_LOGS)})
        if path == "/api/topology":
            return self._send_json(200, gather_topology())
        self.send_error(404)

    def do_POST(self):
        parsed = urlparse(self.path)
        n = int(self.headers.get("Content-Length", "0") or 0)
        body = json.loads(self.rfile.read(n) or b"{}")
        if parsed.path == "/api/send":
            try:
                return self._send_json(200, send_via_smtp(body))
            except Exception as e:
                return self._send_json(500, {"ok": False, "error": str(e)})
        if parsed.path == "/api/spoof":
            scenario = body.get("scenario", "spoof")
            try:
                res = http_json("http://10.12.1.99:8090/spoof", method="POST",
                                payload={"scenario": scenario}, timeout=15)
                r = res.get("result") or {}
                if res.get("ok") and r:
                    add_log({
                        "ok": True,
                        "timestamp": time.strftime("%H:%M:%S"),
                        "from": "ceo@alpha.lab (spoofer 10.12.1.99)",
                        "to": "bob@beta.lab",
                        "subject": f"[{scenario.upper()}] Security Test",
                        "token": r.get("token", ""),
                        "target_host": "10.12.2.10",
                        "target_mode": scenario,
                        "reply": r.get("reply", ""),
                        "total_ms": round(r.get("total_ms", 0), 2),
                        "bytes_total": r.get("bytes_total", 0),
                        "starttls": True,
                        "commands": r.get("log", []),
                        "transcript": f"Sent from 10.12.1.99 ({scenario}) -> {r.get('reply', '')}",
                    })
                return self._send_json(200, res)
            except Exception as e:
                return self._send_json(500, {"ok": False, "error": str(e)})
        if parsed.path == "/api/diag":
            return self._send_json(200, run_diag(body))
        self.send_error(404)

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    print(f"[ui] starting {UI_ROLE} mail UI (/) + simulator (/simulator) on :{PORT}", flush=True)
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), AppHandler)
    srv.serve_forever()
