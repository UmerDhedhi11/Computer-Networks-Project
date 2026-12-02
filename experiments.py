#!/usr/bin/env python3
"""
Experiment harness for Project 12. Runs inside client-alpha (or spoofer for the spoof scenarios).

  latency      delivery latency  alpha client -> alpha-mail -> (DNS MX, SMTP+STARTTLS) -> beta mailbox
  smtp-timing  per-command SMTP RTTs, client -> beta-mail:25 across both routers (STARTTLS on)
  tls          plain SMTP vs STARTTLS: handshake time, extra bytes, extra latency
  load         N messages through alpha-mail: messages/second + average delivery latency
  auth         SPF/DKIM results: --scenario legit | spoof | tampered
  clear        empty bob's mailbox on beta-mail

How "delivered" is timed: the beta mailbox volume is mounted here, so the arrival time of a message is the
mtime of its Maildir file (same host kernel => same clock as the sender; resolution is one kernel tick,
~4-10 ms). t0 is the instant the client hands the message to its first server (end of DATA).
Each run writes one JSON file to --out (default /results/raw).
"""
import argparse
import email
import json
import os
import re
import statistics as st
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from smtp_client import SMTPSession, build_message  # noqa: E402

ALPHA = (os.environ.get("ALPHA_MAIL", "10.12.1.10"), int(os.environ.get("ALPHA_PORT", 25)))
BETA = (os.environ.get("BETA_MAIL", "10.12.2.10"), int(os.environ.get("BETA_PORT", 25)))
MAILDIR = os.environ.get("BETA_MAILDIR", "/mnt/beta-home/bob/Maildir")
HELO = os.environ.get("HELO_NAME", "client.alpha.lab")
TOKEN_RE = re.compile(rb"^X-Lab-Token:\s*(\S+)", re.M)


# ----------------------------------------------------------------------------- mailbox helpers
def clear_mailbox():
    for sub in ("new", "cur"):
        d = os.path.join(MAILDIR, sub)
        if os.path.isdir(d):
            for f in os.listdir(d):
                os.unlink(os.path.join(d, f))


def scan(seen_paths):
    """Return {token: (mtime_ns, path)} for message files not seen yet (new/ and cur/)."""
    out = {}
    for sub in ("new", "cur"):
        d = os.path.join(MAILDIR, sub)
        try:
            it = os.scandir(d)
        except FileNotFoundError:
            continue
        with it:
            for e in it:
                if e.name in seen_paths:
                    continue
                try:
                    mt = e.stat().st_mtime_ns
                    with open(e.path, "rb") as f:
                        head = f.read(32768)
                except OSError:
                    continue
                seen_paths.add(e.name)
                m = TOKEN_RE.search(head)
                if m:
                    out[m.group(1).decode()] = (mt, e.path)
    return out


def wait_for(tokens, timeout=60.0, poll=0.004):
    pending, got, seen = set(tokens), {}, set()
    deadline = time.time() + timeout
    while pending and time.time() < deadline:
        for tok, val in scan(seen).items():
            if tok in pending:
                pending.discard(tok)
                got[tok] = val
        if pending:
            time.sleep(poll)
    return got, pending


def mean(x):
    return st.mean(x) if x else None


def sd(x):
    return st.stdev(x) if len(x) > 1 else 0.0


def pct(x, p):
    if not x:
        return None
    s = sorted(x)
    return s[min(len(s) - 1, int(round(p / 100 * (len(s) - 1))))]


def save(a, name, data):
    data.update({"experiment": name, "rtt_ms": a.rtt, "run": a.run, "timestamp": time.strftime("%F %T")})
    os.makedirs(a.out, exist_ok=True)
    path = os.path.join(a.out, f"{name}_rtt{a.rtt}_run{a.run}.json")
    with open(path, "w") as f:
        json.dump(data, f, indent=2)
    return path


def runid():
    return uuid.uuid4().hex[:8]


# ----------------------------------------------------------------------------- experiments
def exp_latency(a):
    clear_mailbox()
    rid, lats = runid(), []
    s = SMTPSession(*ALPHA, helo=HELO)
    for i in range(a.count):
        tok = f"LAT-{rid}-{i}"
        r = s.send_mail("alice@alpha.lab", ["bob@beta.lab"],
                        build_message("alice@alpha.lab", "bob@beta.lab", f"latency {i}", tok, a.body_size))
        got, pending = wait_for([tok], timeout=30)
        lats.append(None if pending else (got[tok][0] - r["t_data_end_ns"]) / 1e6)
        time.sleep(a.gap)
    s.quit()
    ok = [x for x in lats if x is not None]
    res = {"samples_ms": lats, "mean_ms": mean(ok), "stdev_ms": sd(ok),
           "min_ms": min(ok) if ok else None, "max_ms": max(ok) if ok else None, "lost": len(lats) - len(ok)}
    print(f"latency rtt={a.rtt} run={a.run}: mean {res['mean_ms']:.1f} ms  sd {res['stdev_ms']:.1f}  lost {res['lost']}")
    return save(a, "latency", res)


def exp_smtp_timing(a):
    rid, sessions = runid(), []
    for i in range(a.count):
        s = SMTPSession(*BETA, helo=HELO, starttls=True)
        s.send_mail("probe@probe.lab", ["bob@beta.lab"],
                    build_message("probe@probe.lab", "bob@beta.lab", "timing", f"TIM-{rid}-{i}", a.body_size))
        s.quit()
        sessions.append(s.summary())
    labels = list(sessions[0]["cmd_ms"].keys())
    per_cmd = {l: {"mean": mean([x["cmd_ms"][l] for x in sessions]),
                   "stdev": sd([x["cmd_ms"][l] for x in sessions])} for l in labels}
    tot = [x["total_ms"] for x in sessions]
    res = {"per_command_ms": per_cmd, "total_ms_mean": mean(tot), "total_ms_stdev": sd(tot), "transactions": len(tot)}
    print(f"smtp-timing rtt={a.rtt} run={a.run}: total {res['total_ms_mean']:.1f} ms; "
          + ", ".join(f"{l}={v['mean']:.1f}" for l, v in per_cmd.items()))
    return save(a, "smtp-timing", res)


def exp_tls(a):
    rid = runid()
    plain, tls = [], []
    for i in range(a.count):                         # interleave to cancel drift
        for mode, bucket in (("plain", plain), ("tls", tls)):
            s = SMTPSession(*BETA, helo=HELO, starttls=(mode == "tls"))
            s.send_mail("probe@probe.lab", ["bob@beta.lab"],
                        build_message("probe@probe.lab", "bob@beta.lab", f"tls-{mode}", f"TLS-{rid}-{mode}-{i}", a.body_size))
            s.quit()
            bucket.append(s.summary())

    def agg(b):
        d = {"total_ms_mean": mean([x["total_ms"] for x in b]), "total_ms_stdev": sd([x["total_ms"] for x in b]),
             "bytes_mean": mean([x["bytes_total"] for x in b])}
        if b[0]["starttls"]:
            d["handshake_ms_mean"] = mean([x["tls_handshake_ms"] for x in b])
            d["handshake_bytes_mean"] = mean([x["tls_handshake_bytes"] for x in b])
        return d
    res = {"plain": agg(plain), "starttls": agg(tls), "transactions_each": a.count}
    res["overhead_ms"] = res["starttls"]["total_ms_mean"] - res["plain"]["total_ms_mean"]
    res["overhead_bytes"] = res["starttls"]["bytes_mean"] - res["plain"]["bytes_mean"]
    print(f"tls rtt={a.rtt} run={a.run}: plain {res['plain']['total_ms_mean']:.1f} ms -> starttls "
          f"{res['starttls']['total_ms_mean']:.1f} ms (+{res['overhead_ms']:.1f} ms, +{res['overhead_bytes']:.0f} bytes)")
    return save(a, "tls", res)


def exp_load(a):
    clear_mailbox()
    rid, n, w = runid(), a.count, a.workers
    tokens = [f"LOAD-{rid}-{i}" for i in range(n)]
    t0s = {}

    def worker(k):
        s = SMTPSession(*ALPHA, helo=HELO)
        for i in range(k, n, w):
            r = s.send_mail("alice@alpha.lab", ["bob@beta.lab"],
                            build_message("alice@alpha.lab", "bob@beta.lab", f"load {i}", tokens[i], a.body_size))
            t0s[i] = r["t_data_end_ns"]
        s.quit()
        return time.time_ns()

    start = time.time_ns()
    with ThreadPoolExecutor(w) as ex:
        ends = list(ex.map(worker, range(w)))
    submit_s = (max(ends) - start) / 1e9
    got, pending = wait_for(tokens, timeout=a.timeout)
    lats = [(got[tokens[i]][0] - t0s[i]) / 1e6 for i in range(n) if tokens[i] in got]
    last = max((v[0] for v in got.values()), default=start)
    total_s = (last - start) / 1e9
    res = {"messages": n, "workers": w, "delivered": len(got), "lost": len(pending),
           "submit_seconds": submit_s, "submit_msgs_per_s": n / submit_s,
           "end_to_end_seconds": total_s, "delivered_msgs_per_s": len(got) / total_s if total_s > 0 else None,
           "mean_latency_ms": mean(lats), "p95_latency_ms": pct(lats, 95), "max_latency_ms": max(lats) if lats else None}
    print(f"load rtt={a.rtt} run={a.run}: {len(got)}/{n} delivered, {res['delivered_msgs_per_s']:.1f} msg/s, "
          f"mean latency {res['mean_latency_ms']:.0f} ms")
    return save(a, "load", res)


# -- auth ---------------------------------------------------------------------------------------
def split_headers(raw):
    head, _, body = raw.replace(b"\r\n", b"\n").partition(b"\n\n")
    blocks = []
    for line in head.split(b"\n"):
        if line[:1] in (b" ", b"\t") and blocks:
            blocks[-1] += b"\n" + line
        else:
            blocks.append(line)
    return blocks, body


def pick_signed_template():
    """Newest delivered message that carries an alpha.lab DKIM-Signature (produced by the 'legit' scenario)."""
    best = None
    for sub in ("new", "cur"):
        d = os.path.join(MAILDIR, sub)
        if not os.path.isdir(d):
            continue
        for f in os.listdir(d):
            p = os.path.join(d, f)
            raw = open(p, "rb").read()
            if b"DKIM-Signature:" in raw and b"d=alpha.lab" in raw:
                mt = os.stat(p).st_mtime_ns
                if best is None or mt > best[0]:
                    best = (mt, raw)
    if not best:
        raise SystemExit("no DKIM-signed message found: run '--scenario legit' first")
    return best[1]


def tampered_message(template, token):
    keep = {b"dkim-signature", b"from", b"to", b"subject", b"date", b"message-id", b"mime-version", b"content-type"}
    blocks, _ = split_headers(template)
    kept = [b for b in blocks if b.split(b":")[0].strip().lower() in keep]
    kept.append(f"X-Lab-Token: {token}".encode())
    body = b"TAMPERED BODY: this text was changed after the DKIM signature was made.\n"
    return b"\n".join(kept) + b"\n\n" + body


def parse_auth(path):
    with open(path, "rb") as f:
        msg = email.message_from_binary_file(f)
    spf = dkim = None
    for h in msg.get_all("Received-SPF", []):
        m = re.match(r"\s*(\w+)", str(h))
        spf = m.group(1).lower() if m else None
        break
    for h in msg.get_all("Authentication-Results", []):
        m = re.search(r"dkim=(\w+)", str(h))
        if m:
            dkim = m.group(1).lower()
            break
    return spf or "missing", dkim or "missing"


def exp_auth(a):
    rid, tokens = runid(), []
    if a.scenario == "legit":                               # submit via alpha-mail: signed + sent from its own IP
        s = SMTPSession(*ALPHA, helo=HELO)
        mail_from = "alice@alpha.lab"
        mk = lambda tok: build_message(mail_from, "bob@beta.lab", "legit mail", tok, a.body_size)
    else:                                                   # go straight to beta-mail from an unauthorised host
        s = SMTPSession(*BETA, helo=HELO, starttls=True)
        mail_from = "ceo@alpha.lab"
        if a.scenario == "spoof":
            mk = lambda tok: build_message(mail_from, "bob@beta.lab", "urgent: wire money", tok, a.body_size)
        else:
            template = pick_signed_template()
            mk = lambda tok: tampered_message(template, tok)
    for i in range(a.count):
        tok = f"AUTH-{a.scenario}-{rid}-{i}"
        tokens.append(tok)
        s.send_mail(mail_from, ["bob@beta.lab"], mk(tok))
    s.quit()
    got, pending = wait_for(tokens, timeout=30)
    outcomes, spf_c, dkim_c = {}, {}, {}
    for tok in tokens:
        if tok not in got:
            continue
        spf, dkim = parse_auth(got[tok][1])
        outcomes[f"spf={spf},dkim={dkim}"] = outcomes.get(f"spf={spf},dkim={dkim}", 0) + 1
        spf_c[spf] = spf_c.get(spf, 0) + 1
        dkim_c[dkim] = dkim_c.get(dkim, 0) + 1
    n = len(got)
    res = {"scenario": a.scenario, "sent": a.count, "received": n, "lost": len(pending),
           "outcomes": outcomes, "spf": spf_c, "dkim": dkim_c,
           "spf_pass_rate": spf_c.get("pass", 0) / n if n else None,
           "dkim_pass_rate": dkim_c.get("pass", 0) / n if n else None}
    print(f"auth[{a.scenario}] run={a.run}: {outcomes}")
    # auth results are not RTT-dependent; file name carries the scenario instead
    a.rtt = f"{a.rtt}-{a.scenario}"
    return save(a, "auth", res)


# ----------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("experiment", choices=["latency", "smtp-timing", "tls", "load", "auth", "clear"])
    ap.add_argument("--rtt", type=int, default=0, help="label only: the RTT currently configured with set_rtt.sh")
    ap.add_argument("--run", type=int, default=1)
    ap.add_argument("--count", type=int, default=None)
    ap.add_argument("--workers", type=int, default=4, help="parallel submission sessions (load)")
    ap.add_argument("--gap", type=float, default=0.25, help="pause between messages (latency)")
    ap.add_argument("--body-size", type=int, default=512)
    ap.add_argument("--timeout", type=float, default=300, help="max seconds to wait for deliveries (load)")
    ap.add_argument("--scenario", choices=["legit", "spoof", "tampered"], default="legit")
    ap.add_argument("--out", default="/results/raw")
    a = ap.parse_args()
    defaults = {"latency": 20, "smtp-timing": 10, "tls": 10, "load": 1000, "auth": 10}
    if a.count is None:
        a.count = defaults.get(a.experiment, 1)
    if a.experiment == "clear":
        clear_mailbox()
        print("mailbox cleared")
        return
    {"latency": exp_latency, "smtp-timing": exp_smtp_timing, "tls": exp_tls,
     "load": exp_load, "auth": exp_auth}[a.experiment](a)


if __name__ == "__main__":
    main()
