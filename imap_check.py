#!/usr/bin/env python3
"""IMAP mailbox check (imaplib): IMAPS on 993 or STARTTLS on 143. Prints selected headers of the newest messages."""
import argparse
import imaplib
import ssl
import time


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--user", default="bob")
    ap.add_argument("--password", default="labpass")
    ap.add_argument("--mode", choices=["starttls", "ssl"], default="starttls",
                    help="starttls = port 143 + STARTTLS, ssl = port 993 (IMAPS)")
    ap.add_argument("--last", type=int, default=3, help="how many newest messages to show")
    a = ap.parse_args()

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    t0 = time.perf_counter()
    if a.mode == "ssl":
        M = imaplib.IMAP4_SSL(a.host, 993, ssl_context=ctx)
        port = 993
    else:
        M = imaplib.IMAP4(a.host, 143)
        M.starttls(ssl_context=ctx)
        port = 143
    t_conn = time.perf_counter()
    print(f"connected to {a.host}:{port} ({a.mode}) in {(t_conn - t0) * 1e3:.1f} ms")
    print("capabilities:", " ".join(c.decode() if isinstance(c, bytes) else c for c in M.capabilities))
    M.login(a.user, a.password)
    print(f"login ok ({(time.perf_counter() - t_conn) * 1e3:.1f} ms)")
    typ, data = M.select("INBOX", readonly=True)
    n = int(data[0])
    print(f"INBOX: {n} message(s)")
    typ, ids = M.search(None, "ALL")
    for mid in ids[0].split()[-a.last:]:
        typ, d = M.fetch(mid, "(BODY.PEEK[HEADER.FIELDS (FROM SUBJECT X-LAB-TOKEN RECEIVED-SPF AUTHENTICATION-RESULTS DKIM-SIGNATURE)])")
        print(f"--- message {mid.decode()} ---")
        print(d[0][1].decode(errors="replace").strip())
    M.logout()


if __name__ == "__main__":
    main()
