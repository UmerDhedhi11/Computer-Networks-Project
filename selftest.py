#!/usr/bin/env python3
"""Offline sanity test for smtp_client.py: runs a tiny mock SMTP server (with STARTTLS) on localhost.
No Docker needed:  python3 client/selftest.py"""
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from smtp_client import SMTPSession, build_message  # noqa: E402


def make_cert(d):
    crt, key = os.path.join(d, "c.crt"), os.path.join(d, "c.key")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-keyout", key, "-out", crt, "-subj", "/CN=localhost"],
                   check=True, capture_output=True)
    return crt, key


def serve(srv, ctx, received):
    while True:
        try:
            conn, _ = srv.accept()
        except OSError:
            return
        threading.Thread(target=handle, args=(conn, ctx, received), daemon=True).start()


def handle(conn, ctx, received):
    buf = b""

    def rd():
        nonlocal buf
        while b"\r\n" not in buf:
            d = conn.recv(65536)
            if not d:
                raise EOFError
            buf += d
        line, _, buf = buf.partition(b"\r\n")
        return line.decode()

    def rd_data():
        nonlocal buf
        while b"\r\n.\r\n" not in buf:
            d = conn.recv(65536)
            if not d:
                raise EOFError
            buf += d
        data, _, buf = buf.partition(b"\r\n.\r\n")
        return data

    try:
        conn.sendall(b"220 mock ESMTP\r\n")
        while True:
            line = rd()
            verb = line.split()[0].upper()
            if verb == "EHLO":
                conn.sendall(b"250-mock\r\n250-STARTTLS\r\n250 8BITMIME\r\n")
            elif verb == "STARTTLS":
                conn.sendall(b"220 ready\r\n")
                conn = ctx.wrap_socket(conn, server_side=True)
                buf = b""
            elif verb in ("MAIL", "RCPT"):
                conn.sendall(b"250 OK\r\n")
            elif verb == "DATA":
                conn.sendall(b"354 go\r\n")
                received.append(rd_data())
                conn.sendall(b"250 queued\r\n")
            elif verb == "QUIT":
                conn.sendall(b"221 bye\r\n")
                break
            else:
                conn.sendall(b"500 ?\r\n")
    except (EOFError, OSError, ssl.SSLError):
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main():
    with tempfile.TemporaryDirectory() as d:
        crt, key = make_cert(d)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)
        port = srv.getsockname()[1]
        received = []
        threading.Thread(target=serve, args=(srv, ctx, received), daemon=True).start()

        for starttls in (False, True):
            s = SMTPSession("127.0.0.1", port, helo="selftest.lab", starttls=starttls)
            msg = build_message("a@alpha.lab", "b@beta.lab", "selftest", f"SELF-{int(starttls)}")
            # a body line starting with '.' must survive dot-stuffing
            msg += b".leading dot line\r\n"
            r = s.send_mail("a@alpha.lab", ["b@beta.lab"], msg)
            s.send_mail("a@alpha.lab", ["b@beta.lab"], msg)       # 2nd message, same session
            s.quit()
            summ = s.summary()
            assert r["reply"].startswith("250"), r
            assert summ["starttls"] == starttls
            assert summ["bytes_total"] > 0
            if starttls:
                assert summ["tls_handshake_ms"] > 0 and summ["tls_handshake_bytes"] > 500, summ
            print(f"starttls={starttls}: ok  total={summ['total_ms']:.1f} ms  bytes={summ['bytes_total']}  "
                  f"hs={summ['tls_handshake_ms']}")
        assert len(received) == 4
        assert all(b"\r\n..leading dot line" in m for m in received), "dot-stuffing failed"
        assert b"X-Lab-Token: SELF-1" in received[2]
        print("selftest passed (4 messages received, TLS path verified)")
        srv.close()


if __name__ == "__main__":
    main()
