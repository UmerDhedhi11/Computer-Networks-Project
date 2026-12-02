#!/usr/bin/env python3
"""
Raw-socket SMTP client for the CS-3001 Project 12 lab.

Speaks SMTP by hand (EHLO, STARTTLS, MAIL FROM, RCPT TO, DATA, QUIT) over a plain TCP socket and
records the round-trip time of every command plus the number of bytes that crossed the TCP
connection (so STARTTLS overhead can be measured). TLS is driven through ssl.MemoryBIO so we
see - and can count - the encrypted bytes on the wire.

CLI example:
  python3 smtp_client.py --host 10.12.2.10 --starttls \
      --mail-from alice@alpha.lab --rcpt bob@beta.lab -v
"""
import argparse
import json
import re
import socket
import ssl
import sys
import time
import email.utils


class SMTPError(Exception):
    pass


def _quickack(sock):
    """Linux: ask for immediate ACKs so delayed-ACK (~40 ms) does not pollute per-command timings."""
    if hasattr(socket, "TCP_QUICKACK"):
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_QUICKACK, 1)
        except OSError:
            pass


# ----------------------------------------------------------------------------- transports
class PlainWire:
    """Plain TCP with byte counters."""
    def __init__(self, sock):
        self.sock, self.tx, self.rx = sock, 0, 0

    def send(self, data):
        self.sock.sendall(data)
        self.tx += len(data)

    def recv(self):
        _quickack(self.sock)
        d = self.sock.recv(65536)
        self.rx += len(d)
        return d


class TLSWire:
    """TLS over an existing TCP socket using MemoryBIO; counts bytes of the *encrypted* stream."""
    def __init__(self, sock, server_hostname):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE          # lab uses self-signed certificates
        self.sock, self.tx, self.rx = sock, 0, 0
        self._in, self._out = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.obj = ctx.wrap_bio(self._in, self._out, server_hostname=server_hostname)

    def _flush(self):
        data = self._out.read()
        if data:
            self.sock.sendall(data)
            self.tx += len(data)

    def _fill(self):
        _quickack(self.sock)
        data = self.sock.recv(65536)
        if not data:
            self._in.write_eof()
            return False
        self._in.write(data)
        self.rx += len(data)
        return True

    def handshake(self):
        while True:
            try:
                self.obj.do_handshake()
                self._flush()
                return
            except ssl.SSLWantReadError:
                self._flush()
                if not self._fill():
                    raise SMTPError("connection closed during TLS handshake")

    def send(self, data):
        self.obj.write(data)
        self._flush()

    def recv(self):
        while True:
            try:
                return self.obj.read(65536)
            except ssl.SSLWantReadError:
                self._flush()
                if not self._fill():
                    return b""
            except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                return b""


# ----------------------------------------------------------------------------- session
def dot_stuff(msg):
    """Normalise to CRLF, dot-stuff, and make sure the data ends with CRLF."""
    msg = msg.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    msg = re.sub(rb"(?m)^\.", b"..", msg)
    if not msg.endswith(b"\r\n"):
        msg += b"\r\n"
    return msg


class SMTPSession:
    def __init__(self, host, port=25, helo="client.alpha.lab", starttls=False,
                 timeout=30, verbose=False):
        self.host, self.verbose = host, verbose
        self.log = []                      # (label, milliseconds, reply_code)
        self.buf = b""
        self.tls = None
        self.hs_ms = self.hs_bytes = None
        self._plain_bytes = (0, 0)
        self._t_start = time.perf_counter()

        t0 = time.perf_counter()
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._rec("TCP_CONNECT", (time.perf_counter() - t0) * 1e3, None)
        self.wire = PlainWire(self.sock)

        t1 = time.perf_counter()
        code, _ = self._reply()
        self._rec("BANNER", (time.perf_counter() - t1) * 1e3, code)
        self.cmd("EHLO", f"EHLO {helo}", expect=250)
        if starttls:
            self.cmd("STARTTLS", "STARTTLS", expect=220)
            self._plain_bytes = (self.wire.tx, self.wire.rx)
            t2 = time.perf_counter()
            self.tls = TLSWire(self.sock, host)
            self.tls.handshake()
            self.hs_ms = (time.perf_counter() - t2) * 1e3
            self.hs_bytes = self.tls.tx + self.tls.rx
            self._rec("TLS_HANDSHAKE", self.hs_ms, None)
            self.wire, self.buf = self.tls, b""
            self.cmd("EHLO_TLS", f"EHLO {helo}", expect=250)

    # -- helpers
    def _rec(self, label, ms, code):
        self.log.append((label, ms, code))
        if self.verbose:
            print(f"   [{label:<13}] {ms:8.2f} ms  {code if code else ''}", file=sys.stderr)

    def _readline(self):
        while b"\r\n" not in self.buf:
            d = self.wire.recv()
            if not d:
                raise SMTPError("connection closed by server")
            self.buf += d
        line, _, self.buf = self.buf.partition(b"\r\n")
        return line.decode("utf-8", "replace")

    def _reply(self):
        lines = []
        while True:
            line = self._readline()
            lines.append(line)
            if self.verbose:
                print(f"S: {line}", file=sys.stderr)
            if line[3:4] != "-":
                return int(line[:3]), lines

    def cmd(self, label, line, expect=None):
        if self.verbose:
            print(f"C: {line}", file=sys.stderr)
        t0 = time.perf_counter()
        self.wire.send(line.encode() + b"\r\n")
        code, lines = self._reply()
        ms = (time.perf_counter() - t0) * 1e3
        self._rec(label, ms, code)
        exp = (expect,) if isinstance(expect, int) else (expect or ())
        if exp and code not in exp:
            raise SMTPError(f"{line!r} -> {lines[-1]}")
        return code, lines

    # -- one message
    def send_mail(self, mail_from, rcpts, message):
        """Send one message. Returns {'t_data_end_ns', 'txn_ms', 'reply'}."""
        t_txn = time.perf_counter()
        self.cmd("MAIL", f"MAIL FROM:<{mail_from}>", expect=250)
        for r in rcpts:
            self.cmd("RCPT", f"RCPT TO:<{r}>", expect=(250, 251))
        self.cmd("DATA", "DATA", expect=354)
        payload = dot_stuff(message) + b".\r\n"
        if self.verbose:
            print(f"C: <{len(payload)} bytes of message data, ends with CRLF.CRLF>", file=sys.stderr)
        t0 = time.perf_counter()
        t_ns = time.time_ns()                  # instant the message is handed to the server
        self.wire.send(payload)
        code, lines = self._reply()
        self._rec("DATA_END", (time.perf_counter() - t0) * 1e3, code)
        if code != 250:
            raise SMTPError(f"message rejected: {lines[-1]}")
        return {"t_data_end_ns": t_ns,
                "txn_ms": (time.perf_counter() - t_txn) * 1e3,
                "reply": lines[-1]}

    def quit(self):
        try:
            self.cmd("QUIT", "QUIT")
        except (SMTPError, OSError):
            pass
        finally:
            self.sock.close()
        self.total_ms = (time.perf_counter() - self._t_start) * 1e3

    def summary(self):
        wire = self.wire
        pt, pr = self._plain_bytes
        if self.tls:
            total_bytes = pt + pr + self.tls.tx + self.tls.rx
        else:
            total_bytes = wire.tx + wire.rx
        return {"cmd_ms": {lbl: ms for lbl, ms, _ in self.log},
                "total_ms": getattr(self, "total_ms", None),
                "starttls": bool(self.tls),
                "tls_handshake_ms": self.hs_ms,
                "tls_handshake_bytes": self.hs_bytes,
                "bytes_total": total_bytes}


# ----------------------------------------------------------------------------- messages
def build_message(mail_from, rcpt, subject, token, body_size=512):
    filler = ("The quick brown fox jumps over the lazy dog. " * 40)
    body = f"Lab message {token}\r\n" + (filler * (body_size // len(filler) + 1))[:body_size]
    hdr = [
        f"From: {mail_from}",
        f"To: {rcpt}",
        f"Subject: {subject}",
        f"Date: {email.utils.formatdate(localtime=False)}",
        f"Message-ID: <{token}@lab>",
        f"X-Lab-Token: {token}",
        "MIME-Version: 1.0",
        "Content-Type: text/plain; charset=utf-8",
    ]
    return ("\r\n".join(hdr) + "\r\n\r\n" + body + "\r\n").encode()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=25)
    ap.add_argument("--helo", default=None, help="EHLO name (default: $HELO_NAME or client.alpha.lab)")
    ap.add_argument("--mail-from", required=True)
    ap.add_argument("--rcpt", required=True, action="append")
    ap.add_argument("--subject", default="Protocol trace test")
    ap.add_argument("--body-size", type=int, default=512)
    ap.add_argument("--starttls", action="store_true")
    ap.add_argument("-v", "--verbose", action="store_true", help="print the SMTP dialogue")
    ap.add_argument("--json", action="store_true", help="print the timing summary as JSON")
    a = ap.parse_args()

    import os
    helo = a.helo or os.environ.get("HELO_NAME", "client.alpha.lab")
    token = f"CLI-{int(time.time() * 1000)}"
    s = SMTPSession(a.host, a.port, helo=helo, starttls=a.starttls, verbose=a.verbose)
    msg = build_message(a.mail_from, a.rcpt[0], a.subject, token, a.body_size)
    r = s.send_mail(a.mail_from, a.rcpt, msg)
    s.quit()
    summ = s.summary()
    if a.json:
        print(json.dumps(summ, indent=2))
    else:
        print(f"server replied: {r['reply']}")
        for lbl, ms, code in s.log:
            print(f"  {lbl:<14}{ms:9.2f} ms  {code or ''}")
        print(f"  total transaction {summ['total_ms']:.2f} ms, {summ['bytes_total']} bytes on the TCP stream"
              + (f", TLS handshake {summ['tls_handshake_ms']:.2f} ms / {summ['tls_handshake_bytes']} bytes" if a.starttls else ""))
        print(f"  token: {token}")


if __name__ == "__main__":
    main()
