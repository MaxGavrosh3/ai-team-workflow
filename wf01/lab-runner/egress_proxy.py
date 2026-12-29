#!/usr/bin/python3 -I
"""Allowlisting CONNECT proxy for the lab executor network. Only CONNECT to listed host:443 passes.

Runs in its own container attached to the internal lab network and to an ordinary bridge network.
No plain HTTP, no other ports, no IP literals. One log line per decision (host, verdict), no payload.
"""
import socket
import sys
import threading

ALLOW = {h.strip().lower() for h in (sys.argv[2] if len(sys.argv) > 2 else "api.anthropic.com").split(",") if h.strip()}
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 3128


def pipe(a, b):
    try:
        while True:
            data = a.recv(65536)
            if not data:
                break
            b.sendall(data)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def handle(c):
    try:
        c.settimeout(30)
        head = b""
        while b"\r\n\r\n" not in head and len(head) < 8192:
            chunk = c.recv(4096)
            if not chunk:
                return
            head += chunk
        line = head.split(b"\r\n", 1)[0].decode("latin-1")
        parts = line.split()
        verdict = "deny"
        if len(parts) == 3 and parts[0] == "CONNECT":
            host, _, port = parts[1].rpartition(":")
            host = host.lower()
            if port == "443" and host in ALLOW:
                verdict = "allow"
        print("egress", parts[1] if len(parts) > 1 else "-", verdict, flush=True)
        if verdict != "allow":
            c.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return
        up = socket.create_connection((host, 443), timeout=30)
        c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        c.settimeout(None)
        up.settimeout(None)
        threading.Thread(target=pipe, args=(up, c), daemon=True).start()
        pipe(c, up)
    except OSError as exc:
        print("egress error", type(exc).__name__, flush=True)
    finally:
        c.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(64)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
