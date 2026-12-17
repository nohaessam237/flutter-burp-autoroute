#!/usr/bin/env python3
# Copyright (c) 2026 Nyxarion. All rights reserved.
"""Forward a TCP listener to a fixed target without terminating TLS."""
import argparse
import os
import select
import socket
import threading
import time

LOG_PATH = None
_lock = threading.Lock()


def log(msg):
    line = time.strftime("%H:%M:%S") + " " + msg
    with _lock:
        print(line, flush=True)
        if LOG_PATH:
            try:
                with open(LOG_PATH, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except Exception:
                pass


def pump(a, b):
    try:
        while True:
            r, _, _ = select.select([a, b], [], [], 60)
            if not r:
                return
            for s in r:
                data = s.recv(65536)
                if not data:
                    return
                (b if s is a else a).sendall(data)
    except Exception:
        pass


def handle(client, target, idx):
    log("conn #%d from %s" % (idx, client.getpeername()[0]))
    try:
        remote = socket.create_connection(target, timeout=10)
    except Exception as exc:
        log("conn #%d backend %s failed: %r" % (idx, target, exc))
        client.close()
        return
    remote.settimeout(None)
    client.settimeout(None)
    t = threading.Thread(target=pump, args=(client, remote), daemon=True)
    t.start()
    pump(remote, client)
    for s in (client, remote):
        try:
            s.close()
        except Exception:
            pass
    log("conn #%d closed" % idx)


def main():
    ap = argparse.ArgumentParser(description="forward a TCP listener to a fixed target without terminating TLS")
    ap.add_argument("--listen", required=True, help="host:port to bind, e.g. 0.0.0.0:9000")
    ap.add_argument("--target", required=True, help="host:port to forward to")
    ap.add_argument("--log", default="", help="optional log file")
    args = ap.parse_args()

    global LOG_PATH
    if args.log:
        LOG_PATH = os.path.abspath(args.log)

    lh, lp = args.listen.rsplit(":", 1)
    th, tp = args.target.rsplit(":", 1)
    target = (th, int(tp))

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((lh, int(lp)))
    srv.listen(64)
    log("tcp_relay %s -> %s:%d" % (args.listen, target[0], target[1]))

    idx = 0
    while True:
        client, _ = srv.accept()
        idx += 1
        threading.Thread(target=handle, args=(client, target, idx),
                         daemon=True).start()


if __name__ == "__main__":
    main()
