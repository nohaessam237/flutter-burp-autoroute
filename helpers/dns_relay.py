#!/usr/bin/env python3
# Copyright (c) 2026 Nyxarion. All rights reserved.
"""Answer queries for configured zones with the laptop IP and forward the rest upstream."""
import argparse
import os
import socket
import struct
import threading
import time

lock = threading.Lock()
LOG_PATH = None


def log(msg):
    line = time.strftime("%H:%M:%S") + " " + msg
    with lock:
        print(line, flush=True)
        if LOG_PATH:
            try:
                with open(LOG_PATH, "a", encoding="utf-8") as f:
                    f.write(line + "\n")
            except Exception:
                pass


def parse_name(data, off):
    labels = []
    while True:
        if off >= len(data):
            raise IndexError
        n = data[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0:
            raise IndexError
        off += 1
        labels.append(data[off:off + n])
        off += n
    return ".".join(l.decode("ascii", "ignore") for l in labels).lower(), off


def build_reply(query, answers):
    tid, flags, qd, _an, _ns, _ar = struct.unpack(">HHHHHH", query[:12])
    flags = ((flags | 0x8000) & 0x7F80) | 0x0080
    header = struct.pack(">HHHHHH", tid, flags, qd, len(answers), 0, 0)
    return header + query[12:] + b"".join(answers)


def a_record(name, ip, ttl):
    labels = name.encode("ascii").split(b".") + [b""]
    rname = b"".join(bytes([len(l)]) + l for l in labels)
    return rname + struct.pack(">HHIH", 1, 1, ttl, 4) + socket.inet_aton(ip)


class Relay:
    def __init__(self, ip, zones, upstreams, ttl):
        self.ip = ip
        self.zones = [z.strip().lower().strip(".") for z in zones if z.strip()]
        self.upstreams = upstreams
        self.ttl = ttl

    def in_zone(self, name):
        for z in self.zones:
            if name == z or name.endswith("." + z):
                return True
        return False

    def handle(self, data, addr, sock):
        try:
            name, end = parse_name(data, 12)
            qtype, _qclass = struct.unpack(">HH", data[end:end + 4])
            log("query %s type=%d from %s" % (name, qtype, addr[0]))
            if self.in_zone(name):
                if qtype == 1:
                    reply = build_reply(data, [a_record(name, self.ip, self.ttl)])
                else:
                    reply = build_reply(data, [])
                sock.sendto(reply, addr)
                return

            fwd = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            fwd.settimeout(2)
            try:
                for up in self.upstreams:
                    try:
                        fwd.sendto(data, (up, 53))
                        resp, _ = fwd.recvfrom(4096)
                        sock.sendto(resp, addr)
                        log("forwarded %s via %s" % (name, up))
                        return
                    except socket.timeout:
                        continue
                log("all upstreams timed out for %s" % name)
            finally:
                fwd.close()
        except Exception as exc:
            log("error handling %s: %r" % (addr, exc))


def main():
    ap = argparse.ArgumentParser(description="answer configured zones with the laptop IP and forward other queries")
    ap.add_argument("--ip", required=True, help="laptop LAN IP to answer with")
    ap.add_argument("--zones", default="corp.local",
                    help="comma-separated zones, e.g. corp.local,example.internal")
    ap.add_argument("--upstreams", default="8.8.8.8,1.1.1.1",
                    help="comma-separated upstream resolvers (default 8.8.8.8,1.1.1.1)")
    ap.add_argument("--upstream", action="append", default=[],
                    help="upstream resolver; repeatable; overrides --upstreams")
    ap.add_argument("--port", type=int, default=53, help="udp port to bind (default 53)")
    ap.add_argument("--ttl", type=int, default=30, help="ttl for local answers (default 30)")
    ap.add_argument("--log", default="", help="optional log file")
    args = ap.parse_args()

    global LOG_PATH
    if args.log:
        LOG_PATH = os.path.abspath(args.log)

    ups = [u.strip() for u in args.upstream if u.strip()]
    if not ups:
        ups = [u.strip() for u in args.upstreams.split(",") if u.strip()]
    if not ups:
        ups = ["8.8.8.8", "1.1.1.1"]

    relay = Relay(args.ip, args.zones.split(","), ups, args.ttl)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", args.port))
    log("dns_relay listening on udp/%d zones=%s -> %s upstreams=%s"
        % (args.port, relay.zones, relay.ip, relay.upstreams))

    while True:
        data, addr = sock.recvfrom(4096)
        threading.Thread(target=relay.handle, args=(data, addr, sock),
                         daemon=True).start()


if __name__ == "__main__":
    main()
