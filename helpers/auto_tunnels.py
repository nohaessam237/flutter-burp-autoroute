#!/usr/bin/env python3
# Copyright (c) 2026 Nyxarion. All rights reserved.
"""Follow the target app and maintain its capture tunnels, redirects, and hosts."""
import argparse
import json
import os
import re
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time

import burp_ca

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
        sys.stderr.reconfigure(encoding="utf-8", errors="backslashreplace")
    except Exception:
        pass

EXCLUDE_HOST_RX = re.compile(
    r"(^|\.)(google|googleapis|gstatic|googleusercontent|googleadservices|firebase|crashlytics|"
    r"facebook|fbcdn|doubleclick|app-measurement|android\.com|w3\.org|flutter\.dev|"
    r"dart\.dev|github\.com|schemas\.android\.com|localhost|127\.\d+\.\d+\.\d+)$",
    re.I,
)
IPV4_RX = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
URL_RX = re.compile(r"https?://([A-Za-z0-9][A-Za-z0-9.\-]*)(?::(\d+))?")
FAILED_HOST_RX = re.compile(r"Failed host lookup:\s*'([^']+)'")
URI_PORT_RX = re.compile(r"uri=https?://[^/\s:]+:(\d+)")
# System surfaces we never want to capture when the package is auto-detected.
IGNORE_PACKAGE_RX = re.compile(
    r"^(android|com\.android\.systemui|com\.android\.settings|com\.android\.launcher\d*|"
    r"com\.google\.android\.apps\.nexuslauncher|com\.google\.android\.apps\.turbo|"
    r".*\.launcher\d*)$", re.I)

# Keep console children (adb.exe) from popping a terminal window when the
# daemon itself runs hidden / detached.
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0

ADB_CANDIDATES = [
    os.environ.get("ADB", ""),
    os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk", "platform-tools", "adb.exe"),
    os.path.join(os.environ.get("ProgramFiles", ""), "Android", "platform-tools", "adb.exe"),
    r"C:\platform-tools\adb.exe",
    shutil.which("adb") or "",
]


def find_adb():
    for c in ADB_CANDIDATES:
        if not c:
            continue
        if os.path.isfile(c):
            return c
        for name in ("adb.exe", "adb"):
            nested = os.path.join(c, name)
            if os.path.isfile(nested):
                return nested
    return "adb"


def sni_host(data):
    try:
        if len(data) < 45 or data[0] != 0x16 or data[5] != 0x01:
            return None
        idx = 43
        sid_len = data[43]
        idx = 44 + sid_len
        cs_len = int.from_bytes(data[idx:idx + 2], "big")
        idx += 2 + cs_len
        cm_len = data[idx]
        idx += 1 + cm_len
        ext_total = int.from_bytes(data[idx:idx + 2], "big")
        idx += 2
        end = idx + ext_total
        while idx + 4 <= end and idx + 4 <= len(data):
            et = int.from_bytes(data[idx:idx + 2], "big")
            el = int.from_bytes(data[idx + 2:idx + 4], "big")
            body = data[idx + 4:idx + 4 + el]
            if et == 0 and len(body) > 5:
                nlen = int.from_bytes(body[3:5], "big")
                return body[5:5 + nlen].decode("ascii", "ignore").strip().rstrip(".").lower() or None
            idx += 4 + el
    except Exception:
        pass
    return None


def host_header_host(data):
    try:
        m = re.search(rb"(?im)^Host:\s*([^\r\n:]+)", data)
        if m:
            h = m.group(1).decode("ascii", "ignore").strip().rstrip(".").lower()
            if h and not IPV4_RX.match(h):
                return h
    except Exception:
        pass
    return None


def valid_host(host):
    if not host:
        return False
    host = host.lower().rstrip(".")
    if IPV4_RX.match(host) or host in ("localhost",) or host.endswith(".local"):
        # .local is mDNS; internal kit hosts are .lan / normal domains
        if host != "localhost":
            pass
        return False
    if "." not in host:
        return False
    if EXCLUDE_HOST_RX.search(host):
        return False
    return True


class Listener:
    def __init__(self, daemon, port):
        self.daemon = daemon
        self.port = port
        self.srv = None
        self.thread = None
        self.stopped = False

    def start(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", self.port))
        s.listen(64)
        self.srv = s
        self.thread = threading.Thread(target=self._accept_loop, daemon=True,
                                       name="accept-%d" % self.port)
        self.thread.start()

    def _accept_loop(self):
        while not self.stopped:
            try:
                cli, addr = self.srv.accept()
            except OSError:
                break
            threading.Thread(target=self.daemon.handle_bridge,
                             args=(cli, addr, self.port), daemon=True).start()

    def stop(self):
        self.stopped = True
        try:
            self.srv.close()
        except Exception:
            pass


class AutoTunnels:
    def __init__(self, args):
        self.args = args
        self.kit_root = os.path.abspath(args.kit_root) if args.kit_root else \
            os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.state_dir = os.path.join(self.kit_root, "state")
        self.log_dir = os.path.join(self.kit_root, "logs")
        os.makedirs(self.state_dir, exist_ok=True)
        os.makedirs(self.log_dir, exist_ok=True)
        self.state_file = os.path.join(self.state_dir, "auto_tunnels.json")
        self.local_hosts_file = os.path.join(self.state_dir, "hosts")
        self.pid_file = os.path.join(self.state_dir, "auto_tunnels.pid")
        self.log_file = os.path.join(self.log_dir, "auto_tunnels.log")
        self.adb_path = find_adb()
        self.serial = args.serial or ""
        pkg_arg = (args.package or "").strip()
        self.auto_package = pkg_arg in ("", "auto")
        self.package = "" if self.auto_package else pkg_arg
        self.burp_ca = getattr(args, "burp_ca", "") or ""
        self.last_pkg_check = 0.0
        self.last_pkg_log = 0.0
        self.interval = args.interval
        self.ttl = args.ttl
        self.core_ports = set(args.core_ports)
        self.burp_candidates = []
        for item in args.burp.split(","):
            item = item.strip()
            if not item:
                continue
            if ":" in item:
                h, p = item.rsplit(":", 1)
                self.burp_candidates.append((h, int(p)))
            else:
                self.burp_candidates.append(("127.0.0.1", int(item)))
        self.burp_port_set = {p for _, p in self.burp_candidates}
        self.redirect_port = args.redirect_port

        self.lock = threading.RLock()
        self.targets = {}       # (host, port) -> {"last_seen": ts, "first_seen": ts, "hits": n}
        self.port_hosts = {}    # port -> {hosts}
        self.hosts_needed = set()

        self.listeners = {}     # port -> Listener (started by us)
        self.external_ports = set()
        self.managed_reverses = set()
        self.managed_low_ports = set()
        self.managed_dnat = {}  # (remote_ip, port) -> True (non-loopback socket scan)

        self.burp_ready = None  # None=unknown, True=listening, False=not listening
        self.last_burp_notice = 0.0
        self.ca_ok = False
        self.ca_hash = ""
        self.last_ca_check = 0.0
        self.last_ca_notice = 0.0
        self.ca_fail_msg = ""
        self.last_sniff = 0.0

        self.uid = 0
        self.su_prefix = None   # detected: "su -M -c" (Magisk) or "su -c" (others)
        self.last_uid_check = 0.0
        self.device_online = False
        self.logcat_proc = None
        self.logcat_pid = None
        self.stop_event = threading.Event()
        self.change_event = threading.Event()   # set when a new host/port is discovered
        self.last_hosts_check = 0.0
        self.last_low_check = 0.0
        self.last_reverse_check = 0.0
        self.device_hosts_cache = ""
        self.last_saved = 0.0
        self.rotation_checked = False
        self.load_state()

    # ------------------------------------------------------------- utilities
    def log(self, msg):
        line = time.strftime("%Y-%m-%d %H:%M:%S") + " " + msg
        try:
            if os.path.exists(self.log_file) and os.path.getsize(self.log_file) > 5 * 1024 * 1024:
                old = self.log_file + ".1"
                try:
                    os.replace(self.log_file, old)
                except Exception:
                    pass
            with open(self.log_file, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except Exception:
            pass
        try:
            print(line, flush=True)
        except Exception:
            pass

    def adb(self, *args, timeout=20):
        cmd = [self.adb_path]
        if self.serial:
            cmd += ["-s", self.serial]
        cmd += list(args)
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=timeout, creationflags=NO_WINDOW)
            out = (r.stdout + r.stderr).decode("utf-8", "replace").strip()
            return r.returncode, out
        except subprocess.TimeoutExpired:
            return 124, "timeout"
        except Exception as exc:
            return 125, repr(exc)

    def sh(self, cmd, timeout=20):
        return self.adb("shell", cmd, timeout=timeout)

    def detect_su(self):
        # Magisk understands "su -M -c" but other root managers (SuperSU,
        # KernelSU, APatch) only understand "su -c" - support both.
        for pfx in ("su -M -c", "su -c"):
            rc, out = self.adb("shell", pfx + " id", timeout=10)
            if rc == 0 and "uid=0" in out:
                self.su_prefix = pfx
                return pfx
        self.su_prefix = None
        return None

    def su(self, cmd, timeout=25):
        if not self.su_prefix:
            self.detect_su()
        if not self.su_prefix:
            return 1, "no working su (tried su -M -c and su -c)"
        return self.adb("shell", self.su_prefix + " " + shlex.quote(cmd), timeout=timeout)

    def detect_serial(self):
        rc, out = self.adb("devices")
        if rc != 0:
            return None
        devs = []
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "device":
                devs.append(parts[0])
        if not devs:
            return None
        if self.serial:
            if self.serial in devs:
                return self.serial
            self.log("serial %s not attached (attached: %s)" % (self.serial, ",".join(devs)))
            return None
        self.serial = devs[0]
        self.log("auto-picked device serial %s" % self.serial)
        return self.serial

    def device_ok(self):
        if not self.serial:
            return self.detect_serial() is not None
        rc, out = self.adb("get-state", timeout=8)
        return rc == 0 and out.strip() == "device"

    def load_state(self):
        try:
            if os.path.exists(self.state_file):
                with open(self.state_file, encoding="utf-8") as f:
                    st = json.load(f)
                self.managed_reverses = set(int(x) for x in st.get("managed_reverses", []))
                self.managed_low_ports = set(int(x) for x in st.get("managed_low_ports", []))
                now = time.time()
                for t in st.get("targets", []):
                    try:
                        host = t["host"].lower()
                        port = int(t["port"])
                        # keep known targets but mark them old so they only
                        # survive if still seen in logcat or within TTL
                        self.targets[(host, port)] = {
                            "last_seen": float(t.get("last_seen", now - self.ttl - 1)),
                            "first_seen": float(t.get("first_seen", now)),
                            "hits": int(t.get("hits", 1)),
                        }
                        self.port_hosts.setdefault(port, set())
                        if host:
                            self.port_hosts[port].add(host)
                            self.hosts_needed.add(host)
                    except Exception:
                        pass
                for d in st.get("managed_dnat", []):
                    try:
                        self.managed_dnat[(d["ip"], int(d["port"]))] = True
                    except Exception:
                        pass
        except Exception:
            pass

    def save_state(self):
        try:
            with self.lock:
                data = {
                    "time": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "serial": self.serial,
                    "package": self.package,
                    "package_auto": self.auto_package,
                    "uid": self.uid,
                    "burp_ready": self.burp_ready,
                    "ca_installed": self.ca_ok,
                    "ca_hash": self.ca_hash,
                    "targets": [
                        {"host": h, "port": p, "last_seen": v["last_seen"],
                         "first_seen": v["first_seen"], "hits": v["hits"]}
                        for (h, p), v in sorted(self.targets.items())
                    ],
                    "managed_reverses": sorted(self.managed_reverses),
                    "managed_low_ports": sorted(self.managed_low_ports),
                    "managed_dnat": [{"ip": ip, "port": port}
                                     for (ip, port) in sorted(self.managed_dnat.keys())],
                    "managed_listeners": sorted(self.listeners.keys()),
                    "external_listeners": sorted(self.external_ports),
                }
            tmp = self.state_file + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
            os.replace(tmp, self.state_file)
            self.last_saved = time.time()
        except Exception as exc:
            self.log("save_state error: %r" % (exc,))

    # ------------------------------------------------------------- discovery
    def ingest_line(self, line):
        if not line:
            return
        found = []
        for m in URL_RX.finditer(line):
            host = m.group(1).lower().rstrip(".")
            port = int(m.group(2)) if m.group(2) else 443
            if valid_host(host):
                found.append((host, port, "url"))
        for m in FAILED_HOST_RX.finditer(line):
            host = m.group(1).lower().rstrip(".")
            if not valid_host(host):
                continue
            pm = URI_PORT_RX.search(line)
            port = int(pm.group(1)) if pm else 443
            found.append((host, port, "lookup"))
        for host, port, src in found:
            self.add_target(host, port, src)

    def add_target(self, host, port, source=""):
        """Register a target. host="" means port-only discovery (no hostname yet:
        the bridge learns it from TLS SNI / HTTP Host header)."""
        host = (host or "").lower().rstrip(".")
        if host and not valid_host(host):
            return
        if not (0 < port < 65536):
            return
        now = time.time()
        key = (host, port)
        with self.lock:
            t = self.targets.get(key)
            woke = False
            if t is None:
                self.targets[key] = {"last_seen": now, "first_seen": now, "hits": 1}
                if host:
                    self.log("discovered target %s:%d (%s)" % (host, port, source))
                else:
                    self.log("discovered port %d via %s (no hostname yet - SNI/Host header will name it)"
                             % (port, source))
                woke = True
            else:
                t["last_seen"] = now
                t["hits"] += 1
            self.port_hosts.setdefault(port, set())
            if host:
                self.port_hosts[port].add(host)
                if host not in self.hosts_needed:
                    self.hosts_needed.add(host)
                    self.log("new hostname %s -> 127.0.0.1" % host)
                    woke = True
            if woke:
                self.change_event.set()

    # ------------------------------------------------------------- package detection
    def detect_foreground_package(self):
        """Return the foreground third-party package (Android 10-15 compatible)."""
        rc, out = self.sh(
            "dumpsys activity activities | grep -m1 ResumedActivity; "
            "dumpsys window windows | grep -m1 mCurrentFocus", timeout=12)
        cand = None
        for m in re.finditer(r"u\d+\s+([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)/", out):
            cand = m.group(1)
            break
        if not cand or IGNORE_PACKAGE_RX.match(cand):
            for m in re.finditer(r"([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)/", out):
                c = m.group(1)
                if not IGNORE_PACKAGE_RX.match(c):
                    cand = c
                    break
        if cand and not IGNORE_PACKAGE_RX.match(cand):
            return cand
        return None

    def resolve_package(self, initial=False):
        """Resolve the package to watch. Fixed --package stays as given; auto
        follows the foreground app (falls back to the only running third-party app)."""
        if not self.auto_package:
            return self.package
        cand = self.detect_foreground_package()
        if cand:
            if cand != self.package:
                old = self.package
                self.package = cand
                self.uid = 0
                self.last_uid_check = 0.0
                if old:
                    self.log("package switched: %s -> %s" % (old, cand))
                else:
                    self.log("package auto-detected: %s" % cand)
                self.change_event.set()
            return self.package
        if not self.package:
            rc, out = self.sh("pm list packages -3", timeout=12)
            pkgs = [l.split(":", 1)[1].strip() for l in out.splitlines() if l.startswith("package:")]
            running = []
            if pkgs:
                rc2, ps = self.sh("ps -A -o NAME", timeout=10)
                lines = set(ps.split())
                running = [p for p in pkgs if p in lines]
            if len(running) == 1:
                self.package = running[0]
                self.log("package auto-detected (only running third-party app): %s" % self.package)
                self.uid = 0
                self.last_uid_check = 0.0
                self.change_event.set()
                return self.package
            if running:
                now = time.time()
                if now - self.last_pkg_log > 30:
                    self.last_pkg_log = now
                    self.log("multiple third-party apps running (%s) - open the target app or pass --package"
                             % ", ".join(running[:6]))
            else:
                now = time.time()
                if now - self.last_pkg_log > 30:
                    self.last_pkg_log = now
                    self.log("no foreground third-party app detected - open the target app (or pass --package <name>)")
        return self.package

    def package_monitor_loop(self):
        while not self.stop_event.is_set():
            try:
                if self.auto_package and self.device_online:
                    old = self.package
                    self.resolve_package()
                    if old and self.package != old and self.logcat_proc:
                        try:
                            self.logcat_proc.terminate()
                        except Exception:
                            pass
            except Exception:
                pass
            self.stop_event.wait(8.0)

    # ------------------------------------------------------------- logcat
    def _pid(self):
        if not self.package:
            return None
        rc, out = self.sh("pidof " + self.package, timeout=10)
        if rc == 0 and out:
            for tok in out.split():
                if tok.isdigit():
                    return tok
        return None

    def logcat_loop(self):
        self.log("logcat watcher started (package=%s)" % (self.package or "auto"))
        while not self.stop_event.is_set():
            try:
                if not self.device_online:
                    time.sleep(3.0)
                    continue
                if self.auto_package and (not self.package or time.time() - self.last_pkg_check > 10):
                    self.last_pkg_check = time.time()
                    self.resolve_package()
                pid = self._pid()
                if not pid:
                    time.sleep(5.0)
                    continue
                # backfill recent app lines (catches targets logged before start)
                rc, out = self.adb("logcat", "-d", "--pid=" + pid, "-t", "2500", "-v", "brief", timeout=25)
                if out:
                    for line in out.splitlines():
                        self.ingest_line(line)
                cmd = [self.adb_path, "-s", self.serial, "logcat", "--pid=" + pid, "-T", "1", "-v", "brief"]
                self.logcat_proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                                    stderr=subprocess.STDOUT,
                                                    creationflags=NO_WINDOW)
                self.logcat_pid = pid
                for raw in iter(self.logcat_proc.stdout.readline, b""):
                    if self.stop_event.is_set():
                        break
                    self.ingest_line(raw.decode("utf-8", "replace").rstrip("\r\n"))
                try:
                    self.logcat_proc.terminate()
                except Exception:
                    pass
                self.logcat_proc = None
                time.sleep(2.0)
            except Exception as exc:
                self.log("logcat loop error: %r" % (exc,))
                time.sleep(3.0)

    # ------------------------------------------------------------- burp / CA
    def burp_listening_ports(self):
        return [(h, p) for (h, p) in self.burp_candidates if self.is_listening(p)]

    def check_burp(self):
        up = self.burp_listening_ports()
        if up:
            if self.burp_ready is not True:
                self.log("burp proxy listener detected on %s:%d" % up[0])
            self.burp_ready = True
            return up[0]
        now = time.time()
        if self.burp_ready is not False or now - self.last_burp_notice > 60:
            self.last_burp_notice = now
            self.log("notice: burp is not listening on %s. open Burp Suite and start a proxy listener "
                     "(explicit proxy on 8083, plus 8080 raw with 'Support invisible proxying'); "
                     "the kit keeps retrying and adds the app's ports automatically."
                     % " / ".join("%s:%d" % c for c in self.burp_candidates))
        self.burp_ready = False
        return None

    def ensure_ca(self, force=False):
        now = time.time()
        if self.ca_ok and not force:
            return True
        if not force and now - self.last_ca_check < 60:
            return self.ca_ok
        self.last_ca_check = now
        if not self.su_prefix:
            self.detect_su()
        if not self.su_prefix:
            if now - self.last_ca_notice > 120:
                self.last_ca_notice = now
                self.log("notice: root (su) is required to install the burp CA on the device")
            return False
        ports = sorted({p for _, p in self.burp_candidates}, key=lambda p: (p != 8080, p))
        res = burp_ca.prepare(self.kit_root, burp_ports=ports, user_ca=self.burp_ca, log=self.log)
        if not res.get("ok"):
            if now - self.last_ca_notice > 60:
                self.last_ca_notice = now
                self.log("notice: " + res.get("message", "burp CA not found"))
            return False
        ok, msg = burp_ca.install_ca(self.adb, self.su, self.sh, self.log, res["pem"], res["hash"])
        if ok:
            if not self.ca_ok or self.ca_hash != res["hash"]:
                self.log("burp ca installed (hash %s, source: %s)"
                         % (res["hash"], res.get("source")))
            self.ca_ok = True
            self.ca_hash = res["hash"]
            self.last_ca_notice = 0
            return True
        if msg != self.ca_fail_msg or now - self.last_ca_notice > 60:
            self.ca_fail_msg = msg
            self.last_ca_notice = now
            self.log("burp ca install failed: %s" % msg)
        return False

    # ------------------------------------------------------------- socket scan discovery
    @staticmethod
    def _decode_proc_ip(hexip):
        try:
            if len(hexip) == 8:
                return socket.inet_ntoa(bytes.fromhex(hexip)[::-1])
            if len(hexip) == 32:
                b = b"".join(bytes.fromhex(hexip[i:i + 8])[::-1] for i in range(0, 32, 8))
                return socket.inet_ntop(socket.AF_INET6, b)
        except Exception:
            pass
        return None

    def _parse_proc_net(self, out):
        rows = []
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 8 or ":" not in parts[1] or ":" not in parts[2]:
                continue
            try:
                uid = int(parts[7])
            except ValueError:
                continue
            if uid != self.uid:
                continue
            st = parts[3].upper()
            if st in ("0A", "06"):  # LISTEN, TIME_WAIT
                continue
            rip, rport = parts[2].split(":", 1)
            try:
                port = int(rport, 16)
            except ValueError:
                continue
            if 0 < port < 65536:
                rows.append((rip, port))
        return rows

    def sniff_ports(self, force=False):
        """Fallback discovery for apps that do not print URLs: read the app's
        sockets from /proc/net/tcp{,6} (filtered by app UID) and register the
        remote port (and a per-UID DNAT rule when the peer is a remote IP)."""
        if not self.uid:
            return
        now = time.time()
        if not force and now - self.last_sniff < 5:
            return
        self.last_sniff = now
        rc, out = self.sh("cat /proc/net/tcp /proc/net/tcp6", timeout=12)
        if rc != 0 or "local_address" not in out:
            rc, out = self.su("cat /proc/net/tcp /proc/net/tcp6", timeout=12)
        if not out or "local_address" not in out:
            return
        seen = set()
        for rip, port in self._parse_proc_net(out):
            if port in seen:
                continue
            seen.add(port)
            self.add_target("", port, "socket-scan")
            ip = self._decode_proc_ip(rip)
            # Ports below 1024 are already covered by the per-uid REDIRECT to the
            # Burp listener; a DNAT to 127.0.0.1:<low port> has nothing to reach.
            if port < 1024:
                continue
            if ip and not ip.startswith("127.") and ip not in ("::1", "0.0.0.0", "::"):
                self.ensure_dnat(ip, port)

    def ensure_dnat(self, ip, port):
        if not self.uid:
            return
        key = (ip, port)
        rule = ("-p tcp -m owner --uid-owner %d -d %s -m tcp --dport %d -j DNAT --to-destination 127.0.0.1:%d"
                % (self.uid, ip, port, port))
        rc, out = self.su("iptables -t nat -C OUTPUT " + rule, timeout=15)
        if rc != 0:
            rc, out = self.su("iptables -t nat -A OUTPUT " + rule, timeout=15)
            if rc != 0:
                self.log("dnat for %s:%d failed: %s" % (ip, port, out[:140]))
                return
        if key not in self.managed_dnat:
            self.log("added iptables dnat uid %d %s:%d -> 127.0.0.1:%d (socket scan)"
                     % (self.uid, ip, port, port))
        self.managed_dnat[key] = True

    def remove_dnat(self, ip, port):
        rule = ("-p tcp -m owner --uid-owner %d -d %s -m tcp --dport %d -j DNAT --to-destination 127.0.0.1:%d"
                % (self.uid, ip, port, port))
        removed = 0
        while removed < 32:
            rc, out = self.su("iptables -t nat -D OUTPUT " + rule, timeout=15)
            if rc != 0:
                break
            removed += 1
        self.managed_dnat.pop((ip, port), None)
        if removed:
            self.log("removed iptables dnat %s:%d (port not needed any more)" % (ip, port))
        return removed

    # ------------------------------------------------------------- hosts
    def _device_hosts_text(self):
        rc, out = self.sh("cat /system/etc/hosts", timeout=10)
        return out if rc == 0 else ""

    def _hosts_bind_active(self):
        rc1, a = self.sh("stat -c %i /system/etc/hosts", timeout=10)
        rc2, b = self.sh("stat -c %i /data/local/tmp/rig/hosts", timeout=10)
        a = a.strip().splitlines()[-1].strip() if a.strip() else ""
        b = b.strip().splitlines()[-1].strip() if b.strip() else ""
        return rc1 == 0 and rc2 == 0 and a.isdigit() and a == b

    def sync_hosts(self, force=False):
        now = time.time()
        if not force and now - self.last_hosts_check < 60:
            return
        self.last_hosts_check = now
        dev_text = self._device_hosts_text()
        self.device_hosts_cache = dev_text

        present = set()
        for line in dev_text.splitlines():
            m = re.match(r"^\s*127\.0\.0\.1\s+(\S+)\s*$", line)
            if m:
                present.add(m.group(1).lower())
        with self.lock:
            wanted = set(self.hosts_needed)
        for h in wanted:
            if valid_host(h):
                present.add(h)
        # also keep names that were in the kit state file
        if os.path.exists(self.local_hosts_file):
            try:
                for line in open(self.local_hosts_file, encoding="utf-8", errors="replace"):
                    m = re.match(r"^\s*127\.0\.0\.1\s+(\S+)\s*$", line)
                    if m and m.group(1).lower() not in ("localhost",):
                        present.add(m.group(1).lower())
            except Exception:
                pass
        present.discard("localhost")
        present.discard("ip6-localhost")

        # build merged hosts content from the device's current content
        lines = []
        seen_base = set()
        for line in dev_text.splitlines():
            s = line.rstrip()
            if not s:
                continue
            m = re.match(r"^\s*(\S+)\s+(\S+)\s*$", s)
            if m and m.group(1) == "127.0.0.1" and m.group(2).lower() in present:
                if m.group(2).lower() in seen_base:
                    continue
                seen_base.add(m.group(2).lower())
                lines.append("127.0.0.1 " + m.group(2).lower())
            else:
                lines.append(s)
        # ensure base localhost lines exist
        joined = "\n".join(lines)
        if "127.0.0.1 localhost" not in joined and "127.0.0.1\tlocalhost" not in joined:
            lines.insert(0, "127.0.0.1 localhost")
        if "::1" not in joined:
            lines.insert(1, "::1 ip6-localhost")
        for h in sorted(present - seen_base):
            if "#" in joined and "# mobile-capture-kit" in joined and False:
                pass
            lines.append("127.0.0.1 " + h)
        content = "\n".join(lines) + "\n"

        # write local state copy (kit-compatible state\hosts)
        try:
            old_local = open(self.local_hosts_file, encoding="utf-8", errors="replace").read() if os.path.exists(self.local_hosts_file) else ""
            if old_local != content:
                with open(self.local_hosts_file, "w", encoding="utf-8", newline="\n") as f:
                    f.write(content)
        except Exception as exc:
            self.log("local hosts write error: %r" % (exc,))

        bind_active = self._hosts_bind_active()
        dev_present = set(re.findall(r"(?m)^\s*127\.0\.0\.1\s+(\S+)\s*$", dev_text))
        missing_on_dev = [h for h in sorted(present) if h not in {x.lower() for x in dev_present}]
        if bind_active and not missing_on_dev and not force:
            return
        self.log("updating device hosts mapping (bind=%s, new=%s)" % (bind_active, ",".join(missing_on_dev) or "resync"))
        tmp_local = os.path.join(self.state_dir, "hosts.auto.new")
        try:
            with open(tmp_local, "w", encoding="utf-8", newline="\n") as f:
                f.write(content)
            # Push into /data/local/tmp (shell-writable). /data/local/tmp/rig is
            # root-owned (755), so adb push straight into it fails as shell.
            push_tmp = "/data/local/tmp/hosts.auto.new"
            rc, out = self.adb("push", tmp_local, push_tmp, timeout=15)
            if rc != 0:
                self.log("hosts push failed: %s" % out[:200])
                return
            if bind_active:
                rc, out = self.su("cat %s > /data/local/tmp/rig/hosts" % push_tmp, timeout=15)
                if rc != 0:
                    self.log("hosts update failed: %s" % out[:200])
                else:
                    self.log("hosts mapping updated: %s" % ", ".join(sorted(present)))
            else:
                self.su("mkdir -p /data/local/tmp/rig && chmod 755 /data/local/tmp/rig", timeout=15)
                rc, out = self.su(
                    "cp %s /data/local/tmp/rig/hosts && chmod 644 /data/local/tmp/rig/hosts && "
                    "chcon u:object_r:system_file:s0 /data/local/tmp/rig/hosts" % push_tmp, timeout=15)
                if rc != 0:
                    self.log("hosts stage failed: %s" % out[:200])
                    return
                rc, out = self.su("mount --bind /data/local/tmp/rig/hosts /system/etc/hosts", timeout=15)
                if self._hosts_bind_active():
                    self.log("hosts bind mount applied: %s" % ", ".join(sorted(present)))
                else:
                    self.log("hosts bind mount failed: %s" % out[:200])
        except Exception as exc:
            self.log("sync_hosts error: %r" % (exc,))

    # ------------------------------------------------------------- adb reverse
    def reverse_ports(self):
        rc, out = self.adb("reverse", "--list", timeout=12)
        ports = set()
        if rc == 0:
            for m in re.finditer(r"tcp:(\d+)\s+tcp:(\d+)", out):
                a, b = int(m.group(1)), int(m.group(2))
                if a == b:
                    ports.add(a)
        return ports

    def ensure_reverse(self, port, have=None):
        if have is not None and port in have:
            self.managed_reverses.add(port)
            return True
        rc, out = self.adb("reverse", "tcp:%d" % port, "tcp:%d" % port, timeout=12)
        if rc == 0:
            self.managed_reverses.add(port)
            self.log("added adb reverse tcp:%d" % port)
            return True
        self.log("adb reverse tcp:%d failed: %s" % (port, out[:160]))
        return False

    def remove_reverse(self, port):
        rc, out = self.adb("reverse", "--remove", "tcp:%d" % port, timeout=12)
        if rc == 0:
            self.managed_reverses.discard(port)
            self.log("removed adb reverse tcp:%d" % port)
        else:
            self.log("adb reverse tcp:%d remove failed: %s" % (port, out[:160]))
        return rc, out

    # ------------------------------------------------------------- low ports
    def app_uid(self):
        rc, out = self.sh("dumpsys package %s | grep -m1 userId=" % self.package, timeout=15)
        m = re.search(r"userId=(\d+)", out)
        return int(m.group(1)) if m else 0

    def ensure_low_redirect(self, port):
        if not self.uid:
            return
        rule = ("-p tcp -m owner --uid-owner %d -m tcp --dport %d -j REDIRECT --to-ports %d"
                % (self.uid, port, self.redirect_port))
        rc, out = self.su("iptables -t nat -C OUTPUT " + rule, timeout=15)
        if rc == 0:
            return
        rc, out = self.su("iptables -t nat -A OUTPUT " + rule, timeout=15)
        if rc == 0:
            self.managed_low_ports.add(port)
            self.log("added iptables redirect uid %d :%d -> :%d (then adb reverse %d)"
                     % (self.uid, port, self.redirect_port, self.redirect_port))
        else:
            self.log("iptables redirect for :%d failed: %s" % (port, out[:160]))

    def remove_low_redirect(self, port):
        if not self.uid:
            return 0
        rule = ("-p tcp -m owner --uid-owner %d -m tcp --dport %d -j REDIRECT --to-ports %d"
                % (self.uid, port, self.redirect_port))
        removed = 0
        while removed < 32:
            rc, out = self.su("iptables -t nat -D OUTPUT " + rule, timeout=15)
            if rc != 0:
                break
            removed += 1
        self.managed_low_ports.discard(port)
        if removed:
            self.log("removed iptables redirect uid %d :%d" % (self.uid, port))
        return removed

    # ------------------------------------------------------------- listeners
    def is_listening(self, port):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except Exception:
            return False

    def ensure_listener(self, port):
        with self.lock:
            l = self.listeners.get(port)
            if l is not None and not l.stopped:
                return
            if port in self.external_ports:
                if self.is_listening(port):
                    return
                self.external_ports.discard(port)
            if port in self.burp_port_set:
                self.external_ports.add(port)
                return
            if self.is_listening(port):
                self.external_ports.add(port)
                return
            l = Listener(self, port)
            try:
                l.start()
            except OSError as exc:
                if getattr(exc, "winerror", None) in (10048, 10013) or exc.errno in (98, 48, 13):
                    self.external_ports.add(port)
                    return
                self.log("listener :%d failed: %r" % (port, exc))
                return
            self.listeners[port] = l
            self.log("started bridge listener 127.0.0.1:%d -> connect through burp" % port)

    def prune_listener(self, port):
        with self.lock:
            l = self.listeners.pop(port, None)
            self.external_ports.discard(port)
        if l is not None:
            l.stop()
            self.log("stopped bridge listener 127.0.0.1:%d (not needed any more)" % port)

    def burp_connect(self, host, port):
        for cand in self.burp_candidates:
            up = None
            try:
                up = socket.create_connection(cand, timeout=8)
                req = ("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\nProxy-Connection: keep-alive\r\n\r\n"
                       % (host, port, host, port)).encode()
                up.sendall(req)
                resp = b""
                while b"\r\n\r\n" not in resp:
                    chunk = up.recv(4096)
                    if not chunk:
                        break
                    resp += chunk
                    if len(resp) > 65536:
                        break
                head, _, rest = resp.partition(b"\r\n\r\n")
                status_line = head.split(b"\r\n", 1)[0].decode("ascii", "replace")
                if b" 200" in status_line.encode() or " 200" in status_line:
                    return up, cand, status_line, rest
                up.close()
            except Exception as exc:
                if up is not None:
                    try:
                        up.close()
                    except Exception:
                        pass
                last = repr(exc)
        return None, None, None, None

    def handle_bridge(self, cli, addr, port):
        try:
            cli.settimeout(4.0)
            try:
                peek = cli.recv(4096, socket.MSG_PEEK)
            except socket.timeout:
                cli.close()
                return
            if not peek:
                cli.close()
                return
            host = sni_host(peek) or host_header_host(peek)
            if not host:
                with self.lock:
                    hosts = self.port_hosts.get(port)
                    host = sorted(hosts)[0] if hosts and len(hosts) == 1 else None
            if not host:
                self.log("bridge :%d connection without SNI/Host and no unique hint - dropped" % port)
                cli.close()
                return
            if not valid_host(host) and host not in ("localhost",):
                # still allow hosts seen in app logcat even if unusual TLD
                pass
            up, cand, status, rest = self.burp_connect(host, port)
            if up is None:
                self.log("bridge :%d %s:%d connect via burp failed" % (port, host, port))
                cli.close()
                return
            self.log("bridge :%d %s:%d via burp %s:%d %s" % (port, host, port, cand[0], cand[1], status))
            cli.settimeout(None)
            if rest:
                try:
                    cli.sendall(rest)
                except Exception:
                    pass
            t1 = threading.Thread(target=self._pump, args=(cli, up, port, host),
                                  kwargs={"from_burp": False}, daemon=True)
            t2 = threading.Thread(target=self._pump, args=(up, cli, port, host),
                                  kwargs={"from_burp": True}, daemon=True)
            t1.start()
            t2.start()
        except Exception as exc:
            self.log("bridge :%d error: %r" % (port, exc))
            try:
                cli.close()
            except Exception:
                pass

    def _pump(self, src, dst, port, host, from_burp=False):
        # from_burp marks the Burp -> app direction. If Burp accepts the tunnel
        # but the backend sends nothing back and the socket closes at once, the
        # backend was unreachable (VPN down, wrong host) - surface that.
        total = 0
        t0 = time.time()
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                total += len(data)
                dst.sendall(data)
        except Exception:
            pass
        finally:
            if from_burp and total == 0 and time.time() - t0 < 10:
                self.log("bridge :%d %s:%d no response from backend" % (port, host, port))
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except Exception:
                    pass
                try:
                    s.close()
                except Exception:
                    pass

    # ------------------------------------------------------------- main cycle
    def prune_targets(self):
        now = time.time()
        removed = []
        with self.lock:
            for key, v in list(self.targets.items()):
                host, port = key
                if port in self.core_ports:
                    continue
                if now - v["last_seen"] > self.ttl:
                    del self.targets[key]
                    removed.append(key)
            # rebuild port_hosts
            ph = {}
            for (h, p) in self.targets:
                ph.setdefault(p, set())
                if h:
                    ph[p].add(h)
            self.port_hosts = ph
        for host, port in removed:
            self.log("expired target %s:%d (idle > %ds)" % (host, port, self.ttl))

    def run_cycle(self, force=False):
        now = time.time()
        if self.change_event.is_set():
            self.change_event.clear()
            force = True
        # dynamic package: follow the foreground app when --package auto
        if self.auto_package and (not self.package or now - self.last_pkg_check >= 15):
            self.last_pkg_check = now
            self.resolve_package()
        # Burp listener notice / CA availability check (cheap local checks)
        self.check_burp()
        self.ensure_ca()
        # refresh app uid occasionally (changes on reinstall / package switch)
        if self.package and (now - self.last_uid_check > 300 or not self.uid):
            self.last_uid_check = now
            uid = self.app_uid()
            if uid and uid != self.uid:
                self.log("app uid %s -> %d" % (self.uid or "?", uid))
                self.uid = uid

        # socket-scan fallback discovery (apps that don't log URLs)
        if self.uid:
            self.sniff_ports()

        self.prune_targets()
        with self.lock:
            target_keys = list(self.targets.keys())
            active_ports = set(self.core_ports)
            low_ports = set()
            for (h, p) in target_keys:
                active_ports.add(p)
                if p < 1024:
                    low_ports.add(p)

        # prune DNAT rules for ports that expired
        for (ip, port) in list(self.managed_dnat.keys()):
            if port not in active_ports:
                self.remove_dnat(ip, port)
        # always redirect standard web ports for the app uid when root works
        if self.uid:
            low_ports.update({80, 443})

        # hosts mapping (adds discovered names, re-applies bind after reboot)
        self.sync_hosts(force=force)

        # low ports cannot be bound by adb reverse (permission denied);
        # they are redirected by iptables to the 8080 reverse/Burp listener
        if low_ports and self.uid and (force or now - self.last_low_check >= 120):
            self.last_low_check = now
            for p in sorted(low_ports):
                self.ensure_low_redirect(p)

        # listeners: every active high port must have a local listener
        for port in sorted(active_ports):
            if port < 1024:
                continue
            if port == self.redirect_port:
                continue
            self.ensure_listener(port)

        # reverses
        have = self.reverse_ports()
        reverse_ports = set()
        for port in sorted(active_ports):
            if port < 1024:
                continue
            if port in self.burp_port_set and port not in self.core_ports:
                # port equals a Burp proxy port itself; nothing to reverse
                continue
            reverse_ports.add(port)
        reverse_ports.add(self.redirect_port)
        for port in sorted(reverse_ports):
            if port not in have:
                self.ensure_reverse(port, have)
                have.add(port)
            else:
                self.managed_reverses.add(port)

        # prune reverses that we manage but are no longer needed
        keep_rev = set(reverse_ports) | self.core_ports
        for port in sorted(list(self.managed_reverses)):
            if port not in keep_rev and port not in active_ports:
                self.remove_reverse(port)

        # prune listeners for ports no longer needed (core and redirect kept)
        keep_listen = set(reverse_ports) | self.core_ports | {self.redirect_port}
        with self.lock:
            ports_now = list(self.listeners.keys())
        for port in ports_now:
            if port not in keep_listen:
                self.prune_listener(port)

        # prune low-port redirects for expired custom ports (80/443 stay)
        for port in sorted(list(self.managed_low_ports)):
            if port in (80, 443) or port in low_ports:
                continue
            if port not in [p for (_, p) in target_keys] and port != self.redirect_port:
                self.remove_low_redirect(port)

        if now - self.last_saved > 10:
            self.save_state()

    def run_once(self):
        if not self.detect_serial() or not self.device_ok():
            self.log("no adb device available")
            return 1
        self.detect_su()
        self.log("root su: %s" % (self.su_prefix or "not available"))
        self.device_online = True
        self.resolve_package()
        self.log("package: %s (%s)" % (self.package or "?", "auto" if self.auto_package else "fixed"))
        # seed: existing device hosts names default to 443 so https calls work
        dev_text = self._device_hosts_text()
        for line in dev_text.splitlines():
            m = re.match(r"^\s*127\.0\.0\.1\s+(\S+)\s*$", line)
            if m and valid_host(m.group(1)) and m.group(1).lower() not in ("localhost",):
                self.hosts_needed.add(m.group(1).lower())
        self.check_burp()
        self.ensure_ca()
        # backfill from current logcat buffer
        pid = self._pid()
        if pid:
            rc, out = self.adb("logcat", "-d", "--pid=" + pid, "-t", "3000", "-v", "brief", timeout=25)
            for line in out.splitlines():
                self.ingest_line(line)
        self.run_cycle()
        self.save_state()
        with self.lock:
            print("\nsummary")
            print("  serial=%s package=%s uid=%s burp=%s ca=%s"
                  % (self.serial, self.package or "?", self.uid,
                     "up" if self.burp_ready else "not detected",
                     (self.ca_hash or "not installed")))
            for (h, p), v in sorted(self.targets.items()):
                age = int(time.time() - v["last_seen"])
                print("  target %s:%d (seen %ds ago, hits %d)" % (h or "*", p, age, v["hits"]))
            print("  reverses: %s" % ",".join(str(p) for p in sorted(self.reverse_ports())))
            print("  managed listeners: %s" % ",".join(str(p) for p in sorted(self.listeners.keys())))
            print("  external listeners: %s" % ",".join(str(p) for p in sorted(self.external_ports)))
            print("  low-port redirects: %s" % ",".join(str(p) for p in sorted(self.managed_low_ports)))
            print("  dnat rules: %s" % ",".join("%s:%d" % k for k in sorted(self.managed_dnat.keys())))
        # stop listeners we started before exiting the one-shot process
        for l in list(self.listeners.values()):
            l.stop()
        return 0

    def run_forever(self):
        try:
            with open(self.pid_file, "w", encoding="ascii") as f:
                f.write(str(os.getpid()))
        except Exception:
            pass
        self.log("auto_tunnels starting (pid=%d kit=%s adb=%s)" % (os.getpid(), self.kit_root, self.adb_path))
        # seed existing hosts names as HTTPS targets
        if not self.serial:
            self.detect_serial()
        if self.serial and self.device_ok():
            self.device_online = True
            self.detect_su()
            self.log("root su: %s" % (self.su_prefix or "not available"))
            dev_text = self._device_hosts_text()
            for line in dev_text.splitlines():
                m = re.match(r"^\s*127\.0\.0\.1\s+(\S+)\s*$", line)
                if m and valid_host(m.group(1)) and m.group(1).lower() not in ("localhost",):
                    self.hosts_needed.add(m.group(1).lower())
            if self.auto_package:
                self.resolve_package()
        t = threading.Thread(target=self.logcat_loop, daemon=True, name="logcat")
        t.start()
        if self.auto_package:
            threading.Thread(target=self.package_monitor_loop, daemon=True, name="pkgmon").start()
        was_online = None
        while not self.stop_event.is_set():
            try:
                if not self.serial:
                    self.detect_serial()
                online = bool(self.serial) and self.device_ok()
                self.device_online = online
                if online != was_online:
                    self.log("device %s" % ("connected: " + (self.serial or "?") if online else "disconnected"))
                    was_online = online
                if online:
                    self.run_cycle()
                else:
                    self.stop_event.wait(5)
                    continue
            except Exception as exc:
                self.log("cycle error: %r" % (exc,))
            # sleep until the poll interval, but react immediately when a new
            # host/port is discovered in logcat
            self.change_event.wait(self.interval)
        try:
            if self.logcat_proc:
                self.logcat_proc.terminate()
        except Exception:
            pass
        for l in list(self.listeners.values()):
            l.stop()
        self.save_state()
        try:
            if os.path.exists(self.pid_file):
                os.remove(self.pid_file)
        except Exception:
            pass
        self.log("auto_tunnels stopped")

    def _store_bind_active(self, target, source):
        rc1, a = self.sh("stat -c %%i %s" % target, timeout=10)
        rc2, b = self.sh("stat -c %%i %s" % source, timeout=10)
        a = a.strip().splitlines()[-1].strip() if a.strip() else ""
        b = b.strip().splitlines()[-1].strip() if b.strip() else ""
        return rc1 == 0 and rc2 == 0 and a.isdigit() and a == b

    @staticmethod
    def _rule_label(spec):
        dport = re.search(r"--dport\s+(\d+)", spec)
        to_ports = re.search(r"--to-ports\s+(\d+)", spec)
        if "REDIRECT" in spec:
            return "iptables redirect :%s -> :%s" % (
                dport.group(1) if dport else "?", to_ports.group(1) if to_ports else "?")
        if "DNAT" in spec:
            return "iptables dnat :%s" % (dport.group(1) if dport else "?")
        return "iptables kit rule"

    def cleanup(self, remove_ca=False):
        rows = []
        failures = 0

        def add(item, action, result):
            nonlocal failures
            if result.startswith("FAILED:"):
                failures += 1
            rows.append((item, action, result))

        try:
            import start_auto_tunnels as sat
            stopped = sat.stop_daemon()
            add("daemon", "stop", "removed" if stopped else "not present")
        except Exception as exc:
            add("daemon", "stop", "FAILED: %s" % exc)

        listener_ports = list(self.listeners)
        for port in listener_ports:
            self.prune_listener(port)
        add("bridge listeners", "stop", "removed" if listener_ports else "not present")

        state = {}
        if os.path.exists(self.state_file):
            try:
                with open(self.state_file, encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, dict):
                    state = loaded
            except Exception:
                state = {}

        rc, out = self.adb("devices", timeout=12)
        devs = []
        if rc == 0:
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[1] == "device":
                    devs.append(parts[0])

        device_ready = False
        if not devs:
            add("device", "connect", "FAILED: no adb device")
        else:
            if self.serial:
                chosen = self.serial if self.serial in devs else ""
            elif state.get("serial") and state.get("serial") in devs:
                chosen = state["serial"]
            else:
                chosen = devs[0]
            if not chosen:
                add("device", "connect", "FAILED: serial %s not attached" % self.serial)
            else:
                self.serial = chosen
                self.device_online = True
                self.detect_su()
                device_ready = True

        if device_ready:
            # The app may have been reinstalled since the last run, which gives it a
            # new uid. Clean rules for both the recorded uid and the current one.
            uids = []
            try:
                st_uid = int(state.get("uid", 0) or 0)
            except Exception:
                st_uid = 0
            if st_uid > 0:
                uids.append(st_uid)
            pkg = str(state.get("package", "") or "").strip()
            if pkg and pkg != "auto":
                self.package = pkg
                self.auto_package = False
            elif not self.package and self.auto_package:
                detected = self.detect_foreground_package()
                if detected:
                    self.package = detected
            if self.package and self.package != "auto":
                cur_uid = self.app_uid()
                if cur_uid > 0 and cur_uid not in uids:
                    uids.append(cur_uid)
            self.uid = uids[0] if uids else 0

            for d in state.get("managed_dnat", []) or []:
                try:
                    self.managed_dnat[(d["ip"], int(d["port"]))] = True
                except Exception:
                    pass

            have_su = bool(self.su_prefix)

            have_rev = self.reverse_ports()
            managed_rev = state.get("managed_reverses") if isinstance(state, dict) else None
            managed_rev = managed_rev if isinstance(managed_rev, list) else []
            if managed_rev:
                for port in sorted({int(p) for p in managed_rev if str(p).isdigit()}):
                    if port in have_rev:
                        rc2, out2 = self.remove_reverse(port)
                        if rc2 == 0:
                            add("adb reverse tcp:%d" % port, "remove", "removed")
                        else:
                            add("adb reverse tcp:%d" % port, "remove",
                                "FAILED: %s" % (out2[:120] or ("rc %d" % rc2)))
                    else:
                        self.managed_reverses.discard(port)
                        add("adb reverse tcp:%d" % port, "remove", "not present")
            elif have_rev:
                self.log("warning: state has no managed reverses; removing all adb reverses")
                rc2, out2 = self.adb("reverse", "--remove-all", timeout=12)
                if rc2 == 0:
                    self.managed_reverses.clear()
                    add("adb reverses (all)", "remove", "removed")
                else:
                    add("adb reverses (all)", "remove",
                        "FAILED: %s" % (out2[:120] or ("rc %d" % rc2)))
            else:
                add("adb reverses", "remove", "not present")

            dnat_keys = sorted(self.managed_dnat.keys())
            if not uids:
                add("iptables kit rules", "remove", "FAILED: kit uid unknown" if (state.get("managed_low_ports") or dnat_keys) else "not present")
            for uid in uids:
                self.uid = uid
                managed_low = state.get("managed_low_ports") if isinstance(state, dict) else None
                managed_low = managed_low if isinstance(managed_low, list) else []
                low_ports = set()
                for p in managed_low:
                    if str(p).isdigit():
                        low_ports.add(int(p))
                for port in sorted(low_ports):
                    if not have_su:
                        add("iptables redirect tcp/%d uid %d" % (port, uid), "remove", "FAILED: no working su")
                    elif not self.uid:
                        add("iptables redirect tcp/%d uid %d" % (port, uid), "remove", "FAILED: kit uid unknown")
                    else:
                        removed = self.remove_low_redirect(port)
                        add("iptables redirect tcp/%d uid %d" % (port, uid), "remove",
                            "removed" if removed else "not present")

                for ip, port in dnat_keys:
                    if not have_su:
                        add("iptables dnat %s:%d uid %d" % (ip, port, uid), "remove", "FAILED: no working su")
                    elif not self.uid:
                        add("iptables dnat %s:%d uid %d" % (ip, port, uid), "remove", "FAILED: kit uid unknown")
                    else:
                        removed = self.remove_dnat(ip, port)
                        add("iptables dnat %s:%d uid %d" % (ip, port, uid), "remove",
                            "removed" if removed else "not present")

                iptables_rows_start = len(rows)
                if have_su and self.uid:
                    rc2, out2 = self.su("iptables -t nat -S OUTPUT", timeout=15)
                    if rc2 == 0:
                        pat_uid = re.compile(r"--uid-owner\s+%d(?:\s|$)" % self.uid)
                        sweep = []
                        for line in out2.splitlines():
                            line = line.strip()
                            if not line.startswith("-A OUTPUT "):
                                continue
                            if not pat_uid.search(line):
                                continue
                            if " -j REDIRECT" in line or (" -j DNAT" in line and "--to-destination 127.0.0.1:" in line):
                                sweep.append(line[len("-A OUTPUT "):])
                        for spec in sweep:
                            rc3, out3 = self.su("iptables -t nat -D OUTPUT " + spec, timeout=15)
                            label = self._rule_label(spec)
                            if rc3 == 0:
                                add(label, "remove", "removed")
                            else:
                                add(label, "remove",
                                    "FAILED: %s" % (out3[:120] or ("rc %d" % rc3)))
                if len(rows) == iptables_rows_start:
                    add("iptables sweep uid %d" % uid, "sweep", "not present")

            # DNS mode (Capture-Mobile.ps1 -Zone, daily_setup.ps1 dns.enabled) adds a
            # device-wide udp/53 DNAT to the laptop and may disable IPv6 on wlan0.
            # Neither is tied to the app uid, so the sweep above does not catch them.
            if have_su:
                rc2, out2 = self.su("iptables -t nat -S OUTPUT", timeout=15)
                dns_rules = []
                if rc2 == 0:
                    for line in out2.splitlines():
                        line = line.strip()
                        if (line.startswith("-A OUTPUT ") and " -p udp" in line
                                and re.search(r"--dport 53(?:\s|$)", line)
                                and " -j DNAT" in line and "--to-destination" in line):
                            dns_rules.append(line[len("-A OUTPUT "):])
                if not dns_rules:
                    add("iptables dns redirect", "remove", "not present")
                for spec in dns_rules:
                    rc3, out3 = self.su("iptables -t nat -D OUTPUT " + spec, timeout=15)
                    m = re.search(r"--to-destination\s+(\S+)", spec)
                    label = "iptables dns redirect -> %s" % (m.group(1) if m else "?")
                    if rc3 == 0:
                        add(label, "remove", "removed")
                    else:
                        add(label, "remove", "FAILED: %s" % (out3[:120] or ("rc %d" % rc3)))

                rc2, out2 = self.su("cat /proc/sys/net/ipv6/conf/wlan0/disable_ipv6", timeout=10)
                if rc2 == 0 and out2.strip() == "1":
                    rc3, out3 = self.su("sysctl -w net.ipv6.conf.wlan0.disable_ipv6=0", timeout=10)
                    if rc3 == 0:
                        add("ipv6 on wlan0", "enable", "enabled")
                    else:
                        add("ipv6 on wlan0", "enable", "FAILED: %s" % (out3[:120] or ("rc %d" % rc3)))
                else:
                    add("ipv6 on wlan0", "enable", "not present")
            else:
                add("iptables dns redirect", "remove", "FAILED: no working su")

            if have_su:
                if self._hosts_bind_active():
                    rc2, out2 = self.su("umount /system/etc/hosts", timeout=15)
                    still = self._hosts_bind_active()
                    if rc2 == 0 and not still:
                        self.su("rm -f /data/local/tmp/rig/hosts /data/local/tmp/hosts.auto.new", timeout=15)
                        add("hosts bind mount", "unmount", "removed")
                    else:
                        add("hosts bind mount", "unmount",
                            "FAILED: %s" % (out2[:120] or "still mounted"))
                else:
                    add("hosts bind mount", "unmount", "not present")
            elif self._hosts_bind_active():
                add("hosts bind mount", "unmount", "FAILED: no working su")
            else:
                add("hosts bind mount", "unmount", "not present")

            if remove_ca:
                stores = [
                    ("/system/etc/security/cacerts", "/data/local/tmp/rig/cacerts", "system CA bind mount"),
                    ("/apex/com.android.conscrypt/cacerts", "/data/local/tmp/rig/apex_cacerts", "apex CA bind mount"),
                ]
                for target, source, label in stores:
                    active = self._store_bind_active(target, source)
                    if not active:
                        add(label, "unmount", "not present")
                    elif not have_su:
                        add(label, "unmount", "FAILED: no working su")
                    else:
                        rc2, out2 = self.su("umount %s" % target, timeout=15)
                        still = self._store_bind_active(target, source)
                        if rc2 == 0 and not still:
                            self.su("rm -rf %s" % source, timeout=15)
                            add(label, "unmount", "removed")
                        else:
                            add(label, "unmount",
                                "FAILED: %s" % (out2[:120] or "still mounted"))

        if failures == 0:
            local_files = [
                self.state_file,
                os.path.join(self.state_dir, "hosts"),
                os.path.join(self.state_dir, "hosts.auto.new"),
            ]
            removed_local = False
            for path in local_files:
                try:
                    if os.path.exists(path):
                        os.remove(path)
                        removed_local = True
                except Exception:
                    pass
            add("local state", "clear", "removed" if removed_local else "not present")

        print("")
        print("cleanup summary")
        item_w = max([len("item")] + [len(r[0]) for r in rows])
        act_w = max([len("action")] + [len(r[1]) for r in rows])
        print("%-*s  %-*s  %s" % (item_w, "item", act_w, "action", "result"))
        print("%s  %s  %s" % ("-" * item_w, "-" * act_w, "-" * 24))
        for item, action, result in rows:
            print("%-*s  %-*s  %s" % (item_w, item, act_w, action, result))
        if failures == 0 and not any(result in ("removed", "enabled") for _, _, result in rows):
            print("nothing to clean")
        return 1 if failures else 0

    def status(self):
        try:
            if os.path.exists(self.state_file):
                st = json.load(open(self.state_file, encoding="utf-8"))
                print(json.dumps(st, indent=2))
            else:
                print("no state file yet:", self.state_file)
            pid = None
            if os.path.exists(self.pid_file):
                pid = open(self.pid_file).read().strip()
            print("pid file:", pid)
            if self.serial or self.detect_serial():
                print("adb reverse:", ",".join(str(p) for p in sorted(self.reverse_ports())))
        except Exception as exc:
            print("status error:", exc)


def main():
    ap = argparse.ArgumentParser(description="follow the target app and maintain capture tunnels, redirects, and hosts")
    ap.add_argument("--serial", default="", help="adb serial (default: first attached device)")
    ap.add_argument("--package", default="auto",
                    help="app package to follow, or 'auto' to follow the foreground third-party app")
    ap.add_argument("--zone", default="", help="optional DNS suffix mapped to the laptop")
    ap.add_argument("--kit-root", default="", help="kit root folder")
    ap.add_argument("--burp", default="127.0.0.1:8083,127.0.0.1:8080",
                    help="comma-separated Burp explicit proxy candidates host:port")
    ap.add_argument("--burp-ca", default="",
                    help="path to Burp CA (PEM/DER); default: auto-download from Burp /cert or state/burp_ca.der")
    ap.add_argument("--interval", type=float, default=10.0,
                    help="base poll interval in seconds (new ports wake it immediately)")
    ap.add_argument("--ttl", type=int, default=1800, help="seconds a port is kept after last seen")
    ap.add_argument("--core-ports", default="8080", help="comma-separated ports always kept (default 8080)")
    ap.add_argument("--redirect-port", type=int, default=8080, help="local reverse port for low-port redirects")
    ap.add_argument("--once", action="store_true", help="run one cycle and exit")
    ap.add_argument("--status", action="store_true", help="print state and attached reverses")
    ap.add_argument("--cleanup", action="store_true", help="stop the daemon and restore device state: adb reverses, nat REDIRECT/DNAT rules for the app uid (including ones added by hand), the device-wide DNS redirect, IPv6 on wlan0, hosts mount")
    ap.add_argument("--remove-ca", action="store_true", help="with --cleanup, also unmount kit CA bind mounts")
    a = ap.parse_args()
    if a.remove_ca and not a.cleanup:
        ap.error("--remove-ca requires --cleanup")
    a.core_ports = [int(x) for x in a.core_ports.split(",") if x.strip().isdigit()]
    d = AutoTunnels(a)
    if a.status:
        d.status()
        return 0
    if a.cleanup:
        return d.cleanup(remove_ca=a.remove_ca)
    if a.once:
        return d.run_once()
    try:
        d.run_forever()
    except KeyboardInterrupt:
        d.stop_event.set()
    return 0


if __name__ == "__main__":
    sys.exit(main())
