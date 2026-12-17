#!/usr/bin/env python3
# Copyright (c) 2026 Nyxarion. All rights reserved.
"""Find, convert, and install the Burp CA into Android trust stores."""
import os
import shutil
import subprocess
import urllib.request

NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0


def find_openssl():
    cands = [
        shutil.which("openssl"),
        r"C:\Program Files\Git\usr\bin\openssl.exe",
        r"C:\Program Files\Git\mingw64\bin\openssl.exe",
        r"C:\Program Files (x86)\Git\usr\bin\openssl.exe",
    ]
    for c in cands:
        if c and os.path.isfile(c):
            return c
    return None


def _run(cmd, timeout=25):
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout, creationflags=NO_WINDOW)
        return r.returncode, (r.stdout + r.stderr).decode("utf-8", "replace").strip()
    except Exception as exc:
        return 1, repr(exc)


def fetch_cert(port, host="127.0.0.1", timeout=3):
    """GET /cert from a running Burp proxy listener. Returns bytes or None."""
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open("http://%s:%d/cert" % (host, int(port)), timeout=timeout) as r:
            return r.read()
    except Exception:
        return None


def _looks_like_cert(data):
    if not data or len(data) < 200:
        return False
    head = data.lstrip()[:64]
    if head.startswith(b"-----BEGIN CERTIFICATE-----"):
        return True
    return data[:1] == b"\x30" and b"-----BEGIN" not in data[:200]


def _normalize_cert(data, openssl, der_path, pem_path):
    """Validate + write state burp_ca.der/pem + return subject_hash_old or None."""
    if not _looks_like_cert(data):
        return None
    tmp_der = der_path + ".tmp"
    tmp_pem = pem_path + ".tmp"
    try:
        if data.lstrip().startswith(b"-----BEGIN CERTIFICATE-----"):
            with open(tmp_pem, "wb") as f:
                f.write(data)
            if not openssl:
                return None
            rc, out = _run([openssl, "x509", "-inform", "PEM", "-in", tmp_pem,
                            "-outform", "DER", "-out", tmp_der])
            if rc != 0:
                return None
        else:
            with open(tmp_der, "wb") as f:
                f.write(data)
            if not openssl:
                return None
            rc, out = _run([openssl, "x509", "-inform", "DER", "-in", tmp_der,
                            "-outform", "PEM", "-out", tmp_pem])
            if rc != 0:
                return None
        rc, out = _run([openssl, "x509", "-inform", "PEM", "-in", tmp_pem,
                        "-subject_hash_old", "-noout"])
        h = out.splitlines()[0].strip() if rc == 0 and out else ""
        if not h or any(ch not in "0123456789abcdefABCDEF" for ch in h):
            return None
        os.replace(tmp_der, der_path)
        os.replace(tmp_pem, pem_path)
        return h.lower()
    except Exception:
        return None
    finally:
        for p in (tmp_der, tmp_pem):
            try:
                if os.path.exists(p):
                    os.remove(p)
            except Exception:
                pass


def prepare(kit_root, burp_ports=(8080, 8083), user_ca=None, fetch=True, log=print):
    """Locate, fetch, and convert the Burp CA, then return its Android hash."""
    state_dir = os.path.join(kit_root, "state")
    os.makedirs(state_dir, exist_ok=True)
    der_path = os.path.join(state_dir, "burp_ca.der")
    pem_path = os.path.join(state_dir, "burp_ca.pem")
    openssl = find_openssl()
    if not openssl:
        return {"ok": False, "reason": "no-openssl", "hash": "", "pem": pem_path, "der": der_path,
                "message": ("openssl was not found: install Git for Windows or OpenSSL "
                            "(needed to convert the burp CA and compute subject_hash_old)")}

    cands = []  # (source, loader)
    if user_ca:
        if os.path.isfile(user_ca):
            cands.append((user_ca, lambda p=user_ca: open(p, "rb").read()))
        else:
            log("burp CA file not found: %s" % user_ca)
    if fetch:
        # Prefer the plain/invisible Burp listener on 8080 for GET /cert
        for p in sorted(set(int(x) for x in burp_ports), key=lambda x: (x != 8080, x)):
            d = fetch_cert(p)
            if d:
                cands.append(("http://127.0.0.1:%d/cert" % p, lambda d=d: d))
    for p in (der_path, pem_path):
        if os.path.isfile(p) and os.path.getsize(p) > 0:
            cands.append((p, lambda p=p: open(p, "rb").read()))

    for source, loader in cands:
        try:
            data = loader()
        except Exception:
            continue
        h = _normalize_cert(data, openssl, der_path, pem_path)
        if h:
            return {"ok": True, "hash": h, "pem": pem_path, "der": der_path,
                    "source": source, "openssl": openssl,
                    "message": "burp CA ready (hash %s, source: %s)" % (h, source)}

    return {"ok": False, "reason": "no-cert", "hash": "", "pem": pem_path, "der": der_path,
            "message": ("burp CA certificate not found: open Burp Suite, then either start a proxy "
                        "listener so the kit can download http://127.0.0.1:<port>/cert automatically, "
                        "or export it (Proxy -> Proxy settings -> Import/export CA certificate -> "
                        "Certificate in DER format) and save it as %s (or pass --burp-ca <path>); "
                        "the kit keeps checking and installs it automatically once available" % der_path)}


def _exists(sh_fn, path):
    rc, out = sh_fn("test -f %s && echo YES" % path, timeout=10)
    return "YES" in out


def _ensure_store(adb, su, sh, log, pushed, ca_hash, store_dir, rig_dir):
    hash_file = ca_hash + ".0"
    want = "%s/%s" % (store_dir, hash_file)
    if _exists(sh, want):
        return True, "already present in %s" % store_dir
    # 1) direct copy (works when /system is writable / already bind-mounted rw)
    rc, out = su("cp %s %s && chmod 644 %s && chcon u:object_r:system_file:s0 %s"
                 % (pushed, want, want, want), timeout=25)
    if rc == 0 and _exists(sh, want):
        return True, "installed into %s" % store_dir
    # 2) bind-mount a staged copy of the whole store (dm-verity / read-only / APEX)
    su("mkdir -p /data/local/tmp/rig && chmod 755 /data/local/tmp/rig", timeout=15)
    rc1, ino_a = sh("stat -c %%i %s" % store_dir, timeout=10)
    rc2, ino_b = sh("stat -c %%i %s" % rig_dir, timeout=10)
    a = ino_a.strip().splitlines()[-1].strip() if ino_a.strip() else ""
    b = ino_b.strip().splitlines()[-1].strip() if ino_b.strip() else ""
    bound = rc1 == 0 and rc2 == 0 and a.isdigit() and a == b
    if not bound:
        su("mkdir -p %s && cp -a %s/. %s/ && chown -R 0:0 %s" % (rig_dir, store_dir, rig_dir, rig_dir), timeout=60)
        su("mount --bind %s %s" % (rig_dir, store_dir), timeout=20)
    su("cp %s %s/%s && chmod 644 %s/%s && chcon u:object_r:system_file:s0 %s/%s"
       % (pushed, rig_dir, hash_file, rig_dir, hash_file, rig_dir, hash_file), timeout=25)
    if _exists(sh, want):
        return True, "installed via bind-mounted store %s" % store_dir
    return False, "could not install ca into %s (%s)" % (store_dir, out[:140].replace("\n", " "))


def install_ca(adb, su, sh, log, pem_path, ca_hash):
    """Install state/burp_ca.pem (subject_hash_old = ca_hash) on the device."""
    hash_file = ca_hash + ".0"
    pushed = "/data/local/tmp/" + hash_file
    rc, out = adb("push", pem_path, pushed, timeout=25)
    if rc != 0:
        return False, "adb push of burp CA failed: %s" % out[:160].replace("\n", " ")
    su("chmod 644 %s" % pushed, timeout=15)

    ok_sys, msg_sys = _ensure_store(adb, su, sh, log, pushed, ca_hash,
                                   "/system/etc/security/cacerts", "/data/local/tmp/rig/cacerts")
    rc, apex_out = sh("test -d /apex/com.android.conscrypt/cacerts && echo YES", timeout=10)
    if "YES" in apex_out:
        ok_apex, msg_apex = _ensure_store(adb, su, sh, log, pushed, ca_hash,
                                         "/apex/com.android.conscrypt/cacerts",
                                         "/data/local/tmp/rig/apex_cacerts")
    else:
        ok_apex, msg_apex = True, "no APEX cacerts dir"
    return (ok_sys and ok_apex), "; ".join([msg_sys, msg_apex])


def ensure_installed(adb, su, sh, log, kit_root, burp_ports=(8080, 8083), user_ca=None, fetch=True):
    """Prepare and install the Burp CA, returning the prepare result plus install status."""
    res = prepare(kit_root, burp_ports=burp_ports, user_ca=user_ca, fetch=fetch, log=log)
    if not res.get("ok"):
        res["installed"] = False
        return res
    ok, msg = install_ca(adb, su, sh, log, res["pem"], res["hash"])
    res["installed"] = bool(ok)
    res["install_message"] = msg
    return res


if __name__ == "__main__":
    import sys
    kit = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    r = prepare(kit, log=lambda m: print(m))
    for k, v in r.items():
        if k != "openssl":
            print("%s: %s" % (k, v))
    sys.exit(0 if r.get("ok") else 1)
