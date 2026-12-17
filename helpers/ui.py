# Copyright (c) 2026 Nyxarion. All rights reserved.
"""Terminal output for capture.py: banner, step headers, status lines, spinner."""
import os
import sys
import threading
import time

BANNER = r"""
    ______      __  __                  __
   / __/ /_  __/ /_/ /____  _____      / /_  __  ___________
  / /_/ / / / / __/ __/ _ \/ ___/_____/ __ \/ / / / ___/ __ \
 / __/ / /_/ / /_/ /_/  __/ /  /_____/ /_/ / /_/ / /  / /_/ /
/_/ /_/\__,_/\__/\__/\___/_/        /_.___/\__,_/_/  / .___/
                                                    /_/""".strip("\n")

VERSION = "1.0.0"
AUTHOR = "Nyxarion"
REPO = "github.com/nohaessam237/flutter-burp-autoroute"

# Banner gradient, top to bottom (256-colour codes).
GRADIENT = ["38;5;51", "38;5;45", "38;5;39", "38;5;33", "38;5;27", "38;5;21"]


def _enable_color():
    if os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return False
    if os.name == "nt":
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            h = k32.GetStdHandle(-11)
            mode = ctypes.c_uint32()
            if not k32.GetConsoleMode(h, ctypes.byref(mode)):
                return False
            k32.SetConsoleMode(h, mode.value | 0x0004)  # virtual terminal processing
        except Exception:
            return False
    return True


def _enable_unicode():
    # Old consoles (cp437/cp1252) cannot print the symbols; fall back to ASCII.
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
        "✔✖›●─⠋".encode(sys.stdout.encoding or "ascii")
        return True
    except Exception:
        return False


COLOR = _enable_color()
UNICODE = _enable_unicode()

SYM = {
    "ok": "✔" if UNICODE else "+",
    "warn": "!" ,
    "fail": "✖" if UNICODE else "x",
    "info": "i",
    "cmd": "›" if UNICODE else ">",
    "dot": "●" if UNICODE else "o",
    "rule": "─" if UNICODE else "-",
    "moon": "☾" if UNICODE else "(",
    "sep": "·" if UNICODE else "-",
}
SPIN = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏" if UNICODE else "|/-\\"

_lock = threading.Lock()
_spinner = None


def paint(text, code):
    return "\033[%sm%s\033[0m" % (code, text) if (COLOR and code) else text


def bold(t):
    return paint(t, "1")


def dim(t):
    return paint(t, "2")


def _write(line):
    with _lock:
        if _spinner is not None and _spinner.active:
            sys.stdout.write("\r\033[K" if COLOR else "\r" + " " * 70 + "\r")
        try:
            sys.stdout.write(line + "\n")
        except UnicodeEncodeError:
            sys.stdout.write(line.encode("ascii", "replace").decode("ascii") + "\n")
        sys.stdout.flush()


def signature():
    sep = dim("  %s  " % SYM["sep"])
    return (paint(SYM["moon"] + " " + AUTHOR, "1;38;5;141") + sep
            + dim(REPO) + sep + dim("v" + VERSION))


def banner(subtitle, info):
    print()
    for i, line in enumerate(BANNER.splitlines()):
        _write("  " + paint(line, GRADIENT[min(i, len(GRADIENT) - 1)]))
    _write("  " + paint("autoroute", "1;38;5;51") + dim("  %s  " % SYM["sep"]) + subtitle)
    _write("  " + signature())
    _write("")
    _write("  " + dim(info))


def step(n, total, title):
    head = "%s %d/%d  %s " % (SYM["dot"], n, total, title)
    width = 64
    _write("")
    _write(" " + paint(head, "1;36") + dim(SYM["rule"] * max(3, width - len(head))))


def line(kind, text):
    """One status line. kind: ok, warn, fail, info, cmd, detail."""
    if kind == "detail":
        _write("     " + dim(text))
        return
    colors = {"ok": "32", "warn": "33", "fail": "31", "info": "36", "cmd": "34"}
    sym = paint(SYM[kind], "1;" + colors[kind])
    if kind == "cmd":
        text = dim(text)
    elif kind in ("warn", "fail"):
        text = paint(text, colors[kind])
    _write("   " + sym + " " + text)


def rule():
    _write(dim(" " + SYM["rule"] * 64))


class spin:
    """Context manager that shows an animated spinner while a slow call runs.
    Status lines printed inside the block clear the spinner line first."""

    def __init__(self, text):
        self.text = text
        self.active = False
        self._stop = threading.Event()
        self._t = None

    def __enter__(self):
        global _spinner
        if not sys.stdout.isatty():
            return self
        self.active = True
        _spinner = self
        self._t = threading.Thread(target=self._run, daemon=True)
        self._t.start()
        return self

    def _run(self):
        i = 0
        while not self._stop.is_set():
            with _lock:
                sys.stdout.write("\r   %s %s" % (paint(SPIN[i % len(SPIN)], "36"), dim(self.text)))
                sys.stdout.flush()
            i += 1
            self._stop.wait(0.08)

    def __exit__(self, *exc):
        global _spinner
        if self._t is not None:
            self._stop.set()
            self._t.join()
            with _lock:
                sys.stdout.write("\r\033[K" if COLOR else "\r" + " " * 70 + "\r")
                sys.stdout.flush()
        self.active = False
        _spinner = None
        return False


def route_animation(seconds=2.4):
    """A packet travelling app -> adb reverse -> Burp, shown once when ready."""
    if not (sys.stdout.isatty() and COLOR):
        return
    left, mid, right = "[ app ]", "[ adb ]", "[ Burp ]"
    gap = 14
    track = len(left) + gap + len(mid) + gap
    frames = int(seconds / 0.05)
    for f in range(frames):
        pos = f % (track + 1)
        seg1 = ""
        for i in range(gap):
            seg1 += paint(SYM["dot"], "1;33") if pos == len(left) + i else dim(SYM["rule"])
        seg2 = ""
        for i in range(gap):
            seg2 += paint(SYM["dot"], "1;33") if pos == len(left) + gap + len(mid) + i else dim(SYM["rule"])
        sys.stdout.write("\r   " + paint(left, "1;35") + seg1 + paint(mid, "1;34") + seg2 + paint(right, "1;32"))
        sys.stdout.flush()
        time.sleep(0.05)
    sys.stdout.write("\r   " + paint(left, "1;35") + dim(SYM["rule"] * gap) + paint(mid, "1;34")
                     + dim(SYM["rule"] * gap) + paint(right, "1;32") + "\n")
    sys.stdout.flush()
