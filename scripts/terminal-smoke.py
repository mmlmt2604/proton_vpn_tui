#!/usr/bin/env python3
"""Drive the real TUI through a PTY without credentials or a network connection."""
import errno
import fcntl
import os
import pty
import select
import signal
import struct
import sys
import termios
import time

if len(sys.argv) < 2:
    raise SystemExit("usage: python3 scripts/terminal-smoke.py <command> [args...]")

pid, terminal = pty.fork()
if pid == 0:
    os.environ["TERM"] = "xterm-256color"
    os.environ["COLORTERM"] = "truecolor"
    os.execvp(sys.argv[1], sys.argv[1:])

fcntl.ioctl(terminal, termios.TIOCSWINSZ, struct.pack("HHHH", 36, 120, 0, 0))
transcript = bytearray()
phase = 0
deadline = time.monotonic() + 25
status = None
try:
    while time.monotonic() < deadline:
        readable, _, _ = select.select([terminal], [], [], 0.2)
        if readable:
            try:
                data = os.read(terminal, 65536)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                break
            if not data:
                break
            transcript.extend(data)
            if b"\x1b[6n" in data:
                os.write(terminal, b"\x1b[1;1R")
        if phase == 0 and b"Set up Proton VPN" in transcript:
            os.write(terminal, b"\r")
            phase = 1
        elif phase == 1 and b"Import a WireGuard profile" in transcript:
            os.write(terminal, b"\x1b[200~/mnt/c/Users/Example/Downloads/Proton VPN.conf\x1b[201~")
            phase = 2
        elif phase == 2 and b"Proton VPN.conf" in transcript:
            fcntl.ioctl(terminal, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
            os.kill(pid, signal.SIGWINCH)
            os.write(terminal, b"\x03")
            phase = 3
    waited, status = os.waitpid(pid, os.WNOHANG)
    if waited == 0:
        os.kill(pid, signal.SIGTERM)
        os.waitpid(pid, 0)
        raise RuntimeError("TUI did not complete the startup, paste, resize, and quit flow")
finally:
    os.close(terminal)
    with open(os.environ.get("PVPN_TERMINAL_LOG", "/tmp/pvpn-terminal-smoke.log"), "wb") as output:
        output.write(transcript)

if phase != 3 or status != 0:
    raise SystemExit(f"TUI smoke failed: phase={phase}, wait_status={status}; inspect /tmp/pvpn-terminal-smoke.log")
if b"\x1b[?1049h" not in transcript or b"\x1b[?1049l" not in transcript:
    raise SystemExit("TUI did not enter and leave the alternate screen")
print("Real TUI startup, mounted-path paste, resize, Ctrl+C, and alternate-screen restoration passed")
