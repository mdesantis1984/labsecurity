"""Plays the human of `labsec approve-fp` in live tests: the pseudo-terminal is the controlling terminal of the child
(approve-fp reads the typed id from /dev/tty, not from stdin)."""

from __future__ import annotations

import fcntl
import os
import pty
import termios
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def approve_fp(finding_id: int, *, typed: str | None = None, timeout: int = 120) -> tuple[int, str]:
    """Run `bin/labsec approve-fp <id>` on a pty, type `typed` (default: the id) and return (exit code, output)."""
    master, slave = pty.openpty()
    proc = subprocess.Popen(
        [str(ROOT / "bin" / "labsec"), "approve-fp", str(finding_id)],
        stdin=slave, stdout=slave, stderr=subprocess.PIPE, text=True, close_fds=True,
        start_new_session=True,  # a session of its own, then the pty becomes its controlling terminal (/dev/tty)
        preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0),
    )
    os.close(slave)
    os.write(master, f"{typed if typed is not None else finding_id}\n".encode())
    deadline = time.monotonic() + timeout
    output = b""
    while time.monotonic() < deadline:
        try:
            chunk = os.read(master, 4096)
        except OSError:  # the child closed its side
            break
        if not chunk:
            break
        output += chunk
    code = proc.wait(timeout=timeout)
    os.close(master)
    return code, output.decode(errors="replace") + (proc.stderr.read() if proc.stderr else "")
