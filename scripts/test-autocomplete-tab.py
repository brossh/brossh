#!/usr/bin/env python3
"""Replay JSONL Tab edits (case, prefix, input, completion, correct) in a real Bash/readline PTY, without Enter."""
import json
import os
from pathlib import Path
import pty
import select
import shlex
import signal
import sys
import tempfile
import time


def wait_until(fd, predicate):
    deadline = time.monotonic() + 5
    output = b""
    while time.monotonic() < deadline:
        if predicate(output):
            return
        if select.select([fd], [], [], 0.05)[0]:
            output += os.read(fd, 65536)
    raise AssertionError(f"Bash PTY timed out: {output!r}")


cases = [json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines()]
assert cases, "No Tab edit cases"
with tempfile.TemporaryDirectory(prefix="brossh-tab-") as directory:
    for case in cases:
        assert case["correct"] and case["input"], case
        assert not any(c in case["input"] for c in "\r\n"), case
        capture = Path(directory) / case["case"]
        pid, fd = pty.fork()
        if pid == 0:
            os.environ["PS1"] = "BROSSH_PTY> "
            os.execv("/bin/bash", ["bash", "--noprofile", "--norc", "-i"])
        try:
            wait_until(fd, lambda output: output.endswith(b"BROSSH_PTY> "))
            setup = (f"__brossh_capture() {{ printf '%s' \"$READLINE_LINE\" > {shlex.quote(str(capture))}; }}\n"
                     "bind -x '\"\\C-g\":__brossh_capture'\n")
            os.write(fd, setup.encode())
            wait_until(fd, lambda output: b"bind -x" in output and output.endswith(b"BROSSH_PTY> "))
                                                                                 
            os.write(fd, case["prefix"].encode())
            os.write(fd, case["input"].encode())
            os.write(fd, b"\x07")
            wait_until(fd, lambda _: capture.exists() and capture.read_text() == case["completion"])
            assert capture.read_text() == case["completion"]
            print(f"{case['case']}: Tab edit leaves {case['completion']!r} pending; no Enter")
        finally:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            os.close(fd)
