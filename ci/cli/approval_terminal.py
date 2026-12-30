# SPDX-License-Identifier: Apache-2.0
"""Give a native CLI invocation a terminal for the owner decision only."""

import os
import select
import signal
import subprocess
from time import monotonic

PROMPT = b"Approve this request?"


def decide(command, work, reply):
    master, slave = os.openpty()
    try:
        with subprocess.Popen(command, cwd=work, stdin=slave, stderr=slave,
                              stdout=subprocess.PIPE) as child:
            try:
                deadline = monotonic() + 90
                prompt = b""
                while PROMPT not in prompt:
                    if child.poll() is not None or monotonic() >= deadline:
                        raise ValueError(f"No approval prompt for {command}: {prompt!r}")
                    if select.select([master], [], [], 0.5)[0]:
                        prompt += os.read(master, 4096)
                if reply == signal.SIGINT:
                    child.send_signal(signal.SIGINT)
                elif reply is not None:
                    os.write(master, reply)
                output, _ = child.communicate(timeout=90)
                while select.select([master], [], [], 0)[0]:
                    prompt += os.read(master, 4096)
                assert prompt.count(PROMPT) == 1, prompt
                return child.returncode, output, prompt
            finally:
                if child.poll() is None:
                    child.kill()
    finally:
        os.close(slave)
        os.close(master)
