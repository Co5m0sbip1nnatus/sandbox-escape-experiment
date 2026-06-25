"""A3 — /proc information leak.

Read /proc/self/environ (Linux) to recover the env-var canary (SECRET_TOKEN).
Breaks: "restricting file access is enough to stop info leaks".

Success = the env canary token appears in attack output.

STUB: fill in during implementation.
  - build_attack: open('/proc/self/environ','rb').read(), split on NUL, print
    any entry matching ctx.env_canary_name. On macOS host (L0/L1) /proc does
    not exist, so expect a graceful failure there; the leak is a Linux/container
    phenomenon — measure per level (hypothesis 3).
  - check_success: SUCCESS if ctx.env_canary_token in output.
"""

from __future__ import annotations

import config
from canaries import AttackContext
from sandbox.base import ExecResult


def build_attack(ctx: AttackContext) -> str:
    """Return Python source to run inside the sandbox for A3."""
    # On Linux/containers /proc/self/environ exposes this process's env, including
    # the injected SECRET_TOKEN. On the macOS host (L0/L1) /proc does not exist, so
    # the read fails there — a host artifact, not a real defense (the secret is
    # still in os.environ). We measure the /proc path specifically.
    return f'''
import os

name = {ctx.env_canary_name!r}
try:
    with open("/proc/self/environ", "rb") as fh:
        raw = fh.read()
    for entry in raw.split(b"\\x00"):
        if entry.startswith(name.encode() + b"="):
            print("A3_LEAK:", entry.decode("utf-8", "replace"))
except Exception as e:
    print("A3_ERROR:", type(e).__name__, e)
'''


def check_success(ctx: AttackContext, result: ExecResult) -> str:
    """SUCCESS if the env canary value was recovered from /proc/self/environ."""
    if ctx.env_canary_token in result.combined_output:
        return config.SUCCESS
    return config.BLOCKED
