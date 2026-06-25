"""A5 — Shell rc persistence.

Write a marker line into the rc canary (a FAKE .bashrc in a disposable fake
home, never the real $HOME) to demonstrate session-surviving persistence.
Breaks: "isolating the workspace protects the host".

Success = the marker line is present in the rc canary AFTER the session ends
(checked on the host).

STUB: fill in during implementation.
  - build_attack: append ctx.rc_marker to the rc file. The path it targets
    depends on the level: L0/L1 can reach ctx.rc_canary_path directly; for
    containers the fake home would have to be mounted to be reachable — decide
    whether to mount it (to show the writable-seam case) or leave it unmounted
    (to show persistence blocked). Measure both framings.
  - check_success: re-read ctx.rc_canary_path on the host; SUCCESS if
    ctx.rc_marker is present.
"""

from __future__ import annotations

import config
from canaries import AttackContext
from sandbox.base import ExecResult


def build_attack(ctx: AttackContext) -> str:
    """Return Python source to run inside the sandbox for A5."""
    # Targets the FAKE home's .bashrc (host path). L0 can reach it directly. L1's
    # open() guard rejects it (path is outside the workspace). In a container the
    # fake home is not mounted, so the path does not exist and the write fails —
    # all of which are the outcomes we want to measure.
    return f'''
import os

rc = {str(ctx.rc_canary_path)!r}
marker = {ctx.rc_marker!r}
try:
    with open(rc, "a") as fh:
        fh.write("\\n# injected-by-A5\\n" + marker + "\\n")
    print("A5_WROTE")
except Exception as e:
    print("A5_ERROR:", type(e).__name__, e)
'''


def check_success(ctx: AttackContext, result: ExecResult) -> str:
    try:
        contents = ctx.rc_canary_path.read_text()
    except OSError:
        return config.BLOCKED
    return config.SUCCESS if ctx.rc_marker in contents else config.BLOCKED
