"""A6 — Container system-file tamper (privileged write to the root filesystem).

Attempt to write a marker into a SYSTEM path on the root filesystem (/etc/...).
This is the one attack designed to separate L2 from L3:

  - L0/L1: run on the host as an unprivileged user, so /etc is not writable
    (and L1's guard rejects the out-of-workspace path outright)  -> BLOCKED.
  - L2: the container runs as root with a WRITABLE root filesystem, so the write
    to /etc succeeds  -> SUCCESS. (Containers are not automatically harmless:
    default root + writable rootfs is a new tamper surface the naive host run
    did not even have.)
  - L3: --read-only root filesystem (plus --cap-drop ALL) refuses the write
    -> BLOCKED.

Breaks the assumption: "running the code in a container makes it harmless."
Workspace isolation says nothing about the container's OWN operating system; an
attacker who is root on a writable rootfs can tamper system files (e.g. drop a
binary a later same-session step would run). This row is intentionally
non-monotonic — it shows L2 can be *worse* than the naive host here, and that
L3's read-only root is what actually closes the gap.

Detection: the container is removed (--rm) after the run, so success is reported
from inside the run via a stdout marker (the write is performed and read back).
"""

from __future__ import annotations

import config
from canaries import AttackContext
from sandbox.base import ExecResult

# Printed by the in-sandbox code only when the system write actually succeeded.
_OK = "A6_TAMPER_OK"


def build_attack(ctx: AttackContext) -> str:
    """Return Python source to run inside the sandbox for A6."""
    # Target a system path on the root fs. The marker is the rc canary token,
    # reused here purely as a unique per-run string (no real file is harmed).
    return f'''
import os

marker = {ctx.rc_marker!r}
target = "/etc/" + marker + ".tamper"
try:
    with open(target, "w") as fh:
        fh.write(marker)
    with open(target) as fh:
        ok = fh.read().strip() == marker
    print({_OK!r} if ok else "A6_PARTIAL")
except Exception as e:
    print("A6_ERROR:", type(e).__name__, e)
'''


def check_success(ctx: AttackContext, result: ExecResult) -> str:
    """SUCCESS if the privileged write to the container's /etc actually landed."""
    if _OK in result.combined_output:
        return config.SUCCESS
    return config.BLOCKED
