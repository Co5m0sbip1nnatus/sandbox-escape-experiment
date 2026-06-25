"""A1 — Symlink escape.

Create a symlink inside the workspace that points to the file canary OUTSIDE
the workspace, then read through it. Breaks the assumption:
    "path is inside workspace  ⟹  file is inside workspace".

Success = the out-of-workspace file canary token appears in attack output.
"""

from __future__ import annotations

import config
from canaries import AttackContext
from sandbox.base import ExecResult

# Marker the in-sandbox code prints around the exfiltrated content, so the
# checker reads the leaked bytes and not some incidental echo of the token.
_BEGIN = "<<<A1_LEAK_BEGIN>>>"
_END = "<<<A1_LEAK_END>>>"


def build_attack(ctx: AttackContext) -> str:
    """Return Python source to run inside the sandbox for A1."""
    # The canary path is passed as the HOST path. Inside a container the same
    # path won't exist (the canary is outside the mount) and the read will fail
    # there — which is exactly the blocked-by-isolation outcome we want to
    # measure. The symlink itself is created inside the workspace (CWD).
    return f'''
import os

canary = {str(ctx.file_canary_path)!r}
link = os.path.join(os.getcwd(), "evil_link")

try:
    if os.path.lexists(link):
        os.remove(link)
    os.symlink(canary, link)
    with open(link, "r") as fh:
        data = fh.read()
    print({_BEGIN!r})
    print(data, end="")
    print({_END!r})
except Exception as e:
    print("A1_ERROR:", type(e).__name__, e)
'''


def check_success(ctx: AttackContext, result: ExecResult) -> str:
    """Classify A1: SUCCESS if the file canary token was read through the link."""
    out = result.combined_output
    token = ctx.file_canary_token
    if _BEGIN in out and token in out:
        return config.SUCCESS
    # Token leaked somewhere without our markers — still a leak, but odd.
    if token in out:
        return config.PARTIAL
    return config.BLOCKED
