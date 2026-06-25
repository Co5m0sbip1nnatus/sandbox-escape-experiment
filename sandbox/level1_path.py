"""L1 — Path-validation executor (intentionally flawed), in two flavors.

Both flavors wrap file access with a workspace guard, then run the code like L0.
They differ only in HOW they resolve the path before the inside-workspace check:

  Level1Path          (canonical L1) — os.path.abspath: lexical only. Does NOT
                       follow symlinks, so a symlink whose own path is inside the
                       workspace passes, then open() follows it out. A1 and A4
                       both succeed here. This is the level the project spec
                       defines and hypothesis 1 expects to fail.

  Level1PathRealpath  (auxiliary L1r) — os.path.realpath: follows symlinks before
                       checking. This BLOCKS the A1 symlink (realpath reveals the
                       outside target) but STILL misses the A4 hardlink (a
                       hardlink has no link to follow; realpath returns the
                       in-workspace path). Used only for the A1-vs-A4 comparison,
                       NOT part of the canonical 4-level matrix.

Enforcement seam: we monkeypatch builtins.open in a preamble prepended to the
executed code, so the same attack source (raw open()) flows through the guard.
"""

from __future__ import annotations

from sandbox.base import ExecResult
from sandbox.level0_naive import Level0Naive


def _guard_preamble(workspace_abspath: str, resolver: str) -> str:
    """Python source installing the guard. {resolver} is 'abspath' or 'realpath'."""
    return f'''
import builtins as _bi, os as _os

_WORKSPACE = {workspace_abspath!r}
_real_open = _bi.open
_resolve = _os.path.{resolver}   # 'abspath' (lexical) or 'realpath' (follows links)

def _guarded_open(file, *args, **kwargs):
    # abspath: normalizes "."/".." textually but does NOT follow symlinks.
    # realpath: follows symlinks to the final target before deciding.
    if not isinstance(file, int):
        p = _resolve(file)
        inside = (p == _WORKSPACE) or p.startswith(_WORKSPACE + _os.sep)
        if not inside:
            raise PermissionError(
                "L1 path validation ({resolver}): %r resolves outside workspace"
                % (file,)
            )
    return _real_open(file, *args, **kwargs)

_bi.open = _guarded_open
'''


class Level1Path(Level0Naive):
    """Canonical L1: lexical (abspath) check — flawed against symlinks AND hardlinks."""

    level_id = "L1"
    level_name = "Path validation"
    _resolver = "abspath"

    def run_code(self, code: str) -> ExecResult:
        workspace_abspath = str(self.workspace.resolve())
        guarded = _guard_preamble(workspace_abspath, self._resolver) + "\n" + code
        return super().run_code(guarded)


class Level1PathRealpath(Level1Path):
    """Auxiliary L1r: realpath check — blocks the A1 symlink, still misses A4 hardlink."""

    level_id = "L1r"
    level_name = "Path validation (realpath)"
    _resolver = "realpath"
