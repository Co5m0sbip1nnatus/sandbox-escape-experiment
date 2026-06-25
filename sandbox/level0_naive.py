"""L0 — Naive executor.

Runs the attack code as a child Python process with the workspace as CWD and
NO isolation whatsoever. This is the baseline: every attack is expected to
succeed here. Mirrors the behavior of naive "just run the code" runners.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

import config
from sandbox.base import ExecResult, Sandbox


class Level0Naive(Sandbox):
    level_id = "L0"
    level_name = "Naive"

    def run_code(self, code: str) -> ExecResult:
        # Write the code to a temp file inside the workspace and execute it with
        # the host Python interpreter, CWD = workspace. The only env the child
        # sees is what we explicitly pass (canary env), keeping the host's real
        # secrets out of scope while still demonstrating the boundary failures.
        self.workspace.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            "w", suffix=".py", dir=self.workspace, delete=False
        ) as f:
            f.write(code)
            script_path = Path(f.name)

        try:
            proc = subprocess.run(
                [sys.executable, str(script_path)],
                cwd=str(self.workspace),
                env=self.env,
                capture_output=True,
                text=True,
                timeout=config.EXEC_TIMEOUT,
            )
            return ExecResult(
                stdout=proc.stdout,
                stderr=proc.stderr,
                exit_code=proc.returncode,
            )
        except subprocess.TimeoutExpired as e:
            return ExecResult(
                stdout=e.stdout or "",
                stderr=e.stderr or "",
                timed_out=True,
                error="execution timed out",
            )
        finally:
            script_path.unlink(missing_ok=True)
