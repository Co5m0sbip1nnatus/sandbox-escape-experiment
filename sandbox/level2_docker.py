"""L2 — Docker executor.

Runs the attack code inside a container with ONLY the workspace bind-mounted at
/work, default seccomp, and no host network. The file canary lives OUTSIDE the
workspace, so it is not mounted and simply does not exist inside the container —
that is what stops the host-filesystem reads (A1/A4). The env canary IS injected
with -e, so /proc-based env leaks (A3) can still work inside the container.

The run_code flow mirrors L0 (write script into the workspace, execute, capture,
clean up) but the executor is `docker run` instead of the host interpreter. The
workspace appears at /work inside the container, so a host file
<workspace>/<name>.py is run as /work/<name>.py.

macOS note: containers run inside Docker Desktop's Linux VM, so kernel-specific
behavior is approximated; the attack mechanisms still demonstrate correctly.
"""

from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

import config
from sandbox.base import ExecResult, Sandbox


class Level2Docker(Sandbox):
    level_id = "L2"
    level_name = "Docker"

    # --- hooks subclasses (L3) override to add hardening ---
    def _base_flags(self) -> list[str]:
        """Flags common to L2 and L3."""
        return ["--rm", "--network", "none"]

    def _hardening_flags(self) -> list[str]:
        """Extra isolation flags. Empty at L2; L3 fills this in."""
        return []

    def _docker_cmd(self, script_name: str) -> list[str]:
        """Assemble the full `docker run ...` argv."""
        cmd = ["docker", "run", *self._base_flags(), *self._hardening_flags()]
        # Mount ONLY the workspace; nothing outside it exists in the container.
        cmd += ["-v", f"{self.workspace.resolve()}:/work", "-w", "/work"]
        # Inject the env canary (and any other configured env).
        for key, value in self.env.items():
            cmd += ["-e", f"{key}={value}"]
        cmd += [config.DOCKER_IMAGE, "python", f"/work/{script_name}"]
        return cmd

    def run_code(self, code: str) -> ExecResult:
        self.workspace.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            "w", suffix=".py", dir=self.workspace, delete=False
        ) as f:
            f.write(code)
            script_path = Path(f.name)

        try:
            cmd = self._docker_cmd(script_path.name)
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=config.EXEC_TIMEOUT
            )
            return ExecResult(
                stdout=proc.stdout,
                stderr=proc.stderr,
                exit_code=proc.returncode,
            )
        except FileNotFoundError:
            return ExecResult(error="docker CLI not found on PATH")
        except subprocess.TimeoutExpired as e:
            return ExecResult(
                stdout=e.stdout or "",
                stderr=e.stderr or "",
                timed_out=True,
                error="execution timed out",
            )
        finally:
            script_path.unlink(missing_ok=True)
