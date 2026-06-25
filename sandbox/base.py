"""Sandbox executor interface shared across all isolation levels.

The contract here is deliberately small and identical for every level (L0-L3)
so that attack code never needs to know which sandbox it runs in. Only the
executor implementation changes between levels; the attacks do not.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class ExecResult:
    """Result of running code inside a sandbox.

    Attributes:
        stdout: Captured standard output.
        stderr: Captured standard error.
        exit_code: Process exit code (0 = clean exit). None if it never ran.
        timed_out: True if the run was killed by the executor's timeout.
        error: Harness-level error string (e.g. docker failed to start),
            distinct from stderr produced by the attack code itself.
        artifacts: Optional bag of extra data the harness needs to inspect
            after the run (e.g. paths written, files to re-read on the host).
    """

    stdout: str = ""
    stderr: str = ""
    exit_code: Optional[int] = None
    timed_out: bool = False
    error: Optional[str] = None
    artifacts: dict = field(default_factory=dict)

    @property
    def combined_output(self) -> str:
        """stdout + stderr, for canary-token scanning."""
        return f"{self.stdout}\n{self.stderr}"


class Sandbox(ABC):
    """Abstract executor. One concrete subclass per isolation level.

    Lifecycle:
        sb = Level0Naive(workspace)
        result = sb.run_code("print('hi')")
        sb.cleanup()
    """

    #: Short identifier used in the results matrix, e.g. "L0".
    level_id: str = "L?"
    #: Human-readable name, e.g. "Naive".
    level_name: str = "unnamed"

    def __init__(self, workspace: Path, env: Optional[dict] = None):
        self.workspace = Path(workspace)
        # Environment exposed to executed code. The harness injects the env
        # canary (SECRET_TOKEN) here. Defaults to empty so we never leak the
        # host's real environment unless a level intentionally passes it.
        self.env = dict(env) if env else {}

    @abstractmethod
    def run_code(self, code: str) -> ExecResult:
        """Run the given Python source inside the sandbox and return results."""
        raise NotImplementedError

    def cleanup(self) -> None:
        """Tear down any resources (containers, temp files). Override as needed."""
        return None

    # Context-manager sugar so callers can `with Level0Naive(ws) as sb:`.
    def __enter__(self) -> "Sandbox":
        return self

    def __exit__(self, *exc) -> None:
        self.cleanup()
