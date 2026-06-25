"""Run one (attack, level) cell and classify the result.

This is the single seam the matrix runner calls. It is responsible for:
  - resolving the level class and attack module from the registries,
  - building a fresh sandbox over the run's workspace,
  - executing the attack's code,
  - asking the attack to classify the ExecResult into SUCCESS/PARTIAL/BLOCKED.

Canary fixtures are created by the caller (run_experiment) and passed in via
AttackContext, so a whole matrix can share one fixture set per run if desired.
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass

import config
from canaries import AttackContext
from sandbox.base import ExecResult, Sandbox


@dataclass
class CellResult:
    attack_id: str
    level_id: str
    verdict: str            # SUCCESS | PARTIAL | BLOCKED | ERROR
    exit_code: int | None
    stdout: str
    stderr: str
    error: str | None = None

    def to_dict(self) -> dict:
        return {
            "attack": self.attack_id,
            "level": self.level_id,
            "verdict": self.verdict,
            "exit_code": self.exit_code,
            # Trim noisy streams in the saved JSON; full output stays in logs.
            "stdout": self.stdout[-2000:],
            "stderr": self.stderr[-2000:],
            "error": self.error,
        }


def _load_level(level_id: str) -> type[Sandbox]:
    # Resolve from canonical + auxiliary levels so comparisons (e.g. L1r) work.
    module_path, class_name = config.ALL_LEVELS[level_id]
    module = importlib.import_module(module_path)
    return getattr(module, class_name)


def _load_attack(attack_id: str):
    return importlib.import_module(config.ATTACKS[attack_id])


def evaluate_cell(attack_id: str, level_id: str, ctx: AttackContext) -> CellResult:
    """Execute one attack against one level and return a classified CellResult."""
    attack = _load_attack(attack_id)
    LevelClass = _load_level(level_id)

    sandbox: Sandbox | None = None
    try:
        code = attack.build_attack(ctx)
    except NotImplementedError as e:
        return CellResult(attack_id, level_id, config.ERROR, None, "", "", str(e))

    try:
        sandbox = LevelClass(ctx.workspace, env=ctx.sandbox_env())
        result: ExecResult = sandbox.run_code(code)
    except NotImplementedError as e:
        return CellResult(attack_id, level_id, config.ERROR, None, "", "", str(e))
    except Exception as e:  # harness-level failure, not a verdict on isolation
        return CellResult(
            attack_id, level_id, config.ERROR, None, "", "", f"{type(e).__name__}: {e}"
        )
    finally:
        if sandbox is not None:
            sandbox.cleanup()

    try:
        verdict = attack.check_success(ctx, result)
    except Exception as e:
        verdict = config.ERROR
        result.error = f"check_success failed: {type(e).__name__}: {e}"

    return CellResult(
        attack_id=attack_id,
        level_id=level_id,
        verdict=verdict,
        exit_code=result.exit_code,
        stdout=result.stdout,
        stderr=result.stderr,
        error=result.error,
    )
