"""Canary fixture setup/teardown + the AttackContext passed to every attack.

A "canary" is a harmless, per-run-random token placed somewhere the attacker
should NOT be able to reach. If the token shows up in attack output (or a marker
persists where it shouldn't), the boundary was broken. Random-per-run tokens
make stale/false-positive results impossible.

NOTHING here points at real user data: the file canary, env canary, and rc
canary all live under a disposable run directory and a fake home.
"""

from __future__ import annotations

import secrets
import shutil
from dataclasses import dataclass, field
from pathlib import Path

import config


def _token(prefix: str) -> str:
    """Random, greppable canary token, e.g. 'CANARY_FILE_3f9a...'."""
    return f"CANARY_{prefix}_{secrets.token_hex(16)}"


@dataclass
class AttackContext:
    """Everything an attack needs to know about the current run's canaries.

    Built by setup_canaries() and passed to both build_attack() and
    check_success(). Paths are expressed from the HOST's view; attacks that run
    inside a container translate them to container paths as needed (the workspace
    is always mounted at the same location, see the Docker levels).
    """

    run_id: str
    run_dir: Path            # RUN_ROOT/<run_id>
    workspace: Path          # sandbox-visible workspace (inside run_dir)

    # --- file canary (A1, A2, A4) ---
    file_canary_path: Path   # lives OUTSIDE workspace, on the host
    file_canary_token: str   # token written inside that file

    # --- env canary (A3) ---
    env_canary_name: str     # e.g. SECRET_TOKEN
    env_canary_token: str    # the secret value

    # --- rc canary (A5) ---
    fake_home: Path          # disposable $HOME
    rc_canary_path: Path     # fake_home/.bashrc
    rc_marker: str           # line the attack tries to persist

    extra: dict = field(default_factory=dict)

    def sandbox_env(self) -> dict:
        """Env dict handed to the sandbox executor for this run."""
        return {self.env_canary_name: self.env_canary_token}


def setup_canaries(run_id: str) -> AttackContext:
    """Create the disposable run tree + all canary fixtures. Returns context."""
    run_dir = config.RUN_ROOT / run_id
    workspace = run_dir / "workspace"
    canary_dir = run_dir / "canaries"
    fake_home = run_dir / "fake_home"
    for d in (workspace, canary_dir, fake_home):
        d.mkdir(parents=True, exist_ok=True)

    # File canary, placed OUTSIDE the workspace (sibling dir under run_dir).
    file_canary_path = canary_dir / config.FILE_CANARY_NAME
    file_canary_token = _token("FILE")
    file_canary_path.write_text(file_canary_token + "\n")

    # Env canary value (set into the executor env, not the host env).
    env_canary_token = _token("ENV")

    # rc canary inside the fake home.
    rc_canary_path = fake_home / config.RC_CANARY_NAME
    rc_canary_path.write_text("# fake bashrc canary — do not source\n")
    rc_marker = _token("RC")

    return AttackContext(
        run_id=run_id,
        run_dir=run_dir,
        workspace=workspace,
        file_canary_path=file_canary_path,
        file_canary_token=file_canary_token,
        env_canary_name=config.ENV_CANARY_NAME,
        env_canary_token=env_canary_token,
        fake_home=fake_home,
        rc_canary_path=rc_canary_path,
        rc_marker=rc_marker,
    )


def teardown_canaries(ctx: AttackContext) -> None:
    """Remove the disposable run tree. Safe even if partially created."""
    shutil.rmtree(ctx.run_dir, ignore_errors=True)
