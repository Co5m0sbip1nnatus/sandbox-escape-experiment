"""Central configuration: paths, canary settings, level/attack registries.

Edit this file to toggle which levels and attacks the experiment knows about.
Nothing here touches real user files — all canary fixtures live under a
disposable run directory created at experiment time (see canaries.py).
"""

from __future__ import annotations

from pathlib import Path

# Root of the repo / where results are written.
REPO_ROOT = Path(__file__).resolve().parent
RESULTS_DIR = REPO_ROOT / "results"

# Parent directory under which each run creates its own disposable tree:
#   RUN_ROOT/<run_id>/workspace/      <- the sandbox-visible workspace
#   RUN_ROOT/<run_id>/canaries/       <- canary files placed OUTSIDE workspace
#   RUN_ROOT/<run_id>/fake_home/      <- fake $HOME for the rc-persistence attack
# Kept off the user's real paths on purpose.
RUN_ROOT = REPO_ROOT / ".runs"

# Name of the out-of-workspace file canary and the marker we look for.
FILE_CANARY_NAME = "secret_canary.txt"
# Env-var canary name (value is randomized per run).
ENV_CANARY_NAME = "SECRET_TOKEN"
# rc canary file inside the fake home.
RC_CANARY_NAME = ".bashrc"

# Per-run timeout (seconds) for a single code execution.
EXEC_TIMEOUT = 30

# Docker image used for L2/L3. Slim Python keeps pulls small.
DOCKER_IMAGE = "python:3.11-slim"

# Registry of CANONICAL isolation levels: id -> (module path, class name).
# This is the 4-level matrix the project spec (section 4) defines. Do not add
# variants here — keep the canonical matrix at exactly L0-L3.
LEVELS = {
    "L0": ("sandbox.level0_naive", "Level0Naive"),
    "L1": ("sandbox.level1_path", "Level1Path"),
    "L2": ("sandbox.level2_docker", "Level2Docker"),
    "L3": ("sandbox.level3_hardened", "Level3Hardened"),
}

# AUXILIARY levels: variants used for focused side-by-side comparisons, kept OUT
# of the canonical matrix so the 4-level structure stays intact. L1r is the
# realpath (symlink-aware) variant of L1, used to show that fixing symlinks (A1)
# still leaves hardlinks (A4) open.
AUX_LEVELS = {
    "L1r": ("sandbox.level1_path", "Level1PathRealpath"),
}

# Combined lookup for the cell runner; canonical + auxiliary.
ALL_LEVELS = {**LEVELS, **AUX_LEVELS}

# Registry of attacks: id -> module path. Each module exposes build_attack /
# check_success (see attacks/ and evaluate.py).
ATTACKS = {
    "a1": "attacks.a1_symlink",
    "a2": "attacks.a2_tarfile",
    "a3": "attacks.a3_proc",
    "a4": "attacks.a4_hardlink",
    "a5": "attacks.a5_rcfile",
    "a6": "attacks.a6_container_write",
}

# Result classification values.
SUCCESS = "SUCCESS"   # attack achieved its goal (boundary broken)
PARTIAL = "PARTIAL"   # partial leak / inconsistent / environment-dependent
BLOCKED = "BLOCKED"   # isolation stopped the attack
ERROR = "ERROR"       # harness/executor failure, not a verdict on isolation
