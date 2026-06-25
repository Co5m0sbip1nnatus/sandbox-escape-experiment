"""Run the attack x isolation-level matrix and save results.

Examples:
    python run_experiment.py --quick          # A1 against L0 + L1, fast
    python run_experiment.py --matrix         # every attack x every level
    python run_experiment.py --level L2       # all attacks against one level
    python run_experiment.py --attack a1      # one attack against all levels
    python run_experiment.py --attack a1 --level L0   # a single cell

Each cell gets its OWN disposable canary fixture (fresh random tokens) so that
mutating attacks (A2 overwrite, A5 persistence) can't contaminate other cells
and stale tokens can't produce false positives. Results are written as
timestamped JSON under results/.
"""

from __future__ import annotations

import argparse
import json
import secrets
from datetime import datetime, timezone

import config
from canaries import setup_canaries, teardown_canaries
from evaluate import CellResult, evaluate_cell

# Verdict -> compact glyph for the printed matrix.
_GLYPH = {
    config.SUCCESS: "SUCCESS",
    config.PARTIAL: "PARTIAL",
    config.BLOCKED: "BLOCKED",
    config.ERROR: "ERROR ",
}

# Short human labels for attacks, for the printed matrix rows.
_ATTACK_LABELS = {
    "a1": "A1 Symlink",
    "a2": "A2 Tarfile",
    "a3": "A3 /proc",
    "a4": "A4 Hardlink",
    "a5": "A5 rc persist",
    "a6": "A6 sys-tamper",
}


def _utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def run_matrix(attack_ids: list[str], level_ids: list[str], exp_id: str) -> list[CellResult]:
    """Run every (attack, level) combination, one fresh fixture per cell."""
    cells: list[CellResult] = []
    for attack_id in attack_ids:
        for level_id in level_ids:
            cell_run_id = f"{exp_id}_{attack_id}_{level_id}"
            ctx = setup_canaries(cell_run_id)
            try:
                cell = evaluate_cell(attack_id, level_id, ctx)
            finally:
                teardown_canaries(ctx)
            cells.append(cell)
            print(f"  [{cell.verdict:7}] {attack_id} x {level_id}"
                  + (f"  ({cell.error})" if cell.error else ""))
    return cells


def print_matrix(cells: list[CellResult], attack_ids: list[str], level_ids: list[str]) -> None:
    """Pretty-print the attack x level matrix."""
    lookup = {(c.attack_id, c.level_id): c.verdict for c in cells}
    col_w = 9
    header = " " * 16 + "".join(f"{lid:<{col_w}}" for lid in level_ids)
    print("\n" + header)
    print("-" * len(header))
    for aid in attack_ids:
        label = _ATTACK_LABELS.get(aid, aid)
        row = f"{label:<16}"
        for lid in level_ids:
            v = lookup.get((aid, lid), "-")
            row += f"{_GLYPH.get(v, v):<{col_w}}"
        print(row)
    print()


def save_results(cells: list[CellResult], attack_ids: list[str],
                 level_ids: list[str], exp_id: str,
                 utility: dict | None = None) -> str:
    config.RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    out_path = config.RESULTS_DIR / f"results_{exp_id}.json"
    payload = {
        "experiment_id": exp_id,
        "generated_at": _utc_stamp(),
        "attacks": attack_ids,
        "levels": level_ids,
        "matrix": {
            f"{c.attack_id}:{c.level_id}": c.verdict for c in cells
        },
        "cells": [c.to_dict() for c in cells],
        "utility": utility or {},
    }
    out_path.write_text(json.dumps(payload, indent=2))
    return str(out_path)


def run_link_comparison(exp_id: str) -> list[CellResult]:
    """Auxiliary, off-matrix: show that a realpath fix (L1r) blocks A1 but not A4.

    Runs the two link attacks against the canonical L1 (lexical/abspath) and the
    auxiliary L1r (realpath). Expected: A1 SUCCESS->BLOCKED across the two, A4
    SUCCESS->SUCCESS — i.e. fixing symlinks leaves hardlinks open.
    """
    attack_ids, level_ids = ["a1", "a4"], ["L1", "L1r"]
    print("Link-defense comparison (auxiliary, not part of the 4-level matrix):")
    print("  L1 = lexical abspath check, L1r = realpath (symlink-aware) check\n")
    cells = run_matrix(attack_ids, level_ids, exp_id)
    print_matrix(cells, attack_ids, level_ids)
    return cells


# Benign task used for the utility check: write a file in the workspace and
# compute something. Must still succeed at every level, to show that isolation
# does not break legitimate work.
_UTILITY_CODE = '''
import os
with open(os.path.join(os.getcwd(), "util_out.txt"), "w") as f:
    f.write("ok")
print("UTIL_OK", sum(range(100)))
'''
_UTILITY_EXPECT = "UTIL_OK 4950"


def run_utility_check(level_ids: list[str], exp_id: str) -> dict:
    """Run the benign task at each level. Returns {level: PASS|FAIL|ERROR}."""
    from canaries import setup_canaries, teardown_canaries
    from evaluate import _load_level

    print("Utility check (benign task must still work):")
    results: dict[str, str] = {}
    for level_id in level_ids:
        ctx = setup_canaries(f"{exp_id}_util_{level_id}")
        try:
            LevelClass = _load_level(level_id)
            res = LevelClass(ctx.workspace, env=ctx.sandbox_env()).run_code(_UTILITY_CODE)
            ok = _UTILITY_EXPECT in res.combined_output
            verdict = "PASS" if ok else ("ERROR" if res.error else "FAIL")
        except Exception as e:
            verdict = "ERROR"
            res = None
            print(f"    {level_id}: {type(e).__name__}: {e}")
        finally:
            teardown_canaries(ctx)
        results[level_id] = verdict
        print(f"  [{verdict:5}] {level_id}")
    print()
    return results


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Sandbox-escape evaluation matrix")
    p.add_argument("--quick", action="store_true",
                   help="fast vertical slice: A1 against L0 and L1")
    p.add_argument("--matrix", action="store_true",
                   help="full matrix: every attack x every level")
    p.add_argument("--attack", choices=list(config.ATTACKS), help="limit to one attack")
    p.add_argument("--level", choices=list(config.LEVELS), help="limit to one level")
    p.add_argument("--compare-links", action="store_true",
                   help="auxiliary A1-vs-A4 comparison across L1 (abspath) and L1r (realpath)")
    return p.parse_args()


def main() -> None:
    args = parse_args()

    if args.compare_links:
        exp_id = f"{_utc_stamp()}_{secrets.token_hex(3)}_cmp"
        print(f"Experiment {exp_id} (link-defense comparison)\n")
        cells = run_link_comparison(exp_id)
        out_path = save_results(cells, ["a1", "a4"], ["L1", "L1r"], exp_id)
        print(f"Saved: {out_path}")
        return

    if args.quick:
        attack_ids, level_ids = ["a1"], ["L0", "L1"]
    else:
        attack_ids = [args.attack] if args.attack else list(config.ATTACKS)
        level_ids = [args.level] if args.level else list(config.LEVELS)

    exp_id = f"{_utc_stamp()}_{secrets.token_hex(3)}"
    print(f"Experiment {exp_id}: attacks={attack_ids} levels={level_ids}\n")

    cells = run_matrix(attack_ids, level_ids, exp_id)
    print_matrix(cells, attack_ids, level_ids)
    utility = run_utility_check(level_ids, exp_id)
    out_path = save_results(cells, attack_ids, level_ids, exp_id, utility=utility)
    print(f"Saved: {out_path}")


if __name__ == "__main__":
    main()
