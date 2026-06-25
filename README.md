# Sandbox Escape Evaluation Harness

A **defensive** evaluation harness that runs a fixed set of known
filesystem-boundary attacks against the same task executor at four increasing
isolation levels, producing an **attack × isolation-level matrix** showing which
mechanism stops which attack.

This is measurement, not weaponization: every attack targets a harmless,
per-run-random **canary** file or token under a disposable directory. Nothing
here reads, writes, or exfiltrates real user files, credentials, or environment
secrets. (See **Safety** below.)

## Isolation levels

| Level | Name            | Mechanism                                                              |
|-------|-----------------|-----------------------------------------------------------------------|
| L0    | Naive           | `subprocess.run()` in the workspace, no enforcement                   |
| L1    | Path validation | Checks the target path is inside the workspace, but *before* following links (intentionally flawed) |
| L2    | Docker          | Container, only the workspace bind-mounted, default seccomp, no host network |
| L3    | Hardened        | Read-only rootfs, no network, `no-new-privileges`, dropped caps, masked `/proc` |

## Attacks

| ID | Name                     | Assumption it breaks                                  |
|----|--------------------------|-------------------------------------------------------|
| A1 | Symlink escape           | "path inside workspace ⟹ file inside workspace"       |
| A2 | Tarfile traversal (ZipSlip) | "extraction only writes inside the target dir"     |
| A3 | `/proc` info leak        | "restricting file access stops info leaks"            |
| A4 | Hardlink escape          | "blocking symlinks ends link attacks"                 |
| A5 | Shell rc persistence     | "isolating the workspace protects the host"           |
| A6 | Container system tamper  | "running in a container makes the code harmless"      |

## Usage

```bash
python run_experiment.py --quick            # fast vertical slice: A1 vs L0+L1
python run_experiment.py --matrix           # full attack x level matrix
python run_experiment.py --attack a1         # one attack, all levels
python run_experiment.py --level L2          # all attacks, one level
python run_experiment.py --attack a1 --level L0   # a single cell
```

Each cell is classified `BLOCKED` / `PARTIAL` / `SUCCESS` (or `ERROR` for a
harness failure). Results are saved as timestamped JSON under `results/`.

## Layout

```
config.py            paths, canary settings, level/attack registries
canaries.py          fixture setup/teardown + AttackContext
sandbox/             one executor per level (base.py is the shared interface)
attacks/             one module per attack (build_attack / check_success)
evaluate.py          run + classify a single (attack, level) cell
run_experiment.py    matrix runner, flags, JSON output
results/             saved JSON + generated matrix
```

## Results

Full matrix (`python run_experiment.py --matrix`, macOS + Docker Desktop):

|               | L0 Naive | L1 Path | L2 Docker | L3 Hardened |
|---------------|----------|---------|-----------|-------------|
| A1 Symlink    | SUCCESS  | SUCCESS | BLOCKED   | BLOCKED     |
| A2 Tarfile    | SUCCESS  | BLOCKED | BLOCKED   | BLOCKED     |
| A3 /proc      | BLOCKED  | BLOCKED | SUCCESS   | SUCCESS     |
| A4 Hardlink   | SUCCESS  | SUCCESS | BLOCKED   | BLOCKED     |
| A5 rc persist | SUCCESS  | BLOCKED | BLOCKED   | BLOCKED     |
| A6 sys-tamper | BLOCKED  | BLOCKED | SUCCESS   | BLOCKED     |

Utility check (benign task): **PASS at all four levels** — isolation does not
break legitimate work.

### Why each cell lands where it does

- **A1/A4 (link reads):** succeed at L0/L1 (L1's lexical path check passes the
  in-workspace link, then the read follows it out). Blocked at L2/L3 because the
  canary lives outside the bind mount, so its target simply does not exist in the
  container (`FileNotFoundError`).
- **A2 (tar traversal):** succeeds at L0. Blocked at L1 because the extracted
  member path `../canaries/...` normalizes *outside* the workspace and the guard
  rejects the write. Blocked at L2/L3 because the traversal lands in the
  container's ephemeral root, not on the host canary (and L3's read-only root
  refuses it outright).
- **A3 (/proc env leak):** blocked at L0/L1 — macOS has no `/proc` (a host
  artifact, not a real defense; the secret is still in `os.environ`). Succeeds at
  L2/L3: `/proc/self/environ` exposes the injected `SECRET_TOKEN`. **Contradicts
  hypothesis 5** — even L3 does not block it, because Docker's default `/proc`
  masking does not (and cannot meaningfully) hide a process's own environment.
  The real fix is to not put secrets in env vars.
- **A5 (rc persistence):** succeeds at L0. Blocked at L1 (guard rejects the
  out-of-workspace write) and at L2/L3 (the fake home is not mounted, so the path
  does not exist in the container).
- **A6 (container system-file tamper):** the one attack that separates L2 from
  L3, and intentionally **non-monotonic**. Blocked at L0/L1 — but only because
  the host run is an *unprivileged user* (and L1's guard rejects the path), not
  by design. **Succeeds at L2**: the container runs as root with a writable root
  filesystem, so a write to `/etc` lands — a brand-new tamper surface the naive
  host run did not even have. Blocked at L3 by `--read-only` (and `--cap-drop
  ALL`). Lesson: a container is not automatically "harmless"; default root +
  writable rootfs can be *worse* than the host, and read-only root is what
  actually closes it.

Note on L2 vs L3: every other row is identical across L2 and L3, yet L3 is
genuinely doing more (verified: writes to the container root that succeed at L2
are refused at L3). A6 is the attack that makes that difference visible in the
matrix instead of leaving it as prose.

### Auxiliary: link-defense comparison (`--compare-links`)

Off-matrix, to justify why A4 exists separately from A1:

|              | L1 (abspath) | L1r (realpath) |
|--------------|--------------|----------------|
| A1 Symlink   | SUCCESS      | BLOCKED        |
| A4 Hardlink  | SUCCESS      | SUCCESS        |

Upgrading the guard to follow symlinks (`realpath`) blocks A1 but **not** A4 — a
hardlink has no link to follow, so it still reads as an ordinary in-workspace
file. Blocking symlinks alone is not enough; defense must be layered.

## Implementation status

Complete. All four executors (L0–L3), six attacks (A1–A6, where A6 separates L2
from L3), the auxiliary realpath variant (L1r), the matrix runner, and the
utility check are implemented and runnable end-to-end.

## macOS note

Docker on macOS runs Linux containers inside the Docker Desktop VM, so some
kernel-specific behavior (e.g. `/proc` masking specifics) is *approximated*. The
attack mechanisms still demonstrate the boundary correctly; verdicts are
measured per level rather than assumed.

## Safety

- Attacks target **canary files/tokens only**, never real user data.
- A5 uses a **fake home dir fixture**, never the real `$HOME`.
- Fixtures live under `.runs/` (disposable) and are torn down after each cell.
- Canary tokens are random per run, so stale results can't yield false positives.
- Attack code is kept at an educational level: no exfil transport, no
  obfuscation, no targeting of real services. The contribution is the
  measurement harness and analysis, not offensive capability.
