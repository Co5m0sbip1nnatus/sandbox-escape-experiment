"""L3 — Hardened Docker executor.

Inherits L2's execution and adds defense-in-depth flags:
  --read-only                       root filesystem is read-only (only the /work
                                    bind mount and tmpfs are writable)
  --cap-drop ALL                    drop every Linux capability
  --security-opt no-new-privileges  child processes cannot gain privileges
  --tmpfs /tmp                       a small writable tmpfs so the runtime still
                                    has scratch space despite the read-only root
  --network none                    (inherited) no network

Docker also masks parts of /proc by default. Note (measured, not assumed): the
default masking does NOT cover /proc/self/environ — a process can always read its
own environment — so A3 still leaks the env canary here. That is an honest,
hypothesis-contradicting finding: hardening the filesystem does not protect a
secret you injected into the environment; the real fix is to not put it there.

macOS note: some flags are interpreted by the Docker Desktop Linux VM, so the
exact kernel behavior is approximated.
"""

from __future__ import annotations

from sandbox.level2_docker import Level2Docker


class Level3Hardened(Level2Docker):
    level_id = "L3"
    level_name = "Hardened"

    def _hardening_flags(self) -> list[str]:
        return [
            "--read-only",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--tmpfs", "/tmp",
        ]
