"""Shared host-adapter process utilities (2026-12-11 external review).

``_kill_process_group`` used to be byte-identical in both driver adapters;
it lives here once so a termination-robustness fix cannot be applied to one
host and forgotten in the other.
"""

from __future__ import annotations

import os
import signal
import subprocess


def kill_process_group(proc: subprocess.Popen) -> bool:
    """SIGKILL a worker's whole process group; confirm termination within 5s.

    Called on the timeout path BEFORE a breaker raise so the breaker path
    never leaks a live worker process group (DA-05 / IFC-04, sf-009 audit F7).
    Returns False when the group could not be killed or did not exit in time
    (the caller converts that into TerminationUncertainError).
    """
    try:
        if hasattr(os, "killpg") and hasattr(os, "getpgid"):
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        else:
            proc.kill()
    except ProcessLookupError:
        # Process already exited before killpg; confirm via wait below.
        pass
    except OSError:
        return False
    try:
        proc.wait(timeout=5)
        return True
    except subprocess.TimeoutExpired:
        return False
