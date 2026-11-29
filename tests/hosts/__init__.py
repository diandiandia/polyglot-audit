"""Test package bootstrap: make ``auditkit`` importable (DSR-023)."""

import sys
from pathlib import Path

_SKILL_SCRIPTS = Path(__file__).resolve().parents[2] / "skill" / "scripts"
if str(_SKILL_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SKILL_SCRIPTS))

# Expose ``fake_hosts`` as a flat module for the sibling test modules that
# ``import fake_hosts`` (works both standalone and under package collection).
_THIS_DIR = str(Path(__file__).resolve().parent)
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)
