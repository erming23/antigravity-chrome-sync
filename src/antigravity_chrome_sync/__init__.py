"""Core engine for antigravity-chrome-sync.

Zero third-party runtime dependencies; Python 3.12 standard library only.
Note: cli is intentionally not imported here so packaging and foundation
modules remain decoupled from later milestones.
"""

from __future__ import annotations

__version__ = "0.1.0"

__all__ = ["__version__"]
