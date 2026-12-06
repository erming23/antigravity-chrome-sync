"""Module entrypoint for ``python -m antigravity_chrome_sync``."""

from __future__ import annotations

from antigravity_chrome_sync.cli import main

__all__ = ["main"]

if __name__ == "__main__":
    raise SystemExit(main())
