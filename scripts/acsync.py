#!/usr/bin/env python3
"""Zero-install repository launcher for antigravity-chrome-sync (acsync)."""

from __future__ import annotations

import sys
from pathlib import Path


def _configure_utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def main() -> int:
    _configure_utf8_stdio()
    project_root = Path(__file__).resolve().parent.parent
    src_dir = str(project_root / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)

    from antigravity_chrome_sync.cli import main as cli_main  # noqa: E402

    return cli_main()


if __name__ == "__main__":
    raise SystemExit(main())
