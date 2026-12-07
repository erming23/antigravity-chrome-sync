"""Regression tests for E2E CLI shims."""

from __future__ import annotations

import importlib.util
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

_WIN_SHIM_PATH = Path(__file__).resolve().parents[1] / "e2e" / "harness" / "win_shim.py"
_SHIM_MODULE_NAME = "_e2e_win_shim_under_test"


def _load_win_shim():
    spec = importlib.util.spec_from_file_location(_SHIM_MODULE_NAME, _WIN_SHIM_PATH)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load E2E shim helper from {_WIN_SHIM_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[_SHIM_MODULE_NAME] = module
    spec.loader.exec_module(module)
    return module


_win_shim = _load_win_shim()
ShimBuilder = _win_shim.ShimBuilder
strip_orca_from_path = _win_shim.strip_orca_from_path


def _make_target_py(path: Path) -> Path:
    path.write_text(
        "import json\n"
        "import sys\n"
        'print(json.dumps({"argv": sys.argv[1:], "script": sys.argv[0]}))\n',
        encoding="utf-8",
    )
    return path


def _make_builder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ShimBuilder:
    monkeypatch.setattr(ShimBuilder, "_compile_template", lambda self: None)
    builder = ShimBuilder(tmp_path / "cache")
    builder.uses_exe = False
    return builder


@pytest.mark.skipif(os.name == "nt", reason="POSIX shim behavior")
def test_make_exe_shim_builds_executable_shell_shim(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    builder = _make_builder(tmp_path, monkeypatch)
    target_py = _make_target_py(tmp_path / "target.py")
    bin_dir = tmp_path / "bin"

    shim = builder.make_exe_shim(bin_dir, "rclone", target_py)

    assert shim == bin_dir / "rclone"
    content = shim.read_text(encoding="utf-8")
    assert content.startswith("#!/bin/sh\n")
    assert content.splitlines()[1].startswith("exec ")
    assert str(bin_dir / "rclone_entry.py") in content
    assert "$@" in content
    assert (shim.stat().st_mode & stat.S_IXUSR) != 0

    proc = subprocess.run(
        [str(shim), "version", "--verbose"],
        capture_output=True,
        text=True,
        shell=False,
        timeout=10,
    )
    assert proc.returncode == 0, proc.stderr
    assert '"--verbose"' in proc.stdout
    assert str(target_py) in proc.stdout


@pytest.mark.skipif(os.name != "nt", reason="Windows fallback behavior")
def test_make_exe_shim_keeps_windows_cmd_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    builder = _make_builder(tmp_path, monkeypatch)
    target_py = _make_target_py(tmp_path / "target.py")

    shim = builder.make_exe_shim(tmp_path / "bin", "rclone", target_py)

    assert shim.name == "rclone.cmd"
    assert "@echo off" in shim.read_text(encoding="utf-8")


@pytest.mark.skipif(os.name == "nt", reason="POSIX shim behavior")
def test_strip_orca_from_path_handles_posix_shim(tmp_path: Path) -> None:
    (tmp_path / "orca").write_text("#!/bin/sh\n", encoding="utf-8")
    other_dir = tmp_path / "other"
    other_dir.mkdir()

    stripped = strip_orca_from_path(f"{tmp_path}{os.pathsep}{other_dir}")

    assert stripped == str(other_dir)
