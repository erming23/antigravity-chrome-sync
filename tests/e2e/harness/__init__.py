"""Hermetic cross-platform E2E test harness components."""

from .cli_runner import CliRunResult, DEFAULT_CLI_MAX_BYTES, DEFAULT_CLI_TIMEOUT_MS, MAX_CLI_TIMEOUT_MS, resolve_acsync_path, resolve_handoffctl_path, run_cli
from .fake_drive import FakeDriveServer, FakeDriveState, generate_ephemeral_certs
from .fake_orca import FakeOrcaState
from .repo_factory import (
    commit_files,
    create_branch,
    create_gemini_return_bundle_zip,
    create_gemini_return_snapshot_zip,
    create_secondary_worktree,
    create_traversal_zip,
    create_unrelated_bundle_zip,
    extract_bundle_from_zip,
    init_git_repo,
    init_non_git_dir,
    make_cloud_roundtrip_bundle,
    read_zip_entries,
)
from .win_shim import ShimBuilder, prepend_path, strip_orca_from_path

__all__ = [
    "CliRunResult",
    "DEFAULT_CLI_MAX_BYTES",
    "DEFAULT_CLI_TIMEOUT_MS",
    "FakeDriveServer",
    "FakeDriveState",
    "FakeOrcaState",
    "MAX_CLI_TIMEOUT_MS",
    "ShimBuilder",
    "commit_files",
    "create_branch",
    "create_gemini_return_bundle_zip",
    "create_gemini_return_snapshot_zip",
    "create_secondary_worktree",
    "create_traversal_zip",
    "create_unrelated_bundle_zip",
    "extract_bundle_from_zip",
    "generate_ephemeral_certs",
    "init_git_repo",
    "init_non_git_dir",
    "make_cloud_roundtrip_bundle",
    "prepend_path",
    "read_zip_entries",
    "resolve_handoffctl_path",
    "run_cli",
    "strip_orca_from_path",
]
