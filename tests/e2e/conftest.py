"""Pytest configuration and hermetic E2E fixtures for antigravity-chrome-sync."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

import pytest

from .harness.cli_runner import CliRunResult, DEFAULT_CLI_TIMEOUT_MS, run_cli
from .harness.fake_drive import FakeDriveServer, generate_ephemeral_certs
from .harness.fake_orca import FakeOrcaState
from .harness.win_shim import ShimBuilder, prepend_path, strip_orca_from_path

HARNESS_DIR = Path(__file__).resolve().parent / "harness"
STUB_RCLONE_PY = HARNESS_DIR / "stub_rclone.py"
FAKE_ORCA_PY = HARNESS_DIR / "fake_orca.py"


def pytest_configure(config: pytest.Config) -> None:
    """Register E2E markers dynamically without modifying pyproject.toml."""
    config.addinivalue_line("markers", "e2e: opaque-box end-to-end tests")
    config.addinivalue_line("markers", "harness_selftest: hermetic E2E harness self-tests")
    config.addinivalue_line("markers", "tier1: Tier 1 isolated happy-path smoke tests")
    config.addinivalue_line("markers", "tier2: Tier 2 boundary, error, and security tests")
    config.addinivalue_line("markers", "tier3: Tier 3 pairwise feature combination tests")
    config.addinivalue_line("markers", "tier4: Tier 4 real-world end-to-end workflows")


@pytest.fixture(scope="session")
def session_shim_builder(tmp_path_factory: pytest.TempPathFactory) -> ShimBuilder:
    return ShimBuilder(tmp_path_factory.mktemp("e2e_win_shims"))


@pytest.fixture(scope="session")
def session_certs(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path, Path]:
    return generate_ephemeral_certs(tmp_path_factory.mktemp("e2e_fake_drive_certs"))


@pytest.fixture()
def fake_drive(session_certs: tuple[Path, Path, Path]) -> FakeDriveServer:
    ca_pem, server_pem, server_key = session_certs
    srv = FakeDriveServer(server_pem=server_pem, server_key=server_key, ca_pem=ca_pem).start()
    try:
        yield srv
    finally:
        srv.stop()


def _kill_pid_tree(pid: int) -> None:
    if pid <= 0:
        return
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)],
            capture_output=True,
            stdin=subprocess.DEVNULL,
            shell=False,
        )
    else:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass


@dataclass
class E2EEnv:
    root: Path
    data_dir: Path
    config_path: Path
    state_path: Path
    daemon_path: Path
    rclone_conf: Path
    bin_dir: Path
    rclone_exe: Path
    rclone_log: Path
    orca_log: Path
    fake_drive: FakeDriveServer
    fake_orca: FakeOrcaState
    shim_builder: ShimBuilder
    env: dict[str, str] = field(default_factory=dict)
    orca_exe: Path | None = None
    allow_drive_invariant_violations: bool = False

    def enable_orca(self, mode: str = "ready") -> Path:
        self.orca_exe = self.shim_builder.make_exe_shim(self.bin_dir, "orca", FAKE_ORCA_PY)
        self.fake_orca.set_mode(mode)
        self.env["FAKE_ORCA_MODE"] = mode
        stripped = strip_orca_from_path(self.env.get("PATH", ""))
        self.env["PATH"] = prepend_path(self.bin_dir, stripped)
        return self.orca_exe

    def disable_orca(self) -> None:
        candidates = [self.bin_dir / "orca.exe", self.bin_dir / "orca.cmd", self.bin_dir / "orca_entry.py"]
        if os.name != "nt":
            candidates.append(self.bin_dir / "orca")
        for candidate in candidates:
            if candidate.exists():
                candidate.unlink()
        self.orca_exe = None
        self.env["PATH"] = strip_orca_from_path(self.env.get("PATH", ""))
        self.env.pop("FAKE_ORCA_MODE", None)
        self.env.pop("ORCA_CLI_COMMAND", None)
        self.env.pop("ORCA_TERMINAL_HANDLE", None)

    def write_rclone_conf(
        self,
        *,
        access_token: str = "fake_access_token_initial",
        refresh_token: str = "fake_refresh_token_1",
        client_id: str = "",
        client_secret: str = "",
        remote_name: str = "gdrive_master",
        expiry: str = "2099-01-01T00:00:00Z",
    ) -> Path:
        self.rclone_conf.parent.mkdir(parents=True, exist_ok=True)
        tok = json.dumps(
            {
                "access_token": access_token,
                "token_type": "Bearer",
                "refresh_token": refresh_token,
                "expiry": expiry,
            },
            separators=(",", ":"),
        )
        lines = [
            f"[{remote_name}]",
            "type = drive",
            "scope = drive",
        ]
        if client_id:
            lines.append(f"client_id = {client_id}")
        if client_secret:
            lines.append(f"client_secret = {client_secret}")
        lines.append(f"token = {tok}")
        self.rclone_conf.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return self.rclone_conf

    def write_config(self, **overrides: Any) -> Path:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        cfg: dict[str, Any] = {
            "version": 1,
            "rclone_exe": str(self.rclone_exe),
            "rclone_conf": str(self.rclone_conf),
            "remote_name": "gdrive_master",
            "drive_root_folder": "antigravity-sync",
            "drive_root_folder_id": "",
            "proxy_url": self.fake_drive.proxy_url,
            "oauth_client": {"client_id": "", "client_secret": ""},
            "accounts": [],
            "projects": [],
            "daemon": {"poll_interval_sec": 1},
        }
        cfg.update(overrides)
        self.config_path.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")
        return self.config_path

    def read_config(self) -> dict[str, Any]:
        return json.loads(self.config_path.read_text(encoding="utf-8"))

    def read_state(self) -> dict[str, Any]:
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def read_daemon(self) -> dict[str, Any]:
        return json.loads(self.daemon_path.read_text(encoding="utf-8"))

    def read_rclone_log(self) -> list[dict[str, Any]]:
        if not self.rclone_log.is_file():
            return []
        return [
            json.loads(line)
            for line in self.rclone_log.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def read_orca_log(self) -> list[dict[str, Any]]:
        if not self.orca_log.is_file():
            return []
        return [
            json.loads(line)
            for line in self.orca_log.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def cli(
        self,
        args: Sequence[str],
        *,
        use_data_dir: bool = True,
        config_path: Path | None = None,
        timeout_ms: int = DEFAULT_CLI_TIMEOUT_MS,
        expect_ok: bool | None = True,
        expected_command: str | None = None,
        forbidden_secrets: tuple[str, ...] = (),
        enforce_budget: bool = True,
        enforce_envelope: bool = True,
        extra_env: dict[str, str] | None = None,
    ) -> CliRunResult:
        run_env = self.env.copy()
        if extra_env:
            run_env.update(extra_env)
        return run_cli(
            args,
            data_dir=self.data_dir if use_data_dir else None,
            config_path=config_path,
            env=run_env,
            cwd=self.root,
            timeout_ms=timeout_ms,
            expect_ok=expect_ok,
            expected_command=expected_command,
            forbidden_secrets=forbidden_secrets,
            enforce_budget=enforce_budget,
            enforce_envelope=enforce_envelope,
        )


@pytest.fixture()
def e2e_env(
    tmp_path: Path,
    session_shim_builder: ShimBuilder,
    fake_drive: FakeDriveServer,
) -> E2EEnv:
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    logs_dir = tmp_path / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)

    rclone_exe = session_shim_builder.make_exe_shim(bin_dir, "rclone", STUB_RCLONE_PY)
    orca_state_file = tmp_path / "orca_state.json"
    worktrees_root = tmp_path / "orca_worktrees"
    fake_orca = FakeOrcaState(state_file=orca_state_file, worktrees_root=worktrees_root).init()

    rclone_log = logs_dir / "rclone.jsonl"
    orca_log = logs_dir / "orca.jsonl"

    env = os.environ.copy()
    env["PATH"] = strip_orca_from_path(env.get("PATH", ""))
    env["SSL_CERT_FILE"] = str(fake_drive.ca_pem)
    env["FAKE_DRIVE_URL"] = fake_drive.base_url
    env["FAKE_RCLONE_LOG"] = str(rclone_log)
    env["FAKE_ORCA_STATE"] = str(orca_state_file)
    env["FAKE_ORCA_LOG"] = str(orca_log)
    env["PYTHONUTF8"] = "1"
    env.pop("ACSYNC_DATA_DIR", None)
    env.pop("ACSYNC_PROXY_URL", None)
    env.pop("ACSYNC_PATH", None)
    env.pop("HANDOFF_DATA_DIR", None)
    env.pop("ORCA_CLI_COMMAND", None)
    env.pop("ORCA_TERMINAL_HANDLE", None)

    ctx = E2EEnv(
        root=tmp_path,
        data_dir=data_dir,
        config_path=data_dir / "config.json",
        state_path=data_dir / "state.json",
        daemon_path=data_dir / "daemon.json",
        rclone_conf=tmp_path / "secrets" / "rclone.conf",
        bin_dir=bin_dir,
        rclone_exe=rclone_exe,
        rclone_log=rclone_log,
        orca_log=orca_log,
        fake_drive=fake_drive,
        fake_orca=fake_orca,
        shim_builder=session_shim_builder,
        env=env,
    )
    ctx.write_rclone_conf()
    ctx.write_config()

    try:
        yield ctx
    finally:
        # Ensure any detached daemon launched inside tmp_path is terminated before pytest cleans tmp_path
        if ctx.daemon_path.is_file():
            try:
                daemon_info = json.loads(ctx.daemon_path.read_text(encoding="utf-8"))
                pid = int(daemon_info.get("pid") or 0)
                if pid > 0:
                    _kill_pid_tree(pid)
                    time.sleep(0.1)
            except Exception:
                pass
        if not ctx.allow_drive_invariant_violations:
            ctx.fake_drive.state.assert_no_file_deletes_or_trash()
            ctx.fake_drive.state.assert_all_permissions_silent()
