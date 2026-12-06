"""Unit tests for human-friendly CLI output, onboarding commands (init/doctor/prompt), and user app dir."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

import antigravity_chrome_sync.cli as cli_mod
from antigravity_chrome_sync.config_store import resolve_data_dir, resolve_user_app_dir
from antigravity_chrome_sync.drive_client import DriveFile
from antigravity_chrome_sync.engine import HandoffEngine
from antigravity_chrome_sync.models import TokenHealth, utc_now_iso
from antigravity_chrome_sync.prompt_gen import render_relay_prompt


def _run_cli_capture(argv: list[str], monkeypatch: pytest.MonkeyPatch) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    monkeypatch.setattr("sys.stdout", out)
    monkeypatch.setattr("sys.stderr", err)
    rc = cli_mod.main(argv)
    return rc, out.getvalue(), err.getvalue()


def test_help_works_in_human_and_json_modes(monkeypatch: pytest.MonkeyPatch) -> None:
    rc, out, err = _run_cli_capture(["--help"], monkeypatch)
    assert rc == 0
    assert "acsync" in out
    assert "push" in out
    assert "doctor" in out
    assert "contractVersion" not in out
    assert err == ""

    rc_ver, out_ver, err_ver = _run_cli_capture(["--version"], monkeypatch)
    assert rc_ver == 0
    assert out_ver.strip().startswith("acsync ")
    assert err_ver == ""

    rc_sub, out_sub, _ = _run_cli_capture(["push", "--help"], monkeypatch)
    assert rc_sub == 0
    assert "--project" in out_sub
    assert "--lang" in out_sub

    rc_json, out_json, _ = _run_cli_capture(["--help", "--json"], monkeypatch)
    assert rc_json == 0
    payload = json.loads(out_json.strip())
    assert payload["ok"] is True
    assert "acsync" in payload["data"]["help"]


def test_init_doctor_and_prompt_dual_modes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data_dir = tmp_path / "user_data"

    rc_init, out_init, _ = _run_cli_capture(
        ["--data-dir", str(data_dir), "init", "--drive-root", "my-relay", "--proxy-url", ""],
        monkeypatch,
    )
    assert rc_init == 0
    assert "[OK]" in out_init
    assert "acsync auth" in out_init
    assert (data_dir / "config.json").is_file()

    rc_doc_json, out_doc_json, _ = _run_cli_capture(
        ["--data-dir", str(data_dir), "doctor", "--offline", "--json"],
        monkeypatch,
    )
    assert rc_doc_json == 0
    doc_payload = json.loads(out_doc_json.strip())
    assert doc_payload["ok"] is True
    check_names = {c["name"] for c in doc_payload["data"]["checks"]}
    assert {"git", "rclone", "config", "credentials", "projects"} <= check_names

    rc_doc_human, out_doc_human, _ = _run_cli_capture(
        ["--data-dir", str(data_dir), "doctor", "--offline"],
        monkeypatch,
    )
    assert rc_doc_human == 0
    assert "git" in out_doc_human.lower()

    rc_p_zh, out_p_zh, _ = _run_cli_capture(
        ["--data-dir", str(data_dir), "prompt", "--project", "demo", "--task", "修复登录按钮", "--lang", "zh"],
        monkeypatch,
    )
    assert rc_p_zh == 0
    assert "my-relay/demo/" in out_p_zh
    assert "修复登录按钮" in out_p_zh
    assert "demo-from-gemini-" in out_p_zh

    rc_p_en, out_p_en, _ = _run_cli_capture(
        ["--data-dir", str(data_dir), "prompt", "--project", "demo", "--lang", "en", "--json"],
        monkeypatch,
    )
    assert rc_p_en == 0
    en_payload = json.loads(out_p_en.strip())
    assert en_payload["ok"] is True
    assert "Continue development on Google Drive relay project `demo`" in en_payload["data"]["prompt"]


def test_human_push_prints_ready_to_paste_relay_prompt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data_dir = tmp_path / "human_push_rt"
    proj_dir = tmp_path / "sample_proj"
    proj_dir.mkdir()
    (proj_dir / "hello.py").write_text("print('hi')\n", encoding="utf-8")

    class _StubDrive:
        def check_token_health(self) -> TokenHealth:
            return TokenHealth(valid=True, checked_at=utc_now_iso(), error="")

        def ensure_project_folders(self, project_name: str) -> dict[str, str]:
            return {"root_id": "r1", "project_id": "p1", "applied_id": "a1"}

        def upload_file(self, local_path: Path, folder_id: str, remote_name: str, project_name: str | None = None) -> DriveFile:
            return DriveFile(id="f1", name=remote_name, size=Path(local_path).stat().st_size, parents=[folder_id])

    monkeypatch.setattr(HandoffEngine, "_get_drive_client", lambda self, cfg: _StubDrive())

    rc_add, out_add, _ = _run_cli_capture(
        ["--data-dir", str(data_dir), "projects", "add", "--name", "demo-app", "--path", str(proj_dir)],
        monkeypatch,
    )
    assert rc_add == 0
    assert "demo-app" in out_add

    rc_push, out_push, _ = _run_cli_capture(
        ["--data-dir", str(data_dir), "push", "--project", "demo-app", "--note", "Add unit tests"],
        monkeypatch,
    )
    assert rc_push == 0
    assert "demo-app-latest.zip" in out_push
    assert "HANDOFF.md" in out_push
    assert "Add unit tests" in out_push


def test_user_app_dir_and_acsync_data_dir_env_precedence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env_dir = tmp_path / "acsync_env_dir"
    legacy_dir = tmp_path / "legacy_env_dir"
    monkeypatch.setenv("ACSYNC_DATA_DIR", str(env_dir))
    monkeypatch.setenv("HANDOFF_DATA_DIR", str(legacy_dir))
    assert resolve_data_dir(None) == env_dir.resolve()

    user_dir = resolve_user_app_dir({"APPDATA": str(tmp_path / "Roaming"), "XDG_CONFIG_HOME": str(tmp_path / "xdg")})
    assert user_dir.name == "antigravity-chrome-sync"


def test_render_relay_prompt_validation() -> None:
    with pytest.raises(ValueError):
        render_relay_prompt(project_name="   ")
    with pytest.raises(ValueError):
        render_relay_prompt(project_name="demo", lang="fr")


def test_human_daemon_already_running_and_was_running_messages(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    data_dir = tmp_path / "human_daemon_rt"
    monkeypatch.setattr(
        cli_mod,
        "start_daemon",
        lambda **_kw: {"running": True, "already_running": True, "pid": 12345, "poll_interval_sec": 10},
    )
    rc_start, out_start, _ = _run_cli_capture(["--data-dir", str(data_dir), "daemon", "start"], monkeypatch)
    assert rc_start == 0
    assert "already running" in out_start
    assert "12345" in out_start

    monkeypatch.setattr(
        cli_mod,
        "stop_daemon",
        lambda **_kw: {"running": False, "was_running": False, "stopped": False, "already_stopped": True},
    )
    rc_stop, out_stop, _ = _run_cli_capture(["--data-dir", str(data_dir), "daemon", "stop"], monkeypatch)
    assert rc_stop == 0
    assert "was_running=False" in out_stop

