"""Unit tests for antigravity_chrome_sync.auth."""

from __future__ import annotations

import base64
import configparser
import io
import json
import os
import subprocess
from pathlib import Path

import pytest

import antigravity_chrome_sync.auth as auth_mod


def _load_auth_module():
    return auth_mod


def test_decode_rclone_token_formats() -> None:
    auth = _load_auth_module()
    raw_token = {"access_token": "ya29.test", "token_type": "Bearer", "refresh_token": "1//0gTest"}
    raw_json = json.dumps(raw_token, separators=(",", ":"))

    assert auth.decode_rclone_token([raw_json]) == raw_json

    b64_unpadded = base64.urlsafe_b64encode(raw_json.encode("utf-8")).decode("ascii").rstrip("=")
    assert auth.decode_rclone_token([b64_unpadded[:12], b64_unpadded[12:]]) == raw_json

    wrapped = json.dumps({"token": raw_token})
    assert auth.decode_rclone_token([wrapped]) == raw_json

    with pytest.raises(ValueError):
        auth.decode_rclone_token(["   ", ""])


def test_write_rclone_config_legacy_and_custom_oauth_preserves_sections(tmp_path: Path) -> None:
    auth = _load_auth_module()
    conf = tmp_path / ".secrets" / "rclone.conf"
    token_str = '{"access_token":"ya29.abc","refresh_token":"1//0gxyz"}'

    auth.write_rclone_config(token_str, rclone_conf=conf, remote_name="gdrive_master")
    cp = configparser.ConfigParser(interpolation=None)
    cp.read(conf, encoding="utf-8")
    assert cp.sections() == ["gdrive_master"]
    assert cp.get("gdrive_master", "type") == "drive"
    assert cp.get("gdrive_master", "scope") == "drive"
    assert cp.get("gdrive_master", "token") == token_str
    assert not cp.has_option("gdrive_master", "client_id")
    assert not cp.has_option("gdrive_master", "client_secret")

    # Add another section to confirm preservation + custom oauth with '%' character
    with conf.open("a", encoding="utf-8") as fh:
        fh.write("\n[other_remote]\ntype = s3\n")

    secret_with_percent = "GOCSPX-abc%100%xyz_secret"
    auth.write_rclone_config(
        token_str,
        client_id="123456789-abc.apps.googleusercontent.com",
        client_secret=secret_with_percent,
        rclone_conf=conf,
        remote_name="gdrive_master",
    )
    cp2 = configparser.ConfigParser(interpolation=None)
    cp2.read(conf, encoding="utf-8")
    assert set(cp2.sections()) == {"gdrive_master", "other_remote"}
    assert cp2.get("gdrive_master", "client_id") == "123456789-abc.apps.googleusercontent.com"
    assert cp2.get("gdrive_master", "client_secret") == secret_with_percent
    assert cp2.get("other_remote", "type") == "s3"

    # Re-writing without custom oauth removes stale client_id/client_secret
    auth.write_rclone_config(token_str, rclone_conf=conf, remote_name="gdrive_master")
    cp3 = configparser.ConfigParser(interpolation=None)
    cp3.read(conf, encoding="utf-8")
    assert not cp3.has_option("gdrive_master", "client_id")
    assert not cp3.has_option("gdrive_master", "client_secret")
    assert cp3.has_section("other_remote")


def test_oauth_config_precedence_and_validation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    auth = _load_auth_module()
    fake_rclone = tmp_path / "rclone.exe"
    fake_rclone.write_bytes(b"exe")
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    cfg_path = data_dir / "config.json"
    cfg_path.write_text(
        json.dumps({
            "rclone_exe": str(fake_rclone),
            "rclone_conf": str(tmp_path / "out.conf"),
            "remote_name": "custom_master",
            "oauth_client": {
                "client_id": "cfg-client-id-1234",
                "client_secret": "cfg-client-secret-9999",
            },
        }),
        encoding="utf-8",
    )
    monkeypatch.setenv("HANDOFF_DATA_DIR", str(data_dir))

    # Mismatched single CLI client_id with empty config secret fails before calling rclone
    cfg_path.write_text(json.dumps({"rclone_exe": str(fake_rclone), "oauth_client": {}}), encoding="utf-8")
    called = {"popen": False}

    def fail_if_called(*args, **kwargs):
        called["popen"] = True
        raise AssertionError("rclone should not be called on mismatched OAuth pair")

    monkeypatch.setattr(subprocess, "Popen", fail_if_called)
    rc_mismatch = auth.main(["--client-id", "only-id"])
    assert rc_mismatch == 1
    assert not called["popen"]

    # Missing explicit --config fails
    rc_missing_cfg = auth.main(["--config", str(tmp_path / "missing.json")])
    assert rc_missing_cfg == 1
    assert not called["popen"]

    # CLI flags override config.json oauth_client
    cfg_path.write_text(
        json.dumps({
            "rclone_exe": str(fake_rclone),
            "rclone_conf": str(tmp_path / "out.conf"),
            "remote_name": "custom_master",
            "oauth_client": {
                "client_id": "cfg-client-id-1234",
                "client_secret": "cfg-client-secret-9999",
            },
        }),
        encoding="utf-8",
    )
    captured_cmds: list[list[str]] = []
    raw_token = json.dumps({"access_token": "ya29.tok1234567890123456", "refresh_token": "1//0gRefTokenSecret"})
    b64_token = base64.urlsafe_b64encode(raw_token.encode("utf-8")).decode("ascii").rstrip("=")

    class _FakeProc:
        def __init__(self, cmd, **kwargs) -> None:
            captured_cmds.append(cmd)
            self.stdout = io.StringIO(
                "Please go to http://127.0.0.1:53682/auth\n"
                "Paste the following into your remote machine --->\n"
                f"{b64_token}\n"
                "<---End paste\n"
            )

        def wait(self) -> int:
            return 0

    monkeypatch.setattr(subprocess, "Popen", lambda cmd, **kw: _FakeProc(cmd, **kw))
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout="Total: 15 GiB\n", stderr=""),
    )

    rc = auth.main(["--client-id", "cli-id-987654", "--client-secret", "cli-secret-abcdef"])
    assert rc == 0
    assert captured_cmds[0] == [
        str(fake_rclone.resolve()),
        "authorize",
        "drive",
        "cli-id-987654",
        "cli-secret-abcdef",
        "--auth-no-open-browser",
    ]
    out = capsys.readouterr()
    assert "cli-secret-abcdef" not in out.out
    assert "cli-secret-abcdef" not in out.err


def test_main_custom_oauth_end_to_end_mocked_and_secret_redaction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    auth = _load_auth_module()
    fake_rclone = tmp_path / "bin" / "rclone.exe"
    fake_rclone.parent.mkdir()
    fake_rclone.write_bytes(b"exe")
    rclone_conf = tmp_path / ".secrets" / "rclone.conf"

    monkeypatch.delenv("HANDOFF_DATA_DIR", raising=False)
    monkeypatch.setenv("ALL_PROXY", "socks5://127.0.0.1:7891")

    raw_token_obj = {"access_token": "ya29.RealSecretAccessToken9999", "refresh_token": "1//0gRealRefreshSecret8888"}
    raw_token_json = json.dumps(raw_token_obj, separators=(",", ":"))
    b64_token = base64.urlsafe_b64encode(raw_token_json.encode("utf-8")).decode("ascii").rstrip("=")

    recorded: dict[str, object] = {}

    class _FakeProc:
        def __init__(self, cmd, **kwargs) -> None:
            recorded["cmd"] = cmd
            recorded["env"] = kwargs["env"]
            self.stdout = io.StringIO(
                "2026/12/05 NOTICE: go to http://127.0.0.1:53682/auth?state=xyz\n"
                "Paste the following into your remote machine --->\n"
                f"{b64_token}\n"
                "<---End paste\n"
            )

        def wait(self) -> int:
            return 0

    monkeypatch.setattr(subprocess, "Popen", lambda cmd, **kw: _FakeProc(cmd, **kw))
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout="Used: 1 GiB\n", stderr=""),
    )

    rc = auth.main([
        "--rclone-exe",
        str(fake_rclone),
        "--rclone-conf",
        str(rclone_conf),
        "--client-id",
        "10001-myclient.apps.googleusercontent.com",
        "--client-secret",
        "GOCSPX-TopSecretValue12345",
        "--data-dir",
        str(tmp_path / "empty_data"),
        "--proxy-url",
        "http://127.0.0.1:7890",
    ])
    assert rc == 0
    assert recorded["cmd"] == [
        str(fake_rclone.resolve()),
        "authorize",
        "drive",
        "10001-myclient.apps.googleusercontent.com",
        "GOCSPX-TopSecretValue12345",
        "--auth-no-open-browser",
    ]
    env = recorded["env"]
    assert isinstance(env, dict)
    assert "ALL_PROXY" not in env
    assert env["HTTP_PROXY"] == "http://127.0.0.1:7890"
    assert env["HTTPS_PROXY"] == "http://127.0.0.1:7890"
    assert env["NO_PROXY"] == "127.0.0.1,localhost"

    cp = configparser.ConfigParser(interpolation=None)
    cp.read(rclone_conf, encoding="utf-8")
    assert cp.get("gdrive_master", "client_id") == "10001-myclient.apps.googleusercontent.com"
    assert cp.get("gdrive_master", "client_secret") == "GOCSPX-TopSecretValue12345"
    assert cp.get("gdrive_master", "token") == raw_token_json

    captured = capsys.readouterr()
    for secret in ("GOCSPX-TopSecretValue12345", b64_token, "ya29.RealSecretAccessToken9999", "1//0gRealRefreshSecret8888"):
        assert secret not in captured.out
        assert secret not in captured.err


def test_main_backwards_compatible_no_args(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    auth = _load_auth_module()
    fake_rclone = tmp_path / "bin" / "rclone.exe"
    fake_rclone.parent.mkdir()
    fake_rclone.write_bytes(b"exe")
    if os.name != "nt":
        fake_rclone.chmod(0o755)
    fake_conf = tmp_path / ".secrets" / "rclone.conf"

    monkeypatch.setattr(auth, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(auth._config_store, "_PACKAGE_PARENT_ROOT", tmp_path)
    monkeypatch.setattr(auth._config_store, "_INITIAL_MODULE_FILE", str(tmp_path / "src" / "antigravity_chrome_sync" / "auth.py"))
    monkeypatch.setattr(auth._config_store, "__file__", str(tmp_path / "src" / "antigravity_chrome_sync" / "config_store.py"))
    monkeypatch.setattr(auth._config_store, "which_system_rclone", lambda: None)
    monkeypatch.delenv("ACSYNC_DATA_DIR", raising=False)
    monkeypatch.delenv("HANDOFF_DATA_DIR", raising=False)

    seen_cmds: list[list[str]] = []
    raw_token = '{"access_token":"ya29.legacy12345678901234","refresh_token":"1//0gLegacy"}'

    class _FakeProc:
        def __init__(self, cmd, **kwargs) -> None:
            seen_cmds.append(cmd)
            self.stdout = io.StringIO(
                "Paste the following into your remote machine --->\n"
                f"{raw_token}\n"
                "<---End paste\n"
            )

        def wait(self) -> int:
            return 0

    monkeypatch.setattr(subprocess, "Popen", lambda cmd, **kw: _FakeProc(cmd, **kw))
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout="", stderr=""),
    )

    assert auth.main([]) == 0
    assert seen_cmds[0] == [str(fake_rclone), "authorize", "drive", "--auth-no-open-browser"]
    assert fake_conf.is_file()


def test_main_redacts_secret_on_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    auth = _load_auth_module()
    fake_rclone = tmp_path / "rclone.exe"
    fake_rclone.write_bytes(b"exe")

    def boom(*args, **kwargs):
        raise RuntimeError("subprocess failed with GOCSPX-SecretLeakTest123")

    monkeypatch.setattr(subprocess, "Popen", boom)

    rc = auth.main([
        "--rclone-exe",
        str(fake_rclone),
        "--rclone-conf",
        str(tmp_path / "rclone.conf"),
        "--client-id",
        "123456789-leak.apps.googleusercontent.com",
        "--client-secret",
        "GOCSPX-SecretLeakTest123",
        "--data-dir",
        str(tmp_path / "data"),
    ])
    assert rc == 1
    captured = capsys.readouterr()
    assert "GOCSPX-SecretLeakTest123" not in captured.out
    assert "GOCSPX-SecretLeakTest123" not in captured.err
    assert "***REDACTED***" in captured.err


def test_partial_cli_oauth_flags_do_not_mix_with_config_json(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    auth = _load_auth_module()
    fake_rclone = tmp_path / "rclone.exe"
    fake_rclone.write_bytes(b"exe")
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    cfg_path = data_dir / "config.json"
    cfg_path.write_text(
        json.dumps({
            "rclone_exe": str(fake_rclone),
            "rclone_conf": str(tmp_path / "out.conf"),
            "oauth_client": {
                "client_id": "cfg-client-id-1234",
                "client_secret": "cfg-client-secret-9999",
            },
        }),
        encoding="utf-8",
    )
    monkeypatch.setenv("HANDOFF_DATA_DIR", str(data_dir))

    called = {"popen": False}

    def fail_if_called(*args, **kwargs):
        called["popen"] = True
        raise AssertionError("rclone should not be called on partial CLI OAuth override")

    monkeypatch.setattr(subprocess, "Popen", fail_if_called)

    # Partial --client-id alone must NOT pair with config.json's client_secret
    rc_id_only = auth.main(["--client-id", "cli-override-id"])
    assert rc_id_only == 1
    assert not called["popen"]
    out1 = capsys.readouterr()
    assert "cfg-client-secret-9999" not in out1.err

    # Partial --client-secret alone must NOT pair with config.json's client_id
    rc_sec_only = auth.main(["--client-secret", "cli-override-secret-val"])
    assert rc_sec_only == 1
    assert not called["popen"]
    out2 = capsys.readouterr()
    assert "cli-override-secret-val" not in out2.err
    assert "cfg-client-secret-9999" not in out2.err

    # Explicit empty pair on CLI overrides config.json to legacy (no custom OAuth)
    captured_cmds: list[list[str]] = []
    raw_token = '{"access_token":"ya29.clear12345678901234","refresh_token":"1//0gClear"}'

    class _FakeProc:
        def __init__(self, cmd, **kwargs) -> None:
            captured_cmds.append(cmd)
            self.stdout = io.StringIO(
                "Paste the following into your remote machine --->\n"
                f"{raw_token}\n"
                "<---End paste\n"
            )

        def wait(self) -> int:
            return 0

    monkeypatch.setattr(subprocess, "Popen", lambda cmd, **kw: _FakeProc(cmd, **kw))
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout="", stderr=""),
    )
    rc_empty = auth.main(["--client-id", "", "--client-secret", ""])
    assert rc_empty == 0
    assert captured_cmds[0] == [
        str(fake_rclone.resolve()),
        "authorize",
        "drive",
        "--auth-no-open-browser",
    ]


def test_relative_config_rclone_paths_resolve_relative_to_project_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    auth = _load_auth_module()
    repo_root = tmp_path / "repo_root"
    elsewhere_cwd = tmp_path / "elsewhere_cwd"
    elsewhere_cwd.mkdir()
    (repo_root / "bin").mkdir(parents=True)
    fake_rclone = repo_root / "bin" / "rclone.exe"
    fake_rclone.write_bytes(b"exe")
    expected_conf = (repo_root / ".secrets" / "custom.conf").resolve()

    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(
        json.dumps({
            "rclone_exe": "bin/rclone.exe",
            "rclone_conf": ".secrets/custom.conf",
        }),
        encoding="utf-8",
    )

    monkeypatch.setattr(auth, "PROJECT_ROOT", repo_root)
    monkeypatch.chdir(elsewhere_cwd)

    captured_cmds: list[list[str]] = []
    raw_token = '{"access_token":"ya29.rel1234567890123456","refresh_token":"1//0gRel"}'

    class _FakeProc:
        def __init__(self, cmd, **kwargs) -> None:
            captured_cmds.append(cmd)
            self.stdout = io.StringIO(
                "Paste the following into your remote machine --->\n"
                f"{raw_token}\n"
                "<---End paste\n"
            )

        def wait(self) -> int:
            return 0

    monkeypatch.setattr(subprocess, "Popen", lambda cmd, **kw: _FakeProc(cmd, **kw))
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout="", stderr=""),
    )

    rc = auth.main(["--config", str(cfg_path)])
    assert rc == 0
    assert captured_cmds[0][0] == str(fake_rclone.resolve())
    assert expected_conf.is_file()
    assert not (elsewhere_cwd / ".secrets" / "custom.conf").exists()


def test_run_authorize_timeout_and_bundled_rclone_path_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    auth = _load_auth_module()
    sys_bin = tmp_path / "sys_bin"
    sys_bin.mkdir()
    sys_rclone = sys_bin / ("rclone.exe" if auth.os.name == "nt" else "rclone")
    sys_rclone.write_bytes(b"exe")
    if os.name != "nt":
        sys_rclone.chmod(0o755)
    monkeypatch.setenv("PATH", str(sys_bin))

    # Non-existent bin/rclone(.exe) from config falls back to PATH rclone
    resolved_fb = auth._resolve_rclone_binary(str(tmp_path / "missing_repo" / "bin" / "rclone.exe"), None, explicit=False)
    assert resolved_fb is not None
    assert resolved_fb.resolve() == sys_rclone.resolve()

    # Explicit --rclone-exe pointing to non-existent path must NOT fall back
    assert auth._resolve_rclone_binary(str(tmp_path / "missing_repo" / "bin" / "rclone.exe"), None, explicit=True) is None
    assert auth._resolve_rclone_binary(str(tmp_path / "custom-nonexistent-rclone"), None, explicit=False) is None

    if auth.os.name != "nt":
        windows_style_shim = sys_bin / "rclone.exe"
        windows_style_shim.write_bytes(b"exe")
        assert auth._resolve_rclone_binary(str(windows_style_shim), None, explicit=True) == windows_style_shim

    # Installed wheel mode (repo_root=None) resolves relative rclone_conf against config_path.parent
    data_dir = tmp_path / "installed_data"
    data_dir.mkdir()
    cfg_path = data_dir / "config.json"
    cfg_path.write_text(
        json.dumps({"rclone_exe": str(sys_rclone), "rclone_conf": "secrets/rclone.conf"}),
        encoding="utf-8",
    )
    monkeypatch.setattr(auth, "_detect_source_root", lambda: None)
    monkeypatch.setattr(auth, "PROJECT_ROOT", auth._DEFAULT_PROJECT_ROOT)

    raw_token = '{"access_token":"ya29.inst123456789012345","refresh_token":"1//0gInst"}'

    class _QuickProc:
        def __init__(self, cmd, **kwargs) -> None:
            assert kwargs.get("stdin") is subprocess.DEVNULL
            self.stdout = io.StringIO(
                "Paste the following into your remote machine --->\n"
                f"{raw_token}\n"
                "<---End paste\n"
            )

        def wait(self, timeout=None) -> int:
            return 0

    def fake_verify_run(cmd, **kwargs):
        assert kwargs.get("stdin") is subprocess.DEVNULL
        assert kwargs.get("timeout") == 30.0
        return subprocess.CompletedProcess(cmd, 0, stdout="Total: 15 GiB\n", stderr="")

    monkeypatch.setattr(subprocess, "Popen", lambda cmd, **kw: _QuickProc(cmd, **kw))
    monkeypatch.setattr(subprocess, "run", fake_verify_run)

    rc, err_code = auth.run_auth_flow(["--config", str(cfg_path)])
    assert rc == 0 and err_code is None
    assert (data_dir / "secrets" / "rclone.conf").is_file()

    # Hung rclone authorize times out cleanly via ACSYNC_AUTH_TIMEOUT_SEC
    import threading

    unblock = threading.Event()
    killed = {"called": False}

    class _BlockingStream:
        def __iter__(self):
            return self

        def __next__(self) -> str:
            unblock.wait(timeout=5.0)
            raise StopIteration

    class _HungProc:
        def __init__(self, cmd, **kwargs) -> None:
            self.stdout = _BlockingStream()

        def kill(self) -> None:
            killed["called"] = True
            unblock.set()

        def wait(self, timeout=None) -> int:
            return -9

    monkeypatch.setattr(subprocess, "Popen", lambda cmd, **kw: _HungProc(cmd, **kw))
    monkeypatch.setenv("ACSYNC_AUTH_TIMEOUT_SEC", "0.1")
    with pytest.raises(TimeoutError, match="timed out"):
        auth.run_authorize({}, rclone_exe=sys_rclone)
    assert killed["called"] is True

    # Grandchild browser holding stdout open after <---End paste must NOT block run_authorize,
    # and cancel_event aborts a waiting rclone authorize immediately.
    monkeypatch.setenv("ACSYNC_AUTH_TIMEOUT_SEC", "5")
    seen_urls: list[str] = []
    cb_called = {"ok": False}

    class _NeverClosingAfterEndPasteStream:
        def __init__(self) -> None:
            self._lines = iter([
                "If your browser doesn't open automatically go to: http://127.0.0.1:53682/auth?state=abc\n",
                "Paste the following into your remote machine --->\n",
                f"{raw_token}\n",
                "<---End paste\n",
            ])

        def __iter__(self):
            return self

        def __next__(self) -> str:
            try:
                return next(self._lines)
            except StopIteration:
                raise AssertionError("run_authorize should break immediately at <---End paste")

        def close(self) -> None:
            return

    class _BrowserLeakProc:
        def __init__(self, cmd, **kwargs) -> None:
            self.stdout = _NeverClosingAfterEndPasteStream()

        def wait(self, timeout=None) -> int:
            return 0

    monkeypatch.setattr(subprocess, "Popen", lambda cmd, **kw: _BrowserLeakProc(cmd, **kw))
    captured_tok_lines = auth.run_authorize(
        {},
        rclone_exe=sys_rclone,
        open_browser=True,
        on_auth_url=seen_urls.append,
        on_callback_received=lambda: cb_called.__setitem__("ok", True),
    )
    assert captured_tok_lines == [raw_token]
    assert seen_urls == ["http://127.0.0.1:53682/auth?state=abc"]
    assert cb_called["ok"] is True

    # Cancellation via cancel_event
    unblock.clear()
    killed["called"] = False
    cancel_ev = threading.Event()
    monkeypatch.setattr(subprocess, "Popen", lambda cmd, **kw: _HungProc(cmd, **kw))
    threading.Timer(0.15, cancel_ev.set).start()
    with pytest.raises(RuntimeError, match="cancelled"):
        auth.run_authorize({}, rclone_exe=sys_rclone, timeout_sec=10.0, cancel_event=cancel_ev)
    assert killed["called"] is True

