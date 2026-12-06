"""CLI-first dual-mode interface (human-friendly default + --json) for acsync."""

from __future__ import annotations

import argparse
import configparser
import contextlib
import inspect
import io
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

import antigravity_chrome_sync.config_store as _config_store
from antigravity_chrome_sync import __version__
from antigravity_chrome_sync.config_store import (
    ConfigStoreError,
    config_lock,
    default_config,
    is_source_checkout,
    load_config,
    load_state,
    mutate_config,
    resolve_config_path,
    resolve_data_dir,
    resolve_default_rclone_conf,
    resolve_default_rclone_exe,
    resolve_repo_root,
    save_config,
    validate_proxy_url,
)
from antigravity_chrome_sync.daemon import (
    DaemonError,
    get_daemon_status,
    start_daemon,
    stop_daemon,
)
from antigravity_chrome_sync.doctor import run_doctor
from antigravity_chrome_sync.drive_client import DriveError
from antigravity_chrome_sync.engine import EngineError, HandoffEngine, _validate_project_name
from antigravity_chrome_sync.git_capsule import CapsuleError
from antigravity_chrome_sync.models import (
    CliResult,
    Config,
    ErrorCode,
    StderrLogger,
    redact_secrets,
)
from antigravity_chrome_sync.orca_bridge import OrcaError
from antigravity_chrome_sync.prompt_gen import copy_to_clipboard, render_relay_prompt
from antigravity_chrome_sync.proxy_env import DEFAULT_NO_PROXY, detect_env_proxy
from antigravity_chrome_sync.security import SecurityError, ZipTraversalError, is_git_repo


class _CliArgError(Exception):
    """Raised on CLI argument parsing or validation failures."""


class _CliHelpExit(Exception):
    """Raised when -h / --help is requested without writing directly to stdout."""


class _CliVersionExit(Exception):
    """Raised when -V / --version is requested without writing directly to stdout."""


class _SilentHelpAction(argparse.Action):
    """Custom help action that captures formatted help text via _CliHelpExit."""

    def __init__(
        self,
        option_strings: Sequence[str],
        dest: str = argparse.SUPPRESS,
        default: Any = argparse.SUPPRESS,
        help: str | None = "Show this help message and exit",
    ) -> None:
        super().__init__(
            option_strings=option_strings,
            dest=dest,
            default=default,
            nargs=0,
            help=help,
        )

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: str | None = None,
    ) -> None:
        raise _CliHelpExit(parser.format_help())


class _SilentVersionAction(argparse.Action):
    """Custom version action that exits cleanly via _CliVersionExit."""

    def __init__(
        self,
        option_strings: Sequence[str],
        dest: str = argparse.SUPPRESS,
        default: Any = argparse.SUPPRESS,
        help: str | None = "Show program version and exit",
    ) -> None:
        super().__init__(
            option_strings=option_strings,
            dest=dest,
            default=default,
            nargs=0,
            help=help,
        )

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: str | None = None,
    ) -> None:
        raise _CliVersionExit()


_detect_source_root = _config_store.detect_source_root
_is_default_bundled_rclone_path = _config_store.is_default_bundled_rclone_path
_which_system_rclone = _config_store.which_system_rclone


class _RedactingTeeStream(io.TextIOBase):
    """Line-buffered Tee stream forwarding redacted auth lines to stderr while capturing raw text."""

    def __init__(self, target: Any, capture: io.StringIO, extra_secrets: Sequence[str]) -> None:
        self._target = target
        self._capture = capture
        self._secrets = list(extra_secrets)
        self._pending = ""

    def write(self, s: str) -> int:
        if not s:
            return 0
        self._capture.write(s)
        self._pending += s
        while "\n" in self._pending:
            line, self._pending = self._pending.split("\n", 1)
            safe_line = redact_secrets(line, self._secrets)
            self._target.write(safe_line + "\n")
            self._target.flush()
        return len(s)

    def flush(self) -> None:
        if self._pending:
            safe_tail = redact_secrets(self._pending, self._secrets)
            self._target.write(safe_tail)
            self._pending = ""
        self._target.flush()


class _CliArgumentParser(argparse.ArgumentParser):
    """ArgumentParser subclass that raises exceptions instead of calling sys.exit()."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        # Disable Python 3.14+ colored help so both human pipes and --json stay ANSI-free.
        if hasattr(self, "color"):
            setattr(self, "color", False)

    def error(self, message: str) -> None:  # type: ignore[override]
        raise _CliArgError(message)

    def exit(self, status: int = 0, message: str | None = None) -> None:  # type: ignore[override]
        if status == 0:
            raise _CliHelpExit(message or "")
        raise _CliArgError((message or "").strip() or f"CLI argument error (status {status})")


def _configure_stdio_utf8() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _normalize_process_env() -> None:
    os.environ["GIT_TERMINAL_PROMPT"] = "0"
    for key in [k for k in os.environ if k.lower() == "all_proxy"]:
        os.environ.pop(key, None)
    for key in [k for k in os.environ if k.lower() == "no_proxy"]:
        os.environ.pop(key, None)
    os.environ["NO_PROXY"] = DEFAULT_NO_PROXY
    os.environ["no_proxy"] = DEFAULT_NO_PROXY


def _parse_bool_flag(raw: str) -> bool:
    norm = (raw or "").strip().lower()
    if norm in {"true", "1", "yes", "on"}:
        return True
    if norm in {"false", "0", "no", "off"}:
        return False
    raise _CliArgError(f"Invalid boolean value '{raw}': expected true or false")


def _has_json_flag(argv: Sequence[str]) -> bool:
    """Return True if standalone --json flag appears before '--'."""
    for tok in argv:
        if tok == "--":
            break
        if tok == "--json":
            return True
    return False


def _extract_cli_secrets(argv: Sequence[str]) -> list[str]:
    """Extract secret values passed directly on argv (e.g. --client-secret) for early redaction."""
    secrets: list[str] = []
    tokens = list(argv)
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--":
            break
        if tok == "--client-secret" and i + 1 < len(tokens):
            val = tokens[i + 1].strip()
            if len(val) >= 4:
                secrets.append(val)
            i += 2
            continue
        if tok.startswith("--client-secret="):
            val = tok.split("=", 1)[1].strip()
            if len(val) >= 4:
                secrets.append(val)
        i += 1
    return secrets


# NOTE: Keep -h / --help OUT of _REGISTERED_CLI_FLAGS so `--note "--help"` continues
# to normalize as `--note=--help` while standalone `-h` / `--help` triggers _SilentHelpAction.
_REGISTERED_CLI_FLAGS = frozenset({
    "-V",
    "--version",
    "--json",
    "--data-dir",
    "--config",
    "--name",
    "--path",
    "--trigger",
    "--bundle-all",
    "--bundle-all-branches",
    "--include-wip",
    "--exclude",
    "--default-worktree",
    "--enabled",
    "--email",
    "--project",
    "--note",
    "--worktree",
    "--target-branch",
    "--cleanup",
    "--delete-branch",
    "--dry-run",
    "--interval",
    "--proxy-url",
    "--drive-root",
    "--remote-name",
    "--rclone-exe",
    "--rclone-conf",
    "--force",
    "--Force",
    "--non-interactive",
    "--client-id",
    "--client-secret",
    "--open-browser",
    "--offline",
    "--task",
    "--lang",
    "--copy",
    "--host",
    "--port",
    "--no-browser",
    "--install-rclone",
    "--rclone-version",
})


def _is_registered_cli_flag(token: str) -> bool:
    if token == "--":
        return True
    return token.split("=", 1)[0] in _REGISTERED_CLI_FLAGS


def _normalize_hyphen_flag_values(argv: Sequence[str]) -> list[str]:
    """Rewrite `--note <val>` / `--exclude <val>` / `--task <val>` as `--flag=<val>` for leading-hyphen text."""
    tokens = list(argv)
    normalized: list[str] = []
    i = 0
    hyphen_value_flags = frozenset({"--note", "--exclude", "--task"})
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--":
            normalized.extend(tokens[i:])
            break
        if tok in hyphen_value_flags and i + 1 < len(tokens):
            next_tok = tokens[i + 1]
            if not _is_registered_cli_flag(next_tok):
                normalized.append(f"{tok}={next_tok}")
                i += 2
                continue
        normalized.append(tok)
        i += 1
    return normalized


def _extract_pre_global_flags(argv: Sequence[str]) -> tuple[str | None, str | None, str]:
    """Best-effort extraction of --data-dir, --config, and command string before full parse."""
    data_dir: str | None = None
    config_path: str | None = None
    positionals: list[str] = []

    i = 0
    tokens = list(argv)
    value_flags = {
        "--data-dir",
        "--config",
        "--name",
        "--path",
        "--trigger",
        "--exclude",
        "--default-worktree",
        "--email",
        "--project",
        "--note",
        "--worktree",
        "--target-branch",
        "--interval",
        "--proxy-url",
        "--drive-root",
        "--remote-name",
        "--rclone-exe",
        "--rclone-conf",
        "--rclone-version",
        "--client-id",
        "--client-secret",
        "--task",
        "--lang",
        "--host",
        "--port",
    }
    optional_bool_flags = {"--bundle-all", "--bundle-all-branches", "--include-wip", "--enabled"}
    bool_value_literals = {"true", "1", "yes", "on", "false", "0", "no", "off"}
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--":
            break
        if tok == "--data-dir" and i + 1 < len(tokens) and not _is_registered_cli_flag(tokens[i + 1]):
            data_dir = tokens[i + 1]
            i += 2
            continue
        if tok.startswith("--data-dir="):
            data_dir = tok.split("=", 1)[1]
            i += 1
            continue
        if tok == "--config" and i + 1 < len(tokens) and not _is_registered_cli_flag(tokens[i + 1]):
            config_path = tokens[i + 1]
            i += 2
            continue
        if tok.startswith("--config="):
            config_path = tok.split("=", 1)[1]
            i += 1
            continue
        if tok in optional_bool_flags:
            subcmd_depth = 2 if positionals[:1] in (["projects"], ["accounts"], ["daemon"]) else 1
            if i + 1 < len(tokens) and not tokens[i + 1].startswith("-"):
                if tokens[i + 1].strip().lower() in bool_value_literals or len(positionals) >= subcmd_depth:
                    i += 2
                    continue
            i += 1
            continue
        if tok in value_flags and i + 1 < len(tokens):
            if _is_registered_cli_flag(tokens[i + 1]):
                i += 1
            else:
                i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        positionals.append(tok)
        i += 1

    if len(positionals) >= 2 and positionals[0] in {"projects", "accounts", "daemon"}:
        cmd = f"{positionals[0]} {positionals[1]}"
    elif positionals:
        cmd = positionals[0]
    elif any(tok in {"-V", "--version"} for tok in tokens[: tokens.index("--") if "--" in tokens else len(tokens)]):
        cmd = "version"
    else:
        cmd = "cli"
    return data_dir, config_path, cmd


def _collect_known_secrets(config_path: Path, repo_root: Path | None = None) -> list[str]:
    return list(_config_store.collect_known_secrets(config_path, repo_root))


def _call_render_relay_prompt(
    *,
    project_name: str,
    drive_root_folder: str,
    bundle_name: str,
    branch: str,
    task: str,
    lang: str,
    mode: str = "git-bundle",
    wip_included: bool = False,
) -> str:
    kwargs: dict[str, Any] = {
        "project_name": project_name,
        "drive_root_folder": drive_root_folder,
        "bundle_name": bundle_name,
        "branch": branch,
        "task": task,
        "lang": lang,
    }
    try:
        sig = inspect.signature(render_relay_prompt)
        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
        if has_var_kw or "mode" in sig.parameters:
            kwargs["mode"] = mode
        if has_var_kw or "wip_included" in sig.parameters:
            kwargs["wip_included"] = wip_included
    except (TypeError, ValueError):
        pass
    return render_relay_prompt(**kwargs)


def _build_parser() -> _CliArgumentParser:
    global_parent = _CliArgumentParser(add_help=False)
    global_parent.add_argument(
        "-h",
        "--help",
        action=_SilentHelpAction,
        default=argparse.SUPPRESS,
        help="Show this help message and exit",
    )
    global_parent.add_argument("--data-dir", default=argparse.SUPPRESS, help="Runtime data directory")
    global_parent.add_argument("--config", default=argparse.SUPPRESS, help="Explicit config.json path")
    global_parent.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit machine-readable single-line JSON output",
    )

    parser = _CliArgumentParser(
        prog="acsync",
        description="Git capsule relay between local IDEs/agents and Web Gemini / Cloud Chrome via Google Drive.",
        add_help=False,
        parents=[global_parent],
    )
    parser.add_argument(
        "-V",
        "--version",
        action=_SilentVersionAction,
        default=argparse.SUPPRESS,
        help="Show program version and exit",
    )

    sub = parser.add_subparsers(dest="cmd", required=True, metavar="<command>")

    # init
    p_init = sub.add_parser(
        "init",
        help="Initialize or update config.json and show onboarding steps",
        description="Initialize or update antigravity-chrome-sync configuration.",
        add_help=False,
        parents=[global_parent],
    )
    p_init.add_argument("--proxy-url", default=None, help="HTTP(S)/SOCKS5 proxy URL (pass '' for direct)")
    p_init.add_argument("--drive-root", default=None, help="Google Drive root folder name (default: antigravity-sync)")
    p_init.add_argument("--remote-name", default=None, help="rclone remote section name (default: gdrive_master)")
    p_init.add_argument("--rclone-exe", default=None, help="Explicit rclone executable path")
    p_init.add_argument(
        "--force",
        "--Force",
        dest="force",
        action="store_true",
        default=False,
        help="Reset existing config.json to defaults before applying flags",
    )
    p_init.add_argument(
        "--install-rclone",
        action="store_true",
        default=False,
        help="Auto-download and SHA-256 verify official rclone into <data_dir>/bin if missing",
    )
    p_init.add_argument(
        "--non-interactive",
        action="store_true",
        default=False,
        help="Run non-interactively using defaults and provided flags",
    )
    p_init.set_defaults(command_str="init")

    # install-rclone
    p_install_rclone = sub.add_parser(
        "install-rclone",
        help="Download and SHA-256 verify official rclone binary into <data_dir>/bin",
        description="Automatically download, SHA-256 verify, and configure the official rclone binary.",
        add_help=False,
        parents=[global_parent],
    )
    p_install_rclone.add_argument("--proxy-url", default=None, help="HTTP(S)/SOCKS5 proxy URL (pass '' for direct)")
    p_install_rclone.add_argument("--rclone-version", default="latest", help="rclone release tag (default: latest)")
    p_install_rclone.add_argument("--force", action="store_true", default=False, help="Re-download even if already installed")
    p_install_rclone.set_defaults(command_str="install-rclone")

    # auth
    p_auth = sub.add_parser(
        "auth",
        help="Authorize master Google Drive account via OAuth",
        description="Authorize master Google Drive account via rclone OAuth.",
        add_help=False,
        parents=[global_parent],
    )
    p_auth.add_argument("--client-id", default=None, help="Custom Google Cloud OAuth client_id")
    p_auth.add_argument("--client-secret", default=None, help="Custom Google Cloud OAuth client_secret")
    p_auth.add_argument("--rclone-conf", default=None, help="Output rclone.conf path")
    p_auth.add_argument("--rclone-exe", default=None, help="Explicit rclone executable path")
    p_auth.add_argument("--remote-name", default=None, help="rclone remote section name (default: gdrive_master)")
    p_auth.add_argument("--proxy-url", default=None, help="HTTP(S) proxy URL (pass '' for direct)")
    p_auth.add_argument("--open-browser", action="store_true", default=False, help="Allow rclone to open browser")
    p_auth.set_defaults(command_str="auth")

    # doctor
    p_doctor = sub.add_parser(
        "doctor",
        help="Run diagnostic checks on Git, rclone, config, Drive auth, and projects",
        description="Run environment and Google Drive health diagnostics.",
        add_help=False,
        parents=[global_parent],
    )
    p_doctor.add_argument("--offline", action="store_true", default=False, help="Skip live Google Drive token check")
    p_doctor.set_defaults(command_str="doctor")

    # status
    p_status = sub.add_parser(
        "status",
        help="Show consolidated Drive token, daemon, account, and project status",
        description="Show consolidated status across projects, Drive token health, Orca, and daemon.",
        add_help=False,
        parents=[global_parent],
    )
    p_status.set_defaults(command_str="status")

    # projects ...
    p_projects = sub.add_parser(
        "projects",
        help="Manage registered local projects (list, add, toggle, remove)",
        description="Manage local Git / snapshot projects registered for Google Drive relay.",
        add_help=False,
        parents=[global_parent],
    )
    sub_proj = p_projects.add_subparsers(dest="subcmd", required=True, metavar="<subcommand>")

    p_proj_list = sub_proj.add_parser(
        "list",
        help="List registered projects and lease states",
        description="List all registered projects and their current lease states.",
        add_help=False,
        parents=[global_parent],
    )
    p_proj_list.set_defaults(command_str="projects list")

    p_proj_add = sub_proj.add_parser(
        "add",
        help="Register a local project directory",
        description="Register a local repository or folder as a relay project.",
        add_help=False,
        parents=[global_parent],
    )
    p_proj_add.add_argument("--name", required=True, help="Unique project slug")
    p_proj_add.add_argument("--path", required=True, help="Path to local repository or folder")
    p_proj_add.add_argument("--trigger", default="manual", help="Push trigger: manual or post-commit")
    p_proj_add.add_argument(
        "--bundle-all",
        "--bundle-all-branches",
        dest="bundle_all",
        nargs="?",
        const=True,
        default=False,
        type=_parse_bool_flag,
        help="Bundle all Git branches (true/false)",
    )
    p_proj_add.add_argument(
        "--include-wip",
        nargs="?",
        const=True,
        default=False,
        type=_parse_bool_flag,
        help="Include uncommitted WIP changes (true/false)",
    )
    p_proj_add.add_argument("--exclude", action="append", default=[], help="Extra gitignore-style exclude pattern")
    p_proj_add.add_argument("--default-worktree", default="", help="Default worktree path to package")
    p_proj_add.set_defaults(command_str="projects add")

    p_proj_toggle = sub_proj.add_parser(
        "toggle",
        help="Update project settings (enabled, trigger, include-wip, bundle-all)",
        description="Update settings on an existing registered project.",
        add_help=False,
        parents=[global_parent],
    )
    p_proj_toggle.add_argument("--name", required=True, help="Registered project name")
    p_proj_toggle.add_argument(
        "--enabled",
        nargs="?",
        const=True,
        type=_parse_bool_flag,
        default=None,
        help="Enable or disable (true/false)",
    )
    p_proj_toggle.add_argument("--trigger", default=None, help="Trigger mode: manual or post-commit")
    p_proj_toggle.add_argument(
        "--bundle-all",
        "--bundle-all-branches",
        dest="bundle_all",
        nargs="?",
        const=True,
        type=_parse_bool_flag,
        default=None,
        help="Bundle all branches (true/false)",
    )
    p_proj_toggle.add_argument(
        "--include-wip",
        nargs="?",
        const=True,
        type=_parse_bool_flag,
        default=None,
        help="Include WIP changes (true/false)",
    )
    p_proj_toggle.add_argument("--default-worktree", default=None, help="Default worktree path")
    p_proj_toggle.set_defaults(command_str="projects toggle")

    p_proj_remove = sub_proj.add_parser(
        "remove",
        help="Unregister a project and remove managed post-commit hook",
        description="Remove a project from config.json and clean up any managed Git post-commit hook.",
        add_help=False,
        parents=[global_parent],
    )
    p_proj_remove.add_argument("--name", required=True, help="Registered project name")
    p_proj_remove.set_defaults(command_str="projects remove")

    # accounts ...
    p_accounts = sub.add_parser(
        "accounts",
        help="Manage whitelisted Chrome/Gemini Google accounts and Drive permissions",
        description="Manage collaborator Google accounts granted Drive folder writer access.",
        add_help=False,
        parents=[global_parent],
    )
    sub_acc = p_accounts.add_subparsers(dest="subcmd", required=True, metavar="<subcommand>")

    p_acc_list = sub_acc.add_parser(
        "list",
        help="List whitelisted collaborator accounts",
        description="List whitelisted Google accounts.",
        add_help=False,
        parents=[global_parent],
    )
    p_acc_list.set_defaults(command_str="accounts list")

    p_acc_add = sub_acc.add_parser(
        "add",
        help="Add a collaborator email to the whitelist",
        description="Add a Google account email to the collaborator whitelist.",
        add_help=False,
        parents=[global_parent],
    )
    p_acc_add.add_argument("--email", required=True, help="Collaborator Google account email")
    p_acc_add.set_defaults(command_str="accounts add")

    p_acc_remove = sub_acc.add_parser(
        "remove",
        help="Remove a collaborator email from the whitelist",
        description="Remove a Google account email from the collaborator whitelist.",
        add_help=False,
        parents=[global_parent],
    )
    p_acc_remove.add_argument("--email", required=True, help="Collaborator Google account email")
    p_acc_remove.set_defaults(command_str="accounts remove")

    p_acc_sync = sub_acc.add_parser(
        "sync-perms",
        help="Synchronize Google Drive folder permissions with whitelist",
        description="Silently grant/revoke Drive folder writer permissions to match whitelist.",
        add_help=False,
        parents=[global_parent],
    )
    p_acc_sync.add_argument("--project", default=None, help="Sync only a specific project folder")
    p_acc_sync.set_defaults(command_str="accounts sync-perms")

    # push
    p_push = sub.add_parser(
        "push",
        help="Package capsule (with secret scan) and upload <project>-latest.zip to Drive",
        description="Run security preflight, build Git bundle capsule, and upload to Google Drive.",
        add_help=False,
        parents=[global_parent],
    )
    p_push.add_argument("--project", required=True, help="Registered project name")
    p_push.add_argument("--note", default="", help="Task note written into HANDOFF.md and relay prompt")
    p_push.add_argument(
        "--include-wip",
        nargs="?",
        const=True,
        default=None,
        type=_parse_bool_flag,
        help="Include uncommitted working tree changes (true/false)",
    )
    p_push.add_argument("--worktree", default=None, help="Explicit worktree path to package")
    p_push.add_argument(
        "--bundle-all",
        "--bundle-all-branches",
        dest="bundle_all",
        nargs="?",
        const=True,
        default=None,
        type=_parse_bool_flag,
        help="Bundle all Git branches (true/false)",
    )
    p_push.add_argument("--lang", choices=("zh", "en"), default="zh", help="Relay prompt language: zh (default) or en")
    p_push.set_defaults(command_str="push")

    # pull
    p_pull = sub.add_parser(
        "pull",
        help="Pull return capsules from Drive into isolated review worktrees",
        description="Download pending <project>-from-gemini-*.zip archives and land isolated worktrees.",
        add_help=False,
        parents=[global_parent],
    )
    p_pull.add_argument("--project", default=None, help="Pull only a specific project (default: all enabled)")
    p_pull.add_argument("--dry-run", action="store_true", default=False, help="List pending return files without applying")
    p_pull.set_defaults(command_str="pull")

    # merge
    p_merge = sub.add_parser(
        "merge",
        help="Merge a reviewed return worktree into target branch",
        description="Merge a pending cloud return worktree into your local target branch.",
        add_help=False,
        parents=[global_parent],
    )
    p_merge.add_argument("--project", required=True, help="Registered project name")
    p_merge.add_argument("--worktree", required=True, help="Pending worktree path or ID")
    p_merge.add_argument("--target-branch", default="", help="Target local branch (default: source branch)")
    p_merge.add_argument("--cleanup", action="store_true", default=False, help="Remove temporary worktree after merge")
    p_merge.set_defaults(command_str="merge")

    # cleanup-worktree
    p_cleanup = sub.add_parser(
        "cleanup-worktree",
        help="Discard/remove a pending return worktree",
        description="Remove a pending return worktree and update project lease state.",
        add_help=False,
        parents=[global_parent],
    )
    p_cleanup.add_argument("--project", required=True, help="Registered project name")
    p_cleanup.add_argument("--worktree", required=True, help="Pending worktree path or ID")
    p_cleanup.add_argument("--delete-branch", action="store_true", default=False, help="Also delete temporary Git branch")
    p_cleanup.set_defaults(command_str="cleanup-worktree")

    # prompt
    p_prompt = sub.add_parser(
        "prompt",
        help="Generate copy-pasteable relay prompt for Web Gemini / Cloud Chrome AI",
        description="Render a ready-to-paste prompt instructing Web Gemini how to unpack and return changes.",
        add_help=False,
        parents=[global_parent],
    )
    p_prompt.add_argument("--project", required=True, help="Project name")
    p_prompt.add_argument("--task", default="", help="Task instructions to embed in the relay prompt")
    p_prompt.add_argument("--lang", choices=("zh", "en"), default="zh", help="Prompt language: zh (default) or en")
    p_prompt.add_argument("--copy", action="store_true", default=False, help="Copy generated prompt to clipboard")
    p_prompt.set_defaults(command_str="prompt")

    # web
    p_web = sub.add_parser(
        "web",
        help="Launch optional local Web dashboard",
        description="Start local HTTP Web dashboard for visual status, push/pull, and prompt copy.",
        add_help=False,
        parents=[global_parent],
    )
    p_web.add_argument("--host", default="127.0.0.1", help="Bind host address (default: 127.0.0.1)")
    p_web.add_argument("--port", type=int, default=8765, help="Bind TCP port (default: 8765)")
    p_web.add_argument("--no-browser", action="store_true", default=False, help="Do not open browser automatically")
    p_web.set_defaults(command_str="web")

    # daemon ...
    p_daemon = sub.add_parser(
        "daemon",
        help="Manage background auto-pull polling daemon (start, stop, status)",
        description="Manage background polling daemon that lands incoming Drive return capsules.",
        add_help=False,
        parents=[global_parent],
    )
    sub_daemon = p_daemon.add_subparsers(dest="subcmd", required=True, metavar="<subcommand>")

    p_d_start = sub_daemon.add_parser(
        "start",
        help="Start background polling daemon",
        description="Start background auto-pull polling daemon.",
        add_help=False,
        parents=[global_parent],
    )
    p_d_start.add_argument("--interval", type=int, default=None, help="Polling interval in seconds")
    p_d_start.set_defaults(command_str="daemon start")

    p_d_stop = sub_daemon.add_parser(
        "stop",
        help="Stop background polling daemon",
        description="Stop background auto-pull polling daemon.",
        add_help=False,
        parents=[global_parent],
    )
    p_d_stop.set_defaults(command_str="daemon stop")

    p_d_status = sub_daemon.add_parser(
        "status",
        help="Check background polling daemon status",
        description="Show background polling daemon PID and heartbeat status.",
        add_help=False,
        parents=[global_parent],
    )
    p_d_status.set_defaults(command_str="daemon status")

    return parser


def _sanitize_value(value: Any, extra_secrets: Sequence[str]) -> Any:
    if isinstance(value, str):
        return redact_secrets(value, extra_secrets)
    if isinstance(value, Mapping):
        return {str(k): _sanitize_value(v, extra_secrets) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(item, extra_secrets) for item in value]
    return value


def _map_error_code(exc: Exception, command: str) -> tuple[str, dict[str, Any]]:
    code_obj: ErrorCode | None = getattr(exc, "code", None)
    details: dict[str, Any] = dict(getattr(exc, "details", {}) or {})
    msg = str(exc)
    msg_lower = msg.lower()

    if isinstance(exc, _CliArgError):
        return "INVALID_ARGUMENT", details

    if isinstance(exc, ZipTraversalError):
        return "UNSAFE_ARCHIVE", details

    if isinstance(exc, SecurityError):
        return "SECRET_DETECTED", {"findings": [f.to_dict() for f in exc.findings]}

    if code_obj == ErrorCode.CONFIG_ERROR:
        path_val = str(details.get("path", "") or "")
        if path_val.endswith("state.json") or "state.json" in msg_lower:
            return "INVALID_STATE", details
        if (
            "rclone_conf" in details
            or "rclone.conf" in msg_lower
            or "remote_name" in details
            or "option 'token' missing" in msg_lower
            or "malformed json in [" in msg_lower
            or "expected json object in [" in msg_lower
        ):
            return "MISSING_CREDENTIALS", details
        return "INVALID_CONFIG", details

    if code_obj == ErrorCode.SECURITY_BLOCKED:
        return "SECRET_DETECTED", details

    if code_obj == ErrorCode.PATH_TRAVERSAL:
        return "UNSAFE_ARCHIVE", details

    if code_obj in {ErrorCode.TOKEN_EXPIRED, ErrorCode.AUTH_ERROR}:
        return "DRIVE_AUTH_FAILED", details

    if code_obj == ErrorCode.PERMISSION_SYNC_ERROR:
        return "DRIVE_PERMISSION_FAILED", details

    if code_obj == ErrorCode.DIVERGED_STATE:
        return "LEASE_DIVERGED", details

    if code_obj == ErrorCode.LEASE_CONFLICT:
        if "diverged" in msg_lower:
            return "LEASE_DIVERGED", details
        return "LEASE_CONFLICT", details

    if code_obj == ErrorCode.IO_ERROR:
        if "downloaded file is empty" in msg_lower or "invalid return archive" in msg_lower:
            return "INVALID_ARCHIVE", details
        return "IO_ERROR", details

    if code_obj == ErrorCode.GIT_ERROR:
        reason = str(details.get("reason", "") or "")
        if reason == "dirty_worktree" or "uncommitted changes" in msg_lower:
            return "DIRTY_WORKTREE", details
        if reason == "branch_not_found" or ("branch" in msg_lower and "not found" in msg_lower):
            return "BRANCH_NOT_FOUND", details
        if reason == "cannot_remove_main_worktree" or "cannot remove main worktree" in msg_lower:
            return "CANNOT_REMOVE_MAIN_WORKTREE", details
        if reason == "unrelated_history" or "unrelated git history" in msg_lower:
            return "UNRELATED_HISTORY", details
        if (
            "git bundle list-heads failed" in msg_lower
            or "contains no valid refs" in msg_lower
            or ("bundle" in msg_lower and "failed" in msg_lower)
        ):
            return "INVALID_BUNDLE", details
        return "GIT_ERROR", details

    if code_obj == ErrorCode.INVALID_ARGS:
        if command == "projects add":
            if "path" in details or "project path does not exist" in msg_lower:
                return "INVALID_PROJECT_PATH", details
            if "name" in details or "invalid project name" in msg_lower or "project name must not be empty" in msg_lower:
                return "INVALID_PROJECT_NAME", details
        if command == "accounts add":
            if "email" in details or "email" in msg_lower:
                return "INVALID_EMAIL", details
        return "INVALID_ARGUMENT", details

    if isinstance(code_obj, ErrorCode):
        return code_obj.value, details

    return "INTERNAL_ERROR", details


def _normalize_pull_data(res: Mapping[str, Any]) -> dict[str, Any]:
    processed: list[dict[str, Any]] = []
    for item in res.get("applied", []):
        if not isinstance(item, Mapping):
            continue
        wt = item.get("worktree")
        wt_dict = dict(wt) if isinstance(wt, Mapping) else {}
        processed.append(
            {
                **dict(item),
                "worktree_path": str(wt_dict.get("path", "") or ""),
                "branch": str(wt_dict.get("branch", "") or ""),
                "via_orca": bool(wt_dict.get("via_orca", False)),
                "mode": str(wt_dict.get("mode", "git-bundle") or "git-bundle"),
                "archived_to_applied": bool(item.get("archived_to_applied", True)),
            }
        )

    projects_map = res.get("projects", {})
    lease_states: dict[str, str] = {}
    if isinstance(projects_map, Mapping):
        for pname, pinfo in projects_map.items():
            if isinstance(pinfo, Mapping):
                lease_states[str(pname)] = str(pinfo.get("lease_state", "") or "")

    return {
        "dry_run": bool(res.get("dry_run", False)),
        "processed": processed,
        "skipped_duplicates": list(res.get("skipped", [])),
        "lease_states": lease_states,
        "pending_files": list(res.get("pending_files", [])),
        "projects": dict(projects_map) if isinstance(projects_map, Mapping) else {},
        "applied": list(res.get("applied", [])),
        "skipped": list(res.get("skipped", [])),
    }


def _emit_json(result: CliResult) -> None:
    line = result.to_json() + "\n"
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        buf.write(line.encode("utf-8"))
        buf.flush()
    else:
        sys.stdout.write(line)
        sys.stdout.flush()


def _write_stdout(text: str) -> None:
    out = text if text.endswith("\n") else text + "\n"
    sys.stdout.write(out)
    sys.stdout.flush()


def _write_stderr(text: str) -> None:
    out = text if text.endswith("\n") else text + "\n"
    sys.stderr.write(out)
    sys.stderr.flush()


def _error_hint(code: str, command: str) -> str:
    cmd_help = f"acsync {command} --help" if command and command != "cli" else "acsync --help"
    hints: dict[str, str] = {
        "INVALID_ARGUMENT": f"Run '{cmd_help}' to inspect valid arguments.",
        "CONFIG_NOT_FOUND": "Verify '--config <path>' or run 'acsync init' to create a default config.",
        "INVALID_CONFIG": "Fix config.json syntax / proxy_url, or run 'acsync init --force' to reset.",
        "INVALID_STATE": "Inspect or back up and remove corrupted state.json in your data directory.",
        "MISSING_CREDENTIALS": "Run 'acsync auth' to authorize your master Google Drive account.",
        "DRIVE_AUTH_FAILED": "Google Drive token expired or failed. Run 'acsync auth' to re-authorize.",
        "RCLONE_NOT_FOUND": "Install rclone (e.g. 'winget install Rclone.Rclone' / 'brew install rclone') or pass '--rclone-exe'.",
        "PROJECT_NOT_FOUND": "Run 'acsync projects list' or register one with 'acsync projects add --name <name> --path <dir>'.",
        "PROJECT_EXISTS": "Choose a different '--name' or update it with 'acsync projects toggle'.",
        "INVALID_PROJECT_PATH": "Provide an existing local directory to '--path'.",
        "INVALID_PROJECT_NAME": "Use a clean project slug without path separators, '..', or leading '-' / '.'.",
        "INVALID_EMAIL": "Provide a valid email address (e.g. user@gmail.com).",
        "SECRET_DETECTED": "Remove or .gitignore flagged secrets/files before pushing.",
        "LEASE_DIVERGED": "Merge or clean up pending cloud worktrees first ('acsync merge' or 'acsync cleanup-worktree').",
        "DIRTY_WORKTREE": "Commit or stash uncommitted local changes in your target worktree before merging.",
        "MERGE_CONFLICT": "Inspect conflicting files and merge manually from the isolated return worktree.",
        "NETWORK_ERROR": "Check network connectivity or set a proxy via 'acsync init --proxy-url http://127.0.0.1:<port>'.",
    }
    return hints.get(code, "Run 'acsync doctor' to diagnose configuration and connectivity.")


def _emit_human_error(
    code: str,
    message: str,
    *,
    command: str,
    details: Mapping[str, Any] | None = None,
) -> None:
    lines = [f"[ERROR] ({code}) {message}"]
    if code == "SECRET_DETECTED" and isinstance(details, Mapping):
        findings = details.get("findings")
        if isinstance(findings, list):
            for item in findings[:5]:
                if isinstance(item, Mapping):
                    fpath = item.get("path", "")
                    line_no = item.get("line")
                    rule = item.get("rule", "")
                    reason = item.get("reason", "")
                    loc = f"{fpath}:{line_no}" if line_no else str(fpath)
                    lines.append(f"  - {loc} [{rule}] {reason}")
    hint = _error_hint(code, command)
    if hint:
        lines.append(f"Hint: {hint}")
    _write_stderr("\n".join(lines))


def _emit_human_success(
    command: str,
    data: Mapping[str, Any],
    warnings: Sequence[str],
    *,
    relay_prompt: str = "",
) -> None:
    for warn in warnings:
        _write_stderr(f"[WARN] {warn}")

    if command == "prompt":
        _write_stdout(str(data.get("prompt", "")))
        if data.get("copied"):
            _write_stderr("[OK] Copied relay prompt to clipboard.")
        return

    lines: list[str] = []

    if command == "init":
        action_word = "Created" if data.get("created") else "Updated"
        rclone_state = "found" if data.get("rclone_found") else "not found yet — run 'acsync install-rclone'"
        proxy_val = str(data.get("proxy_url", "") or "") or "direct"
        lines.extend([
            f"[OK] {action_word} configuration at {data.get('config_path')}",
            f"  Data dir    : {data.get('data_dir')}",
            f"  Drive root  : {data.get('drive_root_folder')} (remote: {data.get('remote_name')})",
            f"  rclone      : {data.get('rclone_exe')} ({rclone_state})",
            f"  Proxy       : {proxy_val}",
            "",
            "Next steps:",
        ])
        for idx, step in enumerate(data.get("next_steps", []), 1):
            lines.append(f"  {idx}. {step}")
    elif command == "install-rclone":
        status_note = "already installed" if data.get("already_present") else "downloaded & SHA-256 verified"
        lines.extend([
            f"[OK] rclone ready ({status_note})",
            f"  Executable  : {data.get('rclone_exe')}",
            f"  Version     : {data.get('version')}",
        ])
    elif command == "doctor":
        healthy = bool(data.get("healthy"))
        badge = "[OK]" if healthy else "[WARN]"
        summary = "HEALTHY" if healthy else "ISSUES DETECTED"
        lines.extend([
            f"{badge} Doctor summary: {summary}",
            f"  Config file : {data.get('config_path')}",
            f"  Data dir    : {data.get('data_dir')}",
            "",
            "Checks:",
        ])
        for chk in data.get("checks", []):
            if not isinstance(chk, Mapping):
                continue
            ok = bool(chk.get("ok"))
            tag = "[OK]  " if ok else "[FAIL]"
            name = str(chk.get("name", "")).ljust(12)
            detail = str(chk.get("detail", ""))
            fix = str(chk.get("fix", "") or "")
            lines.append(f"  {tag} {name}: {detail}")
            if fix:
                prefix = "Note" if ok else "Fix"
                lines.append(f"         {prefix}: {fix}")
    elif command == "status":
        th = data.get("token_health", {}) if isinstance(data.get("token_health"), Mapping) else {}
        tok_ok = bool(th.get("valid"))
        tok_err = str(th.get("error", "") or "")
        tok_str = "valid" if tok_ok else f"invalid{f' ({tok_err})' if tok_err else ''}"
        dm = data.get("daemon", {}) if isinstance(data.get("daemon"), Mapping) else {}
        dm_str = (
            f"running (PID {dm.get('pid')}, interval {dm.get('poll_interval_sec', '?')}s)"
            if dm.get("running")
            else "stopped"
        )
        projects = data.get("projects", []) if isinstance(data.get("projects"), list) else []
        accounts = data.get("accounts", []) if isinstance(data.get("accounts"), list) else []
        lines.extend([
            "[OK] antigravity-chrome-sync status",
            f"  Data dir    : {data.get('data_dir')}",
            f"  Config file : {data.get('config_path')}",
            f"  Drive root  : {data.get('drive_root_folder')}",
            f"  Drive token : {tok_str}",
            f"  Daemon      : {dm_str}",
            f"  Orca CLI    : {'available' if data.get('orca_available') else 'not detected (optional; using standard git worktree)'}",
            f"  Accounts    : {len(accounts)} whitelisted",
            f"  Projects    : {len(projects)} configured",
        ])
        for proj in projects:
            if isinstance(proj, Mapping):
                en_tag = "enabled" if proj.get("enabled", True) else "disabled"
                pending_cnt = len(proj.get("pending_worktrees", []) or [])
                lines.append(
                    f"    - {proj.get('name')} [{en_tag}] lease={proj.get('lease_state')} "
                    f"trigger={proj.get('trigger_mode')} pending={pending_cnt} path={proj.get('path')}"
                )
    elif command == "projects list":
        projects = data.get("projects", []) if isinstance(data.get("projects"), list) else []
        if not projects:
            lines.append("[INFO] No projects registered. Run: acsync projects add --name <name> --path <dir>")
        else:
            lines.append(f"[OK] Registered projects ({len(projects)}):")
            for proj in projects:
                if isinstance(proj, Mapping):
                    en_tag = "enabled" if proj.get("enabled", True) else "disabled"
                    pending_cnt = len(proj.get("pending_worktrees", []) or [])
                    lines.append(
                        f"  - {proj.get('name')} [{en_tag}] lease={proj.get('lease_state')} "
                        f"trigger={proj.get('trigger_mode')} pending={pending_cnt} -> {proj.get('path')}"
                    )
    elif command == "projects add":
        proj = data.get("project", {}) if isinstance(data.get("project"), Mapping) else {}
        lines.append(
            f"[OK] Added project '{proj.get('name')}' -> {proj.get('path')} "
            f"(trigger={proj.get('trigger_mode')}, hook_installed={data.get('hook_installed')})"
        )
    elif command == "projects toggle":
        proj = data.get("project", {}) if isinstance(data.get("project"), Mapping) else {}
        lines.append(
            f"[OK] Updated project '{proj.get('name')}' "
            f"(enabled={proj.get('enabled')}, trigger={proj.get('trigger_mode')}, "
            f"include_wip={proj.get('include_wip')}, bundle_all={proj.get('bundle_all_branches')})"
        )
    elif command == "projects remove":
        lines.append(
            f"[OK] Removed project '{data.get('project')}' ({data.get('projects_count', 0)} remaining)"
        )
    elif command == "accounts list":
        accounts = data.get("accounts", []) if isinstance(data.get("accounts"), list) else []
        if not accounts:
            lines.append("[INFO] No whitelisted accounts. Run: acsync accounts add --email <email>")
        else:
            lines.append(f"[OK] Whitelisted accounts ({len(accounts)}):")
            for acct in accounts:
                if isinstance(acct, Mapping):
                    synced = acct.get("synced_at") or "not synced yet"
                    lines.append(f"  - {acct.get('email')} (role={acct.get('role', 'writer')}, synced={synced})")
    elif command == "accounts add":
        acct = data.get("account", {}) if isinstance(data.get("account"), Mapping) else {}
        lines.append(
            f"[OK] Added account '{acct.get('email')}'. Run 'acsync accounts sync-perms' to apply Drive permissions."
        )
    elif command == "accounts remove":
        lines.append(
            f"[OK] Removed account '{data.get('removed')}'. Run 'acsync accounts sync-perms' to revoke on Drive."
        )
    elif command == "accounts sync-perms":
        added = data.get("added", []) if isinstance(data.get("added"), list) else []
        removed = data.get("removed", []) if isinstance(data.get("removed"), list) else []
        unchanged = data.get("unchanged", []) if isinstance(data.get("unchanged"), list) else []
        folders = data.get("synced_folders", []) if isinstance(data.get("synced_folders"), list) else []
        lines.append(
            f"[OK] Synced Drive permissions across {len(folders)} folder(s) "
            f"(added={len(added)}, removed={len(removed)}, unchanged={len(unchanged)})"
        )
    elif command == "push":
        commit_short = str(data.get("base_commit", "") or "")[:12] or "(none)"
        branch_lbl = str(data.get("branch", "") or "(snapshot)")
        lines.extend([
            f"[OK] Pushed capsule for project '{data.get('project')}'",
            f"  Bundle      : {data.get('bundle_name')}",
            f"  Mode        : {data.get('mode')} (branch: {branch_lbl}, commit: {commit_short})",
            f"  Files       : {data.get('file_count')} (include_wip: {data.get('wip_included')})",
            f"  Lease state : {data.get('lease_state')}",
        ])
        if relay_prompt:
            lines.extend([
                "",
                "--- Copy & Paste Relay Prompt (Web Gemini / Cloud Chrome AI) ---",
                relay_prompt,
                "--- End Relay Prompt ---",
            ])
    elif command == "pull":
        if data.get("dry_run"):
            pending = data.get("pending_files", []) if isinstance(data.get("pending_files"), list) else []
            lines.append(f"[OK] Pull dry-run: {len(pending)} pending return archive(s)")
            for item in pending:
                if isinstance(item, Mapping):
                    lines.append(f"  - [{item.get('project')}] {item.get('name')} ({item.get('modified_time')})")
        else:
            processed = data.get("processed", []) if isinstance(data.get("processed"), list) else []
            skipped = data.get("skipped_duplicates", []) if isinstance(data.get("skipped_duplicates"), list) else []
            lines.append(f"[OK] Pull complete: {len(processed)} applied, {len(skipped)} skipped")
            for item in processed:
                if isinstance(item, Mapping):
                    proj_name = item.get("project")
                    wt_path = item.get("worktree_path")
                    br = item.get("branch") or item.get("mode", "snapshot")
                    lines.append(f"  - [{proj_name}] {item.get('name')} -> {wt_path} ({br})")
                    lines.append(
                        f"    Merge when ready: acsync merge --project {proj_name} --worktree \"{wt_path}\" --cleanup"
                    )
    elif command == "merge":
        commit_short = str(data.get("merged_commit", "") or "")[:12]
        lines.append(
            f"[OK] Merged into '{data.get('target_branch') or 'project'}' for '{data.get('project')}' "
            f"(commit={commit_short}, cleaned_up={data.get('cleaned_up')}, lease={data.get('lease_state')})"
        )
    elif command == "cleanup-worktree":
        lines.append(
            f"[OK] Removed worktree '{data.get('worktree_path')}' for '{data.get('project')}' "
            f"(branch_deleted={data.get('branch_deleted')}, lease={data.get('lease_state')})"
        )
    elif command == "daemon start":
        if data.get("already_running"):
            lines.append(
                f"[OK] Daemon already running (PID {data.get('pid')}, interval={data.get('poll_interval_sec')}s)"
            )
        else:
            lines.append(
                f"[OK] Daemon started (PID {data.get('pid')}, interval={data.get('poll_interval_sec')}s)"
            )
    elif command == "daemon stop":
        was_running = bool(data.get("was_running", data.get("stopped", False)))
        lines.append(f"[OK] Daemon stopped (was_running={was_running})")
    elif command == "daemon status":
        if data.get("running"):
            lines.append(
                f"[OK] Daemon running (PID {data.get('pid')}, last_poll={data.get('last_poll_at') or 'pending'})"
            )
        else:
            lines.append("[OK] Daemon is stopped")
    elif command == "web":
        lines.append(f"[OK] Web server stopped ({data.get('host', '127.0.0.1')}:{data.get('port', 8765)})")
    else:
        lines.append(f"[OK] {command} completed")

    _write_stdout("\n".join(lines))


def _check_rclone_exists_strict(
    rclone_exe: str,
    repo_root: Path | None,
    *,
    data_dir: Path | None = None,
) -> bool:
    stripped = (rclone_exe or "").strip()
    if not stripped:
        return False
    candidate = Path(stripped).expanduser()
    if candidate.is_absolute():
        return candidate.is_file()
    if "/" in stripped or "\\" in stripped:
        return (repo_root / candidate).is_file() if repo_root is not None else candidate.is_file()
    if shutil.which(stripped):
        return True
    if stripped.lower() in {"rclone", "rclone.exe"} and data_dir is not None:
        exe_name = "rclone.exe" if os.name == "nt" else "rclone"
        if (Path(data_dir) / "bin" / exe_name).is_file():
            return True
    return (repo_root / candidate).is_file() if repo_root is not None else False


def _check_rclone_exists(
    rclone_exe: str,
    repo_root: Path | None,
    *,
    data_dir: Path | None = None,
) -> bool:
    if _check_rclone_exists_strict(rclone_exe, repo_root, data_dir=data_dir):
        return True
    if _is_default_bundled_rclone_path(rclone_exe):
        if data_dir is not None:
            exe_name = "rclone.exe" if os.name == "nt" else "rclone"
            if (Path(data_dir) / "bin" / exe_name).is_file():
                return True
        return _which_system_rclone() is not None
    return False


def _run_init_command(
    args: argparse.Namespace,
    *,
    config_path: Path,
    data_dir: Path,
    repo_root: Path | None,
    warnings: list[str],
) -> dict[str, Any]:
    data_dir.mkdir(parents=True, exist_ok=True)
    existed_before = config_path.is_file()

    if args.drive_root is not None and not str(args.drive_root).strip():
        raise _CliArgError("--drive-root must not be empty")
    if args.remote_name is not None and not str(args.remote_name).strip():
        raise _CliArgError("--remote-name must not be empty")

    explicit_proxy: str | None = None
    if args.proxy_url is not None:
        explicit_proxy = validate_proxy_url(args.proxy_url, path=config_path)

    def _apply_init(cfg: Config) -> None:
        if explicit_proxy is not None:
            cfg.proxy_url = explicit_proxy
        elif not cfg.proxy_url:
            env_proxy = detect_env_proxy()
            if env_proxy:
                try:
                    cfg.proxy_url = validate_proxy_url(env_proxy, path=config_path)
                except ConfigStoreError:
                    warnings.append(
                        f"Ignored invalid proxy URL from environment: {redact_secrets(env_proxy)}"
                    )

        if args.drive_root is not None:
            new_root = str(args.drive_root).strip()
            if cfg.drive_root_folder != new_root:
                cfg.drive_root_folder = new_root
                cfg.drive_root_folder_id = ""
        elif not cfg.drive_root_folder.strip():
            cfg.drive_root_folder = "antigravity-sync"

        if args.remote_name is not None:
            cfg.remote_name = str(args.remote_name).strip()
        elif not cfg.remote_name.strip():
            cfg.remote_name = "gdrive_master"

        if args.rclone_exe is not None:
            clean_exe = str(args.rclone_exe).strip()
            cfg.rclone_exe = clean_exe if clean_exe else resolve_default_rclone_exe(repo_root, data_dir=data_dir)
        elif (
            not cfg.rclone_exe.strip()
            or not existed_before
            or (
                _is_default_bundled_rclone_path(cfg.rclone_exe)
                and not _check_rclone_exists_strict(cfg.rclone_exe, repo_root, data_dir=data_dir)
            )
        ):
            cfg.rclone_exe = resolve_default_rclone_exe(repo_root, data_dir=data_dir)

        if not cfg.rclone_conf.strip():
            cfg.rclone_conf = str(resolve_default_rclone_conf(data_dir=data_dir, repo_root=repo_root))

    if args.force:
        with config_lock(config_path):
            fresh_cfg = default_config(repo_root, data_dir=data_dir)
            _apply_init(fresh_cfg)
            save_config(config_path, fresh_cfg)
            saved_cfg = fresh_cfg
    else:
        saved_cfg, _ = mutate_config(config_path, _apply_init, repo_root=repo_root)

    rclone_found = _check_rclone_exists(saved_cfg.rclone_exe, repo_root, data_dir=data_dir)
    if getattr(args, "install_rclone", False) and not rclone_found:
        from antigravity_chrome_sync.rclone_installer import install_managed_rclone

        inst = install_managed_rclone(
            data_dir=data_dir,
            proxy_url=saved_cfg.proxy_url,
            version="latest",
            force=False,
        )
        installed_exe = str(inst["rclone_exe"])

        def _bind_installed(cfg: Config) -> None:
            cfg.rclone_exe = installed_exe

        saved_cfg, _ = mutate_config(config_path, _bind_installed, repo_root=repo_root)
        rclone_found = True

    next_steps = [
        "acsync auth --open-browser",
        "acsync projects add --name <project> --path <repo-dir>",
        "acsync push --project <project>",
    ]
    if not rclone_found:
        next_steps.insert(0, "acsync install-rclone")

    return {
        "initialized": True,
        "created": not existed_before,
        "config_path": str(config_path),
        "data_dir": str(data_dir),
        "rclone_exe": saved_cfg.rclone_exe,
        "rclone_found": rclone_found,
        "rclone_conf": saved_cfg.rclone_conf,
        "remote_name": saved_cfg.remote_name,
        "drive_root_folder": saved_cfg.drive_root_folder,
        "proxy_url": saved_cfg.proxy_url,
        "next_steps": next_steps,
    }


def _persist_auth_overrides(
    args: argparse.Namespace,
    *,
    config_path: Path,
    repo_root: Path | None,
    validated_proxy: str | None,
) -> None:
    if not config_path.is_file():
        return
    has_override = any(
        val is not None
        for val in (
            validated_proxy,
            args.remote_name,
            args.rclone_conf,
            args.rclone_exe,
            args.client_id,
            args.client_secret,
        )
    )
    if not has_override:
        return

    def _apply_auth_cfg(cfg: Config) -> None:
        if validated_proxy is not None:
            cfg.proxy_url = validated_proxy
        if args.remote_name is not None and str(args.remote_name).strip():
            cfg.remote_name = str(args.remote_name).strip()
        if args.rclone_conf is not None and str(args.rclone_conf).strip():
            cfg.rclone_conf = str(Path(str(args.rclone_conf)).expanduser().resolve())
        if args.rclone_exe is not None and str(args.rclone_exe).strip():
            raw_exe = str(args.rclone_exe).strip()
            exe_cand = Path(raw_exe).expanduser()
            cfg.rclone_exe = str(exe_cand.resolve()) if exe_cand.is_file() else raw_exe
        if args.client_id is not None or args.client_secret is not None:
            cfg.oauth_client.client_id = (args.client_id or "").strip()
            cfg.oauth_client.client_secret = (args.client_secret or "").strip()

    mutate_config(config_path, _apply_auth_cfg, repo_root=repo_root)


def _build_auth_argv(
    args: argparse.Namespace,
    *,
    cli_data_dir: Any,
    cli_config_path: Any,
    data_dir: Path,
    config_path: Path,
) -> list[str]:
    auth_argv: list[str] = []
    if cli_data_dir is not None and str(cli_data_dir).strip():
        auth_argv.append(f"--data-dir={data_dir}")
    if cli_config_path is not None and str(cli_config_path).strip():
        auth_argv.append(f"--config={config_path}")
    if args.client_id is not None:
        auth_argv.append(f"--client-id={args.client_id}")
    if args.client_secret is not None:
        auth_argv.append(f"--client-secret={args.client_secret}")
    if args.rclone_conf is not None:
        auth_argv.append(f"--rclone-conf={args.rclone_conf}")
    if args.rclone_exe is not None:
        auth_argv.append(f"--rclone-exe={args.rclone_exe}")
    if args.remote_name is not None:
        auth_argv.append(f"--remote-name={args.remote_name}")
    if args.proxy_url is not None:
        auth_argv.append(f"--proxy-url={args.proxy_url}")
    if args.open_browser:
        auth_argv.append("--open-browser")
    return auth_argv


def main(argv: Sequence[str] | None = None) -> int:
    _configure_stdio_utf8()
    _normalize_process_env()

    input_argv = list(sys.argv[1:] if argv is None else argv)
    raw_argv = _normalize_hyphen_flag_values(input_argv)
    json_mode = _has_json_flag(raw_argv)
    pre_data_dir, pre_config_path, pre_cmd = _extract_pre_global_flags(raw_argv)

    repo_root = _detect_source_root()
    pre_resolved_data = resolve_data_dir(pre_data_dir, repo_root=repo_root)
    pre_resolved_cfg = resolve_config_path(pre_config_path, data_dir=pre_resolved_data, repo_root=repo_root)
    known_secrets = _collect_known_secrets(pre_resolved_cfg, repo_root)
    for cli_sec in _extract_cli_secrets(raw_argv):
        if cli_sec not in known_secrets:
            known_secrets.append(cli_sec)

    logger = StderrLogger(
        component="cli",
        stream=None if json_mode else io.StringIO(),
        extra_secrets=known_secrets,
    )

    command = pre_cmd

    try:
        parser = _build_parser()
        args = parser.parse_args(raw_argv)
        command = getattr(args, "command_str", pre_cmd)

        cli_data_dir = getattr(args, "data_dir", None)
        cli_config_path = getattr(args, "config", None)
        data_dir = resolve_data_dir(cli_data_dir, repo_root=repo_root)

        if cli_config_path is not None and str(cli_config_path).strip():
            explicit_cfg = Path(str(cli_config_path)).expanduser().resolve()
            if not explicit_cfg.is_file() and command != "init":
                msg = f"Config file not found: {explicit_cfg}"
                logger.log("cli_error", status="error", level="ERROR", message=msg)
                if json_mode:
                    _emit_json(
                        CliResult.failure(
                            command,
                            "CONFIG_NOT_FOUND",
                            msg,
                            details={"path": str(explicit_cfg)},
                        )
                    )
                else:
                    _emit_human_error("CONFIG_NOT_FOUND", msg, command=command)
                return 1
            config_path = explicit_cfg
        else:
            config_path = resolve_config_path(None, data_dir=data_dir, repo_root=repo_root)

        for secret in _collect_known_secrets(config_path, repo_root):
            if secret not in known_secrets:
                known_secrets.append(secret)
            logger.add_secret(secret)

        if command == "auth":
            from antigravity_chrome_sync import auth as auth_mod

            validated_auth_proxy: str | None = None
            if args.proxy_url is not None:
                validated_auth_proxy = validate_proxy_url(args.proxy_url, path=config_path)

            auth_argv = _build_auth_argv(
                args,
                cli_data_dir=cli_data_dir,
                cli_config_path=cli_config_path,
                data_dir=data_dir,
                config_path=config_path,
            )
            if not json_mode:
                auth_rc = auth_mod.main(auth_argv, repo_root=repo_root)
                if auth_rc == 0:
                    _persist_auth_overrides(
                        args,
                        config_path=config_path,
                        repo_root=repo_root,
                        validated_proxy=validated_auth_proxy,
                    )
                return auth_rc

            real_stderr = sys.stderr
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            tee_out = _RedactingTeeStream(real_stderr, out_buf, known_secrets)
            tee_err = _RedactingTeeStream(real_stderr, err_buf, known_secrets)
            auth_err_code: ErrorCode | None = None
            with contextlib.redirect_stdout(tee_out), contextlib.redirect_stderr(tee_err):
                if (
                    getattr(auth_mod.main, "__module__", "") == "antigravity_chrome_sync.auth"
                    and hasattr(auth_mod, "run_auth_flow")
                ):
                    auth_rc, auth_err_code = auth_mod.run_auth_flow(auth_argv, repo_root=repo_root)
                else:
                    auth_rc = auth_mod.main(auth_argv, repo_root=repo_root)
                tee_out.flush()
                tee_err.flush()

            for secret in _collect_known_secrets(config_path, repo_root):
                if secret not in known_secrets:
                    known_secrets.append(secret)
                logger.add_secret(secret)

            safe_out = redact_secrets(out_buf.getvalue().strip(), known_secrets)
            safe_err = redact_secrets(err_buf.getvalue().strip(), known_secrets)
            if auth_rc == 0:
                _persist_auth_overrides(
                    args,
                    config_path=config_path,
                    repo_root=repo_root,
                    validated_proxy=validated_auth_proxy,
                )
                _emit_json(
                    CliResult.success(
                        "auth",
                        data={"authorized": True, "output": safe_out},
                    )
                )
                return 0

            err_msg = safe_err or safe_out or "Google Drive OAuth authorization failed"
            fail_code: ErrorCode | str = (
                ErrorCode.RCLONE_NOT_FOUND
                if (
                    auth_err_code == ErrorCode.RCLONE_NOT_FOUND
                    or "rclone executable not found" in err_msg.lower()
                )
                else "DRIVE_AUTH_FAILED"
            )
            logger.log("cli_error", status="error", level="ERROR", message=err_msg)
            _emit_json(CliResult.failure("auth", fail_code, err_msg, details={}))
            return 1

        # Validate config & proxy_url upfront except for doctor and `init --force`
        loaded_cfg: Config | None = None
        if command != "doctor" and not (command == "init" and getattr(args, "force", False)):
            loaded_cfg = load_config(config_path, repo_root=repo_root)

        warnings: list[str] = []
        data: dict[str, Any] = {}
        relay_prompt = ""

        with logger.timed_step("cli_command", message=f"Executing '{command}'"):
            if command == "init":
                data = _run_init_command(
                    args,
                    config_path=config_path,
                    data_dir=data_dir,
                    repo_root=repo_root,
                    warnings=warnings,
                )
            elif command == "install-rclone":
                from antigravity_chrome_sync.rclone_installer import install_managed_rclone

                effective_proxy = (
                    validate_proxy_url(args.proxy_url, path=config_path)
                    if args.proxy_url is not None
                    else (
                        loaded_cfg.proxy_url
                        if (loaded_cfg is not None and loaded_cfg.proxy_url)
                        else (detect_env_proxy() or "")
                    )
                )
                data = install_managed_rclone(
                    data_dir=data_dir,
                    proxy_url=effective_proxy,
                    version=str(args.rclone_version or "latest"),
                    force=bool(args.force),
                )
                if config_path.is_file():
                    installed_exe = str(data["rclone_exe"])

                    def _update_exe(cfg: Config) -> None:
                        cfg.rclone_exe = installed_exe
                        if args.proxy_url is not None:
                            cfg.proxy_url = effective_proxy

                    mutate_config(config_path, _update_exe, repo_root=repo_root)
            elif command == "doctor":
                data = run_doctor(
                    config_path=config_path,
                    data_dir=data_dir,
                    repo_root=repo_root,
                    check_remote=not bool(args.offline),
                )
            elif command == "prompt":
                clean_project = _validate_project_name(args.project)
                cfg_for_prompt = loaded_cfg or load_config(config_path, repo_root=repo_root)
                if (
                    config_path.is_file()
                    and cfg_for_prompt.projects
                    and cfg_for_prompt.get_project(clean_project) is None
                ):
                    raise EngineError(
                        ErrorCode.PROJECT_NOT_FOUND,
                        f"Project '{clean_project}' not found",
                        details={"name": clean_project},
                    )
                proj_cfg = cfg_for_prompt.get_project(clean_project)
                st_for_prompt = load_state(data_dir / "state.json")
                ps_for_prompt = st_for_prompt.projects.get(clean_project)
                branch_for_prompt = ps_for_prompt.last_push_branch if ps_for_prompt else ""
                effective_task = (args.task or "").strip()
                if not effective_task and ps_for_prompt is not None:
                    effective_task = str(getattr(ps_for_prompt, "last_push_note", "") or "").strip()

                if proj_cfg is not None and Path(proj_cfg.path).expanduser().is_dir():
                    mode_for_prompt = (
                        "git-bundle" if is_git_repo(Path(proj_cfg.path).expanduser()) else "snapshot"
                    )
                elif (
                    ps_for_prompt is not None
                    and ps_for_prompt.last_push_at
                    and not ps_for_prompt.last_push_commit
                    and not ps_for_prompt.last_push_branch
                ):
                    mode_for_prompt = "snapshot"
                else:
                    mode_for_prompt = "git-bundle"

                wip_for_prompt = bool(proj_cfg.include_wip) if (proj_cfg is not None and mode_for_prompt == "git-bundle") else False
                prompt_text = _call_render_relay_prompt(
                    project_name=clean_project,
                    drive_root_folder=cfg_for_prompt.drive_root_folder,
                    bundle_name=f"{clean_project}-latest.zip",
                    branch=branch_for_prompt,
                    task=effective_task,
                    lang=args.lang,
                    mode=mode_for_prompt,
                    wip_included=wip_for_prompt,
                )
                copied = copy_to_clipboard(prompt_text) if args.copy else False
                if args.copy and not copied:
                    warnings.append("Failed to copy prompt to system clipboard.")
                data = {
                    "project": clean_project,
                    "lang": args.lang,
                    "mode": mode_for_prompt,
                    "copied": copied,
                    "prompt": prompt_text,
                }
            elif command == "web":
                if args.port < 0 or args.port > 65535:
                    raise _CliArgError(
                        f"Invalid --port value '{args.port}': must be between 0 and 65535"
                    )
                from antigravity_chrome_sync.web import run_web_server

                bound_info: dict[str, Any] = {"host": args.host, "port": args.port}

                def _on_web_listening(info: Mapping[str, Any]) -> None:
                    bound_info.update(info)
                    logger.log(
                        "web_listening",
                        status="info",
                        message=f"Web console listening on {info.get('url', '')}",
                        extra=dict(info),
                    )

                try:
                    web_res = run_web_server(
                        host=args.host,
                        port=args.port,
                        open_browser=False if json_mode else (not bool(args.no_browser)),
                        data_dir=data_dir,
                        config_path=config_path,
                        repo_root=repo_root,
                        out_stream=io.StringIO() if json_mode else None,
                        on_listening=_on_web_listening,
                    )
                except ValueError as exc:
                    raise _CliArgError(str(exc)) from exc
                data = (
                    dict(web_res)
                    if isinstance(web_res, Mapping)
                    else {**bound_info, "stopped": True}
                )
            else:
                engine = HandoffEngine(
                    config_path=config_path,
                    data_dir=data_dir,
                    repo_root=repo_root,
                    logger=logger,
                )
                if command == "status":
                    data = engine.get_status(check_token=True)
                elif command == "projects list":
                    data = engine.projects_list()
                elif command == "projects add":
                    data = engine.projects_add(
                        args.name,
                        args.path,
                        trigger_mode=args.trigger,
                        default_worktree=args.default_worktree,
                        bundle_all_branches=args.bundle_all,
                        include_wip=args.include_wip,
                        extra_excludes=args.exclude,
                    )
                elif command == "projects toggle":
                    data = engine.projects_toggle(
                        args.name,
                        enabled=args.enabled,
                        trigger_mode=args.trigger,
                        bundle_all_branches=args.bundle_all,
                        include_wip=args.include_wip,
                        default_worktree=args.default_worktree,
                    )
                elif command == "projects remove":
                    res = engine.projects_remove(args.name)
                    data = {
                        "removed": True,
                        "project": res.get("removed", args.name),
                        "projects_count": res.get("projects_count", 0),
                    }
                elif command == "accounts list":
                    data = engine.accounts_list()
                elif command == "accounts add":
                    data = engine.accounts_add(args.email)
                elif command == "accounts remove":
                    data = engine.accounts_remove(args.email)
                elif command == "accounts sync-perms":
                    res = engine.accounts_sync_perms(project_name=args.project)
                    sync_res = dict(res.get("sync_result", {}))
                    data = {
                        **sync_res,
                        "sync_result": sync_res,
                        "synced_folders": res.get("synced_folders", [sync_res.get("folder_id", "")]),
                        "accounts": res.get("accounts", []),
                    }
                elif command == "push":
                    res = engine.push(
                        args.project,
                        note=args.note,
                        include_wip=args.include_wip,
                        worktree_path=args.worktree,
                        bundle_all_branches=args.bundle_all,
                    )
                    drive_file = res.get("drive_file", {}) if isinstance(res.get("drive_file"), Mapping) else {}
                    branch_val = str(res.get("branch", res.get("source_branch", "")) or "")
                    bundle_name_val = str(
                        res.get("bundle_name") or drive_file.get("name") or f"{args.project}-latest.zip"
                    )
                    cfg_after = load_config(config_path, repo_root=repo_root)
                    relay_prompt = _call_render_relay_prompt(
                        project_name=str(res.get("project") or args.project),
                        drive_root_folder=cfg_after.drive_root_folder,
                        bundle_name=bundle_name_val,
                        branch=branch_val,
                        task=args.note,
                        lang=args.lang,
                        mode=str(res.get("mode", "git-bundle") or "git-bundle"),
                        wip_included=bool(res.get("wip_included", False)),
                    )
                    data = {
                        **res,
                        "branch": branch_val,
                        "bundle_name": bundle_name_val,
                        "relay_prompt": relay_prompt,
                    }
                elif command == "pull":
                    res = engine.pull(project_name=args.project, dry_run=args.dry_run)
                    data = _normalize_pull_data(res)
                    warnings = [str(w) for w in res.get("warnings", [])]
                elif command == "merge":
                    data = engine.merge_worktree(
                        args.project,
                        args.worktree,
                        target_branch=args.target_branch,
                        cleanup=args.cleanup,
                    )
                elif command == "cleanup-worktree":
                    data = engine.cleanup_worktree(
                        args.project,
                        args.worktree,
                        delete_branch=args.delete_branch,
                    )
                elif command == "daemon start":
                    if args.interval is not None and args.interval <= 0:
                        raise _CliArgError(
                            f"Invalid --interval value '{args.interval}': must be greater than 0"
                        )
                    data = start_daemon(
                        data_dir=data_dir,
                        config_path=config_path,
                        interval_sec=args.interval,
                        repo_root=repo_root,
                    )
                elif command == "daemon stop":
                    data = stop_daemon(
                        data_dir=data_dir,
                        config_path=config_path,
                        repo_root=repo_root,
                    )
                elif command == "daemon status":
                    data = get_daemon_status(
                        data_dir=data_dir,
                        config_path=config_path,
                        repo_root=repo_root,
                    )
                else:
                    raise _CliArgError(f"Unknown command: {command}")

        if json_mode:
            _emit_json(CliResult.success(command, data=data, warnings=warnings))
        else:
            _emit_human_success(command, data, warnings, relay_prompt=relay_prompt)
        return 0

    except _CliVersionExit:
        if json_mode:
            _emit_json(CliResult.success("version", data={"version": __version__}))
        else:
            _write_stdout(f"acsync {__version__}")
        return 0

    except _CliHelpExit as exc:
        help_text = str(exc.args[0]) if exc.args else ""
        if json_mode:
            _emit_json(CliResult.success(command, data={"help": help_text}))
        else:
            _write_stdout(help_text)
        return 0

    except _CliArgError as exc:
        safe_msg = redact_secrets(str(exc), known_secrets)
        logger.log("cli_arg_error", status="error", level="ERROR", message=safe_msg)
        if json_mode:
            _emit_json(CliResult.failure(command, "INVALID_ARGUMENT", safe_msg, details={}))
        else:
            _emit_human_error("INVALID_ARGUMENT", safe_msg, command=command)
        return 2

    except (
        EngineError,
        ConfigStoreError,
        DriveError,
        CapsuleError,
        OrcaError,
        DaemonError,
        SecurityError,
        ZipTraversalError,
    ) as exc:
        mapped_code, details = _map_error_code(exc, command)
        safe_msg = redact_secrets(str(exc), known_secrets)
        safe_details = _sanitize_value(details, known_secrets)
        logger.log(
            "cli_error",
            status="error",
            level="ERROR",
            message=f"{mapped_code}: {safe_msg}",
        )
        if json_mode:
            _emit_json(CliResult.failure(command, mapped_code, safe_msg, details=safe_details))
        else:
            _emit_human_error(
                mapped_code,
                safe_msg,
                command=command,
                details=safe_details if isinstance(safe_details, Mapping) else None,
            )
        return 1

    except KeyboardInterrupt:
        if command == "web":
            if json_mode:
                _emit_json(CliResult.success("web", data={"stopped": True}))
            else:
                _write_stdout("[OK] Web server stopped.")
            return 0
        safe_msg = "Interrupted by user"
        if json_mode:
            _emit_json(CliResult.failure(command, "INTERRUPTED", safe_msg, details={}))
        else:
            _emit_human_error("INTERRUPTED", safe_msg, command=command)
        return 130

    except Exception as exc:
        safe_msg = redact_secrets(f"Unexpected error: {exc}", known_secrets)
        logger.log("cli_internal_error", status="error", level="ERROR", message=safe_msg)
        if json_mode:
            _emit_json(CliResult.failure(command, "INTERNAL_ERROR", safe_msg, details={}))
        else:
            _emit_human_error("INTERNAL_ERROR", safe_msg, command=command)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = ["main"]
