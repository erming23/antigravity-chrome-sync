"""Hermetic stub `orca` CLI matching Orca 1.4.286 JSON schemas and backed by real git worktrees."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass
class FakeOrcaState:
    """Helper to initialize and inspect FAKE_ORCA_STATE JSON files from tests."""

    state_file: Path
    worktrees_root: Path

    def init(
        self,
        *,
        repos: list[dict[str, Any]] | None = None,
        mode: str = "ready",
    ) -> "FakeOrcaState":
        self.worktrees_root.mkdir(parents=True, exist_ok=True)
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "mode": mode,
            "worktrees_root": str(self.worktrees_root),
            "repos": repos or [],
            "worktrees": [],
        }
        self.state_file.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return self

    def register_repo(self, repo_path: Path, display_name: str | None = None, kind: str = "git") -> str:
        data = self.read()
        repo_id = str(uuid.uuid4())
        resolved = str(Path(repo_path).resolve())
        data["repos"].append(
            {
                "id": repo_id,
                "path": resolved,
                "displayName": display_name or Path(resolved).name,
                "kind": kind,
            }
        )
        self.state_file.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return repo_id

    def set_mode(self, mode: str) -> None:
        data = self.read()
        data["mode"] = mode
        self.state_file.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def read(self) -> dict[str, Any]:
        return json.loads(self.state_file.read_text(encoding="utf-8"))


def _log_orca(argv: list[str]) -> None:
    log_path = os.environ.get("FAKE_ORCA_LOG", "").strip()
    if not log_path:
        return
    p = Path(log_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"ts": time.time(), "argv": argv, "cwd": os.getcwd()}) + "\n")


def _load_state() -> dict[str, Any]:
    sf = os.environ.get("FAKE_ORCA_STATE", "").strip()
    if not sf or not Path(sf).is_file():
        return {"mode": "not_running", "repos": [], "worktrees": [], "worktrees_root": os.getcwd()}
    return json.loads(Path(sf).read_text(encoding="utf-8"))


def _save_state(data: dict[str, Any]) -> None:
    sf = os.environ.get("FAKE_ORCA_STATE", "").strip()
    if sf:
        Path(sf).write_text(json.dumps(data, indent=2), encoding="utf-8")


def _flag_value(args: list[str], name: str) -> str | None:
    for i, a in enumerate(args):
        if a == name and i + 1 < len(args):
            return args[i + 1]
        if a.startswith(name + "="):
            return a.split("=", 1)[1]
    return None


def _first_positional(args: list[str], value_flags: set[str]) -> str | None:
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            return args[i + 1] if i + 1 < len(args) else None
        if a in value_flags:
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return a
    return None


def _run_git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
    )


def _norm_path(p: str) -> str:
    try:
        return str(Path(p).resolve()).lower()
    except Exception:
        return p.lower()


def _find_repo(state: dict[str, Any], selector: str | None) -> dict[str, Any] | None:
    repos = state.get("repos", [])
    if not selector:
        cwd_norm = _norm_path(os.getcwd())
        for r in repos:
            if _norm_path(r["path"]) == cwd_norm:
                return r
        return repos[0] if len(repos) == 1 else None
    sel_norm = _norm_path(selector)
    for r in repos:
        if r["id"] == selector or r["displayName"] == selector or _norm_path(r["path"]) == sel_norm:
            return r
    return None


def _envelope(ok: bool, result: Any = None, error: dict[str, Any] | None = None) -> str:
    payload: dict[str, Any] = {
        "id": uuid.uuid4().hex,
        "ok": ok,
        "_meta": {"runtimeId": "fake-orca-runtime"},
    }
    if ok:
        payload["result"] = result
    else:
        payload["error"] = error or {"code": "UNKNOWN", "message": "error"}
    return json.dumps(payload)


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    _log_orca(args)
    state = _load_state()
    mode = os.environ.get("FAKE_ORCA_MODE", state.get("mode", "ready")).strip()

    if mode == "invalid_json":
        print("{invalid-json-from-orca")
        return 0

    if not args:
        print(_envelope(False, error={"code": "INVALID_ARGS", "message": "Missing command"}))
        return 2

    if args[0] == "status":
        if mode == "not_running":
            print(
                _envelope(
                    True,
                    {
                        "target": {"kind": "local"},
                        "app": {"running": False, "pid": None, "desktopWindowStatus": "closed"},
                        "runtime": {"state": "stopped", "reachable": False, "connectionState": "disconnected"},
                    },
                )
            )
            return 0
        if mode == "unreachable":
            print(
                _envelope(
                    True,
                    {
                        "target": {"kind": "local"},
                        "app": {"running": True, "pid": 12345, "desktopWindowStatus": "available"},
                        "runtime": {"state": "error", "reachable": False, "connectionState": "disconnected"},
                    },
                )
            )
            return 0
        print(
            _envelope(
                True,
                {
                    "target": {"kind": "local"},
                    "app": {"running": True, "pid": 12345, "desktopWindowStatus": "available"},
                    "runtime": {
                        "state": "ready",
                        "reachable": True,
                        "connectionState": "connected",
                        "runtimeId": "fake-orca-runtime",
                        "appVersion": "1.4.286",
                        "capabilities": ["worktree", "repo"],
                    },
                    "graph": {"state": "ready"},
                },
            )
        )
        return 0

    if len(args) >= 2 and args[0] == "repo" and args[1] == "list":
        if mode == "repo_not_registered":
            print(_envelope(True, {"repos": [], "repoIconIds": {}}))
            return 0
        print(_envelope(True, {"repos": state.get("repos", []), "repoIconIds": {}}))
        return 0

    if len(args) >= 2 and args[0] == "worktree" and args[1] == "list":
        repo_sel = _flag_value(args[2:], "--repo")
        wts = state.get("worktrees", [])
        if repo_sel:
            repo = _find_repo(state, repo_sel)
            if repo:
                wts = [w for w in wts if w["repoId"] == repo["id"]]
            else:
                wts = []
        print(_envelope(True, {"worktrees": wts}))
        return 0

    if len(args) >= 2 and args[0] == "worktree" and args[1] == "create":
        if mode in ("create_fail", "not_running", "unreachable"):
            print(_envelope(False, error={"code": "CREATE_FAILED", "message": f"Simulated Orca failure ({mode})"}))
            return 1
        name = (
            _flag_value(args[2:], "--name")
            or _first_positional(args[2:], {"--name", "--repo", "--project", "--base-branch", "--branch"})
            or f"wt-{uuid.uuid4().hex[:6]}"
        )
        repo_sel = _flag_value(args[2:], "--repo") or _flag_value(args[2:], "--project")
        base_branch = _flag_value(args[2:], "--base-branch")
        branch = _flag_value(args[2:], "--branch") or name
        repo = _find_repo(state, repo_sel)
        if repo is None:
            print(_envelope(False, error={"code": "REPO_NOT_FOUND", "message": f"Repo not registered: {repo_sel}"}))
            return 1

        repo_path = Path(repo["path"])
        wt_root = Path(state.get("worktrees_root") or repo_path.parent)
        wt_path = (wt_root / repo["displayName"] / name).resolve()
        wt_path.parent.mkdir(parents=True, exist_ok=True)

        # Check if branch already exists in repo
        branch_exists = _run_git(repo_path, "show-ref", "--verify", f"refs/heads/{branch}").returncode == 0
        if branch_exists:
            git_res = _run_git(repo_path, "worktree", "add", str(wt_path), branch)
        else:
            git_cmd = ["worktree", "add", "-b", branch, str(wt_path)]
            if base_branch:
                git_cmd.append(base_branch)
            git_res = _run_git(repo_path, *git_cmd)

        if git_res.returncode != 0:
            print(_envelope(False, error={"code": "GIT_WORKTREE_ERROR", "message": git_res.stderr.strip()}))
            return 1

        head_sha = _run_git(wt_path, "rev-parse", "HEAD").stdout.strip()
        wt_obj = {
            "id": f"{repo['id']}::{wt_path}",
            "instanceId": uuid.uuid4().hex,
            "repoId": repo["id"],
            "path": str(wt_path),
            "head": head_sha,
            "branch": branch,
            "isBare": False,
            "isMainWorktree": False,
            "displayName": name,
        }
        state.setdefault("worktrees", []).append(wt_obj)
        _save_state(state)
        print(_envelope(True, {"worktree": wt_obj, "catalogVersion": {"seq": 1}}))
        return 0

    if len(args) >= 2 and args[0] == "worktree" and args[1] == "rm":
        if mode in ("rm_fail", "not_running", "unreachable"):
            print(_envelope(False, error={"code": "RM_FAILED", "message": f"Simulated Orca rm failure ({mode})"}))
            return 1
        wt_sel = (
            _flag_value(args[2:], "--worktree")
            or _first_positional(args[2:], {"--worktree", "--repo", "--project"})
            or ""
        )
        force = "--force" in args[2:]
        del_branch = "--delete-branch" in args[2:]
        wts = state.get("worktrees", [])
        target_wt = None
        for w in wts:
            if w["id"] == wt_sel or _norm_path(w["path"]) == _norm_path(wt_sel):
                target_wt = w
                break
        if target_wt is None:
            print(_envelope(False, error={"code": "WORKTREE_NOT_FOUND", "message": f"Unknown worktree: {wt_sel}"}))
            return 1
        repo = _find_repo(state, target_wt["repoId"])
        repo_path = Path(repo["path"]) if repo else Path(target_wt["path"]).parent
        rm_args = ["worktree", "remove"]
        if force:
            rm_args.append("--force")
        rm_args.append(target_wt["path"])
        rm_res = _run_git(repo_path, *rm_args)
        if rm_res.returncode != 0:
            if not Path(target_wt["path"]).exists():
                _run_git(repo_path, "worktree", "prune")
            else:
                print(_envelope(False, error={"code": "GIT_RM_ERROR", "message": rm_res.stderr.strip()}))
                return 1
        if del_branch and target_wt.get("branch"):
            _run_git(repo_path, "branch", "-D", target_wt["branch"])
        state["worktrees"] = [w for w in wts if w["id"] != target_wt["id"]]
        _save_state(state)
        print(_envelope(True, {"removed": True, "catalogVersion": {"seq": 2}}))
        return 0

    print(_envelope(False, error={"code": "UNKNOWN_COMMAND", "message": f"Unsupported fake_orca args: {args}"}))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
