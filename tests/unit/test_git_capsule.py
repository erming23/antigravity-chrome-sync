"""Unit tests for antigravity_chrome_sync.git_capsule."""

from __future__ import annotations

import json
import subprocess
import zipfile
from pathlib import Path

import pytest

from antigravity_chrome_sync.drive_client import DriveFile
from antigravity_chrome_sync.git_capsule import (
    CapsuleError,
    build_capsule,
    inspect_return_zip,
    is_valid_branch_name,
    land_return_capsule,
    list_worktrees,
    resolve_git_common_dir,
    resolve_target_worktree,
    select_pending_return_files,
)
from antigravity_chrome_sync.models import ErrorCode
from antigravity_chrome_sync.orca_bridge import OrcaBridge
from antigravity_chrome_sync.security import SecurityError


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return proc.stdout.strip()


def _init_repo(repo: Path) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")
    (repo / ".gitignore").write_text("*.log\nignored_dir/\n", encoding="utf-8")
    (repo / "app.py").write_text("print('v1')\n", encoding="utf-8")
    (repo / "to_delete.txt").write_text("delete me later\n", encoding="utf-8")
    _git(repo, "add", ".gitignore", "app.py", "to_delete.txt")
    _git(repo, "commit", "-m", "init")
    return _git(repo, "rev-parse", "HEAD")


def _offline_orca_bridge() -> OrcaBridge:
    return OrcaBridge(
        runner=lambda c, t: subprocess.CompletedProcess(c, 1, '{"ok": false}', ""),
    )


def test_worktree_discovery_linked_detached_and_unborn(tmp_path: Path) -> None:
    repo = tmp_path / "MainRepo"
    _init_repo(repo)
    wt_linked = tmp_path / "WtLinked"
    wt_detached = tmp_path / "WtDetached"
    _git(repo, "worktree", "add", "-b", "feat/ui", str(wt_linked), "HEAD")
    _git(repo, "worktree", "add", "--detach", str(wt_detached), "HEAD")

    assert resolve_git_common_dir(wt_linked) == resolve_git_common_dir(repo)
    wts = list_worktrees(wt_linked)
    assert len(wts) == 3
    assert any(w.is_main and w.branch == "main" for w in wts)
    assert any(w.branch == "feat/ui" and not w.is_main for w in wts)
    assert any(w.is_detached for w in wts)

    # Resolve linked worktree even with forward slashes
    resolved = resolve_target_worktree(repo, explicit_worktree=str(wt_linked).replace("\\", "/"))
    assert resolved.branch == "feat/ui"

    with pytest.raises(CapsuleError) as exc:
        resolve_target_worktree(repo, explicit_worktree=str(tmp_path / "MissingWt"))
    assert exc.value.code == ErrorCode.WORKTREE_NOT_FOUND

    # Unborn repo
    unborn = tmp_path / "UnbornRepo"
    unborn.mkdir()
    _git(unborn, "init", "-b", "main")
    unborn_wts = list_worktrees(unborn)
    assert len(unborn_wts) == 1
    assert unborn_wts[0].is_unborn is True
    assert unborn_wts[0].head_commit == ""
    assert unborn_wts[0].branch == "main"


def test_build_capsule_security_preflight_blocks_secrets(tmp_path: Path) -> None:
    repo = tmp_path / "SecretRepo"
    _init_repo(repo)
    (repo / ".env").write_text("API_KEY=secret\n", encoding="utf-8")

    out_zip = tmp_path / "secret-latest.zip"
    with pytest.raises(SecurityError) as exc:
        build_capsule("SecretRepo", repo, out_zip)
    assert exc.value.code == ErrorCode.SECURITY_BLOCKED
    assert not out_zip.exists()

    # Replace .env with .env.example (safe), but embed a private key literal in code
    (repo / ".env").unlink()
    (repo / ".env.example").write_text("API_KEY=changeme\n", encoding="utf-8")
    (repo / "leak.py").write_text(
        'KEY = """-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"""\n',
        encoding="utf-8",
    )
    with pytest.raises(SecurityError) as exc2:
        build_capsule("SecretRepo", repo, out_zip)
    assert exc2.value.code == ErrorCode.SECURITY_BLOCKED
    assert not out_zip.exists()


def test_build_capsule_wip_does_not_mutate_working_tree_or_index(tmp_path: Path) -> None:
    repo = tmp_path / "WipRepo"
    _init_repo(repo)

    # Create staged, unstaged, untracked, deleted, and gitignored files
    (repo / "app.py").write_text("print('staged edit')\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    (repo / "app.py").write_text("print('unstaged edit')\n", encoding="utf-8")
    (repo / "untracked.txt").write_text("hello untracked\n", encoding="utf-8")
    (repo / "to_delete.txt").unlink()
    (repo / "debug.log").write_text("ignored log\n", encoding="utf-8")
    (repo / "ignored_dir").mkdir()
    (repo / "ignored_dir" / "cache.bin").write_text("ignored\n", encoding="utf-8")

    status_before = _git(repo, "status", "--porcelain")
    head_before = _git(repo, "rev-parse", "HEAD")

    out_zip = tmp_path / "WipRepo-latest.zip"
    built = build_capsule(
        "WipRepo",
        repo,
        out_zip,
        note="Please check WIP",
        include_wip=True,
    )
    assert built.mode == "git-bundle"
    assert built.wip_included is True
    assert built.wip_ref.startswith("refs/handoff/wip-")
    assert out_zip.is_file()

    # Working tree, real index, HEAD, and temporary ref must be clean/unchanged
    assert _git(repo, "status", "--porcelain") == status_before
    assert _git(repo, "rev-parse", "HEAD") == head_before
    all_refs = _git(repo, "for-each-ref", "--format=%(refname)")
    assert "refs/handoff/wip-" not in all_refs

    # Clone bundle and checkout WIP ref to verify all edits & deletions match
    extract_dir = tmp_path / "extracted"
    with zipfile.ZipFile(out_zip, "r") as zf:
        names = set(zf.namelist())
        assert "repo.bundle" in names
        assert "HANDOFF.md" in names
        assert ".handoff_context/PROJECT_TREE.txt" in names
        assert ".handoff_context/GIT_LOG.txt" in names
        assert ".handoff_context/GIT_STATUS.txt" in names
        assert ".handoff_context/MANIFEST.json" in names
        manifest = json.loads(zf.read(".handoff_context/MANIFEST.json").decode("utf-8"))
        assert manifest["wip_included"] is True
        assert manifest["note"] == "Please check WIP"
        zf.extractall(extract_dir)

    cloned = tmp_path / "gemini_clone"
    subprocess.run(
        ["git", "clone", str(extract_dir / "repo.bundle"), str(cloned)],
        check=True,
        capture_output=True,
    )
    _git(cloned, "fetch", str(extract_dir / "repo.bundle"), f"{built.wip_ref}:refs/heads/wip-start")
    _git(cloned, "checkout", "wip-start")
    assert (cloned / "app.py").read_text(encoding="utf-8") == "print('unstaged edit')\n"
    assert (cloned / "untracked.txt").read_text(encoding="utf-8") == "hello untracked\n"
    assert not (cloned / "to_delete.txt").exists()
    assert not (cloned / "debug.log").exists()
    assert not (cloned / "ignored_dir").exists()


def test_build_capsule_all_branches_and_unborn_wip(tmp_path: Path) -> None:
    repo = tmp_path / "MultiBranch"
    _init_repo(repo)
    _git(repo, "checkout", "-b", "feat/alpha")
    (repo / "alpha.txt").write_text("alpha\n", encoding="utf-8")
    _git(repo, "add", "alpha.txt")
    _git(repo, "commit", "-m", "alpha commit")
    _git(repo, "checkout", "main")

    out_zip = tmp_path / "MultiBranch-latest.zip"
    built = build_capsule("MultiBranch", repo, out_zip, bundle_all_branches=True)
    assert built.mode == "git-bundle"

    extract_dir = tmp_path / "mb_extract"
    with zipfile.ZipFile(out_zip, "r") as zf:
        zf.extract("repo.bundle", extract_dir)
    heads_out = subprocess.run(
        ["git", "bundle", "list-heads", str(extract_dir / "repo.bundle")],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert "refs/heads/main" in heads_out
    assert "refs/heads/feat/alpha" in heads_out

    # Unborn repo without WIP fails cleanly; with WIP succeeds
    unborn = tmp_path / "Unborn"
    unborn.mkdir()
    _git(unborn, "init", "-b", "main")
    (unborn / "draft.txt").write_text("first draft\n", encoding="utf-8")

    with pytest.raises(CapsuleError) as exc:
        build_capsule("Unborn", unborn, tmp_path / "u1.zip", include_wip=False)
    assert exc.value.code == ErrorCode.GIT_ERROR

    built_unborn = build_capsule("Unborn", unborn, tmp_path / "u2.zip", include_wip=True)
    assert built_unborn.wip_included is True
    assert (tmp_path / "u2.zip").is_file()
    assert _git(unborn, "status", "--porcelain") == "?? draft.txt"


def test_non_git_snapshot_build_and_return_landing(tmp_path: Path) -> None:
    draft = tmp_path / "DraftProj"
    draft.mkdir()
    (draft / ".gitignore").write_text("*.tmp\n", encoding="utf-8")
    (draft / "notes.md").write_text("# Notes\n", encoding="utf-8")
    (draft / "scratch.tmp").write_text("ignore me\n", encoding="utf-8")

    out_zip = tmp_path / "DraftProj-latest.zip"
    built = build_capsule("DraftProj", draft, out_zip, note="Draft snapshot")
    assert built.mode == "snapshot"
    assert built.file_count == 2

    with zipfile.ZipFile(out_zip, "r") as zf:
        names = set(zf.namelist())
        assert "notes.md" in names
        assert "scratch.tmp" not in names
        assert "HANDOFF.md" in names
        assert ".handoff_context/PROJECT_TREE.txt" in names
        assert ".handoff_context/MANIFEST.json" in names

    # Simulate Gemini returning modified snapshot wrapped in workspace/
    ret_zip = tmp_path / "DraftProj-from-gemini-20261205-120000.zip"
    with zipfile.ZipFile(ret_zip, "w") as zf:
        zf.writestr("workspace/notes.md", "# Notes updated by Gemini\n")
        zf.writestr("workspace/new_idea.py", "x = 1\n")
        zf.writestr("workspace/.env", "SECRET=should_be_filtered\n")

    inspection = inspect_return_zip(ret_zip, tmp_path / "stage_ng", "DraftProj")
    assert inspection.mode == "snapshot"
    pw, chained = land_return_capsule(
        draft,
        inspection,
        orca_bridge=_offline_orca_bridge(),
        bundle_file_id="fid-ng-1",
        bundle_name=ret_zip.name,
    )
    assert chained is False
    assert pw.branch == ""
    assert pw.mode == "snapshot"
    ret_dir = Path(pw.path)
    assert ret_dir.parent == draft / "_gemini_return"
    assert (ret_dir / "notes.md").read_text(encoding="utf-8") == "# Notes updated by Gemini\n"
    assert (ret_dir / "new_idea.py").read_text(encoding="utf-8") == "x = 1\n"
    assert not (ret_dir / ".env").exists()
    # Original user file untouched
    assert (draft / "notes.md").read_text(encoding="utf-8") == "# Notes\n"


def test_select_pending_return_files_and_path_traversal_guard(tmp_path: Path) -> None:
    files = [
        DriveFile(id="f-dir", name="applied", mime_type="application/vnd.google-apps.folder", modified_time="2026-12-05T10:00:00Z"),
        DriveFile(id="f-hid", name=".DS_Store", modified_time="2026-12-05T10:00:00Z"),
        DriveFile(id="f-lat", name="Demo-Latest.zip", modified_time="2026-12-05T10:05:00Z"),
        DriveFile(id="f-r2", name="demo-from-gemini-20261205-110000.zip", modified_time="2026-12-05T11:00:00Z"),
        DriveFile(id="f-r1", name="demo-from-gemini-20261205-103000.zip", modified_time="2026-12-05T10:30:00Z"),
        DriveFile(id="f-other", name="other-from-gemini-20261205-100000.zip", modified_time="2026-12-05T10:00:00Z"),
    ]
    selected = select_pending_return_files(files, "demo")
    assert [f.id for f in selected] == ["f-r1", "f-r2"]

    bad_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("../escape.txt", "pwn")
    with pytest.raises(CapsuleError) as exc:
        inspect_return_zip(bad_zip, tmp_path / "evil_stage", "demo")
    assert exc.value.code == ErrorCode.PATH_TRAVERSAL


def test_land_return_capsule_multi_round_fast_forward_chaining(tmp_path: Path) -> None:
    repo = tmp_path / "ChainRepo"
    base_sha = _init_repo(repo)
    bridge = _offline_orca_bridge()

    # Push initial capsule and simulate 2 offline rounds in a Gemini clone
    cap_zip = tmp_path / "ChainRepo-latest.zip"
    build_capsule("ChainRepo", repo, cap_zip)
    stage_init = tmp_path / "init_stage"
    with zipfile.ZipFile(cap_zip, "r") as zf:
        zf.extract("repo.bundle", stage_init)

    gemini_ws = tmp_path / "gemini_ws"
    subprocess.run(
        ["git", "clone", str(stage_init / "repo.bundle"), str(gemini_ws)],
        check=True,
        capture_output=True,
    )
    _git(gemini_ws, "config", "user.name", "Gemini")
    _git(gemini_ws, "config", "user.email", "gemini@example.com")

    # Round 1 commit -> return zip 1
    (gemini_ws / "app.py").write_text("print('round1')\n", encoding="utf-8")
    _git(gemini_ws, "add", "app.py")
    _git(gemini_ws, "commit", "-m", "round 1 change")
    _git(gemini_ws, "bundle", "create", str(tmp_path / "r1.bundle"), "HEAD")
    r1_zip = tmp_path / "ChainRepo-from-gemini-20261205-100000.zip"
    with zipfile.ZipFile(r1_zip, "w") as zf:
        zf.write(tmp_path / "r1.bundle", arcname="workspace/return.bundle")

    # Round 2 commit (strict descendant of Round 1) -> return zip 2
    (gemini_ws / "feature.py").write_text("def feat(): return 42\n", encoding="utf-8")
    _git(gemini_ws, "add", "feature.py")
    _git(gemini_ws, "commit", "-m", "round 2 change")
    _git(gemini_ws, "bundle", "create", str(tmp_path / "r2.bundle"), "HEAD")
    r2_zip = tmp_path / "ChainRepo-from-gemini-20261205-101000.zip"
    with zipfile.ZipFile(r2_zip, "w") as zf:
        zf.write(tmp_path / "r2.bundle", arcname="return.bundle")

    insp1 = inspect_return_zip(r1_zip, tmp_path / "s1", "ChainRepo")
    assert insp1.mode == "git-bundle"
    pw1, chained1 = land_return_capsule(
        repo,
        insp1,
        orca_bridge=bridge,
        last_push_commit=base_sha,
        last_push_branch="main",
        bundle_file_id="id-1",
        bundle_name=r1_zip.name,
        existing_pending=[],
    )
    assert chained1 is False
    assert pw1.summary.files_changed == 1
    assert len(pw1.summary.commits) == 1

    # Round 2 chains into pw1 when pw1 is clean/unedited
    insp2 = inspect_return_zip(r2_zip, tmp_path / "s2", "ChainRepo")
    pw2, chained2 = land_return_capsule(
        repo,
        insp2,
        orca_bridge=bridge,
        last_push_commit=base_sha,
        last_push_branch="main",
        bundle_file_id="id-2",
        bundle_name=r2_zip.name,
        existing_pending=[pw1],
    )
    assert chained2 is True
    assert pw2.path == pw1.path
    assert pw2.bundle_file_id == "id-2"
    assert pw2.summary.files_changed == 2
    assert len(pw2.summary.commits) == 2
    assert (Path(pw2.path) / "feature.py").is_file()


def test_snapshot_landing_filters_dotgit_dotsecrets_regular_files_and_cleans_up_on_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = tmp_path / "GitTarget"
    _init_repo(repo)
    draft = tmp_path / "DraftTarget"
    draft.mkdir()
    (draft / "existing.txt").write_text("keep\n", encoding="utf-8")

    ret_zip = tmp_path / "Proj-from-gemini-20261205-120500.zip"
    with zipfile.ZipFile(ret_zip, "w") as zf:
        zf.writestr("workspace/.git", "gitdir: /evil\n")
        zf.writestr("workspace/sub/.git", "gitdir: /evil-sub\n")
        zf.writestr("workspace/.secrets", "TOP_SECRET=1\n")
        zf.writestr("workspace/sub/.secrets", "SUB_SECRET=1\n")
        zf.writestr("workspace/.GIT", "gitdir: /evil-upper\n")
        zf.writestr("workspace/app.py", "print('safe v2')\n")

    # 1. Git repo snapshot landing: no PermissionError, no .git/.secrets copied
    insp_git = inspect_return_zip(ret_zip, tmp_path / "stage_git", "GitTarget")
    pw_git, chained = land_return_capsule(
        repo,
        insp_git,
        orca_bridge=_offline_orca_bridge(),
        bundle_file_id="fid-dotgit-g",
        bundle_name=ret_zip.name,
    )
    assert chained is False
    wt_dir = Path(pw_git.path)
    assert (wt_dir / "app.py").read_text(encoding="utf-8") == "print('safe v2')\n"
    assert "gitdir: /evil" not in (wt_dir / ".git").read_text(encoding="utf-8")
    assert not (wt_dir / "sub" / ".git").exists()
    assert not (wt_dir / ".secrets").exists()
    assert not (wt_dir / "sub" / ".secrets").exists()
    # Clean up worktree before testing partial failure
    _offline_orca_bridge().remove_worktree(
        repo, wt_dir, force=True, delete_branch=True, branch_name=pw_git.branch
    )

    # 2. Non-Git landing: no .git, sub/.git, or .secrets copied into _gemini_return/<ts>/
    insp_ng = inspect_return_zip(ret_zip, tmp_path / "stage_ng", "DraftTarget")
    pw_ng, _ = land_return_capsule(
        draft,
        insp_ng,
        orca_bridge=_offline_orca_bridge(),
        bundle_file_id="fid-dotgit-ng",
        bundle_name=ret_zip.name,
    )
    ret_dir = Path(pw_ng.path)
    assert (ret_dir / "app.py").read_text(encoding="utf-8") == "print('safe v2')\n"
    assert not (ret_dir / ".git").exists()
    assert not (ret_dir / "sub" / ".git").exists()
    assert not (ret_dir / ".secrets").exists()
    assert not (ret_dir / "sub" / ".secrets").exists()

    # 3. Post-create failure cleans up created worktree & branch (no orphan leaked)
    def _boom(*args: object, **kwargs: object) -> list[Path]:
        raise OSError("simulated disk error")

    monkeypatch.setattr("antigravity_chrome_sync.git_capsule._copy_sanitized_snapshot_files", _boom)
    with pytest.raises(OSError, match="simulated disk error"):
        land_return_capsule(
            repo,
            insp_git,
            orca_bridge=_offline_orca_bridge(),
            bundle_file_id="fid-fail",
            bundle_name=ret_zip.name,
        )
    assert len(list_worktrees(repo)) == 1
    branches = _git(repo, "for-each-ref", "--format=%(refname:short)", "refs/heads/")
    assert branches == "main"


def test_untrusted_manifest_source_branch_sanitized(tmp_path: Path) -> None:
    assert is_valid_branch_name("main") is True
    assert is_valid_branch_name("feat/ui-2") is True
    for bad in (
        "-b",
        "--force",
        "HEAD",
        "a..b",
        "a@{0}",
        "a\\b",
        "a b",
        "bad\nline",
        "foo.lock",
        "",
        "refs/heads/main",
        "refs/heads/feat/ok",
        "refs/heads/",
        "refs/tags/v1",
        "refs/remotes/origin/main",
    ):
        assert is_valid_branch_name(bad) is False

    repo = tmp_path / "BranchSanitizeRepo"
    _init_repo(repo)
    bridge = _offline_orca_bridge()

    # Snapshot return with malicious MANIFEST.json source_branch="-b"
    snap_zip = tmp_path / "BranchSanitizeRepo-from-gemini-20261205-121000.zip"
    with zipfile.ZipFile(snap_zip, "w") as zf:
        zf.writestr(
            "workspace/.handoff_context/MANIFEST.json",
            json.dumps({"version": 1, "source_branch": "-b"}),
        )
        zf.writestr("workspace/new_note.txt", "safe\n")

    insp_snap = inspect_return_zip(snap_zip, tmp_path / "stage_snap", "BranchSanitizeRepo")
    assert insp_snap.source_branch == ""

    pw_snap, _ = land_return_capsule(
        repo,
        insp_snap,
        orca_bridge=bridge,
        last_push_branch="",
        bundle_file_id="fid-snap-b",
        bundle_name=snap_zip.name,
    )
    assert pw_snap.source_branch == "main"
    assert pw_snap.branch.startswith("gemini/main-")
    bridge.remove_worktree(
        repo, Path(pw_snap.path), force=True, delete_branch=True, branch_name=pw_snap.branch
    )

    # Git-bundle return with malicious MANIFEST.json source_branch="-b"
    bundle_file = tmp_path / "ret.bundle"
    _git(repo, "bundle", "create", str(bundle_file), "HEAD")
    bnd_zip = tmp_path / "BranchSanitizeRepo-from-gemini-20261205-121100.zip"
    with zipfile.ZipFile(bnd_zip, "w") as zf:
        zf.write(bundle_file, arcname="workspace/return.bundle")
        zf.writestr(
            "workspace/.handoff_context/MANIFEST.json",
            json.dumps({"version": 1, "source_branch": "-b"}),
        )

    insp_bnd = inspect_return_zip(bnd_zip, tmp_path / "stage_bnd", "BranchSanitizeRepo")
    assert insp_bnd.source_branch == ""
    pw_bnd, _ = land_return_capsule(
        repo,
        insp_bnd,
        orca_bridge=bridge,
        last_push_branch="",
        bundle_file_id="fid-bnd-b",
        bundle_name=bnd_zip.name,
    )
    assert pw_bnd.source_branch == "main"
    assert pw_bnd.branch.startswith("gemini/main-")
    bridge.remove_worktree(
        repo, Path(pw_bnd.path), force=True, delete_branch=True, branch_name=pw_bnd.branch
    )

    # Snapshot return with full refs/heads/ prefix normalizes to short branch, while refs/tags/ is rejected
    ref_zip = tmp_path / "BranchSanitizeRepo-from-gemini-20261205-121200.zip"
    with zipfile.ZipFile(ref_zip, "w") as zf:
        zf.writestr(
            "workspace/.handoff_context/MANIFEST.json",
            json.dumps({"version": 1, "source_branch": "refs/heads/feat/ok"}),
        )
        zf.writestr("workspace/new_note.txt", "safe\n")
    insp_ref = inspect_return_zip(ref_zip, tmp_path / "stage_ref", "BranchSanitizeRepo")
    assert insp_ref.source_branch == "feat/ok"

    tag_zip = tmp_path / "BranchSanitizeRepo-from-gemini-20261205-121300.zip"
    with zipfile.ZipFile(tag_zip, "w") as zf:
        zf.writestr(
            "workspace/.handoff_context/MANIFEST.json",
            json.dumps({"version": 1, "source_branch": "refs/tags/v1"}),
        )
        zf.writestr("workspace/new_note.txt", "safe\n")
    insp_tag = inspect_return_zip(tag_zip, tmp_path / "stage_tag", "BranchSanitizeRepo")
    assert insp_tag.source_branch == ""


def test_build_capsule_ignores_inherited_git_dir_and_index_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = tmp_path / "MainRepo"
    main_sha = _init_repo(repo)
    wt_other = tmp_path / "WtOther"
    _git(repo, "worktree", "add", "-b", "feat/other", str(wt_other), "HEAD")
    (wt_other / "other_only.py").write_text("print('other')\n", encoding="utf-8")
    _git(wt_other, "add", "other_only.py")
    _git(wt_other, "commit", "-m", "other worktree commit")
    wt_sha = _git(wt_other, "rev-parse", "HEAD")
    assert wt_sha != main_sha

    # Dirty main repo slightly to exercise WIP temp index under hostile GIT_INDEX_FILE/GIT_DIR
    (repo / "wip_main.txt").write_text("main wip\n", encoding="utf-8")

    monkeypatch.setenv("GIT_DIR", str(repo / ".git" / "worktrees" / "WtOther"))
    monkeypatch.setenv("GIT_WORK_TREE", str(wt_other))
    monkeypatch.setenv("GIT_INDEX_FILE", str(repo / ".git" / "worktrees" / "WtOther" / "index"))
    monkeypatch.setenv("GIT_COMMON_DIR", str(repo / ".git"))

    out_zip = tmp_path / "MainRepo-latest.zip"
    built = build_capsule("MainRepo", repo, out_zip, include_wip=True)
    assert built.source_branch == "main"
    assert built.base_commit == main_sha
    assert built.wip_included is True

    with zipfile.ZipFile(out_zip, "r") as zf:
        tree_txt = zf.read(".handoff_context/PROJECT_TREE.txt").decode("utf-8")
        assert "wip_main.txt" in tree_txt
        assert "other_only.py" not in tree_txt
        wip_patch = zf.read(".handoff_context/WIP_DIFF.patch").decode("utf-8")
        assert "main wip" in wip_patch


def test_return_bundle_rejects_symlink_and_submodule_and_lands_non_git_bundle_at_root(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "SymGuardRepo"
    base_sha = _init_repo(repo)
    bridge = _offline_orca_bridge()

    # 1. Create a malicious return.bundle with a 120000 symlink entry
    evil_clone = tmp_path / "evil_sym_clone"
    subprocess.run(["git", "clone", str(repo), str(evil_clone)], check=True, capture_output=True)
    _git(evil_clone, "config", "user.name", "Attacker")
    _git(evil_clone, "config", "user.email", "attacker@example.com")
    blob_sha = subprocess.run(
        ["git", "-C", str(evil_clone), "hash-object", "-w", "--stdin"],
        input=b"/etc/passwd",
        capture_output=True,
        check=True,
    ).stdout.decode("ascii").strip()
    _git(evil_clone, "update-index", "--add", "--cacheinfo", f"120000,{blob_sha},evil_symlink")
    _git(evil_clone, "commit", "-m", "add symlink")
    sym_bundle = tmp_path / "sym_return.bundle"
    _git(evil_clone, "bundle", "create", str(sym_bundle), "HEAD")
    sym_zip = tmp_path / "SymGuardRepo-from-gemini-20261206-100000.zip"
    with zipfile.ZipFile(sym_zip, "w") as zf:
        zf.write(sym_bundle, arcname="return.bundle")

    insp_sym = inspect_return_zip(sym_zip, tmp_path / "stage_sym", "SymGuardRepo")
    with pytest.raises(CapsuleError) as sym_exc:
        land_return_capsule(
            repo,
            insp_sym,
            orca_bridge=bridge,
            last_push_commit=base_sha,
            last_push_branch="main",
            bundle_file_id="fid-sym",
            bundle_name=sym_zip.name,
        )
    assert sym_exc.value.code == ErrorCode.SECURITY_BLOCKED
    assert "symlink" in sym_exc.value.message.lower()
    assert "refs/handoff/incoming" not in _git(repo, "for-each-ref", "--format=%(refname)")
    assert len(list_worktrees(repo)) == 1

    # Non-Git project receiving the same symlink return.bundle ALSO rejects it and cleans up
    draft = tmp_path / "DraftBundleProj"
    draft.mkdir()
    (draft / "app.py").write_text("print('v0')\n", encoding="utf-8")
    with pytest.raises(CapsuleError) as ng_sym_exc:
        land_return_capsule(draft, insp_sym, orca_bridge=bridge, bundle_name=sym_zip.name)
    assert ng_sym_exc.value.code == ErrorCode.SECURITY_BLOCKED
    assert list((draft / "_gemini_return").iterdir()) == []

    # 2. Create a malicious return.bundle with a 160000 gitlink/submodule entry
    sub_clone = tmp_path / "evil_sub_clone"
    subprocess.run(["git", "clone", str(repo), str(sub_clone)], check=True, capture_output=True)
    _git(sub_clone, "config", "user.name", "Attacker")
    _git(sub_clone, "config", "user.email", "attacker@example.com")
    _git(sub_clone, "update-index", "--add", "--cacheinfo", f"160000,{base_sha},evil_submodule")
    _git(sub_clone, "commit", "-m", "add gitlink")
    sub_bundle = tmp_path / "sub_return.bundle"
    _git(sub_clone, "bundle", "create", str(sub_bundle), "HEAD")
    sub_zip = tmp_path / "SymGuardRepo-from-gemini-20261206-100500.zip"
    with zipfile.ZipFile(sub_zip, "w") as zf:
        zf.write(sub_bundle, arcname="return.bundle")

    insp_sub = inspect_return_zip(sub_zip, tmp_path / "stage_sub", "SymGuardRepo")
    with pytest.raises(CapsuleError) as sub_exc:
        land_return_capsule(
            repo,
            insp_sub,
            orca_bridge=bridge,
            last_push_commit=base_sha,
            last_push_branch="main",
            bundle_file_id="fid-sub",
            bundle_name=sub_zip.name,
        )
    assert sub_exc.value.code == ErrorCode.SECURITY_BLOCKED
    assert "submodule" in sub_exc.value.message.lower() or "gitlink" in sub_exc.value.message.lower()

    # 3. Valid return.bundle landed onto a non-Git directory extracts sanitized files at target_dir root (not repo/)
    good_clone = tmp_path / "good_ng_clone"
    subprocess.run(["git", "clone", str(repo), str(good_clone)], check=True, capture_output=True)
    _git(good_clone, "config", "user.name", "Cloud AI")
    _git(good_clone, "config", "user.email", "cloud@example.com")
    (good_clone / "app.py").write_text("print('from bundle')\n", encoding="utf-8")
    (good_clone / ".env").write_text("LEAK=1\n", encoding="utf-8")
    (good_clone / "HANDOFF.md").write_text("# Cloud handoff summary\n", encoding="utf-8")
    _git(good_clone, "add", "-f", "app.py", ".env", "HANDOFF.md")
    _git(good_clone, "commit", "-m", "bundle update")
    good_bundle = tmp_path / "good_ng.bundle"
    _git(good_clone, "bundle", "create", str(good_bundle), "HEAD")
    good_zip = tmp_path / "DraftBundleProj-from-gemini-20261206-101000.zip"
    with zipfile.ZipFile(good_zip, "w") as zf:
        zf.write(good_bundle, arcname="return.bundle")
        zf.writestr("HANDOFF.md", "# Outer handoff\n")

    insp_good = inspect_return_zip(good_zip, tmp_path / "stage_good_ng", "DraftBundleProj")
    pw_ng, _ = land_return_capsule(draft, insp_good, orca_bridge=bridge, bundle_name=good_zip.name)
    landed_root = Path(pw_ng.path)
    assert (landed_root / "app.py").read_text(encoding="utf-8") == "print('from bundle')\n"
    assert not (landed_root / "repo").exists()
    assert not (landed_root / ".git").exists()
    assert not (landed_root / ".env").exists()
    assert not (landed_root / "HANDOFF.md").exists()


def test_gemini_branch_df_conflict_handoff_skip_committed_secret_and_subdir_hint(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "EdgeRepo"
    base_sha = _init_repo(repo)
    bridge = _offline_orca_bridge()

    # 1. Subdirectory inside Git repo gives clear hint in resolve_target_worktree
    subdir = repo / "nested_pkg"
    subdir.mkdir()
    with pytest.raises(CapsuleError) as sub_err:
        resolve_target_worktree(subdir)
    assert sub_err.value.code == ErrorCode.WORKTREE_NOT_FOUND
    assert "subdirectory" in sub_err.value.message.lower()
    assert "projects add --path" in sub_err.value.message

    # 2. Existing branch named 'gemini' does not cause D/F conflict; snapshot without .handoff_context skips HANDOFF.md
    _git(repo, "branch", "gemini", base_sha)
    snap_zip = tmp_path / "EdgeRepo-from-gemini-20261206-110000.zip"
    with zipfile.ZipFile(snap_zip, "w") as zf:
        zf.writestr("workspace/app.py", "print('df safe')\n")
        zf.writestr("workspace/HANDOFF.md", "# Gemini summary that should not pollute repo\n")

    insp = inspect_return_zip(snap_zip, tmp_path / "stage_df", "EdgeRepo")
    pw, _ = land_return_capsule(
        repo,
        insp,
        orca_bridge=bridge,
        last_push_commit=base_sha,
        last_push_branch="main",
        bundle_file_id="fid-df",
        bundle_name=snap_zip.name,
    )
    assert pw.branch.startswith("gemini-main-")
    assert not (Path(pw.path) / "HANDOFF.md").exists()
    assert (Path(pw.path) / "app.py").read_text(encoding="utf-8") == "print('df safe')\n"
    bridge.remove_worktree(repo, Path(pw.path), force=True, delete_branch=True, branch_name=pw.branch)

    # 3. select_pending_return_files skips traversal / separator / colon / control-char names
    bad_drive_files = [
        DriveFile(id="bad-1", name="../EdgeRepo-from-gemini-20261206-110000.zip"),
        DriveFile(id="bad-2", name="EdgeRepo-from-gemini-..20261206.zip"),
        DriveFile(id="bad-3", name="sub/EdgeRepo-from-gemini-20261206-110000.zip"),
        DriveFile(id="bad-4", name="sub\\EdgeRepo-from-gemini-20261206-110000.zip"),
        DriveFile(id="bad-5", name="EdgeRepo-from-gemini-20261206:stream.zip"),
        DriveFile(id="bad-6", name="EdgeRepo-from-gemini-20261206\n110000.zip"),
        DriveFile(id="ok-1", name="EdgeRepo-from-gemini-20261206-110000.zip"),
    ]
    assert [f.id for f in select_pending_return_files(bad_drive_files, "EdgeRepo")] == ["ok-1"]

    # 4. HANDOFF.md uses ../return.bundle matching cd workspace
    cap_ok = build_capsule("EdgeRepo", repo, tmp_path / "EdgeRepo-latest.zip")
    with zipfile.ZipFile(cap_ok.zip_path, "r") as zf:
        handoff_md = zf.read("HANDOFF.md").decode("utf-8")
    assert "git bundle create ../return.bundle HEAD" in handoff_md

    # 5. Committed .env in HEAD deleted in uncommitted working tree is STILL blocked when include_wip=False
    (repo / ".env").write_text("DB_PASS=committed_secret\n", encoding="utf-8")
    _git(repo, "add", "-f", ".env")
    _git(repo, "commit", "-m", "accidentally committed dotenv")
    (repo / ".env").unlink()  # Deleted in working tree, still in HEAD!
    with pytest.raises(SecurityError) as head_sec:
        build_capsule("EdgeRepo", repo, tmp_path / "leak.zip", include_wip=False)
    assert head_sec.value.code == ErrorCode.SECURITY_BLOCKED
    assert any(f.path == ".env" for f in head_sec.value.findings)


def test_bundle_all_branches_excludes_git_stash_and_preserves_wip_ref(tmp_path: Path) -> None:
    repo = tmp_path / "StashSafeRepo"
    _init_repo(repo)

    # Stash an untracked .env secret -> must NEVER be bundled into repo.bundle
    (repo / ".env").write_text("OPENAI_API_KEY=sk-proj-StashedSecret1234567890\n", encoding="utf-8")
    _git(repo, "stash", "push", "-u", "-m", "private local stash")
    assert not (repo / ".env").exists()

    # Add an uncommitted safe WIP edit as well
    (repo / "wip_feature.py").write_text("WIP_OK = True\n", encoding="utf-8")

    cap = build_capsule(
        "StashSafeRepo",
        repo,
        tmp_path / "stash_safe.zip",
        include_wip=True,
        bundle_all_branches=True,
    )
    assert cap.wip_included is True
    assert cap.wip_ref.startswith("refs/handoff/wip-")

    ext_dir = tmp_path / "ext_bundle"
    ext_dir.mkdir()
    with zipfile.ZipFile(cap.zip_path, "r") as zf:
        zf.extract("repo.bundle", ext_dir)
    heads_out = _git(repo, "bundle", "list-heads", str(ext_dir / "repo.bundle"))
    assert "refs/stash" not in heads_out
    assert "refs/heads/main" in heads_out
    assert cap.wip_ref in heads_out
