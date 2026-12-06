"""Unit tests for antigravity_chrome_sync.security."""

from __future__ import annotations

import io
import os
import stat
import subprocess
import zipfile
from pathlib import Path

import pytest

from antigravity_chrome_sync.security import (
    ZipTraversalError,
    collect_project_files,
    is_git_repo,
    safe_extract_zip,
    scan_sensitive_files,
)


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return proc.stdout.strip()


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.email", "tester@example.com")
    _git(repo, "config", "user.name", "Tester")


def test_collect_project_files_git_repo_gitignore_deleted_worktree_and_unicode(tmp_path: Path) -> None:
    repo = tmp_path / "git_proj"
    _init_git_repo(repo)
    (repo / ".gitignore").write_text("*.log\nbuild/\nsecret_dir/\n", encoding="utf-8")
    (repo / "main.py").write_text("print('hi')\n", encoding="utf-8")
    (repo / "中文模块.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "deleted_tracked.py").write_text("gone\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")

    # Deleted-but-tracked file must not crash collect_project_files
    (repo / "deleted_tracked.py").unlink()
    # Untracked allowed file + ignored files
    (repo / "new_untracked.py").write_text("y = 2\n", encoding="utf-8")
    (repo / "app.log").write_text("ignored\n", encoding="utf-8")
    (repo / "build").mkdir()
    (repo / "build" / "out.bin").write_bytes(b"\x00\x01")
    (repo / "secret_dir").mkdir()
    (repo / "secret_dir" / "a.txt").write_text("ignored\n", encoding="utf-8")

    assert is_git_repo(repo)
    files = collect_project_files(repo, extra_excludes=["*.tmp"])
    rels = {p.relative_to(repo).as_posix() for p in files}
    assert rels == {".gitignore", "main.py", "new_untracked.py", "中文模块.py"}

    # Verify Git worktree (.git is a pointer file, not a directory)
    wt_dir = tmp_path / "wt_proj"
    _git(repo, "worktree", "add", "-b", "wt-branch", str(wt_dir))
    assert (wt_dir / ".git").is_file()
    assert is_git_repo(wt_dir)
    wt_files = collect_project_files(wt_dir)
    wt_rels = {p.relative_to(wt_dir).as_posix() for p in wt_files}
    assert "main.py" in wt_rels
    assert "中文模块.py" in wt_rels


def test_collect_project_files_non_git_gitignore_and_extra_excludes(tmp_path: Path) -> None:
    proj = tmp_path / "plain_proj"
    proj.mkdir()
    (proj / ".gitignore").write_text(
        "# comment\n*.log\n!important.log\n/root_only.txt\ndist/\n**/cache/*.txt\n",
        encoding="utf-8",
    )
    (proj / "app.py").write_text("print(1)\n", encoding="utf-8")
    (proj / "debug.log").write_text("ignore\n", encoding="utf-8")
    (proj / "important.log").write_text("keep\n", encoding="utf-8")
    (proj / "root_only.txt").write_text("ignore at root\n", encoding="utf-8")
    (proj / "sub").mkdir()
    (proj / "sub" / "root_only.txt").write_text("keep in sub\n", encoding="utf-8")
    (proj / "sub" / "skip.bak").write_text("extra\n", encoding="utf-8")
    (proj / "sub" / "cache").mkdir()
    (proj / "sub" / "cache" / "x.txt").write_text("ignore\n", encoding="utf-8")
    (proj / "node_modules").mkdir()
    (proj / "node_modules" / "pkg.js").write_text("ignore\n", encoding="utf-8")
    (proj / ".secrets").mkdir()
    (proj / ".secrets" / "rclone.conf").write_text("ignore\n", encoding="utf-8")

    assert not is_git_repo(proj)
    files = collect_project_files(proj, extra_excludes=["*.bak"])
    rels = {p.relative_to(proj).as_posix() for p in files}
    assert rels == {".gitignore", "app.py", "important.log", "sub/root_only.txt"}


def test_scan_sensitive_files_filenames_whitelist_and_content(tmp_path: Path) -> None:
    proj = tmp_path / "sec_proj"
    proj.mkdir()
    (proj / ".secrets").mkdir()

    blocked_paths = [
        proj / "cert.pem",
        proj / "priv.key",
        proj / "keystore.p12",
        proj / "app.pfx",
        proj / "gcp-credentials.json",
        proj / ".secrets" / "rclone.conf",
        proj / ".env",
        proj / ".env.local",
        proj / ".env.production",
    ]
    for path in blocked_paths:
        path.write_text("placeholder\n", encoding="utf-8")

    findings_blocked = scan_sensitive_files(blocked_paths, proj)
    assert len(findings_blocked) == len(blocked_paths)
    assert all(f.rule == "blocked_filename" for f in findings_blocked)

    # Whitelisted template env files with benign values -> 0 findings
    safe_envs = [
        proj / ".env.example",
        proj / ".env.sample",
        proj / ".env.template",
    ]
    for path in safe_envs:
        path.write_text("API_KEY=your_key_here\n", encoding="utf-8")
    assert scan_sensitive_files(safe_envs, proj) == []

    # Whitelisted filename with actual secret content must still be flagged
    (proj / ".env.example").write_text("GOOGLE_KEY=AIzaSyDummyKey123456789012345\n", encoding="utf-8")
    poisoned_findings = scan_sensitive_files([proj / ".env.example"], proj)
    assert len(poisoned_findings) == 1
    assert poisoned_findings[0].rule == "token_pattern"
    assert "AIzaSyDummyKey123456789012345" not in poisoned_findings[0].snippet

    # Content secret rules + binary + oversized skip
    secret_src = proj / "leaked.py"
    raw_secrets = [
        "-----BEGIN RSA PRIVATE KEY-----",
        "AIzaSyDummyKey123456789012345",
        "sk-proj-1234567890abcdef123456",
        "ghp_1234567890abcdefghij123456",
        "ya29.a0AfH6SMDummyTokenValue12345",
        "1//0gDummyRefreshToken12345",
    ]
    secret_src.write_text(
        "\n".join([
            f"k0 = '{raw_secrets[0]}'",
            f"k1 = '{raw_secrets[1]}'",
            f"k2 = '{raw_secrets[2]}'",
            f"k3 = '{raw_secrets[3]}'",
            f"k4 = '{raw_secrets[4]}'",
            f'{{"refresh_token": "{raw_secrets[5]}"}}',
        ]),
        encoding="utf-8",
    )
    binary_file = proj / "blob.bin"
    binary_file.write_bytes(b"\x00\x01AIzaSyDummyKey123456789012345\x00")
    huge_file = proj / "huge.txt"
    huge_file.write_text("AIzaSyDummyKey123456789012345\n" * 100, encoding="utf-8")

    content_findings = scan_sensitive_files(
        [secret_src, binary_file, huge_file],
        proj,
        max_scan_bytes=512,
    )
    assert len(content_findings) == 6
    assert all(f.path == "leaked.py" and f.line is not None for f in content_findings)
    for f in content_findings:
        for raw in raw_secrets:
            assert raw not in f.snippet


def test_safe_extract_zip_benign_and_traversal_rejections(tmp_path: Path) -> None:
    benign_zip = tmp_path / "benign.zip"
    with zipfile.ZipFile(benign_zip, "w") as zf:
        zf.writestr("src/", "")
        zf.writestr("src/app.py", "print('ok')\n")
        zf.writestr("README.md", "# hi\n")

    dest_ok = tmp_path / "dest_ok"
    extracted = safe_extract_zip(benign_zip, dest_ok)
    assert sorted(p.relative_to(dest_ok).as_posix() for p in extracted) == ["README.md", "src/app.py"]
    assert (dest_ok / "src" / "app.py").read_text(encoding="utf-8") == "print('ok')\n"

    bad_entries = [
        "../evil.txt",
        "a/../../evil.txt",
        "/etc/passwd",
        "\\Windows\\win.ini",
        "C:\\evil.txt",
        "C:evil.txt",
        "\\\\attacker\\share\\evil.txt",
    ]
    for idx, bad_name in enumerate(bad_entries):
        bad_zip = tmp_path / f"bad_{idx}.zip"
        with zipfile.ZipFile(bad_zip, "w") as zf:
            # Put a valid file first to prove Pass-1 pre-validation writes ZERO files on failure
            zf.writestr("good_first.txt", "should not exist")
            zf.writestr(bad_name, "evil")
        dest_bad = tmp_path / f"dest_bad_{idx}"
        with pytest.raises(ZipTraversalError):
            safe_extract_zip(bad_zip, dest_bad)
        assert not (dest_bad / "good_first.txt").exists()

    # Zip symlink entry
    sym_zip = tmp_path / "symlink.zip"
    with zipfile.ZipFile(sym_zip, "w") as zf:
        info = zipfile.ZipInfo("evil_link")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, "/etc/passwd")
    with pytest.raises(ZipTraversalError):
        safe_extract_zip(sym_zip, tmp_path / "dest_sym")


def test_safe_extract_zip_rejects_existing_disk_symlink(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    zip_path = tmp_path / "normal.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("sub/file.txt", "hello")

    dest = tmp_path / "dest_disk_sym"
    dest.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    sub = dest / "sub"
    try:
        os.symlink(outside, sub, target_is_directory=True)
    except OSError:
        # Windows without Developer Mode / Admin privilege: simulate disk symlink via Path.is_symlink
        sub.mkdir()
        real_is_symlink = Path.is_symlink

        def fake_is_symlink(self: Path) -> bool:
            if self == sub.resolve():
                return True
            return real_is_symlink(self)

        monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

    with pytest.raises(ZipTraversalError):
        safe_extract_zip(zip_path, dest)


def test_scan_sensitive_files_redacts_secrets_crossing_col_120(tmp_path: Path) -> None:
    proj = tmp_path / "long_line_sec"
    proj.mkdir()

    pad = "a" * 104
    long_secrets = [
        ("aiza.txt", f"{pad} AIzaSyDummyKey123456789012345", "DummyKey123456789012345"),
        ("ya29.txt", f"{pad} ya29.a0AfH6SMDummyTokenValue12345", "a0AfH6SMDummyTokenValue12345"),
        ("sk.txt", f"{pad} sk-proj-1234567890abcdef123456", "1234567890abcdef123456"),
        ("ghp.txt", f"{pad} ghp_1234567890abcdefghij123456", "1234567890abcdefghij123456"),
        (
            "refresh.json",
            f'{{"pad":"{"a" * 80}", "refresh_token": "1//04SECRET_REFRESH_TOKEN_LONG_123456"}}',
            "1//04SECRET_REFRESH_TOKEN_LONG_123456",
        ),
    ]

    for fname, content, raw_secret in long_secrets:
        fpath = proj / fname
        fpath.write_text(content + "\n", encoding="utf-8")
        findings = scan_sensitive_files([fpath], proj)
        assert len(findings) == 1, f"Expected 1 finding for {fname}"
        snippet = findings[0].snippet
        assert len(snippet) <= 120
        # Ensure no prefix/tail of the secret payload leaks before truncation
        assert raw_secret[:6] not in snippet
        assert raw_secret not in snippet


def test_collect_and_scan_git_repo_extra_excludes_directory_patterns(tmp_path: Path) -> None:
    repo = tmp_path / "git_extra_dirs"
    _init_git_repo(repo)
    (repo / "app.py").write_text("print('app')\n", encoding="utf-8")
    (repo / "vendor").mkdir()
    (repo / "vendor" / "lib.py").write_text("SECRET='AIzaSyDummyKey123456789012345'\n", encoding="utf-8")
    (repo / "vendor" / "nested").mkdir()
    (repo / "vendor" / "nested" / "deep.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "sub").mkdir()
    (repo / "sub" / "vendor").mkdir()
    (repo / "sub" / "vendor" / "mod.py").write_text("y = 2\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")

    # Unanchored directory rule "vendor/" excludes both vendor/ and sub/vendor/ (matching non-Git)
    files_slash = collect_project_files(repo, extra_excludes=["vendor/"])
    assert {p.relative_to(repo).as_posix() for p in files_slash} == {"app.py"}

    # Bare directory name "vendor" also excludes files inside vendor directories
    files_bare = collect_project_files(repo, extra_excludes=["vendor"])
    assert {p.relative_to(repo).as_posix() for p in files_bare} == {"app.py"}

    # Root-anchored "/vendor/" excludes only top-level vendor/, keeping sub/vendor/mod.py
    files_anchored = collect_project_files(repo, extra_excludes=["/vendor/"])
    assert {p.relative_to(repo).as_posix() for p in files_anchored} == {"app.py", "sub/vendor/mod.py"}

    # scan_sensitive_files respects directory patterns in extra_excludes
    all_files = [repo / "app.py", repo / "vendor" / "lib.py"]
    assert scan_sensitive_files(all_files, repo, extra_excludes=["vendor/"]) == []
    assert len(scan_sensitive_files(all_files, repo, extra_excludes=[])) == 1


def test_parse_gitignore_lines_skips_malformed_regex_and_isolates_git_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Malformed bracket range [z-a] must not crash parse_gitignore_lines or collect_project_files
    draft = tmp_path / "DraftMalformedIgnore"
    draft.mkdir()
    (draft / ".gitignore").write_text("[z-a]\n*.log\n", encoding="utf-8")
    (draft / "a.txt").write_text("keep\n", encoding="utf-8")
    (draft / "b.log").write_text("ignore\n", encoding="utf-8")

    files = collect_project_files(draft, extra_excludes=["[z-a]", "*.tmp"])
    assert {p.relative_to(draft).as_posix() for p in files} == {".gitignore", "a.txt"}

    # 2. Inherited GIT_DIR pointing to another Git repo must not hijack is_git_repo(draft)
    other_repo = tmp_path / "OtherGit"
    _init_git_repo(other_repo)
    (other_repo / "x.py").write_text("x=1\n", encoding="utf-8")
    _git(other_repo, "add", "x.py")
    _git(other_repo, "commit", "-m", "init")

    monkeypatch.setenv("GIT_DIR", str(other_repo / ".git"))
    monkeypatch.setenv("GIT_WORK_TREE", str(other_repo))
    assert is_git_repo(draft) is False
    files_under_env = collect_project_files(draft)
    assert {p.relative_to(draft).as_posix() for p in files_under_env} == {".gitignore", "a.txt"}


def test_safe_extract_zip_and_collect_reject_ntfs_junction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    zip_root = tmp_path / "payload_root.zip"
    with zipfile.ZipFile(zip_root, "w") as zf:
        zf.writestr("escaped.txt", "pwned\n")

    zip_sub = tmp_path / "payload_sub.zip"
    with zipfile.ZipFile(zip_sub, "w") as zf:
        zf.writestr("sub/escaped.txt", "pwned\n")

    outside = tmp_path / "outside_target"
    outside.mkdir()

    if os.name == "nt":
        dest_j = tmp_path / "dest_junction"
        mk_root = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(dest_j), str(outside)],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
        )
        assert mk_root.returncode == 0, mk_root.stdout + mk_root.stderr
        from antigravity_chrome_sync.security import _is_reparse_point

        assert _is_reparse_point(dest_j) is True
        if hasattr(dest_j, "is_junction"):
            assert dest_j.is_junction() is True

        # Verify Python 3.10/3.11 fallback when Path.is_junction is absent
        with monkeypatch.context() as mp:
            mp.delattr(Path, "is_junction", raising=False)
            assert _is_reparse_point(dest_j) is True
            with pytest.raises(ZipTraversalError):
                safe_extract_zip(zip_root, dest_j)

        with pytest.raises(ZipTraversalError):
            safe_extract_zip(zip_root, dest_j)
        assert not (outside / "escaped.txt").exists()

        dest_parent = tmp_path / "dest_parent"
        dest_parent.mkdir()
        sub_j = dest_parent / "sub"
        mk_sub = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(sub_j), str(outside)],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
        )
        assert mk_sub.returncode == 0, mk_sub.stdout + mk_sub.stderr
        with pytest.raises(ZipTraversalError):
            safe_extract_zip(zip_sub, dest_parent)
        assert not (outside / "escaped.txt").exists()

        # collect_project_files must not follow junction directories
        plain = tmp_path / "PlainWithJunction"
        plain.mkdir()
        (plain / "safe.txt").write_text("ok\n", encoding="utf-8")
        (outside / "secret.txt").write_text("outside secret\n", encoding="utf-8")
        mk_collect = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(plain / "linked_out"), str(outside)],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
        )
        assert mk_collect.returncode == 0
        collected = collect_project_files(plain)
        assert {p.relative_to(plain).as_posix() for p in collected} == {"safe.txt"}
    else:
        dest_j = tmp_path / "dest_junction"
        dest_j.mkdir()
        real_is_junction = getattr(Path, "is_junction", None)

        def fake_is_junction(self: Path) -> bool:
            if self == dest_j:
                return True
            return bool(real_is_junction(self)) if callable(real_is_junction) else False

        monkeypatch.setattr(Path, "is_junction", fake_is_junction, raising=False)
        with pytest.raises(ZipTraversalError):
            safe_extract_zip(zip_root, dest_j)


def test_safe_extract_zip_zip_bomb_limits_spoofed_header_special_modes_and_windows_names(
    tmp_path: Path,
) -> None:
    # 1. max_entries limit rejected in Pass 1 before creating dest
    many_zip = tmp_path / "many.zip"
    with zipfile.ZipFile(many_zip, "w") as zf:
        for i in range(6):
            zf.writestr(f"f_{i}.txt", "x")
    dest_many = tmp_path / "dest_many"
    with pytest.raises(ZipTraversalError, match="max_entries"):
        safe_extract_zip(many_zip, dest_many, max_entries=5)
    assert not dest_many.exists()

    # 2. Declared file_size / total_bytes rejected in Pass 1
    big_zip = tmp_path / "big.zip"
    with zipfile.ZipFile(big_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("a.txt", "a" * 200)
        zf.writestr("b.txt", "b" * 200)
    dest_single = tmp_path / "dest_single"
    with pytest.raises(ZipTraversalError, match="max_single_file_bytes"):
        safe_extract_zip(big_zip, dest_single, max_single_file_bytes=100)
    assert not dest_single.exists()

    dest_total = tmp_path / "dest_total"
    with pytest.raises(ZipTraversalError, match="max_total_bytes"):
        safe_extract_zip(big_zip, dest_total, max_single_file_bytes=250, max_total_bytes=300)
    assert not dest_total.exists()

    # 3. Pass-2 streaming byte check catches spoofed ZipInfo.file_size=0 and cleans up extracted files
    spoof_zip = tmp_path / "spoof.zip"
    with zipfile.ZipFile(spoof_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("first_ok.txt", "ok")
        zf.writestr("bomb.txt", "")
    orig_zf_open = zipfile.ZipFile.open

    def _spoofed_open(self: zipfile.ZipFile, name: object, mode: str = "r", *args: object, **kwargs: object):  # type: ignore[no-untyped-def]
        fname = name.filename if isinstance(name, zipfile.ZipInfo) else str(name)
        if fname == "bomb.txt":
            return io.BytesIO(b"Z" * 1024)
        return orig_zf_open(self, name, mode, *args, **kwargs)  # type: ignore[arg-type]

    dest_spoof = tmp_path / "dest_spoof"
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(zipfile.ZipFile, "open", _spoofed_open)
        with pytest.raises(ZipTraversalError, match="max_single_file_bytes"):
            safe_extract_zip(spoof_zip, dest_spoof, max_single_file_bytes=256)
    assert not (dest_spoof / "first_ok.txt").exists()
    assert not (dest_spoof / "bomb.txt").exists()
    assert not dest_spoof.exists()

    # 4. Special Unix modes (FIFO, socket, char/block devices) rejected
    for mode_bits in (stat.S_IFIFO, stat.S_IFSOCK, stat.S_IFCHR, stat.S_IFBLK):
        sp_zip = tmp_path / f"special_{mode_bits}.zip"
        with zipfile.ZipFile(sp_zip, "w") as zf:
            info = zipfile.ZipInfo("special_entry")
            info.create_system = 3
            info.external_attr = (mode_bits | 0o600) << 16
            zf.writestr(info, "")
        with pytest.raises(ZipTraversalError):
            safe_extract_zip(sp_zip, tmp_path / f"dest_sp_{mode_bits}")

    # 5. Windows reserved device names & trailing dot/space segments rejected
    bad_win_entries = [
        "NUL",
        "nul.txt",
        "sub/CON.py",
        "PRN.md",
        "aux.json",
        "com1.log",
        "LPT9.tar.gz",
        ".git./config",
        "trailing./file.txt",
        "trailing /file.txt",
        "file.txt ",
        "file.txt.",
    ]
    for idx, entry_name in enumerate(bad_win_entries):
        wz = tmp_path / f"win_bad_{idx}.zip"
        with zipfile.ZipFile(wz, "w") as zf:
            zf.writestr(entry_name, "bad")
        dest_wz = tmp_path / f"dest_wz_{idx}"
        with pytest.raises(ZipTraversalError):
            safe_extract_zip(wz, dest_wz)
        assert not dest_wz.exists()


def test_credentials_source_code_not_falsely_blocked_and_utf16_bom_secrets_detected(
    tmp_path: Path,
) -> None:
    proj = tmp_path / "cred_proj"
    (proj / "src" / "auth").mkdir(parents=True)
    (proj / "ui").mkdir(parents=True)

    # Benign source code files with 'credentials' in name must NOT be blocked
    cred_py = proj / "src" / "auth" / "credentials.py"
    cred_py.write_text("class CredentialsManager:\n    pass\n", encoding="utf-8")
    cred_tsx = proj / "ui" / "CredentialsModal.tsx"
    cred_tsx.write_text("export function CredentialsModal() { return null; }\n", encoding="utf-8")
    assert scan_sensitive_files([cred_py, cred_tsx], proj) == []

    # Targeted credential config/data filenames ARE still blocked
    targeted_blocked = [
        proj / "credentials",
        proj / "service-credentials.json",
        proj / "db_credentials.yaml",
        proj / ".git-credentials",
        proj / "client_secret_oauth.json",
        proj / ".npmrc",
        proj / ".pypirc",
        proj / ".netrc",
        proj / "prod.tfvars",
        proj / "terraform.tfstate.backup",
        proj / "secrets.kdbx",
    ]
    for p in targeted_blocked:
        p.write_text("placeholder\n", encoding="utf-8")
    blocked_res = scan_sensitive_files(targeted_blocked, proj)
    assert len(blocked_res) == len(targeted_blocked)
    assert all(f.rule == "blocked_filename" for f in blocked_res)

    # Source file credentials.py WITH real secret content IS flagged by content scan
    gocspx_secret = "GOCSPX-AbCdEf1234567890XyZwVu"
    cred_py.write_text(f'CLIENT_SECRET = "{gocspx_secret}"\n', encoding="utf-8")
    py_findings = scan_sensitive_files([cred_py], proj)
    assert len(py_findings) == 1
    assert py_findings[0].rule == "token_pattern"
    assert gocspx_secret not in py_findings[0].snippet

    # UTF-16LE and UTF-16BE BOM files with secrets (including standalone 1// refresh token) are decoded & caught
    utf16le_file = proj / "powershell_env.ps1"
    utf16le_file.write_bytes(b"\xff\xfe" + f'$sec = "{gocspx_secret}"\r\n'.encode("utf-16-le"))

    standalone_rt = "1//0gStandaloneRefreshTokenValue123456"
    utf16be_file = proj / "be_notes.txt"
    utf16be_file.write_bytes(b"\xfe\xff" + f"REFRESH={standalone_rt}\n".encode("utf-16-be"))

    bom_findings = scan_sensitive_files([utf16le_file, utf16be_file], proj)
    assert len(bom_findings) == 2
    for f in bom_findings:
        assert gocspx_secret not in f.snippet
        assert standalone_rt not in f.snippet
