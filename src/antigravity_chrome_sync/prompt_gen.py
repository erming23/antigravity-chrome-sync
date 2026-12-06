"""Relay prompt generator and clipboard helper for Web Gemini / Cloud Chrome AI."""

from __future__ import annotations

import os
import subprocess
import sys

DEFAULT_DRIVE_ROOT_FOLDER = "antigravity-sync"
ZH_TASK_PLACEHOLDER = "[在此填写你的具体开发/修复任务需求]"
EN_TASK_PLACEHOLDER = "[Describe your specific coding or bugfix task here]"


def render_relay_prompt(
    *,
    project_name: str,
    drive_root_folder: str = DEFAULT_DRIVE_ROOT_FOLDER,
    bundle_name: str = "",
    branch: str = "",
    task: str = "",
    lang: str = "zh",
    mode: str = "git-bundle",
    wip_included: bool = False,
) -> str:
    """Render a copy-pasteable relay prompt for Web Gemini / Cloud Chrome AI."""
    clean_project = (project_name or "").strip()
    if not clean_project:
        raise ValueError("project_name must not be empty")

    clean_root = (drive_root_folder or "").strip().strip("/") or DEFAULT_DRIVE_ROOT_FOLDER
    effective_bundle = (bundle_name or "").strip() or f"{clean_project}-latest.zip"
    latest_zip = f"{clean_project}-latest.zip"
    return_glob = f"{clean_project}-from-gemini-*.zip"
    return_template = f"{clean_project}-from-gemini-<YYYYMMDD-HHMMSS>.zip"
    drive_folder_path = f"{clean_root}/{clean_project}/"
    clean_branch = (branch or "").strip()
    clean_task = (task or "").strip()
    is_snapshot = (mode or "git-bundle").strip().lower() == "snapshot"

    lang_norm = (lang or "zh").strip().lower()
    if lang_norm.startswith("zh"):
        effective_lang = "zh"
    elif lang_norm.startswith("en"):
        effective_lang = "en"
    else:
        raise ValueError(f"Unsupported lang {lang!r}: expected 'zh' or 'en'")

    if effective_lang == "zh":
        branch_line = f"（来源分支：`{clean_branch}`）" if clean_branch else ""
        bundle_hint = (
            f"`{effective_bundle}`"
            if effective_bundle == latest_zip
            else f"`{effective_bundle}`（默认基线包 `{latest_zip}`）"
        )
        task_body = clean_task if clean_task else ZH_TASK_PLACEHOLDER
        if is_snapshot:
            return (
                f"请在沙盒环境中接力开发 Google Drive 共享项目 `{clean_project}`（目录快照模式），严格按以下步骤执行：\n\n"
                f"1. **定位云盘胶囊（多轮离线优先检查）**\n"
                f"   - 打开 Google Drive 目录：`{drive_folder_path}`。\n"
                f"   - 先检查该目录下（不含 `applied/` 子目录）是否存在更新的、尚未归档的 `{return_glob}`：\n"
                f"     - 若存在更新的 `{return_glob}`，请基于时间最新的一份继续接力；\n"
                f"     - 否则下载并解压 {bundle_hint}。\n\n"
                f"2. **读取上下文并查看目录快照**\n"
                f"   - 阅读解压根目录的 `HANDOFF.md` 以及 `.handoff_context/`（含 `MANIFEST.json`、`PROJECT_TREE.txt`）。\n"
                f"   - 当前项目为纯目录快照归档（无 Git bundle），请直接在解压后的项目目录中编辑源码与文档。\n\n"
                f"3. **本次任务需求**\n"
                f"   {task_body}\n\n"
                f"4. **验证并回传快照归档包**\n"
                f"   - 运行项目相关测试与检查，确认功能正常且未引入任何密钥/凭据文件（如 `.env`、`.secrets/`、私钥、Token）。\n"
                f"   - 更新 `HANDOFF.md`（简述改动文件与验证结果），将修改后的项目文件与 `HANDOFF.md` 打包为 `{return_template}`（UTC 时间戳）。\n"
                f"   - 将 `{return_template}` 保存回同一个 Google Drive 目录 `{drive_folder_path}`。**严禁覆盖 `{latest_zip}`，严禁删除或移入回收站任何已有文件。**"
            )
        wip_extra_zh = (
            "（注意：本次胶囊已包含未提交 WIP 改动 `refs/handoff/wip-*`，务必检出后再修改！）"
            if wip_included
            else ""
        )
        return (
            f"请在沙盒环境中接力开发 Google Drive 共享项目 `{clean_project}`{branch_line}，严格按以下步骤执行：\n\n"
            f"1. **定位云盘胶囊（多轮离线优先检查）**\n"
            f"   - 打开 Google Drive 目录：`{drive_folder_path}`。\n"
            f"   - 先检查该目录下（不含 `applied/` 子目录）是否存在更新的、尚未归档的 `{return_glob}`：\n"
            f"     - 若存在更新的 `{return_glob}`，请基于时间最新的一份继续接力；\n"
            f"     - 否则下载并解压 {bundle_hint}。\n\n"
            f"2. **读取上下文并解包代码仓**\n"
            f"   - 阅读胶囊根目录的 `HANDOFF.md` 以及 `.handoff_context/`（含 `MANIFEST.json`、`PROJECT_TREE.txt`、`GIT_LOG.txt`、`GIT_STATUS.txt` 及可选 `WIP_DIFF.patch`）。\n"
            f"   - 使用 Git 解包代码仓：\n"
            f"     ```bash\n"
            f"     git clone repo.bundle workspace\n"
            f"     cd workspace\n"
            f"     git bundle list-heads ../repo.bundle\n"
            f"     ```\n"
            f"   - 若 `git bundle list-heads ../repo.bundle` 中包含 `refs/handoff/wip-*`，请先拉取并切换到该 WIP 提交再开始修改（`git fetch ../repo.bundle <wip_ref>:refs/heads/wip-start && git checkout wip-start`）{wip_extra_zh}；若胶囊为无 `repo.bundle` 的快照模式，直接在解压目录中编辑。\n\n"
            f"3. **本次任务需求**\n"
            f"   {task_body}\n\n"
            f"4. **验证、提交并回传归档包**\n"
            f"   - 运行项目相关测试与静态检查，确认功能正常且未引入任何密钥/凭据文件（如 `.env`、私钥、Token）。\n"
            f"   - 在 `workspace` 内提交全部改动并生成 `return.bundle`：\n"
            f"     ```bash\n"
            f"     git add -A\n"
            f"     git commit -m \"feat: complete cloud relay task\"\n"
            f"     git bundle create ../return.bundle HEAD\n"
            f"     ```\n"
            f"   - 更新 `HANDOFF.md`（简述改动文件与验证结果），将 `return.bundle` 与 `HANDOFF.md` 打包为 `{return_template}`（UTC 时间戳）。\n"
            f"   - 将 `{return_template}` 保存回同一个 Google Drive 目录 `{drive_folder_path}`。**严禁覆盖 `{latest_zip}`，严禁删除或移入回收站任何已有文件。**"
        )

    branch_line_en = f" (source branch: `{clean_branch}`)" if clean_branch else ""
    bundle_hint_en = (
        f"`{effective_bundle}`"
        if effective_bundle == latest_zip
        else f"`{effective_bundle}` (or baseline `{latest_zip}`)"
    )
    task_body_en = clean_task if clean_task else EN_TASK_PLACEHOLDER
    if is_snapshot:
        return (
            f"Continue development on Google Drive relay project `{clean_project}` (directory snapshot mode) by following these exact steps:\n\n"
            f"1. **Locate the Capsule in Google Drive (Multi-Round Check First)**\n"
            f"   - Navigate to Google Drive folder: `{drive_folder_path}`.\n"
            f"   - Check that folder (excluding `applied/`) for any newer, unarchived `{return_glob}` first:\n"
            f"     - If a newer `{return_glob}` exists, continue from the newest return archive;\n"
            f"     - Otherwise download and extract {bundle_hint_en}.\n\n"
            f"2. **Read Context & Edit Snapshot Files**\n"
            f"   - Read `HANDOFF.md` and `.handoff_context/` (`MANIFEST.json`, `PROJECT_TREE.txt`).\n"
            f"   - This capsule uses directory snapshot mode (without a Git bundle); edit the extracted project files directly in your workspace.\n\n"
            f"3. **Task Objective**\n"
            f"   {task_body_en}\n\n"
            f"4. **Verify & Upload Return Snapshot Capsule**\n"
            f"   - Run verification checks and ensure no secrets or credentials (`.env`, `.secrets/`, private keys, tokens) are included.\n"
            f"   - Update `HANDOFF.md` with a summary of changes and test results, then package the updated project files + `HANDOFF.md` into `{return_template}` (UTC timestamp).\n"
            f"   - Save `{return_template}` back to `{drive_folder_path}` in Google Drive. **Do NOT overwrite `{latest_zip}` and do NOT delete or trash any existing files.**"
        )

    wip_extra_en = (
        " (Note: WIP changes are included in this capsule under `refs/handoff/wip-*` — check it out before editing.)"
        if wip_included
        else ""
    )
    return (
        f"Continue development on Google Drive relay project `{clean_project}`{branch_line_en} by following these exact steps:\n\n"
        f"1. **Locate the Capsule in Google Drive (Multi-Round Check First)**\n"
        f"   - Navigate to Google Drive folder: `{drive_folder_path}`.\n"
        f"   - Check that folder (excluding `applied/`) for any newer, unarchived `{return_glob}` first:\n"
        f"     - If a newer `{return_glob}` exists, continue from the newest return archive;\n"
        f"     - Otherwise download and extract {bundle_hint_en}.\n\n"
        f"2. **Read Context & Unpack Repository**\n"
        f"   - Read `HANDOFF.md` and `.handoff_context/` (`MANIFEST.json`, `PROJECT_TREE.txt`, `GIT_LOG.txt`, `GIT_STATUS.txt`, and `WIP_DIFF.patch` if present).\n"
        f"   - Unpack `repo.bundle` into `workspace`:\n"
        f"     ```bash\n"
        f"     git clone repo.bundle workspace\n"
        f"     cd workspace\n"
        f"     git bundle list-heads ../repo.bundle\n"
        f"     ```\n"
        f"   - If `refs/handoff/wip-*` appears in `git bundle list-heads ../repo.bundle`, fetch and check it out first (`git fetch ../repo.bundle <wip_ref>:refs/heads/wip-start && git checkout wip-start`).{wip_extra_en} If in snapshot mode without `repo.bundle`, edit extracted files directly.\n\n"
        f"3. **Task Objective**\n"
        f"   {task_body_en}\n\n"
        f"4. **Verify, Commit & Upload Return Capsule**\n"
        f"   - Run verification tests and ensure no secrets or credentials (`.env`, private keys, tokens) are staged.\n"
        f"   - Commit your changes inside `workspace` and create `return.bundle`:\n"
        f"     ```bash\n"
        f"     git add -A\n"
        f"     git commit -m \"feat: complete cloud relay task\"\n"
        f"     git bundle create ../return.bundle HEAD\n"
        f"     ```\n"
        f"   - Update `HANDOFF.md` with a summary of changes and test results, then package `return.bundle` + `HANDOFF.md` into `{return_template}` (UTC timestamp).\n"
        f"   - Save `{return_template}` back to `{drive_folder_path}` in Google Drive. **Do NOT overwrite `{latest_zip}` and do NOT delete or trash any existing files.**"
    )


def _clipboard_commands() -> list[list[str]]:
    if os.name == "nt" or sys.platform == "win32":
        return [["clip"]]
    if sys.platform == "darwin":
        return [["pbcopy"]]
    cmds: list[list[str]] = []
    if (os.environ.get("WAYLAND_DISPLAY") or "").strip():
        cmds.append(["wl-copy"])
    cmds.append(["xclip", "-selection", "clipboard"])
    cmds.append(["xsel", "--clipboard", "--input"])
    return cmds


def copy_to_clipboard(text: str) -> bool:
    """Copy text to the OS clipboard using stdlib subprocess; return False on failure."""
    content = "" if text is None else str(text)
    is_win = os.name == "nt" or sys.platform == "win32"
    payload = (b"\xff\xfe" + content.encode("utf-16-le")) if is_win else content.encode("utf-8")
    for cmd in _clipboard_commands():
        try:
            proc = subprocess.run(
                cmd,
                input=payload,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5.0,
                check=False,
            )
        except (OSError, subprocess.SubprocessError, ValueError):
            continue
        if proc.returncode == 0:
            return True
    return False


__all__ = [
    "DEFAULT_DRIVE_ROOT_FOLDER",
    "EN_TASK_PLACEHOLDER",
    "ZH_TASK_PLACEHOLDER",
    "copy_to_clipboard",
    "render_relay_prompt",
]
