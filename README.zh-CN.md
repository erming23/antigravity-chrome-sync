# antigravity-chrome-sync (`acsync`)

[English](README.md) | **简体中文** · [架构与安全设计](docs/architecture.md) · [AI Agent 技能指南](skills/antigravity-chrome-sync/SKILL.md)

[![CI](https://github.com/erming23/antigravity-chrome-sync/actions/workflows/ci.yml/badge.svg)](.github/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)
[![Dependencies](https://img.shields.io/badge/dependencies-zero%20(stdlib%20%2B%20rclone)-brightgreen.svg)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

极简、零第三方 Python 依赖、**CLI 优先（命令行优先）** 的跨端代码接力工具——通过单个共享 Google Drive 目录，在本地开发环境（**Antigravity**、**Cursor**、**Claude Code**、**Codex**、**Orca / Git Worktree**）与多账号 Chrome / 网页端 AI 沙箱（**Web Gemini** 等）之间安全传递完整 Git 历史与现场上下文。

> **默认零后台驻留（Nothing runs in the background by default）：** `acsync` 默认仅在你主动执行命令时按需运行——不驻留后台进程、不开启每 3 秒扫盘监听、不占用任何本地端口；可视化 Web 面板与自动轮询守护均需显式按需开启。

---

## 为什么需要 `antigravity-chrome-sync`？

### 贴近日常开发的两个高频场景

1. **本地额度耗尽 / 多开 Chrome 子账号无缝换号接力（告别手打压缩包）**
   当你在本地 Antigravity、Cursor 或 Claude Code 排查一个棘手的边界 Bug 到一半时，当前账号额度突然见底，或者你想切到多个已登录 Google 账号的 Chrome 分身（如 `chrome-worker-1@example.com`、`chrome-worker-2@example.com`）用网页版 Gemini 换个思路继续改：
   - *没有 `acsync` 时*：你需要手动挑选文件打 zip（一不小心就把 `.env` 密钥或 `node_modules` 打进去）、打开网盘上传、在网页对话框里重新手敲背景说明，等云端改完下载解压时，还极易一把覆盖掉本地尚未提交的半成品代码。
   - *使用 `acsync` 后*：终端敲一行 `acsync push`，自动拦截敏感密钥、把完整 Git 历史（可选连同未提交的 WIP 草稿，且不污染本地工作区）封装成离线胶囊上传至共享云盘，并当场打印出一段即粘即用的网页端接力口令。

2. **离开工位 / 手机网页端随时随地连续接力（哪怕本地电脑已合盖休眠）**
   出门前执行一句 `acsync push --project my-app --include-wip` 即可合上电脑。路上掏出手机或平板打开网页版 Gemini，粘贴口令就能直接从 Google Drive 读取最新胶囊，在沙箱内离线还原完整 Git 仓库继续迭代，改完回传 `<project>-from-gemini-<时间戳>.zip`。就算电脑一直关机，你先用 Chrome A 账号改完第一轮，两小时后切到 Chrome B 账号粘贴同一句口令，B 账号也会自动识别并接着 A 账号最新的未归档回传包继续改。回到工位后执行 `acsync pull`，云端提交会安全落入一个**独立的本地 Git Worktree**，你可以先在隔离目录里跑通 `pytest` / `npm test`，确认无误后再 `acsync merge` 合入主分支。

### 为什么不用「网页端直连 GitHub」或「普通云盘同步文件夹」？

- **网页版 AI 沙箱严禁外部密钥直连（`POLICY_DECISION_DENY`）**：Web Gemini 等云端代码执行沙箱会拦截 SSH 私钥和 GitHub PAT 令牌；同时把高权限 GitHub Token 直接粘贴进网页聊天框存在严重的凭据泄露风险。
- **云盘散装同步几百个源码文件又慢又丢信息**：逐个同步散装文件需要发起数百次 Google Drive API 请求，不仅丢失 Git 提交记录，还会在 Windows（`CRLF`）与云端 Linux 沙箱（`LF`）之间引发整页无意义 diff 飘红、丢失 `.sh` 脚本可执行权限（`100755`），并在拉回时硬覆盖本地修改。

| 对比维度 | 普通网页 AI 聊天框 | 传统网盘同步 / 手动传 Zip | `antigravity-chrome-sync` (`acsync`) |
| :--- | :--- | :--- | :--- |
| **云端保留完整 Git 历史与分支** | 无（靠手动粘贴代码片段） | 无（忽略 `.git` 或损坏索引） | **完整保留**（`git bundle` 100% 离线胶囊） |
| **兼容严格沙箱策略（免 SSH/PAT）** | 仅能手动复制粘贴文本 | 需手动上传下载压缩包 | **原生兼容**（云端纯离线 `git clone`，零外部凭据） |
| **多 Chrome 账号快速切换** | 每次换号都要重传文件 | 频繁手动开共享、收垃圾邮件 | **`1 主号 + N 子号` 静默授权（零邮件打扰）** |
| **防 `.env` 与私钥意外外泄** | 极易手滑粘贴进对话 | 极易误打包 `.env` / `*.pem` | **发棒前自动执行 `.gitignore` + 密钥特征扫描** |
| **拉回本地的安全验收机制** | 手动复制覆盖原文件 | 直接解压覆盖未提交代码 | **自动落入独立 `git worktree` → 跑通测试 → `merge`** |

---

## 工作原理与核心架构

```mermaid
flowchart LR
    subgraph Local["本地工作站 (唯一可信主干)"]
        IDE["本地 IDE / Agent (Antigravity, Cursor, Claude Code, Codex)"]
        PUSH["acsync push (密钥扫描 + git bundle 打包)"]
        PULL["acsync pull (安全解压校验 + git fetch)"]
        WT["独立 Git Worktree (本地运行单测验收)"]
        MERGE["acsync merge (三路合并 + 自动清理)"]
    end

    subgraph Drive["Google Drive 共享通道 (1 主号 + N 子号)"]
        FOLDER["antigravity-sync/<project>/"]
        APPLIED["applied/ (已处理回传包归档)"]
    end

    subgraph Cloud["多账号 Chrome / 手机网页 AI 沙箱"]
        GEMINI["Web Gemini (worker1@example.com ... workerN@example.com)"]
    end

    IDE -->|"1. 提取 HEAD 与可选 WIP 草稿"| PUSH
    PUSH -->|"2. 上传 <project>-latest.zip"| FOLDER
    FOLDER -->|"3. 读取胶囊并离线 git clone"| GEMINI
    GEMINI -->|"4. 回传 <project>-from-gemini-*.zip"| FOLDER
    FOLDER -->|"5. 拉取待处理回传包"| PULL
    PULL -->|"6. 移入归档目录"| APPLIED
    PULL -->|"7. 检出至 gemini/<branch>-<ts>"| WT
    WT -->|"8. 本地测试通过后合入目标分支"| MERGE
    MERGE --> IDE
```

### 四大核心设计亮点

- **零第三方依赖、纯命令行优先**：仅依赖 Python `>= 3.10` 标准库、`git` 与 `rclone`，无需安装庞杂的第三方 Python 包，跨 Windows / macOS / Linux 开箱即用。
- **`1 个主云盘号 + N 个白名单子号` 共享拓扑**：只需在本地为 1 个主 Google Drive 账号（如 `master-drive@example.com`）完成一次性 OAuth 授权；将任意数量的 Chrome 工作子号（如 `worker1@example.com`）加入白名单后，执行 `acsync accounts sync-perms` 即可通过 `sendNotificationEmail=false` 静默下发 `writer` 读写权限，子号打开网页版 Gemini 立即可见。
- **离线 Git 胶囊（`repo.bundle` + `HANDOFF.md` + `.handoff_context/`）**：单次上传一个压缩包即可携带完整 Git 对象库（`repo.bundle`）、接力协议说明（`HANDOFF.md`）以及本地现场快照（目录树 `PROJECT_TREE.txt`、最近提交 `GIT_LOG.txt`、工作区状态 `GIT_STATUS.txt`、元数据 `MANIFEST.json` 及可选 `WIP_DIFF.patch`）。未初始化 Git 的普通文件夹会自动降级为受控文件快照模式。
- **独立 Worktree 隔离落地 + 接力棒租约状态机**：云端回传包绝不直接覆盖 `main` 或你正在编辑的工作目录。`acsync pull` 会自动切出 `gemini/<来源分支>-<时间戳>` 独立工作树（若仓库由 Orca 托管且运行中则优先创建 Orca 可见子工作树，否则使用标准 `git worktree add`），并通过租约状态机（`local_active` → `cloud_in_progress` → `pending_review` / `diverged`）防止双端并发改乱。

完整的胶囊协议、云盘权限细节与多层安全防线请参阅 [`docs/architecture.md`](docs/architecture.md)。

---

## 环境要求与安装

### 前置依赖

1. **Python `>= 3.10`**
2. **Git**（`git --version`）
3. **`rclone`** —— 既可直接用 `acsync install-rclone`（或 `acsync init --install-rclone`）一键自动下载并做 SHA-256 校验安装到私有目录（免管理员权限、免手动配环境变量），也可通过系统包管理器安装（[官方下载页](https://rclone.org/downloads/)）：
   - **一键自动安装（全平台通用，推荐新手）**：`acsync install-rclone`
   - **Windows**：`winget install Rclone.Rclone`
   - **macOS**：`brew install rclone`
   - **Linux**：`sudo apt install rclone`（或 `curl https://rclone.org/install.sh | sudo bash`）

### 安装命令

```bash
git clone https://github.com/erming23/antigravity-chrome-sync.git
cd antigravity-chrome-sync

# 推荐：使用 pipx 或 uv 独立安装全局命令
pipx install .
# 或：uv tool install .

# 或在虚拟环境中以可编辑模式安装
pip install -e .
```

安装后会自动注册简短主命令 `acsync`、完整别名 `antigravity-chrome-sync` 以及模块入口 `python -m antigravity_chrome_sync`，可通过 `acsync --version` 验证安装。

---

## 5 分钟快速上手（CLI 主力工作流）

### 1. 初始化配置并授权主 Google Drive 账号

```bash
# 初始化配置文件（若本机尚未安装 rclone，加上 --install-rclone 即可一键自动下载官方版）
acsync init --install-rclone

# 为主云盘账号执行一次性 OAuth 授权（加 --open-browser 自动唤起浏览器，或手动打开终端打印的授权链接）
# （推荐搭配自定义 --client-id / --client-secret 独享 API 配额，详见下文）
acsync auth --open-browser

# 全面自检 git、rclone、代理连通性与 OAuth 令牌健康度
acsync doctor
```

### 2. 添加 Chrome / 网页端工作子账号白名单

为你在不同 Chrome 分身或手机端登录的 Google 账号静默开通 `antigravity-sync/` 共享目录读写权限（全程不发骚扰邮件）：

```bash
acsync accounts add --email worker1@example.com
acsync accounts add --email worker2@example.com
acsync accounts sync-perms
```

### 3. 注册需要接力的本地项目

```bash
acsync projects add --name my-app --path ~/code/my-app
```

### 4. 发棒上云并获取网页版 Gemini 接力口令

自动执行敏感文件与密钥扫描，将当前分支（加 `--include-wip` 可安全附带未提交改动，绝不改动本地暂存区）打包上传为 `my-app-latest.zip`，并直接打印出网页版 Gemini 接力提示词：

```bash
acsync push --project my-app --note "修复鉴权令牌刷新竞态问题并补充单元测试" --include-wip
```

如果稍后想重新生成或一键复制接力口令到剪贴板，随时运行：

```bash
acsync prompt --project my-app --copy
```

### 5. 云端接力修改 → 拉回隔离 Worktree → 本地测试 → 合并清理

在任意已授权子账号（如 `worker1@example.com`）的网页版 Gemini 中开启 **Google Drive 扩展**，直接粘贴口令。Gemini 会自动读取 `my-app-latest.zip`、在沙箱内离线克隆并提交代码、最后将 `my-app-from-gemini-<YYYYMMDD-HHMMSS>.zip` 回传至同一云盘目录。

回到本地电脑后：

```bash
# 1. 拉取云端回传包并落地到独立 Git Worktree（云端已处理包自动移入 applied/ 归档）
acsync pull --project my-app

# 2. 进入隔离 Worktree 查看提交差异并运行本地测试套件验货
cd ~/code/my-app-worktrees/my-app-gemini-20261206-093000
git log -n 3 --stat
pytest

# 3. 测试通过！一键三路合并回目标分支并自动回收临时 Worktree
acsync merge --project my-app \
  --worktree ~/code/my-app-worktrees/my-app-gemini-20261206-093000 \
  --cleanup
```

随时查看所有受管项目的接力棒状态、待审 Worktree 与令牌健康度：

```bash
acsync status
# 或输出单行标准 JSON 供 AI Agent 与自动化脚本解析：
acsync status --json
```

---

## CLI 命令速查表

所有命令默认输出清晰的人类可读文本；追加 `--json` 时在 `stdout` 输出严格单行 JSON 对象（调试日志自动脱敏后输出至 `stderr`）。可通过全局参数 `--data-dir <dir>` 与 `--config <path>` 指定自定义运行目录。

| 命令 | 功能说明 |
| :--- | :--- |
| `acsync --version` (`-V`) | 查看当前已安装的 `acsync` 版本号（支持 `--json`） |
| `acsync init [--install-rclone]` | 初始化配置目录与 `config.json`，可选自动下载官方 `rclone` |
| `acsync install-rclone` | 自动下载并经 SHA-256 校验安装官方 `rclone` 至 `<data_dir>/bin/`（免手配 PATH） |
| `acsync auth` | 通过 `rclone` 完成主 Google Drive 账号的一次性 OAuth 授权（支持 `--open-browser`、`--proxy-url`） |
| `acsync doctor [--offline]` | 诊断 `git`、`rclone`、网络代理配置与云盘 OAuth 令牌可用性 |
| `acsync status` | 查看全局接力棒租约状态、待验收 Worktree、白名单账号与守护进程状态 |
| `acsync accounts add --email <addr>` | 将 Chrome 子账号邮箱加入本地白名单 |
| `acsync accounts remove --email <addr>` | 从本地白名单移除指定子账号邮箱 |
| `acsync accounts list` | 查看白名单子账号列表及上次权限同步时间 |
| `acsync accounts sync-perms [--project <name>]` | 静默同步云盘目录 `writer` 权限（`sendNotificationEmail=false`，自动收回已删账号权限） |
| `acsync projects add --name <name> --path <dir>` | 注册本地 Git 仓库或目录（支持 `--trigger`、`--include-wip`、`--bundle-all`、`--exclude`、`--default-worktree`） |
| `acsync projects list` | 列出所有已注册项目、当前租约状态与钩子安装情况 |
| `acsync projects toggle --name <name> ...` | 修改项目 `--enabled <true\|false>`、`--trigger <manual\|post-commit>`、`--include-wip <true\|false>`、`--bundle-all <true\|false>` 或 `--default-worktree` |
| `acsync projects remove --name <name>` | 移除受管项目（若装有 `post-commit` 钩子会自动清理对应片段） |
| `acsync push --project <name> [options]` | 扫描密钥、打包胶囊（支持 `--note`、`--include-wip`、`--bundle-all`、`--worktree`、`--lang zh\|en`）、上传 `<project>-latest.zip` 并打印接力口令 |
| `acsync prompt --project <name> [options]` | 随时生成指定项目的 Web Gemini 接力口令（支持 `--task <text>`、`--lang zh\|en`、`--copy`） |
| `acsync pull [--project <name>] [--dry-run]` | 拉取 `<project>-from-gemini-*.zip` 落地至独立 Worktree，并将云端包归档至 `applied/` |
| `acsync merge --project <name> --worktree <path>` | 将验收通过的 Worktree 合入 `--target-branch`（默认原分支），加 `--cleanup` 自动回收临时目录 |
| `acsync cleanup-worktree --project <name> --worktree <path>` | 放弃并清理未合并的临时回传 Worktree（加 `--delete-branch` 一并删除临时分支） |
| `acsync web [--port 8765] [--no-browser]` | *（按需可选）* 启动仅绑定本机回环（`127.0.0.1`）的轻量可视化控制台 |
| `acsync daemon start\|stop\|status` | *（按需可选）* 启动/停止/查看后台低频自动拉取守护进程（`--interval <sec>`） |

---

## 可选进阶：本地 Web 控制台与按需自动化

`acsync` 坚持**默认零后台运行**原则。如果你希望用图形界面点按管理，或希望提交代码/收到回传时自动流转，可按需开启以下三项可选能力：

### 1. 零依赖本地 Web 控制台（`acsync web`）

```bash
acsync web --port 8765
```

基于 Python 标准库启动一个仅监听本机回环地址 `127.0.0.1:8765` 的轻量 Web 面板（绝不暴露局域网）：
- 一屏查看各项目的接力棒状态（`local_active` / `cloud_in_progress` / `pending_review` / `diverged`）与待审 Worktree 改动统计。
- 一键复制 Web Gemini 接力口令。
- 可视化触发 `push`、`pull`、`merge` 与清理操作，以及开关后台轮询。

### 2. 后台自动拉取守护（`acsync daemon`）

```bash
# 后台每 30 秒检查一次云盘新回传，自动下载落地至隔离 Worktree（绝不触碰主工作区）
acsync daemon start --interval 30
acsync daemon status
acsync daemon stop
```

### 3. Git Commit 自动静默发棒（`--trigger post-commit`）

```bash
# 添加项目时直接开启：
acsync projects add --name my-app --path ~/code/my-app --trigger post-commit

# 或为已有项目切换开启：
acsync projects toggle --name my-app --trigger post-commit
```

开启后会在仓库 `.git/hooks/post-commit` 中写入带专属标记的非阻塞钩子：只有当你主动完成一次干净的 `git commit` 时，后台才会静默更新云盘上的 `<project>-latest.zip`——既不会在你敲代码到一半时瞎扫硬盘，又能保证忘点手动上传时云端也有最新提交。随时可通过 `--trigger manual` 关闭并无痕移除钩子。

---

## 最佳实践：自定义 Google Cloud OAuth 凭据与网络代理

### 配置专属 Google Cloud OAuth `client_id` / `client_secret`（强烈推荐）

`rclone` 默认内置了一组全球用户共用的公共 `client_id`，在高峰期容易撞上 Google Drive API 的全局每分钟配额限制（报 `403 rateLimitExceeded` 或 `userRateLimitExceeded`）。花两分钟在 Google Cloud Console 免费创建一组专属桌面客户端凭据，即可彻底独享高速配额：

1. 打开 [Google Cloud Console](https://console.cloud.google.com/)，新建或选择一个项目，启用 **Google Drive API**。
2. 在 **OAuth 同意屏幕（Google Auth Platform）** 中配置应用信息；若发布状态为「测试中（Testing）」，将你的主云盘邮箱（如 `master-drive@example.com`）添加进 **测试用户（Test users）**。
3. 进入 **凭据（Credentials）→ 创建凭据 → OAuth 客户端 ID**，应用类型选择 **桌面应用（Desktop app）**，复制生成的 `Client ID` 与 `Client Secret`。
4. 授权时传入该凭据（会自动持久化保存）：

```bash
acsync auth \
  --client-id "1234567890-example.apps.googleusercontent.com" \
  --client-secret "GOCSPX-example-secret-value"
```

*（提示：若 OAuth 同意屏幕保持在 Testing 测试模式，Google 每 7 天会使 refresh token 过期一次；个人自用应用可在同意屏幕点击「发布应用 / Publish app」切至生产状态而无需提交敏感范围审核，或当 `acsync doctor` 提示令牌失效 / `DRIVE_AUTH_FAILED` 时重新执行一次 `acsync auth`。）*

### 网络代理配置（`--proxy-url` 与默认直连）

- **默认直连**：默认配置下 `proxy_url` 为空字符串 `""`（直接连接 Google 服务），并自动清理环境中残留的 `ALL_PROXY`，避免标准库 HTTP 请求因意外代理变量报错。
- **显式配置本地代理**：若本机需要通过代理访问 Google Drive（例如 `http://127.0.0.1:7890` 或 `socks5://127.0.0.1:1080`），可在初始化或授权时通过 `--proxy-url` 传入（若 `config.json` 已存在会自动持久化保存）：

```bash
acsync auth --proxy-url http://127.0.0.1:7890 --open-browser
```

- **本机回环自动免代理**：无论外部环境变量如何设置，`acsync` 都会强制为 `127.0.0.1`、`localhost` 与 `::1` 启用直连绕行，确保本地 OAuth 授权回调（`127.0.0.1:53682`）与本地 `acsync web` 面板永远不会被代理劫持。

---

## 在 AI 编程助手中使用（`SKILL.md`）

仓库内置了兼容 **Antigravity**、**Claude Code**、**Codex** 与 **Cursor** 的通用技能定义文件：[`skills/antigravity-chrome-sync/SKILL.md`](skills/antigravity-chrome-sync/SKILL.md)。

将 `skills/antigravity-chrome-sync/` 安装或软链接到你的 AI Agent 技能目录后，只需对本地助手说一句「帮我把这个项目发棒到云端给网页版 Gemini 接着改」或「拉取云端回传跑下测试并合并」，Agent 即可通过 `--json` 结构化接口全自动完成发棒、生成口令、拉取隔离工作树、运行本地单测与安全合并。

---

## 开发与测试

```bash
pip install -e ".[dev]"
pytest tests/unit tests/integration tests/e2e -q
```

仓库内的 [`examples/parkour-demo/`](examples/parkour-demo/README.md) 目录附带了一个零外部依赖的纯静态网页跑酷小游戏示例，将其复制到独立临时文件夹并执行 `git init` 即可安全体验完整的「本地 ↔ Web Gemini」端到端接力闭环。贡献指南与安全漏洞上报说明请参阅 [`CONTRIBUTING.md`](CONTRIBUTING.md) 与 [`SECURITY.md`](SECURITY.md)。

---

## 开源许可

本项目基于 [MIT License](LICENSE) 开源。
