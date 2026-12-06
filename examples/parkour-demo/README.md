# Parkour Demo / 晴空屋顶跑酷示例 (`examples/parkour-demo`)

A zero-dependency static HTML5/Canvas mini-game (`index.html` + `style.css` + `game.js`) included to safely practice an end-to-end **Local ↔ Web Gemini** capsule relay without touching your real projects.

这是一个零外部依赖的纯静态网页跑酷小游戏（HTML + CSS + 原生 JavaScript），可用于安全体验完整的 **「本地 ↔ 网页版 Gemini」** 代码接力闭环。

---

## Try an End-to-End Relay in 3 Minutes / 3 分钟体验接力闭环

> **Important / 注意**：Because `examples/parkour-demo` is a subdirectory inside the `antigravity-chrome-sync` repository, copy it to a standalone temporary directory and run `git init` first so it acts as its own independent Git repository.
> 由于本目录位于主仓库内部，请先将其复制到一个独立文件夹并执行 `git init`，作为独立实验仓库来注册接力。

```bash
# 1. Copy to a standalone folder and initialize a clean Git repository
cp -r examples/parkour-demo /tmp/parkour-relay-lab
cd /tmp/parkour-relay-lab
git init -b main
git add -A && git commit -m "chore: initial parkour demo"

# 2. Register and push the capsule to Google Drive
acsync projects add --name parkour-lab --path /tmp/parkour-relay-lab
acsync push --project parkour-lab --note "Add a rainbow trail particle effect during dash" --lang en

# 3. Paste the printed prompt into Web Gemini (with Google Drive enabled),
#    wait for parkour-lab-from-gemini-*.zip, then pull, preview, and merge:
acsync pull --project parkour-lab
# Open <worktree_path>/index.html in your browser (or run `python -m http.server 8080`) to verify!
acsync merge --project parkour-lab --worktree <worktree_path> --cleanup
```

*(On Windows PowerShell, use `Copy-Item -Recurse .\examples\parkour-demo $env:TEMP\parkour-relay-lab` and `cd $env:TEMP\parkour-relay-lab`.)*

---

## Controls / 核心玩法与快捷键

- **Jump / Double Jump（起跳 / 二段跳）**: `Space` / `↑` / `W` / Click or Tap（长按跳得更高）
- **Slide / Air Dive（贴地滑铲 / 空中极速下潜）**: `↓` / `S` / Right Click / Swipe Down（钻过横幅、撞碎木箱）
- **Wind Dash（无敌御风冲刺）**: `Shift` / `D` / `E` / Click Dash Meter（满能量释放 2.4 秒无敌吸星冲刺）
- **Visual & Audio Toggles（快捷调节）**: `V` Background comfort mode（背景防晕模式） · `N` Color theme（切换配色） · `M` Mute（音效开关） · `P` Pause（暂停）

---

## v2.1 Anti-Motion-Sickness Design Notes / 背景防眩晕优化说明

1. **完全静止的平滑远山背景**：去掉高对比垂直矩形剪影，默认采用 0 视差平滑远山与静态地平参考线；按 `V` 可一键切换纯色极简背景。
2. **默认低眩光恒定色温**：关闭自动昼夜闪烁切换，默认采用柔和豆沙青灰雾面色温（按 `N` 可手动切换晴空、黄昏、星夜或昼夜流转）。
3. **谷底柔雾缓冲层**：断崖底部铺设静态柔雾过渡带，降低高速划过缺口时的明暗反差。
4. **Retina 浮点亚像素插值**：移除移动物体的整像素强制取整，消除高刷高分屏上的微频跳格抖动。
