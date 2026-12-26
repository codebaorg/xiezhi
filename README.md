# xiezhi（`xzhi`）

企业级 AI 研发治理 CLI（零第三方 Go 依赖，**业务 `pom.xml` 零治理依赖**）。统一提供工具链自检、双 Agent（Claude Code / Codex）Hooks、Git Hooks、安全格式化修复、规则包/Skills/只读 MCP 分发与四态 CI 裁决。

- **当前运行包版本**：[`v0.3.8`](https://github.com/codebaorg/xiezhi/releases/tag/v0.3.8)（`darwin-arm64`、`linux-amd64`、`linux-arm64`、`windows-amd64`，内置 `xzhi`、`xzhi-launcher`、私有精简 JRE 21、PMD `7.7.0`、`spotless-cli.jar`、`archunit-runner.jar` 与 `manifest.json`）
- **当前规则包版本**：[`codebaorg/xzhi-rules v2026.12.1`](https://github.com/codebaorg/xzhi-rules/releases/tag/v2026.12.1)（公开仓）

> 本分支实现 `0.4.0` 候选能力，稳定安装默认版本保持不变。新 setup 需要包含 gitleaks/Lefthook 的 `0.4.0` 运行包及兼容规则包。候选安装、包名绑定和真实宿主验收见 [接入与验收说明](docs/product-readiness.md)。构建通过不代表真实 Agent 宿主整体验收通过。

---

## 快速上手（2 条命令开箱即用）

### macOS / Linux

```bash
# 1. 一键安装运行包 + 规则包 + SHA-256 校验 + doctor 自检（默认装到 ~/opt/xzhi）
curl -fsSL https://raw.githubusercontent.com/codebaorg/xiezhi/main/scripts/install.sh | bash

# 2. 一键接入业务仓（自动执行 init + sync，支持加 --dry-run 预览）
curl -fsSL https://raw.githubusercontent.com/codebaorg/xiezhi/v0.3.8/scripts/setup.sh | bash -s -- /path/to/your-repo
```

> 若已克隆本仓，稳定版可从 `v0.3.8` checkout 执行 `bash scripts/install.sh` 与 `bash scripts/setup.sh /path/to/your-repo`。安装脚本可通过 `XZHI_BASE`、`XZHI_VERSION`、`XZHI_RULES_VERSION`、`XZHI_RUNTIME_URL`、`XZHI_RULES_URL` 覆盖默认值；`setup.sh` 支持可选 `--gitleaks-bin` / `--gitleaks-sha256` / `--gitleaks-config` / `--gitleaks-ignore`（未传齐时会在末尾告警 `lefthook.yml` 含 `<trusted-*>` 占位符，`pre-commit` 会 fail-closed 返回 `exit 2`）。

### Windows（PowerShell 7，建议安装到 ASCII 路径如 `C:\xzhi`）

```powershell
# 1. 一键安装（支持 -Base / -Version / -RulesVersion / -RuntimeUrl / -RulesUrl）
iwr -useb https://raw.githubusercontent.com/codebaorg/xiezhi/main/scripts/install.ps1 | iex

# 2. 在 v0.3.8 checkout 中接入业务仓（支持加 -DryRun）
pwsh -File scripts/setup.ps1 -Repo C:\path\to\your-repo
```

---

## 详细手动安装（离线 / 审计场景）

### macOS / Linux（默认直装到 `/opt/xzhi`，免改 `manifest.json`）

```bash
set -euo pipefail
VER=0.3.8
RULES_VER=2026.12.1
BASE="${XZHI_BASE:-$HOME/opt/xzhi}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"; [ "$ARCH" = "x86_64" ] && ARCH=amd64 || { [ "$ARCH" = "aarch64" ] && ARCH=arm64; }
RT_PKG="xzhi-runtime-${VER}-${OS}-${ARCH}.tar.gz"
RULES_PKG="xzhi-rules-${RULES_VER}.tar.gz"
DL="$(mktemp -d)"; trap 'rm -rf "$DL"' EXIT

# 1. 下载并强校验 SHA-256
curl -fsSL -o "${DL}/${RT_PKG}" "https://github.com/codebaorg/xiezhi/releases/download/v${VER}/${RT_PKG}"
curl -fsSL -o "${DL}/${RT_PKG}.sha256" "https://github.com/codebaorg/xiezhi/releases/download/v${VER}/${RT_PKG}.sha256"
curl -fsSL -o "${DL}/${RULES_PKG}" "https://github.com/codebaorg/xzhi-rules/releases/download/v${RULES_VER}/${RULES_PKG}"
curl -fsSL -o "${DL}/${RULES_PKG}.sha256" "https://github.com/codebaorg/xzhi-rules/releases/download/v${RULES_VER}/${RULES_PKG}.sha256"
(cd "$DL" && (command -v sha256sum >/dev/null && sha256sum -c "${RT_PKG}.sha256" "${RULES_PKG}.sha256" || shasum -a 256 -c "${RT_PKG}.sha256" "${RULES_PKG}.sha256"))

# 2. 解压运行包并切换 current 软链
RT_DIR="${BASE}/runtime/releases/${VER}"
mkdir -p "${BASE}/runtime/releases" "${BASE}/rules"
rm -rf "$RT_DIR" && mkdir -p "$RT_DIR"
tar -xzf "${DL}/${RT_PKG}" -C "$RT_DIR" --strip-components=1
ln -sfn "releases/${VER}" "${BASE}/runtime/current"

# 3. 改写 manifest.json 中工具绝对路径（若 BASE=/opt/xzhi 可跳过）
RT_REAL="$(cd "$RT_DIR" && pwd -P)"
python3 - "${RT_DIR}/manifest.json" "$RT_REAL" <<'PY'
import json, re, sys
p, root = sys.argv[1], sys.argv[2].rstrip("/")
d = json.loads(open(p, encoding="utf-8").read())
for v in d["tools"].values():
    v["path"] = root + "/" + re.sub(r"^.*/releases/[^/]+/", "", v["path"])
open(p, "w", encoding="utf-8").write(json.dumps(d, indent=2) + "\n")
PY

# 4. 安装并激活规则包（写入 ${BASE}/rules/current）
"${BASE}/runtime/current/bin/xzhi-launcher" rules install \
  --archive "${DL}/${RULES_PKG}" --sha256-file "${DL}/${RULES_PKG}.sha256" \
  --root "${BASE}/rules" --activate --json

# 5. 自检（确认 manifest=OK, jre21=OK；脚本门禁须加 --strict 才对缺项/错摘要返回非 0，检查 pre-commit 依赖需加 --stage pre-commit --strict）
"${BASE}/runtime/current/bin/xzhi-launcher" doctor --manifest "${RT_REAL}/manifest.json" --strict --json
```

配置到 `~/.zshrc` / `~/.bashrc`：

```bash
export XZHI_HOME="$HOME/opt/xzhi"
export XZHI_RUNTIME_CURRENT="$XZHI_HOME/runtime/current"
export XZHI_RULES_CURRENT="$XZHI_HOME/rules/current"
export PATH="$XZHI_RUNTIME_CURRENT/bin:$PATH"
alias xzhi="$XZHI_RUNTIME_CURRENT/bin/xzhi-launcher"
```

### Windows（PowerShell 7，推荐安装到 ASCII 路径如 `C:\xzhi`）

```powershell
$ErrorActionPreference = "Stop"
$Ver = "0.3.8"; $RulesVer = "2026.12.1"; $Base = "C:\xzhi"
$RtPkg = "xzhi-runtime-$Ver-windows-amd64.zip"
$RulesPkg = "xzhi-rules-$RulesVer.tar.gz"
$Dl = Join-Path $env:TEMP "xzhi-dl-$Ver"
New-Item -ItemType Directory -Path $Dl -Force | Out-Null

# 1. 下载并校验 SHA-256
Invoke-WebRequest "https://github.com/codebaorg/xiezhi/releases/download/v$Ver/$RtPkg" -OutFile "$Dl\$RtPkg"
Invoke-WebRequest "https://github.com/codebaorg/xiezhi/releases/download/v$Ver/$RtPkg.sha256" -OutFile "$Dl\$RtPkg.sha256"
Invoke-WebRequest "https://github.com/codebaorg/xzhi-rules/releases/download/v$RulesVer/$RulesPkg" -OutFile "$Dl\$RulesPkg"
Invoke-WebRequest "https://github.com/codebaorg/xzhi-rules/releases/download/v$RulesVer/$RulesPkg.sha256" -OutFile "$Dl\$RulesPkg.sha256"
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
foreach ($pair in @(@($RtPkg, "$Dl\$RtPkg"), @($RulesPkg, "$Dl\$RulesPkg"))) {
  $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $pair[1]).Hash.ToLowerInvariant()
  $want = [System.IO.File]::ReadAllText("$($pair[1]).sha256", $utf8NoBom)
  if ($want -cne "$got  $($pair[0])`n") { throw "SHA-256 mismatch for $($pair[0])" }
}

# 2. 解压运行包并改写 manifest.json 为本机路径（UTF-8 无 BOM + LF）
$Opt = Join-Path $Base "runtime\releases\$Ver"
New-Item -ItemType Directory -Path $Opt, "$Base\rules" -Force | Out-Null
Expand-Archive -LiteralPath "$Dl\$RtPkg" -DestinationPath "$Dl\unpacked" -Force
Copy-Item "$Dl\unpacked\xzhi-runtime-$Ver-windows-amd64\*" -Destination $Opt -Recurse -Force
$Manifest = Join-Path $Opt "manifest.json"
$m = [System.IO.File]::ReadAllText($Manifest, $utf8NoBom) | ConvertFrom-Json
foreach ($prop in $m.tools.PSObject.Properties) {
  $rel = $prop.Value.path -replace '^.*\\releases\\[^\\]+\\', ''
  $prop.Value.path = Join-Path $Opt $rel
}
[System.IO.File]::WriteAllText($Manifest, (($m | ConvertTo-Json -Depth 5).Replace("`r`n", "`n") + "`n"), $utf8NoBom)

# 3. 安装并激活规则包（Windows 使用 state.json，无目录软链）
$Launcher = Join-Path $Opt "bin\xzhi-launcher.exe"
& $Launcher rules install --archive "$Dl\$RulesPkg" --sha256-file "$Dl\$RulesPkg.sha256" --root "$Base\rules" --activate --json

# 4. 自检（确认 manifest=OK, jre21=OK；脚本门禁须加 --strict）
& $Launcher doctor --manifest $Manifest --strict --json
Remove-Item -LiteralPath $Dl -Recurse -Force
```

> 通过 `$Launcher` 启动会自动核验全部工具摘要并强制导出 `XZHI_MANIFEST`；可选将 `$Opt\bin` 加入 `PATH` 并设 `$env:XZHI_RULES_PACK = "$Base\rules\releases\$RulesVer"`。

---

## 常见使用命令

### 存量仓接入与漂移检查

```bash
xzhi setup --repo . --dry-run
# 阅读候选包名映射，准备并确认 approved-bindings.json 后应用
xzhi setup --repo . --apply --architecture ./approved-bindings.json
xzhi setup --repo . --check

xzhi sync --repo . --source "$XZHI_RULES_CURRENT" --dry-run
xzhi sync --repo . --source "$XZHI_RULES_CURRENT" --apply
xzhi sync --repo . --source "$XZHI_RULES_CURRENT" --targets claudecode,codexcli,antigravity-cli --apply
xzhi sync --repo . --source "$XZHI_RULES_CURRENT" --check   # 0=一致, 1=漂移, 2=错误
xzhi sync --repo . --source "$XZHI_RULES_CURRENT" --uninstall

# 仅移除受控内容，不删人工修改
xzhi setup --repo . --uninstall
```

> `xzhi sync` 底层已切换为锁版原生单二进制 [`rulesync v55.0.0`](https://github.com/dyoshikawa/rulesync)（默认目标 `claudecode,codexcli,antigravity-cli`，支持通过 `--targets` 扩展至 Cursor/Copilot 等；运行包体积增加约 80–100 MB/平台）。
> **安全边界与迁移提示**：
> - 原 `synccmd` 自研策略校验（`rules-manifest.json` 逐文件校验、`read_only` MCP 强制、明文密钥/个人路径拦截、Skills 禁脚本）已移除，改由规则仓 Code Review 与 Gitleaks 提交检查兜底；`xzhi` 仍强制校验 `rulesync` 二进制 SHA-256（`--rulesync-bin` 与 `--rulesync-sha256` 必须成对传入）、拒绝 `hooks`/`permissions`/`delete`/`global`/通配符并隔离校验 `.claude/settings.json`、`.claude/settings.local.json` 与 `.codex/hooks.json` 零修改。
> - 若仓内已有旧版 `<!-- xzhi:begin -->` 标记块，请先用 `v0.4.0-rc.2` 执行 `xzhi setup --repo . --uninstall` 清理后再升级。`xzhi sync` 先在隔离临时目录生成再受控写盘，仅对实际发生变更的既有无围栏 `AGENTS.md`/`CLAUDE.md` 或共享 MCP 配置备份至仓外用户缓存目录；卸载按归属状态精确清理，不删人工规则、人工 MCP 或已被本地修改的受管文件。

> `setup` 自动填入受信任工具及配置并安装三个 Git hooks。底层 `init` 默认只预览模板；单独 `init --apply` 必须传齐 `--xzhi-bin`、`--config-path` 和全部 `--gitleaks-*` 参数，缺失时写入前返回 2。自定义 hooksPath、共享 worktree hooks 或未知已有 hook 需要人工接入，setup 不覆盖它们。

### 安全代码格式化（不改业务 `pom.xml`）

```bash
xzhi fix --repo . --staged --rules-pack "$XZHI_RULES_CURRENT" --remove-unused-imports --dry-run
xzhi fix --repo . --staged --rules-pack "$XZHI_RULES_CURRENT" --remove-unused-imports --apply
```

也可用 `--files a/Foo.java,b/Bar.java` 或 `--files-from list.txt` 指定目标文件。

### 规则包升级、切换与回滚

```bash
xzhi rules list --root "$XZHI_HOME/rules" --json
xzhi rules install --archive ./xzhi-rules-NEW.tar.gz --sha256-file ./xzhi-rules-NEW.tar.gz.sha256 --root "$XZHI_HOME/rules" --activate
xzhi rules switch --root "$XZHI_HOME/rules" --version 2026.12.2
xzhi rules rollback --root "$XZHI_HOME/rules"
```

> 自定义规则包 `.tar.gz` 归档支持**平铺根目录**或**单顶层目录**（推荐后者，如 `xzhi-rules-2026.12.1/...`）；必须包含 `rules-manifest.json` 并保留相对目录结构，且不得包含不安全路径或软链成员。

### 检查与 CI 裁决

```bash
xzhi check --stage=pre-commit --repo . --json
xzhi check --stage=commit-msg --repo . --msg-file .git/COMMIT_EDITMSG --json
xzhi check --stage=pre-push --repo . --json   # 需从 stdin 传入 Git ref 行
xzhi check --stage=ci --plan plan.json --results-out results.json --repo . --rules-pack "$XZHI_RULES_CURRENT"
xzhi adjudicate --plan plan.json --results results.json   # 0=PASS, 1=VIOLATION, 2=ERROR, 3=UNCOVERED
```

> 新建项目建议使用独立的固定版本模板仓或 Maven Archetype（原 `xzhi new` / `xzhi migrate` 已在 `v0.4.0` 之后退役；配置仍在 `schema_version: 1`，后续如有 `v2` 再提供专用迁移说明）。

---

## FAQ

**Q1：Windows 上路径含中文报 `java_non_ascii_path_unsupported`（`rc=2`）？**  
OpenJDK `java.exe` 在 `Cp1252` 下会把非 ACP 字符损坏为 `?`。`xzhi` 会自动将非 ASCII 工具 JAR/XML 暂存到 ASCII 临时目录；但若 **JRE 目录、业务仓或 `TEMP`** 含非 ACP 字符，请改用 ASCII 路径（如 `C:\xzhi`、`D:\repos\app`）。

**Q2：为什么 Claude Code / Codex 没有触发 Hooks？**  
- **Claude Code `2.1.357`**：首次进入项目需在 TUI 中选择 `Yes, I trust this folder`（默认 `No, exit`）。注意信任粒度为目录级，**修改 `.claude/settings.json` 不触发重审弹窗**，请通过 Code Review 与 `xzhi` 信任根管控。另需 `v0.3.4+` 才兼容 `prompt_id` 有界续跑。
- **Codex `0.179.0`**：未信任项目的 `.codex/hooks.json` 默认拒执行，需先信任项目目录。

**Q3：会把治理依赖写进业务项目的 `pom.xml` 吗？**  
不会。`PMD`、`spotless-cli`、`archunit-runner` 全部以独立工具 + `xzhi` 私有精简 JRE 21 运行，绝不修改业务 `pom.xml` 或系统 `JAVA_HOME`。

**Q4：怎么卸载 `xzhi` 接入的仓库配置？**  
`0.4.0` 使用 `xzhi setup --repo . --uninstall`，同时卸载未被人工修改的自有 Git 入口及受控配置；冲突时拒绝部分卸载。旧版按顺序执行 `sync --uninstall` 和 `init --uninstall`。人工 JSON 节点保留语义但可能重新格式化，备份和人工文件保留。

**Q5：更多架构与计划文档在哪里？**  
[架构与实测结论](docs/architecture.md) · [Phase 2 计划](docs/phase2-plan.md) · [Windows 适配计划](docs/windows-port-plan.md)
