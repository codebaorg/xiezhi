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

## 离线 / 审计安装

手动或内网镜像场景请直接复用 [scripts/install.sh](scripts/install.sh)（macOS / Linux）与 [scripts/install.ps1](scripts/install.ps1)（Windows PowerShell 7），避免复制另一份缺少 staging / 备份 / 回滚逻辑的命令：

- **覆盖环境变量 / 参数**：`XZHI_BASE` / `-Base`、`XZHI_VERSION` / `-Version`、`XZHI_RULES_VERSION` / `-RulesVersion`、`XZHI_RUNTIME_URL` / `-RuntimeUrl`、`XZHI_RULES_URL` / `-RulesUrl`（可指向内网镜像或 `file://` 目录）。
- **必需资产与校验**：运行包与规则包均需配套 `.sha256` 文件（UTF-8 无 BOM、LF 换行），安装脚本会先完成 SHA-256 校验、`doctor`（含 `rulesync` 检查，脚本门禁如需非零退出码请加 `--strict`）和 `rules install --dry-run`，再原子切换指针并激活规则；失败时回滚运行包与规则状态快照。
- **安装后环境变量（macOS / Linux）**：

```bash
export XZHI_HOME="$HOME/opt/xzhi"
export XZHI_RUNTIME_CURRENT="$XZHI_HOME/runtime/current"
export XZHI_RULES_CURRENT="$XZHI_HOME/rules/current"
export PATH="$XZHI_RUNTIME_CURRENT/bin:$PATH"
alias xzhi="$XZHI_RUNTIME_CURRENT/bin/xzhi-launcher"
```

> Windows 可选将 `<Base>\runtime\releases\<Version>\bin` 加入 `PATH` 并设置 `$env:XZHI_RULES_PACK = "<Base>\rules\releases\<RulesVersion>"`；通过 `xzhi-launcher` 启动会自动核验全部工具摘要并强制导出 `XZHI_MANIFEST`。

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
> - 若从 `v0.4.0-rc.2` 升级：因 `v2026.12.2-rc.1` 与 `v2026.12.2-rc.2` 曾复用同一 `rules_version=2026.12.2` 但布局不兼容，原位复用旧 `XZHI_HOME/rules` 会触发 `rules_version_conflict`；请使用全新 `XZHI_HOME` 或安装 `v2026.12.3-rc.1+`（`rules_version=2026.12.3`）规则包。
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
