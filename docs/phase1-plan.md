# Phase 1 实施计划（`xzhi` MVP 核心能力落地）

> 基线文档：[architecture.md](architecture.md)（v4.1，SHA-256: `5a4cd8436579655472aa42bad33e978e1631a23c8ce5ec1673b09ca8eddf2f14`）  
> 协作模式：**DeepSeek（`dsh`）执行实现 → Antigravity `Gemini Neon (High)` 独立只读审核**  
> 约束：**Go `go.mod` 保持零第三方依赖（纯 Go 1.25 标准库，完全离线编译测试）**；业务项目 `pom.xml` 免加任何治理依赖或插件。

---

## 1. Phase 1 目标与边界

### 1.1 目标
在已获批的 Phase 0 离线原型与 PoC A/B 实测结论基础上，分 **4 个可独立验收的里程碑（M1–M4）** 落地 Phase 1 核心能力：

1. **M1 — 收口 PoC A/B 复核遗留 + 严格 YAML 配置 + 私有精简 JRE 21 运行时探测/清单校验**
2. **M2 — `xzhi init` 零侵入仓库接入（`--dry-run` / `--apply` / `--check` / `--uninstall`）**
3. **M3 — 外置 Java 检查工具包（`tools/spotless-cli` 与 `tools/archunit-runner` 独立 fat JAR）**
4. **M4 — Go 统一 Java 检查编排（`PMD 7.7.0 CLI` + `spotless-lib CLI` + `ArchUnit` + `Maven Enforcer`）与 `check --stage=ci` → `adjudicate` 端到端闭环**

### 1.2 非目标（严控范围）
- 不实现 Phase 2 的完整 `xzhi sync`（`CLAUDE.md`/`AGENTS.md` 知识渲染、Skills、`受控知识平台`、只读 `MCP`）与 L3 RPC `smoke`。
- 不实现 `Semgrep`（Phase 3）、`OpenRewrite`（Phase 4）、`Harbor`/`Langfuse`/`Backstage`。
- 不静默修改业务源码、`pom.xml` 或用户全局 `JAVA_HOME` / `PATH` / `~/.codex` / `~/.claude`。
- 本机无 Claude Code CLI 与内网 GitLab 时，对应外部联调继续诚实标为未覆盖，绝不伪造 `PASS`。

---

## 2. 里程碑拆分与验收标准

### M1：遗留收口 + 严格 YAML 配置 + 私有精简 JRE 21 清单与探测
- **改动范围**：
  - `internal/gitleaks/runner.go` & `runner_test.go`（P2-2）：收紧 `ERR ` / `FTL ` 行首/时间戳锚点，区分 `gitleaks_stderr_truncated` 原因，补 `StderrTruncated=true` 与 `"ERROR"` 子串不误杀单测。
  - `templates/lefthook.yml`（P1-1 / P2-1）：统一外层单引号、路径占位符双引号（保持 `{1}` 裸写）、明确标注 `lefthook 2.3.3` 纯 `T` 类型变更跳过缺口与推荐绕过方式（`lefthook run --force pre-commit` 或包装入口）。
  - `internal/config/yaml.go` & `config.go` & `config_test.go`：
    - 用纯 Go 标准库实现**严格有界 YAML 子集解析器**，支持 `.xiezhi/config.yaml`（`schema_version: 1`）：映射、序列、字符串（单/双引号/裸标量）、布尔、整数、注释。
    - 拒绝：重复键、锚点/别名/合并键（`&`/`*`/`<<`）、Tab 缩进、未知字段、深层/超大输入、非法 UTF-8。
    - 扩展配置字段：`project`（`name`, `build_tool`, `java_runtime: {mvnd_jdk, build_jdk, rule_runner_jdk}`）、`rules`（`gitleaks` 锁死 `block`，新增 `pmd`、`spotless`、`archunit`、`enforcer` 默认 `warn`）、`protected_paths`、`path_hints`、`agent_hooks`（默认 `allow_continue: false, stop_max_retries: 0`）。
    - 保持兼容 `.xiezhi/config.json`（显式 `--config` 按后缀自动识别；默认探测顺序 `.xiezhi/config.yaml` → `.xiezhi/config.json` → 内置安全默认）。
  - `internal/runtime/`（新建）：
    - 定义 `manifest.json`（`schema_version: 1`）严格解析与校验（覆盖 `xzhi`、`gitleaks`、`lefthook`、`mvnd`、`rule_runner_jdk`（私有精简 JRE 21）、`pmd`、`spotless_cli`、`archunit_runner` 的绝对路径、版本与 SHA-256）。
    - 实现 `DiscoverPrivateJRE21`（仅检查受控目录，绝不修改环境变量；缺件返回 `MISSING` 并在检查阶段映射为 `UNCOVERED`）。
    - 提供 `scripts/build-jre21.sh`（基于 `jlink` 裁剪，默认仅生成到显式 `--out` 目录，供打包阶段使用）。
  - `internal/doctor/doctor.go` & `doctor_test.go`：新增 `rule_runner_jdk`（私有 JRE 21）与 manifest 状态展示。
- **验收**：`go vet ./...` 与 `go test -race -count=1 ./...` 全绿，`go.mod` 零第三方依赖，YAML 严格反例全覆盖。

### M2：`xzhi init` 零侵入仓库接入
- **改动范围**：
  - `internal/initcmd/`（新建）+ `cmd/xzhi/main.go` 注册 `init` 子命令。
  - 支持 `--repo`、`--dry-run`（默认安全预览，不写盘）、`--apply`（原子写 + 备份）、`--check`（漂移检测）、`--uninstall`（可逆卸载）。
  - 受控写入范围（**严禁触碰 `pom.xml` 和 `src/`**）：
    - `.xiezhi/config.yaml`（存在则保留，不静默覆盖）
    - `lefthook.yml`（受控标记块 `# xzhi:begin` / `# xzhi:end`，保留人工 Hooks，带 `use_stdin: true`、POSIX 转义占位符与纯 `T` 缺口保护）
    - `.claude/settings.json`（受控 JSON 节点，保留人工配置与权限）
    - `.codex/hooks.json`（受控 JSON 节点，保留人工配置；`PostToolUse` 默认收敛 `matcher: "apply_patch"`，提示项目级信任 `[projects."..."] trust_level = "trusted"`）
  - 冲突拒写、重复 `--apply` 幂等、可逆卸载、含空格路径实测。
- **验收**：单测 + `/tmp` 隔离仓端到端 `dry-run → apply → idempotent apply → check → drift detect → uninstall` + 真实 `lefthook 2.3.3` `validate`/`install`。

### M3：外置 Java 检查工具包（`tools/spotless-cli` & `tools/archunit-runner`）
- **`tools/spotless-cli`**：
  - 独立 Maven 工程，打包单一 shaded fat JAR（运行在 `xzhi` 私有精简 JRE 21 上，零 Maven/Gradle 启动开销）。
  - 接口：`--mode=check|apply --formatter-xml=<path> [--import-order=...] [--remove-unused-imports] --files-from=<file> --report=<json>`。
  - 精确文件列表输入（彻底消除 `spotlessFiles` 正则转义坑）；默认只检不写；`--mode=apply` 原子回写；输出确定性 JSON（`PASS` / `VIOLATION` / `ERROR` + 违规文件相对路径列表）。
  - **实测验证**：JDK 8 / 17 / 21 源码语法（lambda、`record`、文本块、注解）、`importOrder`、`removeUnusedImports`、冷启耗时。
- **`tools/archunit-runner`**：
  - 独立 Maven 工程，打包单一 shaded fat JAR（运行在 `xzhi` 私有精简 JRE 21 上）。
  - 接口：`--classes=<dir1,dir2,...> --config=<json> [--baseline-dir=<dir>] --report=<json>`。
  - 配置驱动的 DDD 分层与包依赖规则（无需业务团队手写 Java 测试）；**严格只读基线模式（R05）**——禁自动建库、禁改写权威基线、缺分片报 `UNCOVERED`。
  - **实测验证**：干净分层 `PASS`、反向依赖/环违例 `VIOLATION`、缺分片 `UNCOVERED`、权威基线字节未变。

### M4：Go 统一 Java 检查编排与 CI 闭环
- **`internal/javacheck/`（新建）**：
  - `pmd.go`：调官方 `PMD 7.7.0 CLI`（注入 `JAVA_HOME=<private-jre-21>`），严格解析 XML 报告；缺 JRE/缺 `auxclasspath`/编译失败 → `UNCOVERED`，`rc=4` → `VIOLATION`，异常 → `ERROR`。
  - `spotless.go`：调 `spotless-cli.jar`（注入 `JAVA_HOME=<private-jre-21>`），严格解析 JSON 报告。
  - `archunit.go`：调 `archunit-runner.jar`（注入 `JAVA_HOME=<private-jre-21>`），强制只读基线分片与类数非零校验。
  - `enforcer.go`：在真实业务聚合根直调锁版 `maven-enforcer-plugin:3.5.0:enforce`，严格隔离 `mvn`/`mvnd` 版本缓存并解析传递冲突路径。
- **`internal/check/orchestrator.go`**：
  - 在 `check --stage=ci`（以及按策略配置的 `pre-push`）接入 4 类检查，编译失败时下游字节码检查（PMD 类型规则、ArchUnit）显式合成 `UNCOVERED`；结果输出为标准 `ResultBundle` 并无缝回读 `xzhi adjudicate`。
- **端到端验收**：在 `/tmp` 构造零治理依赖多模块 Java 业务仓（JDK 8 或 21），打通 `PMD 7.7.0 CLI` + `spotless-cli.jar` + `archunit-runner.jar` + `Enforcer 3.5.0` → `xzhi check --stage=ci` → `xzhi adjudicate` 全链路，并验证正反例（合规 `PASS/0`、违规 `VIOLATION/1`、缺工具 `UNCOVERED/3`、编译失败下游 `UNCOVERED/3`）。

---

## 3. 门禁与验收纪律
- 每个里程碑完成后均执行：
  - `GOTOOLCHAIN=local GOPROXY=off GOWORK=off go vet ./...`
  - `GOTOOLCHAIN=local GOPROXY=off GOWORK=off go test -race -count=1 ./...`
- 每个里程碑均由 **Antigravity `Gemini Neon (High)`** 执行独立只读审核，无 P0 方可进入下一里程碑。
- 完成后清理 `/tmp` 临时仓与 `mvnd --stop`，保持 `go.mod` 零第三方依赖。
