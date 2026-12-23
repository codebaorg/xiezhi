# Phase 2 实施计划（`xzhi` 协同分发、安全修复与生产试点准入）

> 基线文档：[architecture.md](architecture.md)（v4.1，SHA-256: `5a4cd8436579655472aa42bad33e978e1631a23c8ce5ec1673b09ca8eddf2f14`）  
> 前置状态：Phase 0 离线原型与 PoC A/B 加固已完成；Phase 1（M1–M4）全部通过 `Gemini Neon (High)` 独立复审收官（commit `cd6c130`，14/14 包全绿，零第三方依赖）。  
> 协作模式：**Antigravity worker 执行实现 → Antigravity `Gemini Neon (High)` 独立只读审核**  
> 约束：**Go `go.mod` 保持零第三方依赖（纯 Go 1.25 标准库，完全离线编译测试）**；业务项目 `pom.xml` 免加任何治理依赖或插件。

---

## 1. Phase 2 目标与双轨拆分

为避免内网环境依赖阻塞本地能力迭代，Phase 2 拆分为**两条解耦轨道**：

1. **本地可独立交付轨道（M1–M4）**：补齐 `architecture.md` 预留的 `xzhi fix`、`xzhi sync`、`xzhi new`/`migrate`、多模块 CI 粒度增强与分发打包闭环。
2. **外部 / 内网联调轨道（E1–E4）**：补齐真实 `claude` CLI 回放、GitLab CI 受保护合并演练、内网老仓与 `受控知识平台` / 只读 MCP 核验、以及 PoC C（RPC 测试 / 预发环境探针，作为 L3 `smoke` 的硬前置）和 L2/L3 试点。

### 非目标（严控范围）
- 不实现 `Semgrep`（Phase 3 按需 CI 引入，默认 `warn`）。
- 不实现 `OpenRewrite`（Phase 4 批量改造，独立分支 + 人工 Review）。
- 不引入 `Harbor`（Phase 3/4，待 L3 用例沉淀至 20+ 道后）、`Langfuse`、`Backstage`（Phase 4）。
- 不在未验证 `受控知识平台` 服务端 Scope 隔离前开启跨域检索或自动写入。
- 不静默修改业务 `pom.xml`、源码、或用户全局 `JAVA_HOME` / `PATH` / `~/.codex` / `~/.claude`。
- 对本机缺失的外部环境（`claude` CLI、内网 GitLab、RPC 测试 / 预发环境、`受控知识平台`）继续诚实标为 `UNCOVERED` / 待验证，绝不伪造 `PASS`。

---

## 2. 本地可独立交付里程碑（M1–M4）

### M1：`xzhi fix` 受控格式化修复 + 清单诊断增强
- **目标**：在不侵入业务 `pom.xml` 的前提下，基于 M3 已验收的 `tools/spotless-cli` 提供可控、可预览、可回滚的本地修复命令，并补齐 Phase 1 遗留的打包/诊断细节。
- **改动范围**：
  - `internal/fixcmd/`（新建）+ `cmd/xzhi/main.go` 注册 `fix` 子命令：
    - 支持 `--repo`、`--files` / `--staged`、`--formatter-xml`、`--spotless-jar`、`--jre21-home`、`--manifest`、`--dry-run`（**默认安全预览，零写盘**）、`--apply`、`--json`。
    - 复核策略：复用 `internal/runtime` 严格核验 `manifest`（强制 SHA-256 `VerifyTool`）与私有精简 JRE 21；调用 `spotless-cli` `--mode=check` 预览待改动文件并记录各文件写前 SHA-256；`--apply` 前复核哈希未漂移、拒绝 symlink/`..`/仓外路径，再调用 `spotless-cli --mode=apply`（或基于暂存副本原子替换），输出变更摘要且**不回显源码原文**。
    - 仅面向显式指定的 `.java` 文件集合，默认不自动 `git add`（禁 `stage_fixed` 语义），不修改未选中文件。
  - `internal/doctor/doctor.go` & `cmd/xzhi/main.go`：
    - 支持 `--manifest <path>` 显式指定受控工具清单做核验诊断。
    - 更新 `Version` 常量（摆脱 `0.1.0-phase0` 占位符，建议 `0.2.0-phase2` 或由构建 `-ldflags` 注入）。
- **验收**：
  - `go vet ./...`、`go test -race -count=1 ./...` 全绿。
  - `/tmp` 隔离仓端到端验证：`--dry-run` 零写盘且列出待改文件、`--apply` 仅改目标文件且二次 `--dry-run` 为干净 `PASS`、并发篡改触发写前哈希拒写、伪造 manifest 摘要返回 `ERROR/2`、symlink/越界路径拒写。

### M2：`xzhi sync` 双端知识与 Skills 受控分发
- **目标**：实现 `architecture.md` §4.5 与 §7 定义的**单源语义、分端渲染**能力——以 **`AGENTS.md` 作为唯一正文真源**，避免同时维护两份重复规范文档。
- **改动范围**：
  - `internal/synccmd/`（新建）+ `cmd/xzhi/main.go` 注册 `sync` 子命令：
    - 支持 `--repo`、`--source`（受控模板/规则语义源目录）、`--client <claude|codex|all>`、`--dry-run`（默认）、`--apply`、`--check`（漂移检测）、`--uninstall`、`--json`。
    - 受控标记块管理（复用 `internal/initcmd` 的原子写、备份、`OpenRoot`/`Lstat` symlink 拦截与冲突拒写原语）：
      - **`AGENTS.md`（唯一正文真源）**：维护受控标记块 `<!-- xzhi:begin -->` / `<!-- xzhi:end -->`（规约、分层约束、验证命令、受保护路径提示），保留人工补充段落，并尊重 `AGENTS.override.md` 优先级。
      - **`CLAUDE.md`（极薄桥接文件）**：默认仅维护 1 行 `@AGENTS.md` 引用（受控标记块内，保留人工补充的 Claude 专属内容与子目录按需加载说明），不重复维护正文。
      - **Skills 分端渲染**：从受控 `rules-pack` 的 `skills/<skill-id>/`（含 `SKILL.md`、`meta.json` 与可选只读 `references/`，带 `owner`/版本/SHA-256，默认按文档型准入、脚本须白名单审批）按客户端版本与 schema 差异分别输出至 Claude Code 与 Codex，并检查多来源重复触发风险。
      - **MCP 只读清单受控渲染**：从受控 `rules-pack` 的 `mcp/catalog.json`（Phase 2 仅限高频只读刚需：DDL/表结构、接口契约、`受控知识平台` 查询；**严禁明文密钥/Token**，仅允许 `${ENV_VAR}` 占位符与受控端点模板）按两家客户端各自配置 schema 精确合并受控节点，保留用户人工配置的其他 MCP。
    - **`受控知识平台` 职责边界**：`受控知识平台` 仅承载动态经验线索/指针（通过上述只读 MCP 查询），**不托管 Skills 正文/脚本、MCP 配置或检查规则**；冲突以 Git / ADR / OpenAPI / RPC 定义 / DDL 为准。
    - **保护已信任 Hook 稳定**：`sync` 不得在升级时无故改写 `.codex/hooks.json` 中已信任的命令字符串，避免无意义触发 Codex 重审。
    - 记录源版本与受控块 SHA-256 摘要用于幂等与漂移判定；模板渲染禁止透传未受控自由文本作为模型指令。
- **验收**：
  - 单测覆盖：重复标记块/未闭合标记块冲突拒写、`.claude`/`.codex`/文档 symlink 拒绝、人工内容字节保留、重复 `--apply` 幂等、`--check` 漂移检测返回非零、`--uninstall` 仅移除受控块（含 `CLAUDE.md` 桥接块）、Codex `AGENTS.override.md` 提示。
  - `/tmp` 隔离仓端到端回放完整生命周期（`dry-run → apply → idempotent apply → check → drift → uninstall`）。

### M3：`xzhi new` 骨架生成与 `xzhi migrate` 配置迁移（可按需排在 M1/M2/M4 之后）
- **定位说明**：
  - **`xzhi new`** 负责**新建项目**时免 Python `Copier` 生成零治理依赖的标准多模块骨架（区别于存量仓接入的 `xzhi init`，也区别于 Phase 4 批量改写存量代码的 `OpenRewrite`）。
  - **`xzhi migrate`** 负责 **`.xiezhi/config.yaml` 配置 schema 版本演进**（**非数据库迁移**）：由于当前仍为 `schema_version: 1`，本阶段重点是先建立安全的校验与迁移框架（`v1 → v1` 规范化/弃用检测 + `v1 → v2` 演进单测），防止后续升级时靠人工手改几十个业务仓。
  - 若当前优先聚焦存量项目治理与 AI 协同，M3 可独立排期在 M1/M2/M4 之后执行。
- **改动范围**：
  - `internal/newcmd/`（新建）+ `cmd/xzhi/main.go` 注册 `new` 子命令：
    - 支持 `--template <dir|name>`、`--out <dir>`、`--name <project>`、`--group-id`、`--artifact-id`、`--java-version <8|17|21>`、`--dry-run`（默认）、`--apply`、`--verify`（可选在输出目录执行离线构建与基础测试）、`--json`。
    - **严格白名单输入**（校验合法 Maven 坐标、安全目录名、非空非敏感字段；拒绝路径遍历与模板注入字符）。
    - 生成**零治理依赖**的多模块 Java/Spring Boot 骨架，并写入生成清单（记录 `template_id`、`template_version`、`schema_version` 与非敏感输入参数）。
  - `internal/migratecmd/`（新建）+ `cmd/xzhi/main.go` 注册 `migrate` 子命令：
    - 支持 `--repo`、`--config`、`--to-version`、`--dry-run`（默认）、`--apply`、`--json`。
    - 仅支持向后兼容的 `.xiezhi/config.yaml` `schema_version` 迁移（伴随备份与幂等验证、字段弃用提示与未知字段拒迁；绝不静默降级 `rules.gitleaks: block` 或篡改 `allow_continue` 安全默认）。
- **验收**：
  - 单测覆盖：非法坐标/模板注入/目标目录非空/symlink 拒写、清单零敏感字段、`v1 → v1` 与模拟 `v1 → v2` 迁移前后关键安全策略不变量校验、幂等性。
  - `/tmp` 生成示例骨架并实测零治理依赖 `pom.xml` 可正常构建（如离线缓存可用则跑通 `compile`/`test`）。

### M4：多模块检查粒度增强、`warn → block` 阈值协议与“运行包/规则包”双包独立分发
- **目标**：解除 Phase 1 M4 预留的全仓聚合限制，固化从 `warn` 切 `block` 的数据准入规范，并将**工具运行包（Runtime Bundle）**与**企业规则包（Rules Pack）**彻底拆分为两个独立版本、独立发版、原子切换与回滚的分发单元。
- **改动范围**：
  - `internal/check/ci_javacheck.go` & `internal/javacheck/`：
    - 在保持向后兼容的前提下，支持按 `CheckPlan` 中的模块范围执行**单模块切片**（取代仅靠仓级 `cache[kind]` 复用，避免多模块 `expected_checks` 中某模块独有违规/未覆盖被全仓结果掩盖；跨模块 ArchUnit 环检查仍强制全图闭包）。
    - 支持通过 `--rules-pack <dir>`（或受控 `rules/current`）统一解析 PMD ruleset、Eclipse Formatter XML、ArchUnit 规则 JSON 与 `sync` 模板；**受保护 CI 控制面强锁具体 `rules_version` 与摘要**（MR 不可篡改）。
    - `internal/verdict/`：校验 `rules` 等级切换（`warn → block`）时不得缩减期望检查集合；为 `ResultBundle` 增加可选汇总指标（P50/P95 耗时、未覆盖率、降级率）供阈值评审使用，严禁包含源码原文或敏感环境变量。
  - **工具运行包（Runtime Bundle — 慢变、通用，可走 GitHub Releases）**：
    - 布局：`/opt/xzhi/runtime/releases/<runtime_ver>/` + 原子软链 `/opt/xzhi/runtime/current`。
    - 新增 `scripts/package-bundle.sh`（纯本地可运行，与 `scripts/build-jre21.sh` 联动），在显式 `--out` 目录产出仅含运行时的平台离线包 `xzhi-runtime-<version>-<os>-<arch>.tar.gz` + `.sha256`：`xzhi` 二进制（注入版本号）、精简 JRE 21、`spotless-cli.jar`、`archunit-runner.jar`、基础模板、schema 与 `manifest.json`（全量 SHA-256）。
    - 新增 `.github/workflows/release.yml`：打版本 tag（如 `v0.2.0`）时按平台矩阵（如 `darwin-arm64`、`linux-amd64`）调用 `scripts/package-bundle.sh` 构建并发布到 **GitHub Releases**（固定 Go 1.25 / JDK 21 及外部工具锁版与校验和，打包逻辑不锁死在 YAML；内网无公网时将 Release 产物单向镜像至 Nexus/Artifactory）。
  - **企业规则包（Rules Pack — 快变、私有，独立仓库 [`codebaorg/xzhi-rules`](https://github.com/codebaorg/xzhi-rules)）**：
    - 布局：`/opt/xzhi/rules/releases/<rules_ver>/` + 原子软链 `/opt/xzhi/rules/current`（与 `runtime` 完全解耦，改规则无需重下 64 MB JRE 21 或重打 `xzhi`）。
    - 包内容：`rules-manifest.json`（`schema_version: 1`、`rules_version`、`min_xzhi_version` / 兼容运行包声明、各文件相对路径与 SHA-256）、`pmd/ruleset.xml`、`spotless/eclipse-formatter.xml`、`archunit/default-rules.json`、`sync/AGENTS.block.md`、`skills/<skill-id>/`（企业自定义 Skills 单源目录：`SKILL.md`、`meta.json`、`references/`）与 `mcp/catalog.json`（受控只读 MCP 声明清单，禁明文密钥、仅 `${ENV_VAR}` 占位符）。**Phase 2 不提前拆第 3 个 `skills` 包**，后续若 Skills 规模与发版频率远高于规则再按同一 `manifest + current` 机制拆分。
    - 新增 `internal/rulespack/` + `cmd/xzhi/main.go` 注册 `rules` 子命令（`verify`、`install`、`list`、`switch`、`rollback`、`--dry-run` 默认预览）：
      - 安装/切换前强制核验全量文件 SHA-256、`Lstat`/`O_NOFOLLOW` 防 symlink 与 `..` 逃逸、以及 `min_xzhi_version` 兼容性校验；失败 fail-closed 且不改 `current`。
      - 保留历史版本目录，支持原子软链切换与秒级回滚；**业务仓零改动**。
      - 支持可选**受控两层叠加**（底层企业基线包 + 上层业务线扩展包，只允许追加规则或按受保护白名单调节非红线等级，**不可降级 `gitleaks: block` 等红线**）。
      - **平滑替换约束**：新规则默认 `warn`；`Formatter XML` 变更仅针对新增/改动 `.java`（全仓重刷走独立 MR）；`ArchUnit` 修改 `rule_id`/匹配语义时必须显式迁移基线分片（严禁缺分片当首次成功）。
    - 新增 `scripts/package-rules-pack.sh`（纯本地可运行，供私有规则仓 CI 打包 `xzhi-rules-<ver>.tar.gz` + `.sha256` 并自生成 `rules-manifest.json`）。
  - **稳定启动器模板 `templates/xzhi-wrapper.sh`**：
    - **解决的痛点**：避免在业务仓 `lefthook.yml`/`.claude`/`.codex` 中写死个人用户目录，也避免仅依赖任意 `PATH` 造成劫持或版本漂移。
    - **职责边界**：部署在本机/CI 固定受控路径的轻量入口脚本，① 从受控本机配置/软链（如 `/opt/xzhi/runtime/current` 与 `/opt/xzhi/rules/current`）解析锁定版 `xzhi`、`manifest.json` 与默认规则包路径；② 启动前校验 SHA-256 摘要（防篡改/半更新）；③ 通过 `exec "$XZHI_BIN" "$@"` 零污染透传参数、`stdin`/`stdout`/`stderr` 与退出码（确保 Hook 纯 JSON 与 `pre-push` stdin 协议无损）。升级/回滚运行包或规则包均只需原子切换对应软链，无需改动业务仓或触发 Codex Hook 重审。
- **验收**：
  - 多模块正反例单测（A 模块违规 / B 模块干净，确认切片准确归因且全图 ArchUnit 仍检出跨模块环）。
  - 双包独立实测：在新 `PATH`/无全局 JDK 21 环境中分别部署 `runtime` 与 `rules` 两套独立目录，通过 `xzhi-wrapper.sh` 跑通 `doctor --manifest` + `rules verify` + `check --stage=ci --rules-pack=...` + `adjudicate`；**单独替换/回滚规则包版本无需重启或改动运行包**；篡改任一包内文件、伪造摘要、`min_xzhi_version` 不兼容或 symlink 逃逸均立即 `ERROR/2`。
  - `.github/workflows/release.yml` 静态校验通过（语法/矩阵/版本锁定/权限最小化检查）。

---

## 3. 外部 / 内网环境联调轨道（E1–E4）

> 本轨道依赖本机之外的客户端或内网基础设施，**不阻塞本地 M1–M4 开发**；每项完成前均须保留“待外部环境验证”状态，禁止伪造 `PASS`。

| 编号 | 联调项 | 关键验收标准 | 依赖 / 阻塞关系 |
| --- | --- | --- | --- |
| **E1** | **真实 `claude` CLI Hook 端到端回放** | 覆盖 `PostToolUse`（`Edit`/`Write`）、`Stop`（默认零续跑与 `allow_continue=true` 有界续跑 ≤2）、`CLAUDE.md` 按需加载、未信任与变更重审、与 Codex 差异矩阵归档 | 需安装 `claude` CLI |
| **E2** | **真实 GitLab CI 受保护合并阻断演练** | 合规提交跳过本地预检仍可在 CI 全量通过；必选违规、整条流水线缺失、缺单模块、全部跳过、错误 SHA、旧报告、伪造成功、下游取消/超时均无法合并；`CI_MERGE_REQUEST_SOURCE_BRANCH_SHA` 为空分支覆盖 | 需内网 GitLab 与受保护分支权限 |
| **E3** | **内网存量老仓 PoC A 复验 + `受控知识平台` & 只读 MCP 评估** | 1 个代表性 业务系统 仓 + 1 个历史 JDK 8/私有 Parent/Profile/Lombok 老仓实测 `mvnd`/`Enforcer`/`PMD`/`spotless-cli`/`ArchUnit` 误报率与 P50/P95；实测 `受控知识平台` 服务端 Scope 隔离、审核撤回与 ACL；评估 DDL/契约/受控知识平台 只读 MCP 接入方案 | 需内网仓库、制品镜像与 `受控知识平台` 凭证 |
| **E4** | **PoC C（RPC 测试 / 预发环境探针）+ L2 / L3 试点** | **硬前置**：先完成 `test` / `staging` 测试 / 预发环境只读预检（身份、路由、制品摘要、只读查询、限定租户 `runId` 清理权限），错环境/错制品零写入拒跑；通过后再执行受控真写（幂等对账、`Awaitility` 同轮稳定窗口、清理观察窗口、脱敏、四类身份分离）；并行评估按影响触发的 L2（`Testcontainers`）内网镜像预热与容器隔离 | **PoC C 通过是启用 L3 `acceptance-test` `smoke` 的硬前置** |

---

## 4. `warn → block` 切换门槛（Phase 2 治理纪律）

任一规则（`PMD`、`spotless-cli`、`ArchUnit`、`Enforcer`）从 `warn` 切至 `block` 前，必须公布并经评审批准以下真实样本证据：
- 样本仓（含代表性 业务系统 仓与至少 1 个遗留对照仓）、硬件规格、工具锁版摘要、文件规模与样本数。
- 冷/暖耗时定义、**P50 / P95**、超时率、**未覆盖率**、降级率与人工复核的**误报率**。
- 存量问题冻结口径（`ArchUnit` 只读分片基线、PMD/格式按受保护基点定义新增、真实密钥永不冻结）。
- 回滚验证：确认单规则切回 `warn`/`off` 与整套兼容组合回滚均有效（且不可绕过受保护 CI 策略）。

---

## 5. 门禁与验收纪律

- 每个本地里程碑（M1–M4）完成后均执行：
  - `GOCACHE=/tmp/xzhi-go-cache GOTOOLCHAIN=local GOPROXY=off GOWORK=off go vet ./...`
  - `GOCACHE=/tmp/xzhi-go-cache GOTOOLCHAIN=local GOPROXY=off GOWORK=off go test -race -count=1 ./...`
- 每个里程碑由 **Antigravity worker** 实现，交由 **Antigravity `Gemini Neon (High)`** 执行独立只读审核，**0 P0** 方可放行进入下一里程碑。
- 全过程保持根目录 `go.mod` 零第三方依赖、业务 `pom.xml` 零治理依赖、`docs/architecture.md` 摘要不被无授权修改，并及时清理 `/tmp` 临时仓与停止临时 `mvnd` daemon。
