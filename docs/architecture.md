# xiezhi（`xzhi`）企业级 AI 研发基础设施架构与技术选型（v4.1 含 PoC A/B 实测结论）

> 状态：在 v4（`gpt-6.3-astra` 两轮审核收口 R01–R13）与 v4.1（Phase 0 / PoC A/B 实测结论）基础上，**Phase 1（M1–M4）、Phase 2 本地轨道（M1–M4）、`windows-amd64` 适配（W1–W3 + 统一 `xzhi-launcher` + OpenJDK Windows `Cp1252` 方案 A）及 E1（真实 `claude 2.1.357` 回放）均已完成并发布至 `v0.3.4`**；**E3（内网老仓 PoC A）、E4（PoC C / L2 / L3）及 Phase 3–4 仍待外部环境准入**。GitLab CI 专属阻断演练（原 E2）已移出范围，平台侧分支保护与防篡改 CI 配置由使用方所在 CI 平台自行保证。  
> 适用范围：Java/Spring Boot 试点起步，面向存量与新建项目  
> 命令入口：`xiezhi`（统一简写命令：**`xzhi`**；本机当前 PATH 未检出同名命令，禁止使用与 XZ Utils 冲突的 `xz`）

---

## 1. 背景、定位与不可妥协的边界

结合团队现状与硬约束，建设一套面向人机协同（人工研发 + Claude Code / Codex）的统一研发基础设施：

- **业务与技术现状**：Java 21 / Spring Boot 3.5.x 为主，同时存在**大量历史老项目**（JDK 8/17/21 与 Spring Boot 版本混存），采用 Maven 多模块、DDD 架构，运行环境包含多套隔离的中间件配置。
- **核心接口协议**：核心业务链路**大量使用 RPC**，Python 生态无现成客户端。
- **已有 AI 底座**：Claude Code、Codex。
- **建设目标**：统一工程初始化、质量门禁、业务知识/Skills 与测试验收标准，形成“实践沉淀 → 规则/模板/用例升级 → 人与 Agent 复用 → 质量与效率度量”的持续进化飞轮。

### 承诺与非承诺边界

- **可以承诺**：**业务项目 `pom.xml` 免加治理依赖与治理插件**；工具链以锁定版本独立分发；所有“未执行 / 超时 / 缺类型 / 零测试 / 缺失记录”均显式呈现，绝不假绿。
- **不能承诺**：任意历史仓库无需准备即可零副作用跑通全部检查（`test-compile` 会执行前置插件和注解处理器；依赖图 `Enforcer` 必须在业务真实聚合根执行；`ArchUnit` 依赖完整编译产物）。

### 核心设计原则

1. **新老项目统一免加治理依赖**：业务 `<dependencies>` / `<plugins>` 不注入 `Spotless`、`PMD`、`ArchUnit`、`Enforcer` 等治理组件。
2. **跨机器可信入口与固定契约**：采用 **`xzhi`**（禁止全局覆盖系统 `xz`）。入 Git 配置不写死个人机器用户目录，改为由**统一部署的稳定启动器或本机受保护映射**解析绝对路径，并由**独立信任根**核验版本清单、可执行文件与规则摘要后再启动（不能仅靠被校验程序自报版本）。
3. **检查对象正确性优先于速度**：独立规则 POM 不能冒充业务项目；工作区文件不能冒充 Git 暂存区/推送对象；导出目录不能冒充 `git --staged`；局部 `.class` 不能冒充全图架构裁决；共享测试环境不能冒充隔离验收。
4. **本地反馈、受保护 CI 独立裁决**：Agent Hook 负责即时反馈，Git Hook 负责本地预检，**受保护的可信 CI** 基于独立控制面生成的期望集合给出最终结论。
5. **四态裁决 + 期望集合缺席合成**：每项检查严格输出 **`PASS` / `VIOLATION` / `UNCOVERED` / `ERROR`**。必选项未出现、模块被裁掉、job 未生成或报告缺失，由独立汇总器**合成 `UNCOVERED` 并阻断**。
6. **锁版优先、灰度防破坏**：版本清单、摘要验签、离线镜像与回滚机制前置至 Phase 1；`.xiezhi/config.yaml` 从 v1 带 `schema_version`；新规则/新引擎默认 `warn` 并配合基线冻结。

---

## 2. 总体架构

拆开**业务构建域**、**外部只读检查域**与**受保护 CI 控制面**，明确每个工具的真实输入、隔离边界与写入面：

```mermaid
flowchart TB
    subgraph Repo["业务项目仓库（免加治理依赖）"]
        POM["pom.xml / src/（业务代码与原生 L1/L2）"]
        CFG[".xiezhi/config.yaml（schema_version: 1，非信任源）"]
        BASE[".xiezhi/archunit-baseline/（分片基线，仅串行审批更新）"]
        HOOKS["lefthook.yml / .claude/ / .codex/（稳定启动器 -> 受信任 xzhi）"]
    end

    subgraph Local["开发机 / 本地独立工具链（独立信任根核验锁版清单）"]
        CLI["xzhi CLI（Go 单二进制）"]
        LH["Lefthook（Git Hook 单二进制）"]
        FAST["Go 快路径预检（读取冻结索引 blob 快照）"]
        GL["Gitleaks（绑定真实 Git 仓根/HEAD/索引，脱敏输出）"]
        MVND["mvnd 构建执行器（隔离 JAVA_HOME / daemon 存储 / 一次性构建目录）"]
        EXT["外挂规则包（PMD 白名单/编译后、Spotless、ArchUnit 只读副本）"]
    end

    subgraph CI["受保护可信 CI（独立控制面）"]
        PLAN["期望检查集合生成器（固定受保护策略/规则/基线/工具摘要）"]
        FULL["干净全编译 + 全图 ArchUnit + 真实聚合根 Enforcer + 全量 L1"]
        SUM["独立汇总器（缺失记录合成 UNCOVERED，校验 SHA 与证据）"]
        L2["按影响触发 L2（Testcontainers）"]
        L3["受保护 L3 验收仓（绑定 SHA/制品摘要/API 版本/环境，等待结果）"]
    end

    HOOKS -->|"xzhi check --stage=..."| CLI
    LH --> CLI
    CLI -->|"blob 导出快照"| FAST
    CLI -->|"真实仓根 + HEAD + GIT_INDEX_FILE"| GL
    CLI -->|"按生效 reactor 扩展影响闭包"| MVND
    CLI --> EXT
    MVND -->|"实际 outputDirectory"| EXT
    EXT -.->|"只读副本/无持久化比较"| BASE
    CFG -.-> CLI
    PLAN --> FULL
    FULL --> SUM
    FULL -->|"独立影响触发"| L2
    L2 --> SUM
    FULL -->|"隔离部署并等待实测回传"| L3
    L3 --> SUM
```

---

## 3. 目标技术栈与分阶段交付边界

严格区分“Phase 0 验证 / Phase 1 首期 MVP / 长期目标栈”，消除跨阶段描述冲突。

### 3.1 Phase 0：前置 PoC 验证（当前唯一准入阶段）

- **PoC A（隔离 Maven 与规则对照）**：可立即启动，先拆独立正反例夹具。
- **PoC B（双 Agent Hook 与 Git 快照回放）**：可在隔离受控项目启动，必须覆盖 R01（期望集合与缺席裁决）与 R02（Gitleaks 对象与忽略来源封闭）。
- **PoC C（RPC 单条写链路探针）**：**并行推进**——仅准入**只读预检**；真写须先通过环境身份、路由、制品与清理权限核验。**C 未完成不阻塞与 L3 无关的 Phase 1 范围，但 C 通过是 Phase 2 启用 L3 `smoke` 的硬前置。**

### 3.2 Phase 1：MVP 首期试点（准入条件：PoC A/B 通过 + R01/R02 实证封闭）

试点范围：**1 个代表性业务仓 + 1 个遗留对照仓**。

| 能力域 | 首期交付内容 | 明确边界 / 说明 |
| --- | --- | --- |
| **锁版分发与诊断** | 带摘要/签名的版本清单 + 内网制品镜像 + 离线缓存包 + **`xzhi` 独立精简 JRE 21** + `xzhi doctor` + 原子切换与上一兼容组合回滚 | 覆盖 CLI、Lefthook、Gitleaks、mvnd、业务 JDK 与私有精简 JRE 21、规则包、插件、格式器、模板、schema |
| **CLI 基础命令** | `xzhi`（Go 单二进制）：`doctor`、`init`（最小 Hook）、`check --stage=...`、`fix`（显式预览 + 哈希校验）、`new`（记录模板版本与非敏感输入） | 固定 `stage` 枚举、`commit-msg` 消息文件参数、stdin/stdout 版本与退出码映射；完整 `sync` 与知识渲染留待 Phase 2 |
| **本地快速检查** | 纯 Go 快路径预检（冻结索引 blob）+ 锁定版 `Gitleaks`（真实仓根/HEAD/索引 + 脱敏） | 不在 `PostToolUse` 启动 JVM 或写业务文件/索引；`pre-commit` 默认仅 Go + staged `Gitleaks` |
| **双 Agent 提示** | Claude Code / Codex 原生 Hooks（按客户端版本独立适配协议） | **仅只读反馈 / 零续跑**（原 `Stop` 续跑账本已退役，旧 `allow_continue=true` 显式报错拒加载） |
| **构建与规则对照** | `mvnd` 试点 + 四类外挂 Java 工具（`PMD CLI`/`spotless-lib CLI`/`ArchUnit`/`Enforcer`）CI 对照跑通 | 新增规则一律 `warn` 起步；仅已有明确红线经受保护策略执行 `block`；工具运行统一使用 `xzhi` 私有精简 JRE 21 |
| **可信 CI 裁决** | 期望集合生成器 + 独立四态汇总器 + 干净全编译 + 全量 L1 + 约定区间 `commit-msg` + 新增提交区间 `Gitleaks` | 禁止无流水线、关键 job 缺失、`allow_failure` 或旧 SHA 报告通过；`L3` 引用 Phase 0 结果或继续探针，**不作为 Phase 1 门禁** |

### 3.3 长期目标技术栈（Phase 2–4 按阈值与实测准入）

| 建设域 | 目标选型 | 接入阶段 |
| --- | --- | --- |
| **静态检查** | **`PMD 7.7.0` 独立 CLI**（已定稿，替代 Checkstyle；运行于 `xzhi` 私有精简 JRE 21） | Phase 1 CI 对照 → Phase 2 按阈值切 `block` |
| **格式化 / 架构 / 依赖** | **`spotless-lib` 独立 CLI（fat JAR）+ Eclipse Formatter XML** + **外部 `ArchUnit`** + **`Maven Enforcer`** | Phase 1 CI 对照 → Phase 2 按阈值切 `block` |
| **知识与 Skills** | **受控知识平台（2–3 个 Scope）+ Git/Wiki + `Agent Skills` + 只读 `MCP` + `xzhi sync`** | Phase 2（服务端隔离未证实前禁跨域与自动写入） |
| **L1 单元测试** | **`JUnit 5 + Mockito`**（按业务仓探测引擎与 Surefire） | Phase 1 CI（业务仓既有能力） |
| **L2 组件集成** | **`JUnit 5 + Spring Boot Test + Testcontainers`**（按需，独立影响触发） | Phase 2（内网镜像预热与容器权限隔离） |
| **L3 独立业务验收** | **独立受保护仓：`JUnit 5 + RPC *-api & runtime + JdbcTemplate + AssertJ + Awaitility + Allure`** | Phase 0 探针 → Phase 2 核心 `smoke`（需 C 通过） |

### 3.4 明确不在 MVP 引入的组件

| 组件 | 决策 | 原因 / 后续时机 |
| --- | --- | --- |
| **`xz` 命令名** | **废弃** | 与 XZ Utils 冲突（本机已复现 `/opt/homebrew/bin/xz` 5.8.4），统一改用 **`xzhi`** |
| **`Copier`** | 不引入 | 依赖 Python；多模块 `pom.xml` 模板合并冲突率高 |
| **Python `pre-commit` 框架** | 不引入 | 依赖 Python；Git `pre-commit` / `commit-msg` / `pre-push` 事件由单二进制 `Lefthook` 承载 |
| **`Checkstyle`** | 不引入 | 易与 `Spotless` 重叠；静态检查已选 `PMD` |
| **`pytest`** | **不在 MVP** | 核心链路大量是 RPC 且无 Python 客户端；仅未来纯 HTTP 外部黑盒可按需评估 |
| **`Semgrep`** | **MVP 暂不引入** | CLI 外壳依赖 Python、与 PMD 重叠、社区版偏单文件 AST；**Phase 3 按需 CI 引入**（离线须本地规则+禁用版本检查/网络策略+`--metrics=off`） |
| **`OpenRewrite`** | Phase 4 按需 | 用于批量改写业务代码/升 Spring Boot（非升级 `xzhi`），须独立分支 + 全量回归 + 人工 Review |
| **`Harbor`** | Phase 3/4 按需 | 待 L3 验收用例与历史真实任务沉淀至 20+ 道后接入 |
| **`Langfuse`** | Phase 4 按需 | 需先验证双 Agent 客户端 Trace 与 Token 采集链路 |
| **`Backstage`** | Phase 4 按需 | 跨多产品形成规模后再考虑资产门户 |

---

## 4. 新老项目零侵入边界、工具输入与可信裁决契约

### 4.1 每个工具的真实输入、有效模型与运行约束

| 工具 | 真实输入与运行位置 | JDK / 依赖要求 | 缺件 / 失败处理 | 实际写入面 |
| --- | --- | --- | --- | --- |
| **Go 快路径预检** | 单文件 / 由冻结索引导出的 blob 快照 / 受控 diff | 零 JVM | 超大文件/超深解析跳过并标 `UNCOVERED` | **不写业务文件或索引**（外部会话目录可写账本） |
| **`Gitleaks`** | **独立一路**：本地绑定**真实 Git 仓根 + 对应 `HEAD` + `GIT_INDEX_FILE`** 执行锁定版 `git --staged`（默认加 `--no-color` 与 `--ignore-gitleaks-allow`，检查前后校验索引身份与基点，变化则重取或报 `UNCOVERED`）；切到非 HEAD OID 工作树时清除原仓 Git 定位变量再绑定目标。CI 用隔离受控环境，显式指定可信配置与批准忽略集，验证**不会读取源目录 `.gitleaksignore`**，按可达提交集合扫描并**覆盖合并提交决议新增内容**与先提交后删除的密钥 | 单二进制（锁定版，已实测 `8.30.1`） | 缺历史/解析失败或 **`exit 0` 但 stderr 出现 `ERR [git]` / `ERR ` / `FTL ` / 截断**一律报 `ERROR`（防静默假绿且零回显原文）；真实密钥须撤销轮换，**禁止冻结豁免** | 只读，输出强制前置脱敏 |
| **`mvnd` 构建执行器** | 目标仓**真实聚合根**，按生效 reactor 建图；`-pl ... -am` 补上游，**API / Parent / BOM / Profile / 共享资源 / 生成器变更按下游闭包扩展**；删除与改名取变更前后两图并集，旧模型不可得或影响未知则扩全或交 CI | 拆分锁定：① `mvnd` 宿主/内嵌 Maven JDK ② 业务编译/测试 JDK（**禁从 `source/target` 推断执行 JVM**，Toolchains 仅约束支持插件）；**`mvnd` 与 `mvn` 不混用同一离线插件缓存**（`mvnd 1.0.6` 内嵌 Maven `3.9.16`，与 `mvn 3.9.8` 默认插件版本不同） | 隔离 `JAVA_HOME`、daemon 存储与并发写目录（切换工程根目录前执行 `mvnd --stop`）；**仅工具不兼容**才回退已核验 `mvnw`/`mvn`，真实编译失败不重试碰运气 | **只读提交对象与一次性可写构建目录分离**；写入面含自定义 `build/outputDirectory`、插件副作用、生成目录与缓存，对不可信 MR 限权/限网/禁复用凭据与 daemon |
| **`Maven Enforcer`** | 环境规则与依赖图规则分开；依赖图规则必须在**真实聚合根**、相同 `settings`/Parent/BOM/Profiles/镜像/凭据下以固定插件完整坐标执行（如已验证无参内置规则：`mvn org.apache.maven.plugins:maven-enforcer-plugin:3.5.0:enforce -Drules=dependencyConvergence`；**禁以 `-f quality-pom.xml` 冒充业务检查**） | 跟随业务生效 Maven 模型；`externalRules` 仍需配置入口，复杂参数/自定义依赖暂限 CI 试跑 | 用“仅子模块有传递冲突”的反例核对模块数/规则数/依赖路径；解析失败或 `skip` 报 `ERROR`/`UNCOVERED` | 仅 Maven 输出 |
| **`PMD`** | **已实测改用官方 `PMD 7.7.0` 独立 CLI**（`pmd check --no-progress -d <src> -R <ruleset> --aux-classpath <classes/deps> -f xml -r <report>.xml`）；`maven-pmd-plugin:3.26.0` 因 `rulesets` 无 CLI 用户属性（MPMD-355）无法零改 POM 指定规则集。编译前仅跑无需类型规则；类型规则须在业务编译后补齐 `--aux-classpath` | **工具运行于 `xzhi` 独立下发的精简 JRE 21**（不改业务 `JAVA_HOME`，业务 JDK 8 仓照常分析；**禁跑在 JDK 25**——PMD 7.7.0 内置 ASM 9.7 报 classfile major 69 错误） | 缺私有 JRE 21、`auxclasspath` 或编译未通过则对应规则报 `UNCOVERED`（若走插件必须配 `-Dpmd.skipPmdError=false` 防吞错假绿） | 只读（报告写临时目录） |
| **代码格式化（`spotless-lib` CLI）** | **已定稿（无 Maven/Gradle 壳）**：打包独立 `spotless-lib` 小 CLI（fat JAR），直接接收业务仓改动/新增 `.java` 精确文件列表（消除 `spotlessFiles` 正则转义坑与 `spotless-maven-plugin` 缺插件报错），底层复用 Spotless 官方 Eclipse Formatter XML step + `importOrder` + `removeUnusedImports` + 编码/换行/diff 能力 | 锁定 `spotless-lib` 与企业 Eclipse XML 版本（**运行于 `xzhi` 私有精简 JRE 21**，与业务 `mvn`/`mvnd` 彻底解耦） | 老仓按受保护基点定义新增，无法可靠归因先 `warn`；缺私有 JRE 21 或解析失败报 `UNCOVERED`/`ERROR`；默认只检不写 | 仅显式 `xzhi fix` 预览并校验文件哈希后原子写回 |
| **`ArchUnit`** | 独立 runner 读取各模块**实际 `outputDirectory`**，核对产物来源、类数与缺失类型；跨模块环/继承/注解须完整闭包 | **运行于 `xzhi` 私有精简 JRE 21**（锁定 runner / ASM 版本） | 局部仅跑局部规则；删除后防旧 `.class` 残留；缺类型或私有 JRE 21 报 `UNCOVERED`；CI 干净全编译后全图裁决 | **权威基线只读**；运行使用可丢弃可写副本或无持久化比较器 |

### 4.2 `FreezingArchRule` 基线与防误写机制

默认 `FreezingArchRule` / `TextFileBasedViolationStore` 按规则描述查找，**找不到时会尝试自动保存并视首次检查为成功**；违规减少时也会调用 `save()` 缩减存量。

**修正设计**：
1. 按**稳定规则 ID + 固定检查范围**分片（跨模块规则独立分片）。
2. 运行前校验**规则身份、版本、范围与分片存在性**，**严禁把缺分片当作首次成功**。
3. 日常与 MR 任务始终对**权威基线只读**，在**可丢弃可写副本**或无持久化比较器中执行，禁止自动建库与 `refreeze`。
4. 首次冻结与存量收缩仅由受保护主线**全图串行任务**在指定提交上显式生成并经人工审批合并；规则描述/匹配算法变化走显式迁移；冲突在最新主线重算。
5. PMD、格式与密钥各自独立定义“新增口径”；真实密钥永不冻结。

### 4.3 独立控制面的期望检查集合与四态裁决契约（R01 核心）

- **期望集合先行**：可信控制面在执行前根据 `stage`、受保护策略版本、适用模块与规则，预先生成**期望检查集合**（每条记录含：`run_id`、`target_sha`/`index_id`、差异基点、制品摘要、策略与工具摘要、`check_id`、模块、适用依据、必选/可选、等级 `warn`/`block`、实际数量、状态、原因、证据位置）。
- **缺席合成**：独立汇总器逐条核对期望集合与实际回传证据；**任何必选项缺失、模块被裁掉、job 未生成、全部跳过、报告损坏或 SHA/策略不匹配，一律由汇总器合成 `UNCOVERED` 或 `ERROR` 并阻断**。MR 无法通过修改 `.xiezhi/config.yaml`、模块清单、测试过滤或报告目录缩减期望集合。
- **区分状态与动作**：Agent 仅反馈；本地明确哪些必阻断、哪些允许带原因降级移交 CI；受保护 CI 强制要求目标 MR 流水线（或等价外部状态）成功，**禁止无流水线、跳过当成功、可选手动作业代替必选项**。
- **SHA 取值精度**：严格区分源分支 SHA、合并结果 SHA、差异基点与实际制品；按所在 CI 平台与流水线类型选择权威 SHA 变量。
- **L3 裁决回传**：绑定业务 SHA、制品摘要、验收提交、API 版本与环境，**等待下游实测结果回传**；未触发可选 L2 不得连带跳过必选 L3。

### 4.4 CLI `stage` 接口契约与退出码（P2 补齐）

| `stage` / 子命令 | 输入方式 | 输出协议 | 退出码 |
| --- | --- | --- | --- |
| `xzhi check --stage=post-tool` | stdin JSON（按 Claude/Codex 版本解析） | `exit 0` + 单一 JSON `hookSpecificOutput`（禁普通文本/日志混入） | `0`（Phase 1 只提示） |
| `xzhi check --stage=stop` | stdin JSON | `exit 0` + 单一 JSON（仅只读 `systemMessage` 或 `{}`，零续跑；旧 `--allow-continue` / `--stop-max-retries` / `--ledger-dir` 已移除） | `0` |
| `xzhi check --stage=pre-commit` | `GIT_INDEX_FILE` + 真实仓根/HEAD | 结构化报告 + 脱敏摘要 | `0` PASS / `1` VIOLATION / `2` ERROR / `3` UNCOVERED（必选） |
| `xzhi check --stage=commit-msg` | 消息文件路径参数 `$1` | 脱敏校验结果 | 同上 |
| `xzhi check --stage=pre-push` | `use_stdin: true` 读取多组 `(local_ref, local_oid, remote_ref, remote_oid)` | 结构化报告（标明已实检 vs 降级移交 CI） | 同上 |
| `xzhi check --stage=ci` | 可信控制面注入的期望集合与提交/区间参数 | 四态 JSON 报告（绑定 SHA 与策略摘要） | `0` 仅当全部必选为 `PASS` |
| `xzhi doctor` / `init` / `fix` / `new` | 显式参数；`fix` 默认 dry-run 预览并校验文件哈希 | 人类可读 + `--json` | `0` 成功 / 非零失败 |

### 4.5 业务项目最小接入布局与 `.xiezhi/config.yaml`

```text
<business-repo>/
├── pom.xml                       # 免加治理依赖与插件
├── src/                          # 业务代码与既有 L1/L2 测试
├── .xiezhi/
│   ├── config.yaml               # schema_version、规则灰度、受保护路径（非信任源）
│   └── archunit-baseline/        # 按规则 ID + 范围分片（仅主线串行审批更新）
├── lefthook.yml                  # 受控标记块（经稳定启动器解析受信任 xzhi）
├── .claude/settings.json         # 受控 JSON 节点（保留人工配置与权限）
├── .codex/hooks.json             # 受控 JSON 节点（保留人工配置与信任机制）
├── CLAUDE.md                     # 由 xzhi sync（rulesync v55.0.0）维护 <!-- Generated by Rulesync --> 围栏
└── AGENTS.md                     # 由 xzhi sync（rulesync v55.0.0）维护 <!-- Generated by Rulesync --> 围栏
```

```yaml
schema_version: 1
glob_engine: doublestar           # 统一基于仓库根目录的相对 POSIX 路径

project:
  name: sample-service
  build_tool: mvnd                # 仅工具不兼容时回退已核验的 mvnw/mvn
  java_runtime:                   # 显式区分，不从 source/target 推断
    mvnd_jdk: "21"
    build_jdk: "21"
    rule_runner_jdk: "21"

rules:
  gitleaks: block                 # off | warn | block（真实密钥不可冻结）
  spotless: warn                  # 新规则/老仓默认 warn，经实测阈值批准后切 block
  pmd: warn
  archunit: warn
  enforcer: warn

# 区分“新建迁移”与“已发布脚本变更”：CI 须同时校验变更前后路径，防止移出受保护范围
protected_paths:
  - pattern: "**/src/main/resources/db/migration/V*.sql"
    allow_actions: [add]          # modify/delete/rename 需审批
  - pattern: "**/*-api/src/main/java/**"
    allow_actions: [add, modify]  # API 变更受契约审批

path_hints:                       # 长度与模板受限，禁止直接将自由文本作为模型指令或续跑理由
  - id: mq-idempotency
    glob: "**/mq/**"
    message: "正在修改 MQ 逻辑：请确认幂等键与乱序旧消息防覆盖策略。"
  - id: mybatis-xml
    glob: "**/*Mapper.xml"
    message: "正在修改 MyBatis XML：请确认避免 ${} 拼接、包含租户条件并关注索引命中。"

agent_hooks:
  allow_continue: false           # 仅支持只读零续跑；若为 true 将显式报错（stop_continuation_removed）
  stop_max_retries: 0             # 必须为 0
  step_timeout_seconds: 60        # 实际有效超时 = min(单步上限, 剩余总预算)
  total_timeout_seconds: 90
  max_output_lines: 50
```

- 原 `xzhi new` 已退役：新建项目改用固定版本的独立模板仓或 Maven Archetype；旧项目结构升级走迁移说明与独立 MR。
- `xzhi init` / `sync` 必须支持：**dry-run 预览、冲突拒写、幂等、漂移检查、可逆卸载与触发自检**；绝不覆盖业务代码。

### 4.6 跨机器受信任安装、锁版与回滚

- Git 入库配置**不得写死某台机器用户目录**；由统一部署的稳定启动器或本机受保护映射解析 `xzhi` 绝对路径。
- 启动前由**独立信任根**核验版本清单、摘要/签名、可执行文件与规则包（不可仅信被校验程序自报版本）。
- 锁版清单覆盖：`xzhi`、Lefthook、Gitleaks、mvnd、JDK、规则包、插件、格式器、模板、schema；支持内网制品镜像、离线缓存包、缺件诊断、原子切换及**校验兼容性后的整套回滚**（含 schema 与基线兼容性），禁止静默回退到任意 `PATH`。

---

## 5. 五阶段 Hook 协议、Git 快照与性能预算

> 所有耗时均为**待 PoC 实测的目标预算**；升级前必须公布样本仓、硬件、工具版本、文件规模、样本数、冷/暖定义、P50/P95、超时率、未覆盖率、降级率与误报复核数，并预先批准阈值。

| 阶段 | 快照与边界 | 执行动作与协议 | 目标预算 |
| --- | --- | --- | --- |
| **1. Agent `PostToolUse`** | **写后事件**（不能拦截已发生的写入；真正预防靠权限、`PreToolUse` 与服务端审批）。<br>• Claude `Edit`/`Write`：`tool_input.file_path`<br>• Codex `apply_patch`：`tool_input.command`（可一次增/移/删多文件）<br>• 起始快照采集点：`UserPromptSubmit`、首次适用 `PreToolUse` 或受控启动器（外部账本记路径与内容摘要；缺失/并行同改仅报告候选与不确定性） | 相对 `cwd` 规范化路径、限仓内、处理符号链接。<br>纯 Go 快路径（限输入大小与解析深度）：密钥粗检、受保护路径告警、红线/import 预检、基础语法、受限 `path_hints`。<br>**`exit 0` + 单一 JSON `hookSpecificOutput`（`additionalContext`）**；不写业务文件或索引；注意 Claude/Codex 对 `block` 语义不同 | `< 50ms`（仅小文件 Go 快路径）；超限标 `UNCOVERED` |
| **2. Agent `Stop`** | 起始快照 + 会话归因 + Git 状态/未跟踪项；归属不确定须显式说明 | **Phase 1 默认 `allow_continue=false`（只 `check`、不静默改写、零续跑）**；普通 `Stop` 采用成功 JSON 面向用户提示，禁混入日志或触发继续的字段（Claude `Stop` 的 `additionalContext` 也可能触发续跑，Codex `block` 理由会变续问，Codex `Stop` 禁输出普通文本）。<br>仅在 PoC B 显式开启续跑分支时验证：`decision=block` + `reason`（或 `exit 2` + stderr），**有效超时 = `min(单步上限, 剩余总预算)`**，宿主 timeout > 内部总预算，取消时收割子进程组 | `2–15s`（热缓存小模块目标）；合并为单次生命周期避免 `test-compile` 后再 `test` |
| **3. Git `pre-commit`**（`Lefthook` 并行） | 遵守 `GIT_INDEX_FILE`，用 `git diff --cached --name-status -z` 处理 A/C/M/R/D、双路径、特殊文件名、**类型变化、未合并状态、符号链接（不跟随链接读仓外文件）、子模块、删除后重建、未识别重命名** | **双路隔离**：① Go 快路径读取冻结索引导出的 blob；② `Gitleaks` 绑真实仓根/HEAD/索引执行 `git --staged`。<br>禁 `stage_fixed`/stash/自动重加；默认不强塞双 JVM 冷启动。<br>配套 **`commit-msg`** 独立传消息文件参数 | `1–5s`（Go + staged `Gitleaks`） |
| **4. Git `pre-push`**（`Lefthook`） | `use_stdin: true` 读每组 `(local ref/OID, remote ref/OID)`；处理新分支（明确基点策略）、删除（不编译）、强推、多 ref、远端缺对象 | 非 `HEAD` 或带无关未跟踪文件时优先按 OID 在**一次性隔离目录**检出检查；确需降级须明确写出未覆盖原因与 CI 接管范围（**PoC 必须至少实检一次非 `HEAD` 隔离运行**，禁全降级通过） | `10–45s`（小闭包） |
| **5. 受保护 CI（平台无关）** | 指定提交 SHA / 提交区间（浅克隆先补齐历史；覆盖合并提交决议差异）+ 独立控制面期望集合 | **CI 裁决输出（平台侧分支保护由使用方所在 CI 平台负责，属 Out of Scope）**：<br>• 禁止无流水线、关键 job 缺失、`allow_failure`（由平台规则保障）<br>• 干净全编译 + 全图 ArchUnit + 真实聚合根 Enforcer + 显式全量 L1<br>• 约定区间 `commit-msg` 与新增提交区间 `Gitleaks`（隔离配置与忽略集）<br>• 禁向不可信构建发放验收凭据<br>• 按需/阶段触发 L2（Phase 2）与 L3（等待下游实测结果） | 分钟级；必选项 `UNCOVERED`/`ERROR` 均阻断 |

### `Stop` 续跑分支说明（已退役）

- 原 `Stop` 防死循环外部账本（`internal/hooks/ledger.go`、`lock_*.go`）已移除，`xzhi check --stage=stop` 统一采用只读反馈、零续跑模式；旧配置若设置 `allow_continue: true` 或 `stop_max_retries != 0` 将在配置加载阶段显式报错拒执行，不静默忽略。历史实现保留于 `v0.4.0-rc.2`。

---

## 6. 三层测试体系与独立验收资产化

### 6.1 三层测试边界、L1 分母与 L2 触发

| 层级 | 位置 | 技术选型 | 测什么 | 绝对不测什么 |
| --- | --- | --- | --- | --- |
| **L1 单元测试** | 业务仓 `src/test` | `JUnit 5 + Mockito`（按仓探测） | 领域规则、状态机、计算公式、异常分支 | HTTP/RPC、DB、MQ、Spring 上下文 |
| **L2 组件集成** | 业务仓 `src/test`（`@Tag("integration")`） | `JUnit 5 + Spring Boot Test + Testcontainers`（Phase 2 按需） | MyBatis SQL、事务回滚、序列化、分布式锁、MQ 幂等；**触发面**：Mapper XML、DDL、配置、共享依赖、MQ（未知则扩全） | 完整端到端跨系统链路 |
| **L3 业务验收** | **独立受保护仓** `acceptance-test` | `JUnit 5 + RPC *-api & runtime + JdbcTemplate + AssertJ + Awaitility + Allure` | 接口契约、关键入参/出参、落库核心字段、多表一致性、异步最终一致性 | Java 内部私有逻辑、过度细碎排列组合 |

- **L1 覆盖分母（R08）**：`xzhi doctor` 能力发现与当次执行证据分开。控制面按模块列出“应跑 L1 / 审批不适用（如纯聚合 POM）”，验证**本次新生成**的 Surefire/Failsafe 报告、实际执行数、跳过数与测试引擎。全部跳过、仅跑其他模块、旧报告重用、无匹配均不可 `PASS`。Phase 1 若原仓不能可靠隔离 L2，显式标 `UNCOVERED` 并记录准入决定。
- **L2 与 L3 解耦**：未触发可选 L2 不得导致必选 L3 被连带跳过；内网容器镜像须预热并隔离权限。

### 6.2 RPC 独立验收前置与写入安全（R09）

- `*-api` 仅划清业务实现边界；须核验客户端 runtime、传递 DTO、序列化版本、注册中心路由、应用身份、鉴权过滤器、租户、Trace、连接线程池与重试策略（优先纯 Java 客户端；如 SDK 强依赖 Spring 则用最小测试上下文，禁引业务实现 JAR）。
- **写入前强核验**：受控执行身份核对环境、租户、目标白名单、**真实 provider 及部署制品摘要**、注册中心、DB、MQ 路由与清理能力；缺配置、错环境、错制品在写 RPC 前拒跑并记录业务写入次数为零；试验期隔离部署或绑定路由版本防流量漂移。
- **超时与资源回收**：写 RPC 超时后若未证明服务端按同键幂等，保持结果未知并对账，**禁止盲重发**；套件结束显式关闭 client、线程池与数据源。

### 6.3 防自证、异步判定、清理与资产化

- **防映射自证**：`mapping/*.yaml` 仅经审批维护，**绝不同时生成输入和预期**；按契约/DDL/业务规则版本校验 schema，声明缺失/`null`、精度、时区、枚举与脱敏，限制列与转换白名单，拒绝任意 SQL/表达式；复杂状态机用 Java 独立断言。
- **`Awaitility` 一致读修正**：短事务本身**不保证多次查询看到同一快照**（例如 MySQL `READ COMMITTED` 下每次一致读可能不同）。每轮轮询使用新短事务或等效一致读并显式传租户，采用**单查询 / 单轮稳定快照 / 带版本栅栏的重检**；尚未收敛可重试，**仅在同一轮达到目标版本且满足稳定窗口时通过**。跨 DB/ES/MQ 使用关联标识与单调版本，边界日期使用固定业务时钟，错误预期须按时限失败并保留脱敏证据。
- **清理与观察窗口**：统一 `runId + 租户 + 用例` 唯一键，配合清理 API、失败补偿与 TTL 扫尾；按已知最大重投/补偿周期定义观察窗口，记录残留数、资源回收与补偿责任人（周期不可界定时不得宣称永无复活）。
- **四类身份分离与脱敏**：严格区分 **开发 Agent / 受保护验收执行 / 只读查询 / 限定租户与 `runId` 的清理** 四类身份。候选用例独立提案并经人工审批才能合入验收分支；触发端只传受控制品标识与计划编号（禁任意 ref、环境、筛选或脚本）。全链路采用合成测试数据，附件/异常/SQL/Trace/Hook 输出/记忆统一前置字段白名单脱敏并限权留存；正式评估另留隐藏用例。
- **资产追踪字段（Phase 2 恢复）**：用例绑定规则版本/需求 ID/缺陷 ID（`@Story`/`@Issue`）、用例 ID、责任人、首败证据（禁自动重跑覆盖首败）与 Flaky 隔离到期日。

---

## 7. 业务知识、Skills、受控知识平台与分端适配

- **引擎切换（`rulesync v55.0.0`）**：`xzhi sync` 已切换为对锁定原生二进制 `dyoshikawa/rulesync`（`v55.0.0`）的薄封装，默认同步目标为 `claudecode,codexcli,antigravity-cli`（可通过 `--targets` 显式覆盖；`v55.0.0` 无 `gemini` 目标名）。规则仓支持平铺（`rulesync.jsonc` + `rules/`/`skills/`/`mcp.json`）及官方嵌套（`rulesync.jsonc` + `.rulesync/`）两种布局。
- **保留与放弃的边界**：
  - **已放弃的原自研策略门禁**：`rules-manifest.json` 逐文件校验、`read_only: true` MCP 强制、MCP 明文密钥/个人路径拦截、Skills 禁脚本检查已移除，改由规则仓 Code Review 与 Gitleaks 提交检查兜底。
  - **薄封装强制保留的护栏**：① 校验 `rulesync` 二进制 SHA-256（来自 `manifest.json` 或成对传入的 `--rulesync-bin` + `--rulesync-sha256`）；② 严格 JSONC 解析与白名单配置规范化（拒绝 `hooks`/`permissions`/通配符/`delete:true`/`global:true`/`simulate*`，按 `--client`/`--targets` 收缩时保留源配置已禁功能），执行前后校验 `.claude/settings.json`、`.claude/settings.local.json` 与 `.codex/hooks.json` 字节摘要零变化（含超时/截断分支）；③ 通过 JSON 数组 `inputRoots`/`outputRoots`（`["stage"]`，杜绝 CLI 逗号拆分路径）在隔离临时目录生成，先校验允许输出路径与非软链后再通过受控事务写入业务仓，并严格校验响应 JSON 完整字段（防范 `RC=0` 假绿及 stdout 警告混杂 stderr JSON）；④ 跳过 Markdown 代码块识别独立 `<!-- Generated by Rulesync -->` 围栏，无围栏的既有 `AGENTS.md` / `CLAUDE.md` 保留原字节与 CRLF/LF 行尾，共享 JSON MCP 合并保留非托管条目，仅在文件实际变更时备份至仓外用户缓存目录；⑤ `--uninstall` 基于归属状态精确清理（不调用 `rulesync --retire-targets`），保留人工规则、人工 MCP 及本地修改过的受管文件，并纳入 `xzhi setup` 回滚事务。
- **分端行为与既有约束**：
  - **Claude Code**：`rulesync` 会将规则正文渲染至 `CLAUDE.md`（而非单行 `@AGENTS.md`），并写入 `.claude/skills/` 与 `.mcp.json`（更新 `.mcp.json` 时不保留未托管的 HTTP MCP 条目）。
  - **Codex**：仍尊重 `AGENTS.override.md` 优先级（`xzhi sync` 仅检测存在性并提示，不读取或修改）；MCP 写入 `.codex/config.toml`。
  - **Antigravity CLI**：写入 `.agents/mcp_config.json` 与 `.agents/skills/`。
- **受控知识平台**：仅存经验线索与指针，强制 `owner`、来源版本、`Scope ACL`、审核状态、过期时间、撤回与审计；冲突以 Git/ADR/OpenAPI/RPC 接口定义/DDL 为准。若服务端无法落实 Scope 隔离，禁用跨域检索与自动写入。
- **MCP**：Phase 2 仅接高频只读刚需（DDL/表结构、接口契约、知识平台查询）。

---

## 8. 演进风险与平滑机制矩阵

| 演进项 | 默认启用范围 | 写盘 / 权限 | 兼容、缓存与基线复用 | 故障降级、回滚与遗留副作用 | 负责人 |
| --- | --- | --- | --- | --- | --- |
| 常驻检查 Daemon（替 `mvnd`） | 本地可选 | 本地进程/缓存，防资源与缓存过期 | 业务仓零改动；缓存需带版本指纹防串扰 | 回退 `mvnd`/`mvn`，清理过期 daemon 缓存 | 平台组 |
| 治理遥测 / 看板 | CI / 本地脱敏 | 只读汇总，防隐私/源码泄露 | 业务仓零改动 | 关闭上报，**历史留存数据须按留存期清理** | 平台组 |
| `Semgrep`（Phase 3 CI） | 仅 CI `warn` | 只读（离线需本地规则+禁用版本检查/网络策略+`--metrics=off`） | 独立规则包，误报率待样本复核 | 单规则切 `off` | 平台 + 安全 |
| `Renovate` | 试点仓集中配置 | 提 MR，禁自动合并 | 极轻配置 | 暂停 Bot（**既有未合并 MR 须人工关闭**） | 平台组 |
| `Trivy` 漏洞扫描 | 仅 CI | 只读 | 存量 CVE 多，仅拦**新增** High/Critical | 降级 `warn` 或限时豁免 | 安全 + 平台 |
| `Harbor` 评估平台 | 独立沙箱 | 仅沙箱写 | 零业务影响 | 停跑任务 | AI 效能组 |
| `PITest` 变异测试 | 夜间抽样核心模块 | 仅构建输出 | 不卡 PR | 仅告警 | 业务 + 平台 |
| `japicmp` / `revapi` | `*-api` 仓 CI | 只读 | **中高**（改变发版习惯） | 先 `warn` + `@Deprecated` 过渡再切 `block` | 架构 + 业务 |
| `Error Prone` + `NullAway` | 仅 CI 新模块/增量 | 构建输出 | **高**（挑 JDK/Lombok、存量告警多） | 不进老仓本地编译；回退 CI profile | 平台 + 业务 |
| `OpenRewrite` 批量改造 | 显式人工触发 | **主动改源码/POM** | **高**（合并冲突与回归风险） | 独立分支 + 全量回归 + 人工 Review；未合并关闭 MR，**已合并须 revert PR** | 架构 + 业务 |

### 三大防破坏不变式

1. **受信任入口契约不变**：经统一部署的稳定启动器解析受信任 `xzhi` 绝对路径，独立信任根核验摘要与版本，固定 `stage` 契约。
2. **配置版本化**：`.xiezhi/config.yaml` 强制带 `schema_version`，仅向后兼容扩展（原 `xzhi migrate` 通用迁移框架已退役；当前仍在 `schema_version: 1`，后续引入 `v2` 时再提供专用迁移脚本与说明；注意旧 `v1` 规范化/去不可信提示行为可参考 `v0.4.0-rc.2` 历史实现）。
3. **默认 `warn` + 独立基线 + 可逆回滚**：新规则不直接打红存量项目；工具、规则、schema 与基线作为兼容组合原子切换与回滚。

---

## 9. 分阶段 PoC 验收标准（Phase 0 准入门槛）

> A/B 为 Phase 1 前置；C 为并行探针，**C 未通过仅阻断 Phase 2 启用 L3 `smoke`，不阻塞与 L3 无关的 Phase 1 范围**。全部报告须公布两仓、硬件、工具版本、文件规模、样本数、冷/暖定义、P50/P95、超时率、未覆盖率、降级率与误报复核数。

### PoC A — 隔离 Maven 与规则对照（独立夹具，严禁混跑）
- **环境矩阵**：覆盖私有 Parent、两套 Profile、兄弟模块依赖、Lombok、两仓实际支持的 JDK 组合（不强求 Java 21 业务在 JDK 8 编译）、空缓存联网解析与预热后断网运行。
- **独立夹具与预期证据**（相对植入后的快照验证受管源码/POM/工作树零修改，另记隔离构建目录写入）：
  1. **PMD 类型规则**（可编译违规 + 合法对照）：PMD 在正确模块命中目标违规，合法对照 `PASS`；移除类型信息后报 `UNCOVERED`。
  2. **编译错误**：构建失败，所有依赖字节码的下游任务逐项报 `UNCOVERED`（不得算作 PMD/ArchUnit 命中）。
  3. **架构环区分**：Maven 无环但产物逻辑分层成环 → 全图 ArchUnit 命中（局部不得声称覆盖全图）；另测 Maven 模块环 → 记录构建失败。
  4. **Enforcer 传递冲突**：仅业务子模块存在冲突 → 真实聚合根输出目标规则与两条依赖路径（规则工程成功不计入）。
  5. **Spotless 筛选**：历史与新增格式混杂且含正则特殊字符路径 → 核对**预期与实际路径集合**（不能只比数量）。
  6. **删除/改名/残留 `.class`**：增量结果与干净构建一致，旧类不参与裁决。
  7. **ArchUnit 基线协作**：覆盖缺分片（禁视作首次成功）、违规减少、规则改名、局部扫描与并行 MR，确保权威基线库零改写。

### PoC B — 双 Agent Hook、Git 快照与独立 CI 回放
- **测试条件**：锁定 Claude Code 与 Codex 版本；两台安装路径不同的机器（或等价隔离环境）；含已有 Git Hook、个人配置、初次未信任与变更重审、重复安装、离线缺件、错误签名与回滚演练。
- **Agent 场景**：双并行会话、同文件预存改动、`apply_patch` 多文件增删改、Shell/MCP 未知改动、超时与用户中断；**分别断言 Phase 1 默认模式零续跑**与显式开启续跑分支“有界（≤2）且续问不重置计数、无变化/超时不打回”。
- **Git 与 Gitleaks 场景**：`GIT_INDEX_FILE` 替代索引、无 `HEAD` 首提交、未暂存配置变化、扫描源含未批准 `.gitleaksignore`、仅合并决议新增的合成测试标记、先提交后删除的标记、浅克隆缺基点、类型变化、未合并状态、符号链接、子模块、删除后重建、多 ref、**至少一次非 `HEAD` 隔离实检**。全部使用合成标记且原始日志与报告零泄露。
- **CI 独立裁决通过标准**：**合规提交即使跳过本地检查也能在 CI 完整复核后通过；含必选违规或缺失证据（整条流水线缺失、缺单模块、全部跳过、错误 SHA、旧报告、伪造成功、下游取消/超时）的提交无法合并。**

### PoC C — 单条 RPC 写链路探针（先只读预检，再受控真写）
- **只读预检（可立即启动）**：验证测试 / 预发环境身份、真实 provider/DB/MQ 路由、部署制品摘要、只读查询与限定租户 `runId` 清理权限；错环境/错制品/缺配置拒跑且业务写入次数为零。
- **受控真写（预检通过后）**：各跑通 1 条合成数据写链路（新增或更新），覆盖同租户并发、写 RPC 超时幂等对账、迟到重复/乱序消息、故意错误预期与错误制品；验证同一轮达到目标版本且满足稳定窗口、错误预期必红、清理观察窗口结束后的残留数与资源回收；零敏感信息泄漏。

---

## 10. 待内网实测确认的开放项

1. 受控知识平台服务端 Scope 隔离、审核撤回与 ACL 实际能力。
2. 内部 RPC SDK 脱离业务 Spring 容器的最小 runtime 依赖、鉴权、注册中心路由与连接生命周期。
3. 目标老仓中 `mvnd` 对实际 JDK 组合、私有构建扩展与 `Maven Enforcer` 规则/坐标的兼容情况。
4. 内网制品库托管锁版清单（含精简 JRE 21 与 `spotless-lib` CLI fat JAR）、独立信任根签名验证、离线缓存包与受保护 CI 外部必需状态配置方式。
5. `spotless-lib` 独立 CLI fat JAR 打包后的启动耗时、依赖传递体积及对 JDK 8/17/21 源码语法与 `removeUnusedImports` / `importOrder` 的实测兼容性（待 Phase 1 落地时验证）。

---

## 11. Phase 0 与 PoC A/B 本地实测结论归档（2026-12-23）

### 11.1 已通过验收范围
- **PoC B 离线 Go 原型**：`xzhi`（Go `1.25.11`，零第三方依赖）经 9 轮独立只读复核获批（无 P0/P1/P2）；`go vet ./...` 与 `go test -race -count=1 ./...` 11/11 包通过。
- **PoC B 真实工具加固**：经 `Gemini Neon (High)` 独立只读审核批准（P0: 0），验证版本为 `gitleaks 8.30.1`、`lefthook 2.3.3`、`git 2.39.5`；另已完成本机 **`codex-cli 0.179.0`** 隔离真实 Hook 端到端回放（未信任保护、`PostToolUse` `apply_patch`/`Bash`、默认零续跑 `Stop`、显式续跑 `Stop` 闭环）。
- **PoC A 隔离多模块 Maven 验证**：验证版本为 `mvnd 1.0.6`（内嵌 Maven `3.9.16`，兼容 Zulu JDK `21.0.8` 与 `8.0.452`）、`mvn 3.9.8`、`PMD 7.7.0`、`ArchUnit 1.3.0`、`Enforcer 3.5.0`、`Spotless 2.44.4`。

### 11.2 关键实测数据与已确认决策

| 项 | 实测现象 / 数据 | 落地决策 |
| --- | --- | --- |
| **`xzhi` 私有精简 JRE 21（已确认）** | 业务仓存在 JDK 8 存量；PMD 7.7.0 需新 JVM 且在 **JDK 25** 下因 ASM 9.7 报 classfile major 69 错误（易被默认 `skipPmdError=true` 吞为假绿） | **`xzhi` 独立下发受控精简 JRE 21**（如 `<xzhi-home>/runtimes/jre-21/`，`jlink` 约 40–60 MB）；仅在 PMD / ArchUnit / 格式化子进程注入 `JAVA_HOME`，绝不修改用户环境或业务 `build_jdk`；缺件报 `UNCOVERED` |
| **PMD 7.7.0 零侵入调用** | `maven-pmd-plugin:3.26.0` 的 `rulesets` 无 CLI 用户属性（`-Dpmd.rulesets` / `-Drulesets` 被静默忽略，MPMD-355）；官方 CLI 在 JDK 21 下直跑：**违例 `0.76s`（`rc=4` 命中 `CompareObjectsWithEquals`）、合法 `0.72s`（`rc=0`）** | 零改业务 POM 时采用 **PMD 7.7.0 独立 CLI**（配 `--aux-classpath`）；若后续强制使用插件，须由可信控制面生成外置 shadow POM 并强制 `-Dpmd.skipPmdError=false` |
| **`mvnd` vs `mvn` 耗时与缓存** | JDK 21 离线暖编译：`mvn 3.9.8` **698ms** vs `mvnd 1.0.6` 冷启 **1046ms** / 暖编译 **187ms → 132ms**（约 5.3× 提速）；但 `mvnd 1.0.6`（内嵌 Maven `3.9.16`）与 `mvn 3.9.8` 默认插件版本不同，混用导致 `-o` 离线失败 | 锁版预热与离线执行必须使用**同一 Maven 版本**；`mvnd` 切换工程根目录前先执行 `mvnd --stop` |
| **Enforcer / ArchUnit 零侵入** | 真实聚合根直调 `maven-enforcer-plugin:3.5.0:enforce -Drules=dependencyConvergence` 精准拦下 `slf4j-api` `1.7.36` vs `2.0.13`；外置 `ext-gov` 运行 `ArchUnit 1.3.0` 读取业务 `target/classes` 准确拦下反向依赖 | 确认零改业务 POM 可行；CI 与权威 ArchUnit 统一基于 `clean compile` 产物并保持基线只读 |
| **Spotless / 格式化（已定稿）** | `spotless-maven-plugin:2.44.4` 在业务 POM 未声明插件时报错 `Spotless plugin absent from the project` | **采用 `spotless-lib` 独立 CLI（fat JAR）+ Eclipse Formatter XML**（跑在 `xzhi` 私有精简 JRE 21 上，复用官方 `importOrder` / `removeUnusedImports` / diff，去掉 Maven/Gradle 外壳与 `spotlessFiles` 正则转义坑；待 Phase 1 打包实测） |
| **Gitleaks 8.30.1** | 实测 `pre-commit` 端到端 **138–156ms**（零泄露）；默认放行 `# gitleaks:allow`；受限环境下 `git` 报错输出 stderr（如 `xcrun_db` `EPERM`）可导致 Gitleaks 静默返回 `exit 0` + `[]` | 已在 [runner.go](file:///Users/qiao/IdeaProjects/xiezhi/internal/gitleaks/runner.go) 默认开启 `--no-color`、ANSI 剥离后 stderr `ERR [git]` / `ERR ` / `FTL ` / 截断拦截，并在 `runPreCommit` 默认启用 `IgnoreGitleaksAllow: true` |
| **Lefthook 2.3.3** | `pre-push` 缺 `use_stdin: true` 会收到 0 字节输入并假放行 `rc=0`；纯类型变更（`T`）提交时默认执行 `--diff-filter=ACMRD`（不含 `T`），会跳过 `pre-commit` | 已新增模板 [lefthook.yml](file:///Users/qiao/IdeaProjects/xiezhi/templates/lefthook.yml) 并显式配置 `use_stdin: true`；**Phase 1 需处理纯 `T` 跳过缺口**（如 `lefthook run --force pre-commit`）与含空格路径占位符转义 |
| **`codex-cli 0.179.0` 真实 Hook 回放** | 未信任项目 `.codex/hooks.json` 拒执行（`hook_calls=0`，`--dangerously-bypass-hook-trust` 不绕过项目级信任）；`PostToolUse`：`apply_patch` **141.5ms**、`Bash` **3.4ms** 均单 JSON/零 stderr/路径脱敏；`Stop` 默认模式 **26.0ms** 零续跑；显式续跑（`allow_continue=true`）第 1 次 `decision:block` 后 Codex 保持同 `session_id`/`turn_id` 并置 `stop_hook_active=true`，未提交修复 `bad.json` 后第 2 次返回 `{}` 并清账；实测 `Stop` 不含 `tool_use_id`/`parent_turn_id` 且 `transcript_path` 可为 `null` | `xzhi` 现有解析与单 scope 账本已兼容真实 Codex `0.179.0` 协议；Phase 1 生成 `.codex/hooks.json` 时建议按需收敛 `PostToolUse` `matcher`（如 `apply_patch`），避免只读 `Bash` 频繁触发 |
| **`claude 2.1.357` 真实 Hook 与 TUI 信任回放（E1）** | 经 DeepSeek Anthropic 端点（`deepseek-flash[1m]`）捕获 8 次真实 Hook（全部 `rc=0`、`stderr=0 B`）：`PostToolUse`（`Write` **6.4ms** / `Edit` **4.0ms**）与默认 `Stop`（**26.3–27.2ms**，仅 `systemMessage`、零续跑）正常；**发现真实字段差异：Claude `2.1.357` 仅发 `prompt_id` 而无 `turn_id`**，兼容后显式有界续跑实测第 1 次 `decision:block`（**37.3ms**）→ 第 2 次 `stop_hook_active=true`（**27.1ms**）`no_progress` 收口；`CLAUDE.md`（`@AGENTS.md`）自动导入生效。**交互式 TUI 实测**：未信任目录弹 `Trust this folder?`（默认 `No, exit`，`hook_fired=False`）；接受后仅写目录级 `hasTrustDialogAccepted: true`（无 Hook 内容摘要），**修改 `.claude/settings.json` 命令后重启无重审提示并静默执行（`hook_fired=True`）** | 已在 `internal/hooks/parse.go`（`v0.3.4`）仅对 `client=="claude"` 增加 `turn_id` 为空回退读取 `prompt_id`；因 Claude 信任粒度为目录级且不做配置变更重审，**`.claude/settings.json` 须受 Code Review 与 `xzhi` 独立信任根保护** |
| **`windows-amd64` 适配与双包发布（`v0.3.4`）** | `windows-latest`（`GetACP()=1252`）实跑 `CGO_ENABLED=1 go test -race -count=1 ./...` **21/21 包全绿**；4 平台统一封装 `bin/xzhi-launcher`（支持 `XZHI_RUNTIME_CURRENT` / `XZHI_RULES_CURRENT`）；实测 OpenJDK `java.exe` 在 `Cp1252` 下中文 JAR/XML 暂存至 ASCII `tempDir` 后可成功执行，中文 `repoRoot` / `TEMP` / Temurin JRE 21 目录均准确报错 `java_non_ascii_path_unsupported`（`rc=2`） | 已完成 4 平台 Release 矩阵（`darwin-arm64` / `linux-amd64` / `linux-arm64` / `windows-amd64`）与真实公开 `xzhi-rules v2026.12.1` 端到端烟测；系统级 `GBK/936` 与 `UTF-8/65001` 主机 ACP 切换需重启 OS，仍待独立环境验证 |

### 11.3 尚未实测（进入后续阶段前补齐）
- （已移出范围 / Out of Scope）原 E2（GitLab CI 受保护合并阻断演练及平台专属变量适配）：`xzhi check --stage=ci` 与 `xzhi adjudicate` 保持 CI 平台无关（本地 `xzhi adjudicate` 8/8 矩阵已通过，假定输入 `plan.json` 可信）；平台侧分支保护、防篡改 CI 配置与缺流水线禁合并由使用方所在 CI 平台自行保证。
- 真实内网多模块老仓（含私有 Parent、Profile、Lombok、JDK 8）PoC A 复验与受控知识平台隔离核验（E3）。
- PoC C（RPC 测试 / 预发环境只读预检与受控真写）及 L2 / L3 试点（E4）。
