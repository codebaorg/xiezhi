# Phase 0 最小原型设计方案 v2（`xzhi` PoC B 离线原型）

> 对应基线：[architecture.md](architecture.md)（v4 PoC 执行基准）  
> 已合入 `gpt-6.3-astra` 对 v1 计划的 **7 项 P0、7 项 P1、4 项 P2** 复核意见  
> 运行范围：**Darwin / Linux**，**Go 1.25 标准库（零第三方 Go 模块依赖，完全离线编译与测试）**  
> 本机已核验环境：Go `1.25.11 darwin/arm64`（`CGO_ENABLED=1`）、Git `2.39.5`、Maven `3.9.8`、JDK `8 / 21 / 25`（Zulu）；暂未安装 `mvnd`、`gitleaks`、`lefthook`。

> **诚实边界声明**：本交付定位为 **“PoC B 离线原型”**。全部 Go 离线单测与 stub 测试通过，只证明原型契约正确；距离真实 Gitleaks / Claude Code / Codex 回放、受保护 GitLab 合并阻断、PoC A 真实业务仓与 Phase 1 试点仍有独立实测门槛。

---

## 1. 目标与非目标

### 1.1 目标
在 `/Users/qiao/IdeaProjects/xiezhi` 构建无第三方依赖、完全确定性、绝不假绿的 **`xzhi` Go 原型**，落地以下模块：

1. **`internal/strictjson`**：共用严格 JSON 解码器（重复键、大小写、null、尾随 token、非法 UTF-8/孤立代理项、深/大上限拦截）。
2. **`internal/verdict`**：版本化 `CheckPlan` / `ResultBundle` / `AdjudicationReport`、`require_nonzero_executed`、独立缺席合成、分离 `overall_status` 与 `gate_status`。
3. **`internal/config`**：`schema_version: 1` 严格 JSON 配置（过渡方案）+ 受限分段 DP glob。
4. **`internal/executil`**：共享子进程执行器（独立进程组、TERM→KILL 回收、`WaitDelay`、有界 stdout/stderr 排空、Env 白名单）。
5. **`internal/gitstate`**：冻结索引快照（复制原索引至私有临时目录）、单次 `--raw -z --no-abbrev` 解析、`cat-file --batch-check/--batch` 按完整 hex OID 限额导出、`pre-push` 三段式（Parse / Resolve / InspectOID）、`commit-msg`。
6. **`internal/gitleaks`**：环境白名单重建、绑定真实仓根/HEAD/冻结索引、专用发现退出码 **`42`**、`.gitleaksignore` 未批准探测、白名单脱敏重建、缺工具 `UNCOVERED`。
7. **`internal/fastcheck`**：全链路有界纯 Go 快路径（512 KiB = 524288 字节、XML 单根与 token/深度限制、MyBatis DOCTYPE 不误报、按段匹配 `domain`、受保护路径 `A/M/D/R/C/T/U` 矩阵、受控 `path_hints` 模板 ID）。
8. **`internal/hooks`**：显式 `--client=claude|codex` 解析（结构化 `apply_patch` 块解析器）、严格单 JSON 输出、默认零续跑、独立 `.lock` 文件协作锁防死循环账本。
9. **`internal/doctor` & `internal/check` & `cmd/xzhi`**：统一 `version | doctor | check | adjudicate` 入口、独立 `FlagSet`、门禁动作退出码真值表。

### 1.2 非目标
- 不写 `java-rules/`（PMD/ArchUnit/Spotless JAR 留待真实业务仓 PoC A）。
- 不实现 `xzhi sync`、`受控知识平台`、`MCP`、L3 RPC、`OpenRewrite`、YAML 解析器或静默 `fix`。
- 不实现完整的内网制品分发/签名校验（Phase 0 仅支持显式传入受信任路径与 SHA-256 摘要校验参数）。
- 不修改仓库外任何用户文件或全局 Git/Agent 配置；不提交编译产物。

---

## 2. 目录结构与包依赖约束

**依赖规则**：`verdict` 保持纯函数无 I/O；业务包禁止反向 import `check`；`cmd/xzhi` 只负责参数、输出与清理后 `os.Exit(run(...))`。

```text
xiezhi/
├── go.mod                          # module xiezhi, go 1.25（零外部依赖）
├── cmd/xzhi/main.go                # run(args, stdin, stdout, stderr) int
└── internal/
    ├── strictjson/                 # 严格 JSON 解码器 + UTF-8/深度/重复键/尾随拦截
    ├── executil/                   # 受控进程组执行器（TERM->KILL、WaitDelay、限流输出）
    ├── verdict/                    # 纯函数裁决引擎（CheckPlan / ResultBundle / Report）
    ├── config/                     # schema_version==1 JSON 配置 + 分段 DP glob
    ├── gitstate/                   # 冻结索引快照、OID 导出、pre-push 三段式、commit-msg
    ├── gitleaks/                   # 隔离 Gitleaks 适配器（exit-code=42 + 白名单脱敏）
    ├── fastcheck/                  # 有界快路径检查与动作策略矩阵
    ├── hooks/                      # 显式 client 协议解析、单 JSON 输出、.lock 原子账本
    ├── doctor/                     # 工具链发现与冲突检测（不盲执行未知程序）
    └── check/                      # stage 编排、预算分配、结果输出与 End-to-End 测试
```

---

## 3. 必须固化的契约（消除一切实现歧义）

### 3.1 `internal/strictjson`（P0-4）
- 自有协议（配置、`CheckPlan`、`ResultBundle`、`LedgerRecord`）统一走 `DecodeStrict(r io.Reader, maxBytes int64, maxDepth int, dst any) error`：
  1. 读取 `maxBytes + 1` 字节，超限即报错。
  2. 校验原始字节 `utf8.Valid`（拒绝非法 UTF-8；扫描字符串时拒绝孤立代理项）。
  3. 用 `json.NewDecoder` + `UseNumber()` 递归 Token 扫描：
     - 限制最大嵌套深度（默认 `32`）与最大元素/键数（默认 `10000`）。
     - 每个对象维护 `seen map[string]struct{}`（基于解码后的字符串键），**任意层级重复键直接报错**。
     - 扫描完第一个根值后确认下一次 `Token()` 严格返回 `io.EOF`（拒绝第二个 JSON 值或尾随垃圾）。
  4. 二次解码至带 **指针字段** 的 DTO（区分“字段缺失/null”与“显式零值/`false`”），严禁大小写宽松匹配（对比实际 JSON 键名集合与 struct tag 精确大小写！），拒绝未知字段（含 `map` 内的未知规则名由上层校验）。
- 第三方输入（Claude/Codex Hook stdin、Gitleaks report）走 `DecodeLenientObject`：允许兼容性新增未知字段，但仍限制大小/深度、校验 UTF-8、拦截关键字段重复键与类型错误。

### 3.2 `internal/verdict`（P0-1, P0-2, P0-3）

#### 核心 JSON 结构（版本固定 `schema_version: 1`）
```json
// Subject（显式 kind 判别）
{
  "kind": "commit_range | index | ref_push",
  "object_format": "sha1 | sha256",
  "target_sha": "<40/64 hex, commit_range/ref_push 必填>",
  "base_sha": "<40/64 hex, 可选>",
  "source_sha": "<可选>",
  "merge_result_sha": "<可选>",
  "index_id": "<sha256 hex, index 必填>",
  "head_oid": "<40/64 hex, index 非 unborn 必填>",
  "unborn": false,
  "local_ref": "<ref_push 必填>",
  "remote_ref": "<ref_push 必填>",
  "remote_oid": "<40/64 hex, ref_push 必填>",
  "artifact_digest": "<可选 sha256:...>"
}
```
- `CheckPlan` 必填：`schema_version` (`1`), `run_id`, `stage`, `subject`, `policy_digest`, `tool_digest`, `expectations`（数组）, `approved_empty_reason`（字符串，可空）。
- `CheckExpectation` 必填：`check_id`, `module`（全仓显式 `""`）, `required` (`bool`), `level` (`"warn"|"block"`), `applicable` (`bool`), `applicability_reason`（`applicable=false` 时必填）, `require_nonzero_executed` (`bool`), `allow_defer` (`bool`, 仅 `pre-push` 有效)。
  - **合法组合硬约束**：仅允许 `(required=true, level="block")` 与 `(required=false, level="warn")`，其他组合判计划 `ERROR`。
  - **空集合约束**：`stage=="ci"` 且 `expectations` 为空或无 `applicable && required` 项时，若 `approved_empty_reason==""` → 判计划 `ERROR`！
- `ResultBundle` 必填：`schema_version` (`1`), `run_id`, `stage`, `subject`, `policy_digest`, `tool_digest`, `results`（数组）。
- `CheckResult` 必填：`check_id`, `module`, `status` (`PASS|VIOLATION|UNCOVERED|ERROR`), `executed_count` (`int64 >= 0`), `skipped_count` (`int64 >= 0`), `reason`, `evidence_ref`（不透明受控 ID，禁止作为路径/URL/命令打开）。
- `AdjudicationReport`：`schema_version`, `mode` (`adjudicate|run|replay`), `run_id`, `stage`, `subject`, `policy_digest`, `tool_digest`, `overall_status`, `gate_status`, `allow_merge`（仅 CI 有效，其余为 `null`）, `allow_action` (`bool`), `items[]`, `excluded_items[]`, `extra_results[]`, `warnings[]`, `errors[]`。

#### 裁决规则
1. 计划头非法、重复 `(check_id, module)`、`ResultBundle` 公共头与 `CheckPlan` 任一字段不一致 → 结构性 `ERROR`，阻断（退出码 `2`）。
2. `ResultBundle` 为合法空数组（或调用方传入明确标注的缺失结果标记）时，逐项合成缺席 `UNCOVERED`（reason: `missing_result_record`）；结果文件**解析损坏 / 读取权限失败** → `ERROR`（退出码 `2`）。
3. 回传结果若命中 `applicable==false` 期望或不在期望集中 → 结构性 `ERROR`（`extra_results` 记录并阻断）。
4. `status==PASS && require_nonzero_executed && executed_count==0` → 降级为 `UNCOVERED`（reason: `zero_executed`）。非 `PASS` 保留原始状态与诊断。
5. `overall_status` 按 `ERROR > VIOLATION > UNCOVERED > PASS` 汇总**所有适用项**；`gate_status` 按同一优先级只汇总 **`level==block` 项 + 结构性错误**。
6. `warn` 项的 `VIOLATION`/`UNCOVERED`/`ERROR` 记录进 `warnings`，**不阻断 `gate_status`**！
7. 排序确定性：`items` 按计划原顺序输出，`excluded_items`、`extra_results` 按 `(check_id, module)` 稳定排序。

### 3.3 退出码与输出真值表（P0-3）

| 场景 | `gate_status` | 动作 | 退出码 |
| --- | --- | --- | --- |
| CI / `adjudicate`：全部适用必选 `PASS`，`warn` 有 `ERROR` | `PASS` | 允许 | **`0`** |
| 必选 `VIOLATION` + `warn` `ERROR`（无结构性 `ERROR`） | `VIOLATION` | 阻断 | **`1`** |
| 计划/协议/结构性/必选项 `ERROR` | `ERROR` | 阻断 | **`2`** |
| 缺应到项、必选 `UNCOVERED`、零执行降级 | `UNCOVERED` | 阻断 | **`3`** |
| `pre-push`：策略预先 `allow_defer=true` 项未覆盖，其余必选 `PASS` | `PASS`（明细保留 `UNCOVERED` + `deferred: true`） | 放行并移交 CI | **`0`** |
| `pre-commit` / `commit-msg`：阻断违规 / 异常 / 强制工具缺失 | 对应状态 | 阻断 | `1` / `2` / `3` |
| `post-tool` / `stop`（已识别 Agent 调用） | 单一 JSON，**绝不透传错误码 2/1/3，禁输出 usage/堆栈** | 提示/协议控制 | **`0`** |

- CLI 使用独立 `flag.NewFlagSet(..., flag.ContinueOnError)`；拒绝重复 `--stage`、非法组合、多余位置参数。`--json` 不得关闭/篡改 `post-tool`、`stop`、`ci`、`adjudicate` 的固定机器 JSON 输出。

### 3.4 `internal/config` 与分段 DP `glob`（P0-4, P1-4）
- 最小配置示例（`.xiezhi/config.json`，`schema_version: 1`）：
  - `rules`: `gitleaks`（**仅允许 `"block"`**，其他值拒收！）, `fastcheck` (`"warn"|"block"|"off"`), `commit_msg` (`"warn"|"block"|"off"`)
  - `protected_paths`: `[{ "pattern": "**/src/main/resources/db/migration/V*.sql", "allow_actions": ["add"] }]`
  - `path_hints`: 仅引用受控模板 ID 列表（如 `["mq-idempotency", "mybatis-xml"]`），仓内禁止注入自由文本指令！模板文本硬编码于受信任二进制/外部策略。
  - `agent_hooks`: `allow_continue` (默认 `false`), `stop_max_retries` (默认 `0`；`allow_continue==false` 时必须为 `0`，`true` 时必须 `1..2`), `step_timeout_seconds` (默认 `30`, 范围 `1..60`), `total_timeout_seconds` (默认 `60`, `>= step_timeout_seconds` 且 `<= 120`), `max_output_lines` (默认 `50`, 范围 `1..100`)。
  - 区分“未提供配置文件（使用内置安全默认）”与“显式 `--config` 指定路径不存在（报 `ERROR`）”。
- **分段 DP Glob**：仅完整段 `**` 匹配零或多段；`*` 匹配单段内零或多字符；`?` 匹配单 Unicode 码点；其他正则元字符按字面匹配；连续 `**` 归并；拒绝嵌入式 `a**b`、绝对路径、空模式、`..`；无指数回溯。

### 3.5 `internal/gitstate`（P0-5, P1-1, P1-3, P1-7）
- **仓定位与冻结索引**：
  - 显式解析 `repoRoot` (`git rev-parse --show-toplevel`)、实际 `git-dir` (`git rev-parse --absolute-git-dir`，兼容 linked worktree)、对象格式 (`git rev-parse --show-object-format=storage`)。
  - 解析有效 index 文件路径（顺序：显式参数 → 继承 `GIT_INDEX_FILE` → `git rev-parse --path-format=absolute --git-path index`，相对路径在 `chdir` 前按调用 cwd 解析）。
  - 检查 `HEAD`：仅当 `git symbolic-ref --quiet HEAD` 成功且 `git show-ref --verify --quiet <ref>` 返回 `1`（ref 不存在）时判 `unborn=true`；其余错误一律报 `ERROR`！
  - 将有效索引文件复制到私有 `0700` 临时目录（`frozen-index`）；检测 `split-index` / `sparse-index`（如存在 `.git/sharedindex.*` 或 `core.sparseCheckout=true`）明确返回 `UNCOVERED`。
  - **单次解析** `git diff --cached --raw -z --no-abbrev --find-renames --find-copies --no-ext-diff --no-textconv [<head_oid>] --`（`unborn` 省略 `<head_oid>`）。精确解析 old/new mode、完整 hex OID、status (`A|M|D|T|U|Rxxx|Cxxx`) 与 NUL 分隔原始路径（不 TrimSpace！保留空格/换行/前导短横线）。发现 `U`（未合并）直接阻断返回 `VIOLATION`。
  - **限额按 OID 导出**：仅对新 mode 为 `100644` / `100755` 的变更文件，先通过 `git cat-file --batch-check` 校验类型=blob 与大小（默认单文件 `512 KiB = 524288` 字节、累计 `8 MiB`、最大文件数 `500`），再通过 `git cat-file --batch` 按精确 byte length 读取并用 Go 1.25 `os.OpenRoot` 安全写入私有 `0700` 临时根（绝不使用 `:<relPath>`，绝不跟随 symlink，绝不导 gitlink `160000`）。
  - 校验完成后统一复验原始索引文件 SHA-256 与 `HEAD` OID；若变化则丢弃 `PASS` 并报 `UNCOVERED`。
- **`pre-push` 三段式**：
  1. `ParsePrePushStdin(r, objectFormat)`：限总字节/行数/ref 数，严格解析 4 字段；识别 `(delete)`、零 OID（全零 = 新建/删除）、拒绝双零 OID。
  2. `ResolvePrePush(ctx, repoRoot, updates)`：逐 ref 确认对象存在与类型、快进/强推、与当前 `HEAD` 及脏工作区（含未跟踪文件）一致度；缺对象/浅克隆明确 `UNCOVERED`。
  3. `InspectRefOID(ctx, repoRoot, update, cfg)`：对非 `HEAD` 或非删除推送，按目标 `local_oid` 树在私有临时目录导出普通 blob 执行 `fastcheck`（记录真实被检 OID 与文件数）。
- **`commit-msg`**：支持从原调用 cwd 解析 `$1`（允许位于 linked worktree 的真实 `git-dir` 内，限大小 `64 KiB`）；去 `#` 注释与 CRLF，校验约定格式（`^(feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert)(\([^)]+\))?!?: .+`）及标题 ≤ `72` 码点，允许 `Merge ` / `Revert ` 开头，报错不回显正文。

### 3.6 `internal/gitleaks`（P0-6, P1-2）
- 可信执行：仅允许显式传入的受信任二进制路径（可选核验预期 SHA-256）；未配置且不许任意 PATH 回退时，缺件返回 `UNCOVERED`，路径无效/摘要不符返回 `ERROR`（`doctor` 可用 `LookPath` 仅作“发现”展示）。
- 净化 env：白名单重建，仅保留受控最小 `PATH`、隔离 `HOME`/`XDG_*`、`GIT_CONFIG_NOSYSTEM=1`、`GIT_CONFIG_GLOBAL=/dev/null`、显式 `GIT_DIR`/`GIT_WORK_TREE`/`GIT_INDEX_FILE`（指向冻结索引副本！）。
- 检测源目录 `<repoRoot>/.gitleaksignore`（含 symlink）：未获批准时立即返回 `UNCOVERED`/`ERROR`（不继续放行假绿）。
- 固定参数：`git --staged --redact=100 --no-banner --exit-code=42 --report-format=json --report-path=<temp-or-dash> --config=<trusted-cfg> --gitleaks-ignore-path=<trusted-ignore> <repoRoot>`（默认采用私有 `0700` 目录报告文件或 `-`，管道优先；用完清理）。
- **退出码严格映射**：
  - `0` + 合法 JSON 空数组 `[]` → `PASS`
  - `42` + 合法非空发现数组 → `VIOLATION`
  - `1`（即使有发现项，视为运行异常！）/ `0` + 非空 / `42` + 空 / 缺报告 / 非法 JSON / `null` / 超时 / 取消 → `ERROR`
  - 缺二进制 → `UNCOVERED`
- **白名单脱敏重建**：仅提取并清洗 `RuleID`、`StartLine`、已校验脱敏的相对路径标识与 SHA-256 短指纹；**丢弃** `Secret`、`Match`、`Message`、原始 stdout/stderr 及未清洗路径。
- 本期不冒充实现 CI history 合并决议扫描：在 `check --stage=ci` 中若期望集合含 `gitleaks.history` 且未提供真实扫描结果，明确输出 `UNCOVERED`。

### 3.7 `internal/fastcheck`（P1-3, P1-4）
- 上限：单文件 `524288` 字节、单行 `65536` 字节、XML token `50000` / 深度 `64`、JSON 深度 `64`。
- **动作矩阵**：`A` 检新路径；`M` 检当前路径；`D` 检旧路径；`R` 同时检旧新路径取更严；`C` 目标按 `A` 检；`T` 检旧移除 + 新进入；`U` 直接阻断。
- **规则**：
  - 合成密钥粗检（私钥头、AK/SK 样式、`password`/`token` 高风险赋值），强制脱敏。
  - `domain` 按路径段匹配（`domain/Foo.java` 与 `a/domain/Foo.java` 均命中，避免 `mydomain` 误报），启发式规则默认 `warn`。
  - `*Mapper.xml` `${` 占位符检查（跳过 XML 注释）。
  - 业务 `.json` 严格语法检查（独立于配置解码器）；`.xml` / `pom.xml` 消费至 EOF、要求单根、禁联网读 DTD（MyBatis DOCTYPE 不误报）。
  - 任一超限均标 `UNCOVERED` 且保留此前已发现问题。

### 3.8 `internal/hooks`（P0-7, P1-5）
- 入口必须显式传 `--client=claude|codex`（不靠字段猜），校验 `hook_event_name` 与 `--stage` 一致。
- **Codex `apply_patch` 块解析器**：要求 `*** Begin Patch` 与 `*** End Patch` 成对；仅解析头行（忽略 `+`/`-`/` ` 正文行！）；`*** Move to:` 仅允许紧跟 `*** Update File:` 之后；处理 CRLF、孤立 Move、重复 Move、缺失结尾（标 `AttributionCertain=false` 并保留已解析候选）。
- **路径安全**：基于 `repoRoot` 校验，拒绝绝对仓外路径、`..` 与 escaping symlink；`PostToolUse` 绝不写业务文件或索引。
- **协议严格输出**：
  - `PostToolUse`：单一 JSON `hookSpecificOutput.hookEventName="PostToolUse"` + `additionalContext`（无内容输出 `{}`），`exit 0`。
  - `Stop`（默认 `allow_continue=false`）：清洁通过输出 `{}`；存在未解决问题输出 `{"systemMessage":"..."}`（**绝不含 `decision:"block"` 或 `additionalContext`**），`exit 0`。
  - `Stop`（仅显式 `allow_continue=true` 测试分支）：先按顺序判断（通过→`{}`；缺 `turn_id`/无进展（即使错误文本变了但代码指纹相同！）/不可重试/超上限 `2`→`systemMessage` 标明 `[UNRESOLVED]`；允许继续→**先锁内持久化递增计数再发 `{"decision":"block","reason":"..."}`**）。
- **独立 `.lock` 协作锁账本**：
  - 存储目录在仓外私有 `0700` 目录（拒绝指向仓内的路径或 symlink）。
  - 键采用分量长度编码（防 `|` 拼接碰撞）→ SHA-256。
  - **锁定稳定 `<key>.lock` 文件**（绝不锁被 `Rename` 替换的 `<key>.json`！）：`LOCK_EX|LOCK_NB` + 截止时间退避 → 读 → 判定 → 写临时 `0600` 文件 → `Sync` → `Close` → 同目录 `Rename` → 释放锁。
  - 支持 `TTL`（24h）和 `Clear(key)`，均持同一 `.lock`；**损坏/锁超时/写失败/续问缺父记录一律禁止续跑**。

### 3.9 `internal/executil`（P1-6）
- 启动时 `SysProcAttr{Setpgid: true}`，绑定已成功启动的 pgid。
- 自定义 `Cancel` 向 `-pgid` 发 `SIGTERM`，宽限后仍存活再发 `SIGKILL`（严禁对 `pgid <= 0` 发信号）。
- 设置 `WaitDelay` 防后代继承管道挂起；有界 stdout/stderr 读取并排空；`Wait` 只调用一次。

### 3.10 `internal/doctor` & `internal/check` & `cmd/xzhi`
- `doctor` 分列展示 `discovered_path` / `version` / `required_for_stage` / `status`（`OK|MISSING|CONFLICT`），不盲执行未知 `xz`/`xzhi`。
- `check --stage=ci` **强制 `--plan=<path>`**，支持 `--results-out=<path>` 写出标准 `ResultBundle`（可直接喂给 `adjudicate` 无转换回读！）；未实现的检查项（如 PMD/ArchUnit/Enforcer/Gitleaks history）显式输出 `UNCOVERED`。

---

## 4. 验收测试矩阵与离线执行命令

构建与测试统一使用完全离线命令（在私有临时目录构建并调用同一绝对路径）：

```bash
GOTOOLCHAIN=local GOPROXY=off GOWORK=off go vet ./...
GOTOOLCHAIN=local GOPROXY=off GOWORK=off go test -race -count=1 ./...
TMPBIN="$(mktemp -d)/xzhi"
GOTOOLCHAIN=local GOPROXY=off GOWORK=off go build -o "$TMPBIN" ./cmd/xzhi
"$TMPBIN" version --json
"$TMPBIN" doctor --json
```

至少覆盖以下 14 组关键反例（对照 `astra_plan_review.md` 第五节）：
1. **裁决空集**：空计划、全 warn、全不适用、漏 required、`required/warn`、可选 `block` → `ERROR` 退出 `2`；合法授权不适用 + 必选 `PASS` 对照。
2. **身份与证据**：错 `stage`/`base`/`tool_digest`/`index_id`、重复/未知记录、非适用项回传、负数/全跳过/`executed_count==0`、合法 `warn` `ERROR` + 必选 `PASS` 退出 `0`。
3. **严格 JSON**：原始字节夹具测嵌套重复键、转义同名键、大小写变体、未知字段、`null`、第二个 JSON、尾随垃圾、非法 UTF-8、孤立代理项。
4. **Git 冻结**：SHA-1 仓（如系统 Git 支持另测 SHA-256）、unborn 首提交、损坏 HEAD、相对路径替代索引、linked worktree、索引 `A→B→A` 并发变更检测、split index 拒收/UNCOVERED。
5. **文件动作**：`R/C/T/U`、`D+A`、删除后重建、子模块、symlink 不读仓外、空格/换行/前导短横线文件名、超限 blob 拦截。
6. **预推送**：多 ref 混合、双零 OID、非快进、远端缺对象、标签、非 `HEAD` 推送含合成违规及反向对照（至少一次真实隔离检查）。
7. **Gitleaks 信任边界**：未暂存 `.gitleaks.toml`、源 `.gitleaksignore`、全局 env 污染、伪 PATH、stub 校验实际 argv/env/冻结索引。
8. **Gitleaks 状态矩阵**：stub 返回 `0+[]`→0、`42+发现`→1、`1+部分发现`→2、`0+发现`→2、`42+空`→2、缺报告→2、非法 JSON→2、超时→2、缺程序→3；全链路断言无合成标记原文泄露。
9. **快路径**：`524288` 与 `524289` 边界、巨长单行、深层 JSON/XML、多根 XML、合法 MyBatis DOCTYPE、`domain` 根路径、正则特殊字符 glob、注释误报。
10. **双端协议**：Claude/Codex 错事件、失效补丁、正文伪头、Move 无 Update、同文件多次操作、非 JSON/空 stdin → 严格单 JSON、`exit 0`、默认 Stop 零续跑。
11. **跨进程账本**：起**两个真实独立子进程**并发 Stop（仅 1 份 block）、同代码换错误文案仍拒续跑、续问换 `turn_id` 不重置计数、损坏/超时/写失败拒续跑。
12. **进程回收与 CLI**：后代持管道、忽略 TERM、输出洪水、用户取消、`commit-msg` 缺参、重复 `--stage`。
13. **端到端 `check` → `adjudicate`**：`check --stage=ci --plan=... --results-out=...` 输出直接回读进 `adjudicate`，零手工转换。
14. **仓库整洁度**：`docs/architecture.md` 未被修改，无编译产物与临时文件残留。
