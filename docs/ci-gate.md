# 统一且防绕过的 CI 门禁接入指南（Phase 1：GitHub Actions）

本指南说明如何用 `codebaorg/xiezhi/.github/workflows/ci-gate.yml` 为业务仓启用统一的防绕过 CI 门禁，并将 `xzhi-gate` 设为唯一必需状态检查。

---

## 1. 业务仓 15 分钟接入步骤

### 前置条件：运行包版本与制品摘要

- 统一 CI 门禁需要包含 `xzhi plan` 与受保护 CI 校验的 **`xzhi >= 0.4.0`** 运行包。
- 仓库冻结默认清单 `scripts/compat-manifest.json` 仍指向 `0.3.8` / `2026.12.1`（不含 `xzhi plan`）。在发布并 promote 含 `xzhi plan` 的新运行包之前，`ci-gate.yml` 会显式拒绝 `< 0.4.0` 运行包或缺少归档 SHA-256 钉扎的调用（绝不静默回退到旧版本）。
- 接入时需固定到已发布且含受保护 `runtime_sha256` / `rules_sha256` 的 40 位 commit SHA（或通过受保护输入显式传入 `runtime_version`、`runtime_archive_sha256` 与 `rules_archive_sha256`）。

### 接入 4 步

1. **复制薄壳工作流**：将 [templates/ci/xiezhi-gate.yml](../templates/ci/xiezhi-gate.yml) 复制到业务仓的 `.github/workflows/xiezhi-gate.yml`。
2. **钉扎完整 40 位 Commit SHA**：将 `uses: codebaorg/xiezhi/.github/workflows/ci-gate.yml@<40-char-commit-sha>` 替换为已发布版本对应的 **40 位完整小写 commit SHA**（禁止使用 `@main` 或标签名；留空 `compat_manifest_ref` 时工作流自动取 `job.workflow_sha` 即本次调用的 `codebaorg/xiezhi` 精确提交，并强制校验为 40 位小写 SHA）。
3. **配置受保护输入（按需）**：
   - 若仓内提交了 `.xiezhi/archunit-bindings.json`，**仅在 ArchUnit 适用时**（Java / Maven 仓）要求校验其摘要；在薄壳中显式映射仓库受保护变量即可：
     ```yaml
     with:
       archunit_bindings_sha256: ${{ vars.XZHI_ARCHUNIT_BINDINGS_SHA256 }}
     ```
     未传或摘要不匹配会直接 `ERROR`（退出码 `2`）阻断；`secret-scan` 与非 Java 仓不会因缺少该变量失败。
   - **Java / Maven 识别规则**：含 `.java` 源码或任何 `pom.xml` 的仓库都会被视为适用 Java 检查（包括构建期生成源码的 Maven 仓，不会在构建前被批准为空计划）；仅确认无 `.java` 且无 `pom.xml` 的非 Java 仓才会生成带 `approved_empty_reason: "no_java_project"` 的合法空计划并返回 `PASS`。
   - **中央策略文件**：通过 `policy_config_path` 传入位于受信任 `codebaorg/xiezhi` 检出目录内的相对路径（支持 `.yaml`、`.yml`、`.json`，原样保留扩展名，绝不读取被测 PR 仓文件）。
   - **内网离线镜像**：若在合规的一次性自托管 runner 上使用离线镜像，可通过 `offline_dir` 传给 `XZHI_OFFLINE_DIR`，工作流仍会在执行任何二进制前独立校验归档 SHA-256。
4. **设置必需状态检查**：
   - 打开仓库 **Settings → Rules → Rulesets**（或分支保护规则），保护 `main`。
   - 添加唯一必需状态检查：**`gate / xzhi-gate`**（GitHub Actions 对可复用工作流的状态检查名为 `<调用方 job 名> / <被调 job 名>`；使用默认薄壳 job ID `gate` 时即为 `gate / xzhi-gate`）。
   - 打开 PR 验证 `secret-scan`、`java-check`、`xzhi-gate` 均运行并上传脱敏证据（含 `timings_ms`）。

### 核心防绕过保障（内核已强制）

- **归档独立 SHA-256 校验**：`scripts/ci-gate-helper.sh` 在执行安装脚本或任何下载二进制前，独立核对 runtime 与 rules 两个 `.tar.gz` 归档的受保护 SHA-256，并显式拒绝不支持 `xzhi plan` 的旧版 runtime。
- **`ToolDigest` 与清单工具锁死**：`xzhi check --stage=ci` 强制核验 `plan.tool_digest == sha256(manifest.json)`；受保护模式下必须提供 `--manifest` 与 `--rules-pack`，校验适用工具条目存在，且禁止通过 CLI 覆盖已验证清单中的工具路径。
- **`PolicyDigest` 无条件核验**：即使仓内没有 `archunit-bindings.json`，只要传入 `--rules-pack`，就强制核验 `plan.policy_digest == pack.manifest_sha256`（适用 ArchUnit 且存在 bindings 时核验绑定复合摘要）。
- **受保护 ArchUnit Baseline 隔离**：受保护 CI 模式下绝不隐式读取 PR 工作树中的 `.xiezhi/archunit-baseline`（防止 PR 自行追加 baseline 掩盖新违规），且拒绝指向仓内路径的 `--archunit-baseline`；忽略仓内未批准 baseline 时会在 `.evidence.json` 记录 `ignored_repo_archunit_baseline: true`。
- **工作树根目录与 `HEAD` 绑定校验**：`--verify-head` 先校验 `--repo` 是真实 Git 工作树根目录（拒绝子目录与父仓向上发现），再校验 `HEAD` 与计划目标（存在 `MergeResultSHA` 时与 `MergeResultSHA`）完全一致，且 Gitleaks 扫描与 `HEAD` 使用同一有效目标 SHA。
- **独立中央策略基准防降级**：传入 `--policy-config`（及 `--checks`）后，完全忽略被测仓 `.xiezhi/config.yaml`，由共享策略生成器独立构造全仓基准（不复制待验计划的检查子集或模块切分），再用 `ValidatePolicyUpgrade` 与 `require_nonzero_executed` 校验阻断删减检查、缩小模块范围、漏掉中央启用的 `enforcer` 或降级 `block`→`warn`/`off`。
- **防绕过提交范围 Gitleaks 扫描**：仅扫描本次 PR/合并队列的 `base..target` 提交范围（不扫全仓历史），拒绝浅仓与断链历史、强制 `--diff-merges=first-parent`（捕获仅出现在 merge 冲突解决中的凭据）、强制 `--text --no-ext-diff --no-textconv` 与 `core.attributesfile=/dev/null`（防止 `.gitattributes` `binary`/`-diff` 绕过）、强制 `--ignore-gitleaks-allow`、拒收仓内未批准 `.gitleaksignore`，空范围显式返回 `UNCOVERED`（绝不静默 `PASS`）。
- **唯一严格聚合门禁**：`xzhi-gate` 使用 `if: always()`，上游 `secret-scan` 或 `java-check` 只要出现 `skipped`、`cancelled`、`failure` 或缺失，一律退出 `1` 阻断合并。

---

## 2. 在组织与仓库规则中防止绕过

仅在业务仓放一份薄壳工作流不能阻止有写权限的成员直接删掉 `.github/workflows/xiezhi-gate.yml` 或改写工作流输入。落地时需配合 GitHub 治理规则：

1. **保护默认分支（`main`）**：禁止直推、禁止强制推送、要求 PR 评审并启用必需状态检查通过。
2. **同时覆盖 `pull_request` 与 `merge_group`**：薄壳模板已同时监听 `pull_request` 和 `merge_group`；启用 Merge Queue 时，合并队列同样以 `merge_group.base_sha..head_sha` 触发门禁。
3. **组织级 Required Workflows（推荐，防删改）**：
   - GitHub Organization Rulesets 的 Required Workflows **不能直接挂载纯 `on: workflow_call` 文件**，需在中央治理仓放置一份带 `on: [pull_request, merge_group]` 触发事件的中央入口工作流，由该中央入口工作流按 40 位 SHA 调用 `codebaorg/xiezhi/.github/workflows/ci-gate.yml@<sha>`，再在 Organization Rulesets 中将该中央入口设为必需工作流。
   - 这样即使业务仓删除本地 `.github/workflows/xiezhi-gate.yml`，组织门禁依然强制触发并阻断合入。
4. **单仓接入（无组织 Rulesets 时）**：
   - 在 `CODEOWNERS` 中锁定 `.github/workflows/` 与 `.github/CODEOWNERS` 必须由平台/安全维护者审批，并开启 **Require review from Code Owners**。
   - 在分支保护/仓库 Ruleset 中锁定必需检查名 `gate / xzhi-gate`（删改工作流会导致必需检查永久 pending 无法合入）。
5. **保护 `archunit_bindings_sha256` 来源**：`archunit-bindings.json` 可继续留在业务仓，但期望摘要必须存放在受保护的仓库/组织 `vars` 或受 `CODEOWNERS` 审查的受控工作流输入中，绝不从 PR 分支自动读取。

---

## 3. 安全边界：Phase 1 与 Phase 2 区分

- **Phase 1（当前方案：干净的一次性 runner + 独立密钥扫描）**：
  - **一次性 runner 前提**：Phase 1 隔离边界**严格依赖干净的单次销毁（ephemeral）runner**（默认 `runs_on: ubuntu-latest` 等 GitHub 托管一次性 runner）。持久化复用的自托管 runner 会在不同 PR 间共享磁盘、缓存或残留进程，破坏 Phase 1 隔离边界；因此 `ci-gate.yml` 默认拒绝非 GitHub 托管标签，只有明确确认自托管集群为单次销毁隔离环境时才允许传 `allow_self_hosted_ephemeral: true`。
  - 全部任务默认 `permissions: contents: read`，`actions/checkout` 关闭 `persist-credentials`，不注入任何写 token 或业务 secrets。
  - `secret-scan` 与 `java-check` 拆分为两个独立 job：`secret-scan` 绝不运行 Maven 或 PR 仓内任何脚本，确保恶意构建脚本无法干扰密钥扫描。
  - `java-check` 在隔离 runner 中先执行受控编译，仅编译退出码为 `0` 时向 `xzhi check` 传 `--compile-ok=true`，随后执行静态检查与裁决。
  - **Maven 构建与 `mvnd` / Enforcer 边界**：Phase 1 不在官方 runtime 安装包内捆绑 `mvnd`（列为 T2 按需推进），Maven 编译与 Enforcer 插件默认通过受控的 `maven_build_cmd` 输入执行；受保护模式仍保持 `manifest_enforcer_build_bin_missing` fail-closed（绝不静默放行清单外 `mvnd`），仅当后续 T2 运行包包含经校验的 `mvnd` 清单条目时才启用 `xzhi check` 内置的受保护 `enforcer: block` 检查。
- **Phase 2（构建容器与检查容器分离）**：
  - Phase 1 中，Maven 编译与 `xzhi check` 位于同一 `java-check` runner 内；若威胁模型要求防范**恶意 `pom.xml` / 构建插件在同一容器内篡改 runner 环境或伪造 `results.json`**，需在 Phase 2 将「构建阶段」与「检查/裁决阶段」拆到两个独立容器/job：构建容器只产出 `.class` 制品，检查容器以只读方式挂载源码与字节码执行 `xzhi check`，全程不运行任何构建工具。

---

## 4. 后续扩展其他 CI 平台的架构边界

Phase 1 仅交付 GitHub Actions 可复用工作流，但整个防绕过裁决内核（`xzhi plan`、`xzhi check --stage=ci`、`xzhi adjudicate`、`compat-manifest.json` 校验）与平台完全解耦。

后续如需接入其他 CI 平台，只需在平台编排层替换 **4 件薄壳职责**（事件触发与 `base_sha`/`target_sha` 获取、只读凭据与一次性 runner 隔离、受控制品/证据归档、唯一必需状态检查上报），`xzhi plan` 与 `xzhi check --stage=ci` 命令行契约和四态退出码（`0=PASS / 1=VIOLATION / 2=ERROR / 3=UNCOVERED`）全部原样复用。
