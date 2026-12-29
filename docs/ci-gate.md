# 统一且防绕过的 CI 门禁接入指南（Phase 1：GitHub Actions）

本指南说明如何用 `codebaorg/xiezhi/.github/workflows/ci-gate.yml` 为业务仓启用统一的防绕过 CI 门禁，并将 `xzhi-gate` 设为唯一必需状态检查。

---

## 1. 业务仓 15 分钟接入步骤

1. **复制薄壳工作流**：将 [templates/ci/xiezhi-gate.yml](../templates/ci/xiezhi-gate.yml) 复制到业务仓的 `.github/workflows/xiezhi-gate.yml`。
2. **钉扎完整 Commit SHA**：将 `uses: codebaorg/xiezhi/.github/workflows/ci-gate.yml@<40-char-commit-sha>` 替换为已发布版本对应的 **40 位完整 commit SHA**（禁止使用浮动 `@main` 或可变分支名）。
3. **配置受保护输入（按需）**：
   - 若仓内提交了 `.xiezhi/archunit-bindings.json`，必须通过工作流输入 `archunit_bindings_sha256`（或仓库受保护变量 `vars.XZHI_ARCHUNIT_BINDINGS_SHA256`）传入其 64 位小写 SHA-256；未传或摘要不匹配会直接 `ERROR`（退出码 `2`）阻断。
   - 非 Java 仓保持默认 `checks: "gitleaks,java"` 即可：`secret-scan` 执行本次 PR/合并队列提交范围（`base..target`）密钥扫描，`java-check` 会由 `xzhi plan` 自动生成带 `approved_empty_reason: "no_java_project"` 的合法空计划并返回 `PASS`（不会静默跳过）。
   - 若使用内网自托管 runner，可通过 `offline_dir` 指向预置离线镜像目录（传给 `XZHI_OFFLINE_DIR`）。
4. **设置必需状态检查**：
   - 打开仓库 **Settings → Rules → Rulesets**（或分支保护规则），保护 `main`。
   - 添加唯一必需状态检查：**`gate / xzhi-gate`**（GitHub Actions 对可复用工作流的状态检查名为 `<调用方 job 名> / <被调 job 名>`；若调用方 job ID 为 `gate`，则必需检查名为 `gate / xzhi-gate`）。
   - 打开 PR 验证 `secret-scan`、`java-check`、`xzhi-gate` 均运行并上传脱敏证据（含 `timings_ms`）。

### 核心防绕过保障（内核已强制）

- **`ToolDigest` 强制核验**：`xzhi check --stage=ci` 核验 `plan.tool_digest == sha256(manifest.json)`，不符返回 `manifest_tool_digest_mismatch`（退出 `2`）。
- **`PolicyDigest` 无条件核验**：即使仓内没有 `archunit-bindings.json`，只要传入 `--rules-pack`，就强制核验 `plan.policy_digest == pack.manifest_sha256`（有 bindings 时核验绑定复合摘要），不符返回 `policy_digest_mismatch`（退出 `2`）。
- **`HEAD` 绑定校验**：开启 `--verify-head`（及 `--expected-target-sha`）后，校验当前工作树 `HEAD` 与计划中的目标/合并提交 SHA 完全一致，不符返回 `subject_head_mismatch`（退出 `2`）。
- **中央策略优先且防降级**：传入 `--policy-config` 后，完全忽略被测仓 `.xiezhi/config.yaml` 中的 `rules.*`，并通过 `ValidatePolicyUpgrade` 阻断任何试图删减检查项、把适用检查改为不适用或将 `block` 降级为 `warn`/`off` 的计划。
- **提交范围 Gitleaks 独立扫描**：仅扫描本次 PR/合并队列的 `base..target` 提交范围（不扫历史存量），固定强制 `--ignore-gitleaks-allow`，拒收仓内未批准 `.gitleaksignore`，空范围显式返回 `UNCOVERED`（绝不静默 `PASS`），且 `secret-scan` 绝不执行 PR 中的构建脚本。
- **唯一严格聚合门禁**：`xzhi-gate` 使用 `if: always()`，上游 `secret-scan` 或 `java-check` 只要出现 `skipped`、`cancelled`、`failure` 或缺失，一律退出 `1` 阻断合并。

---

## 2. 在组织与仓库规则中防止绕过

仅在业务仓放一份薄壳工作流不能阻止有写权限的成员直接删掉 `.github/workflows/xiezhi-gate.yml` 或改写工作流输入。落地时需配合 GitHub 治理规则：

1. **保护默认分支（`main`）**：开启禁止直推、禁止强制推送、要求 PR 评审，并勾选「要求状态检查通过（含分支最新）」。
2. **同时覆盖 `pull_request` 与 `merge_group`**：薄壳模板已同时监听 `pull_request` 和 `merge_group`；仓库启用 Merge Queue 时，合并队列仍会触发 `xzhi-gate` 并用 `merge_group.base_sha..head_sha` 做完整核验。
3. **防止删改工作流文件**：
   - **组织级（推荐）**：通过 GitHub Organization Rulesets / Required Workflows 强制要求来自固定工作流来源的 `xzhi-gate` 检查通过，即使业务仓删除本地工作流也无法合入。
   - **单仓/无组织规则集**：通过 `CODEOWNERS` 锁定 `.github/workflows/` 必须由平台/安全维护者审批，并确保必需状态检查名固定为 `gate / xzhi-gate`（删掉工作流会导致必需检查永久 pending，无法合并）。
4. **不要把 `archunit-bindings.json` 的期望摘要放进 PR 可改文件**：`archunit-bindings.json` 可继续留在业务仓，但期望的 `archunit_bindings_sha256` 必须经由受保护的 CI 变量或受审工作流输入传入。

---

## 3. 安全边界：Phase 1 与 Phase 2 区分

- **Phase 1（当前方案：隔离 runner + 独立密钥扫描）**：
  - 全部任务默认 `permissions: contents: read`，`actions/checkout` 关闭 `persist-credentials`，不注入任何写 token 或业务 secrets。
  - `secret-scan` 与 `java-check` 拆分为两个独立 job：`secret-scan` 绝不运行 Maven 或 PR 仓内任何脚本，确保恶意构建脚本无法干扰密钥扫描。
  - `java-check` 在短生命周期隔离 runner 中先运行受控编译，仅编译退出码为 `0` 时向 `xzhi check` 传 `--compile-ok=true`，随后执行静态检查与裁决。
- **Phase 2（构建容器与检查容器分离）**：
  - Phase 1 中，Maven 编译与 `xzhi check` 位于同一 `java-check` runner 内；若威胁模型要求防范**恶意 `pom.xml` / 构建插件在同一容器内篡改 runner 环境或伪造 `results.json`**，需在 Phase 2 将「构建阶段」与「检查/裁决阶段」拆到两个独立容器/job：构建容器只产出 `.class` 制品，检查容器以只读方式挂载源码与字节码执行 `xzhi check`，全程不运行任何构建工具。

---

## 4. 后续扩展其他 CI 平台的架构边界

Phase 1 仅交付 GitHub Actions 可复用工作流，但整个防绕过裁决内核（`xzhi plan`、`xzhi check --stage=ci`、`xzhi adjudicate`、`compat-manifest.json` 校验）与平台完全解耦。

后续如需接入其他 CI 平台，只需在平台编排层替换 **4 件薄壳职责**（事件触发与 `base_sha`/`target_sha` 获取、只读凭据与 runner 隔离、受控制品/证据归档、唯一必需状态检查上报），`xzhi plan` 与 `xzhi check --stage=ci` 命令行契约和四态退出码（`0=PASS / 1=VIOLATION / 2=ERROR / 3=UNCOVERED`）全部原样复用。
