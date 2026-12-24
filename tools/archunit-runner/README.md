# `tools/archunit-runner`（外置 ArchUnit DDD 架构规则 runner）

独立 Maven 工程，打包单一 shaded fat JAR `target/archunit-runner.jar`，运行于 `xzhi` 私有精简 JRE 21。配置驱动的内置 DDD 分层/包环检查，**严格只读基线（R05）**，绝不使用默认 `FreezingArchRule` / `TextFileBasedViolationStore` 的自动建库或回写行为。

## 构建（Zulu JDK 21.0.8）

```sh
JAVA_HOME="$HOME/.sdkman/candidates/java/21.0.8-zulu" \
  mvn -B -f tools/archunit-runner/pom.xml package
# 产物：tools/archunit-runner/target/archunit-runner.jar
```

> 离线/受限环境可用 `-Dmaven.repo.local=/path/to/cache` 指定已预热的本地 Maven 仓库。仓库 `.gitignore` 已忽略 `tools/*/target/`。

## 命令行接口

```text
java -jar archunit-runner.jar \
  --classes=<dir1,dir2,...>     # 业务模块真实编译产物 target/classes 列表（逗号分隔）
  --config=<json>               # 参数化 DDD 规则配置（示例：examples/archunit-config.json）
  [--baseline-dir=<dir>]        # 可选：权威基线目录，严格只读
  --report=<path>               # 确定性 JSON 报告
```

## 退出码

| 退出码 | 含义 |
| --- | --- |
| `0` | `PASS`：导入类数 > 0、覆盖完整、无未冻结违规 |
| `1` | `VIOLATION`：发现未冻结违规（无基线时为全部违规） |
| `2` | `ERROR`：参数/配置/读取/导入/报告写入错误 |
| `3` | `UNCOVERED`：空/缺失 `--classes` 目录、导入类数为 0、基线分片缺失（绝不假绿） |

## 配置 JSON（严格解析，拒绝重复键/未知字段/非法类型）

```json
{
  "schema_version": 1,
  "base_package": "com.example.app",
  "domain_packages": ["com.example.app.domain"],
  "service_packages": ["com.example.app.service"],
  "infra_packages": ["com.example.app.infra"],
  "forbidden_domain_imports": ["com.example.app.service", "com.example.app.infra"],
  "check_cycles": true
}
```

| 字段 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `schema_version` | 否 | 省略视为 1 | 仅支持整数 `1` |
| `base_package` | 是 | — | 合法 Java 包名；包环检查范围与默认包前缀 |
| `domain_packages` | 否 | `[<base>.domain]` | 领域层包前缀（含子包） |
| `service_packages` | 否 | `[<base>.service]` | 服务层包前缀（含子包） |
| `infra_packages` | 否 | `[<base>.infra, <base>.infrastructure]` | 基础设施层包前缀 |
| `forbidden_domain_imports` | 否 | `service_packages ∪ infra_packages` | 领域层禁止依赖的包前缀（含子包） |
| `check_cycles` | 否 | `true` | 是否检查 `base_package` 下叶子包之间的依赖环 |

> 数组中包名均为全限定包名（支持子包匹配），不允许空字符串；`schema_version` 若提供须为 `1`；未知字段直接 `ERROR`。若显式禁用全部规则（无活跃规则），配置报 `ERROR`（避免空规则假绿）。

## 内置规则与稳定 `rule_id`

1. `domain_forbidden_dependency`
   - 来源：`domain_packages` 中的类（通过 ArchUnit `ClassFileImporter` 导入的完整 `JavaClasses` 模型）不得依赖 `forbidden_domain_imports` 中的类；
   - 依据 ArchUnit `JavaClass.getDirectDependenciesFromSelf()`，覆盖继承、实现、字段/方法签名、访问、注解、异常声明、泛型类型参数等直接依赖；
   - 违例消息（稳定、可冻结）：`<origin 全限定类名> -> <target 全限定类名>`，同对去重并按字典序排序。
2. `package_cycle`（`check_cycles: true`）
   - 在 `base_package` 范围内按**叶子包**构建依赖图（仅统计项目 `base_package` 内的跨包依赖），使用迭代式 Kosaraju 求强连通分量；
   - 每个含 ≥2 个包的强连通分量输出一条违例：`package cycle: <包1>, <包2>, ...`（成员按字典序排序，跨模块 `--classes` 目录合并为完整闭包图）。

## 只读基线模式（R05）契约

- 分片路径固定为 `<baseline-dir>/<rule_id>.txt`（`rule_id` 仅来自内置固定集合，无路径穿越）。
- 分片为 UTF-8 文本，每行一条稳定违例 `message`；忽略空行与 `#` 注释行，按行集合去重。基线文件示例：
  ```text
  # domain_forbidden_dependency.txt
  com.example.app.domain.BadOrder -> com.example.app.service.OrderService
  ```
- **缺失分片**：若任一活跃规则分片不存在（包括整个 `--baseline-dir` 不存在），报 `UNCOVERED`（`rc=3`），`missing_shards` 列出缺失的 `rule_id`，**绝不新建分片或目录**。
- **分片类型校验（P1 加固）**：读取分片前先用 `Files.isSymbolicLink` + `BasicFileAttributes(LinkOption.NOFOLLOW_LINKS)` 校验，symlink 分片（含悬空 symlink）与非常规文件（如目录）一律 `ERROR`（`baseline_shard_unreadable`，`rc=2`），绝不跟随读取外部文件。
- **纯只读集合差**：仅拦截不在基线集合中的新增违规；已冻结旧违规被忽略；存量减少不回写收缩基线；绝不写盘。
- **报告写保护**：若 `--report` 解析后位于 `--baseline-dir` 内（含 symlink 规范化后），直接报 `ERROR`（`reason=report_inside_baseline_dir`）且不写任何文件；`Report.writeAtomic` 另以 `Files.isSymbolicLink` + `LinkOption.NOFOLLOW_LINKS` 逐段校验报告目标与父目录，拒绝 symlink 目标/父目录（仅放行 macOS `/tmp`、`/var` 这类文件系统根的直接平台别名）与非常规文件目标（`report_target_symlink` / `report_parent_symlink` / `report_target_not_regular` / `report_parent_not_directory`），绝不替换 symlink。
- **配置严格 JSON**：补充拒绝孤立 UTF-16 代理项（`\uXXXX` 未成对的高低代理转义），与 Go `strictjson` 保持同等严格度。
- `--classes` 导入类数为 0、或任一声明目录缺失/不含 `.class` 文件 → `UNCOVERED`（`rc=3`），绝不返回 `PASS`。

## JSON 报告（确定性：键顺序固定，`violations` 按 `(rule_id, message)` 排序，`missing_shards` 排序）

```json
{
  "schema_version": 1,
  "tool": "archunit-runner",
  "status": "VIOLATION",
  "executed_count": 4,
  "violations": [
    {
      "rule_id": "domain_forbidden_dependency",
      "message": "com.example.app.domain.BadOrder -> com.example.app.service.OrderService"
    }
  ],
  "missing_shards": [],
  "reason": "violations_detected"
}
```

- `executed_count`：ArchUnit 实际导入的类数量（`JavaClasses.size()`）。
- `violations`：无基线时为全部当前违规；有基线时为未冻结的新增违规。
- `missing_shards`：缺失的基线分片 `rule_id`（仅在 `--baseline-dir` 提供时可能非空）。
- `reason` 取值：`all_rules_passed`、`violations_detected`、`unfrozen_violations_detected`、`classes_dir_missing`、`classes_dir_empty`、`no_classes_imported`、`no_classes_in_rule_scope`（任意启用规则在当前导入类中命中 0 个类时返回 `UNCOVERED`；`executed_count` 仍保留导入类总数，存在未冻结违规时仍优先返回 `VIOLATION`）、`missing_baseline_shards`、`invalid_arguments`、`invalid_config`、`config_unreadable`、`class_import_failed`、`baseline_dir_invalid`、`baseline_shard_unreadable`、`report_inside_baseline_dir`、`report_target_symlink`、`report_parent_symlink`、`report_target_not_regular`、`report_parent_not_directory`、`missing_classes`、`missing_config`、`missing_report`、`invalid_report_path`、`report_write_failed`。

## 自动化测试

```sh
JAVA_HOME="$HOME/.sdkman/candidates/java/21.0.8-zulu" \
  mvn -B -f tools/archunit-runner/pom.xml test
```

覆盖：真实编译产物干净分层 `PASS`、跨模块反向依赖（继承/注解/调用）与包环 `VIOLATION`、空/缺失 classes 目录 `UNCOVERED`、只读基线冻结旧违例/新增违例/缺分片不建文件/基线字节不变、symlink 基线分片与目录分片拒绝、报告目标/父目录 symlink 拒绝、`--report` 位于基线目录拒绝、严格配置（未知字段/重复键/孤立代理项）与 JSON 代理项单测。

## 示例

```sh
java -jar tools/archunit-runner/target/archunit-runner.jar \
  --classes=module-a/target/classes,module-b/target/classes \
  --config=.xiezhi/archunit-config.json \
  --baseline-dir=.xiezhi/archunit-baseline \
  --report=/tmp/archunit-report.json
```
