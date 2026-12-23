# `tools/spotless-cli`（外置 Java 格式化检查 CLI）

独立 Maven 工程，打包单一 shaded fat JAR `target/spotless-cli.jar`，用于 `xzhi` 私有精简 JRE 21（`scripts/build-jre21.sh`）离线运行，零 Maven/Gradle 外壳开销，也不依赖业务 `pom.xml`。

## 构建（Zulu JDK 21.0.8）

```sh
JAVA_HOME="$HOME/.sdkman/candidates/java/21.0.8-zulu" \
  mvn -B -f tools/spotless-cli/pom.xml package
# 产物：tools/spotless-cli/target/spotless-cli.jar
```

> 离线/受限环境可用 `-Dmaven.repo.local=/path/to/cache` 指定已预热的本地 Maven 仓库。仓库 `.gitignore` 已忽略 `tools/*/target/`，不提交构建产物。

## 命令行接口

```text
java -jar spotless-cli.jar \
  [--mode=check|apply]                  # 默认 check，只检不写
  --repo-root=<dir>                     # 仓库根目录，用于输出相对 POSIX 路径及越界防护
  --formatter-xml=<path>                # 企业 Eclipse Formatter XML（示例：examples/eclipse-formatter.xml）
  [--import-order=<g1,g2,...>]          # 例如 java,javax,org,com,（末尾空组=其余 import）
  [--remove-unused-imports]             # 使用 Spotless RemoveUnusedImportsStep（google-java-format）
  --files-from=<path>                   # 精确 .java 路径列表，每行一个（相对 repo-root 或位于 repo-root 内的绝对路径）
  --report=<path>                       # 确定性 JSON 报告
```

`--key=value` 与 `--key value` 均支持。重复参数、未知参数、空文件列表、缺失必填参数一律返回 `ERROR`（不会误报 `PASS`）。

## 退出码

| 退出码 | 含义 |
| --- | --- |
| `0` | `PASS`：所有文件均符合格式（且 `apply` 模式全部成功写回） |
| `1` | `VIOLATION`：`check` 模式发现至少一个文件需要格式化 |
| `2` | `ERROR`：参数/配置/路径安全/读写/解析等错误，或报告写入失败 |

## JSON 报告（确定性，键顺序固定、数组按 Unicode 字典序排序）

```json
{
  "schema_version": 1,
  "tool": "spotless-cli",
  "status": "VIOLATION",
  "executed_count": 3,
  "violation_files": [
    "src/main/java/com/example/app/Foo[1].java"
  ],
  "error_files": [],
  "reason": "formatting_violations_detected"
}
```

- `executed_count`：成功跑完格式化管线的去重文件数（读取失败或格式化失败的文件不计入）。
- `violation_files`：
  - `--mode=check`：与格式化结果不一致的精确相对路径（POSIX `/` 分隔，排序）；
  - `--mode=apply`：本次被原子改写修复的相对路径列表；`status` 为 `PASS`。
- `error_files`：出错文件相对路径（越界输入保留其脱敏后的原始输入路径）；若存在任何输入路径校验错误，整批不执行、不改写任何文件（fail-closed）。
- `reason` 取值：`all_files_formatted`、`formatting_violations_detected`、`empty_file_list`、`files_from_unreadable`、`formatter_xml_unreadable`、`formatter_xml_invalid`、`repo_root_invalid`、`invalid_mode`、`invalid_arguments`、`invalid_import_order`、`missing_repo_root`、`missing_formatter_xml`、`missing_files_from`、`missing_report`、`invalid_report_path`、`report_inside_repo_root`、`report_target_symlink`、`report_parent_symlink`、`report_target_not_regular`、`report_parent_not_directory`、`path_outside_repo_root`、`symlink_not_allowed`、`file_not_found`、`not_directory`、`not_regular_file`、`not_java_file`、`file_too_large`、`invalid_path`、`invalid_utf8`、`file_unreadable`、`format_error`、`file_changed_during_apply`、`write_error`、`multiple_file_errors`、`formatter_init_failed`、`report_write_failed`。

## 实现要点

- **官方库复用**：`com.diffplug.spotless:spotless-lib:3.1.1` + `spotless-lib-extra:3.1.1`，管线为
  `RemoveUnusedImportsStep?` → `ImportOrderStep?` → Eclipse JDT Formatter → `TrimTrailingWhitespaceStep` → `EndWithNewlineStep`。
- **Eclipse Formatter 离线化**：Spotless 3.1.1 公开的 `EclipseJdtFormatterStep.Builder` 会在运行时通过 Equo P2 查询/下载 Eclipse 制品（需要网络与外部缓存）。本 CLI 锁定并 shade Spotless 3.1.1 对应的 Eclipse JDT 版本（`org.eclipse.jdt:org.eclipse.jdt.core:3.40.0`），直接挂载 `spotless-lib-extra` 官方实现 `EclipseJdtFormatterStepImpl`（适配为 Spotless `FormatterStep`），实现完全离线自包含。
- **RemoveUnusedImports 离线供给**：`BundledProvisioner` 将所有坐标解析到当前 shaded fat JAR（开发/单测回退到 classpath 中的 JAR），不访问网络。`RemoveUnusedImportsStep` 默认使用 google-java-format `1.24.0`，需要私有 JRE 21 包含 `jdk.compiler` 模块；`scripts/build-jre21.sh` 已加入 `jdk.compiler`。
- **路径安全（P0 加固）**：
  - 所有源文件必须位于 `--repo-root` 的规范真实路径内；
  - 在任何 `normalize()` / `toAbsolutePath()` 之前先按 `/` 与 `\` 逐段扫描原始路径，含任意 `..` 段立即 `ERROR`（`path_outside_repo_root`，`rc=2`）；随后逐段用 `LinkOption.NOFOLLOW_LINKS` 校验中间目录与文件本身，拒绝 symlink 逃逸、非普通文件、非 `.java` 文件；
  - `--report` 不得位于 `--repo-root` 内（词法前缀、逐段 symlink 真实目标与规范父目录三重校验，命中返回 `report_inside_repo_root` 且不写盘），原始报告路径含 `..` 段直接 `invalid_report_path`；
  - `Report.writeAtomic` 写前（含替换前复检）用 `Files.isSymbolicLink` 与 `LinkOption.NOFOLLOW_LINKS` 逐段校验目标与父目录：拒绝 symlink 目标、非常规文件目标、symlink 父目录（仅放行 macOS `/tmp`、`/var` 这类文件系统根的直接平台别名）及非目录父路径，绝不替换 symlink；
  - 单个待格式化 `.java` 文件上限 8 MiB（超限 `file_too_large`，先做 `stat` 再以有界流读取防 OOM）；`--mode=apply` 写回前复检 root 下全路径无 symlink；
  - `--files-from` 逐行读取精确路径，不经过任何正则/glob，完整支持空格与 `Foo[1].java` 等正则特殊字符；
  - 报告与 stdout/stderr 绝不输出源码原文；异常信息只输出稳定原因码与相对路径。
- **原子写回（`--mode=apply`）**：先全部计算并校验目标文件自读取后未被并发修改（否则 `file_changed_during_apply` 且不写），再在同目录创建临时文件写入、保留 POSIX 权限、以 `ATOMIC_MOVE + REPLACE_EXISTING` 原子替换（不支持原子移动则报错，不降级为覆盖写）。写入失败会清理临时文件。
- **行尾与 UTF-8**：严格 UTF-8 解码（非法字节报 `invalid_utf8`），保留原文件主导行尾（LF/CRLF/CR）与 UTF-8 BOM，确保 `EndWithNewlineStep` 后仍以原行尾结尾。

## 自动化测试

```sh
JAVA_HOME="$HOME/.sdkman/candidates/java/21.0.8-zulu" \
  mvn -B -f tools/spotless-cli/pom.xml test
```

覆盖：真实 Java 8/17/21 夹具 check/apply/二次 check、特殊字符与空格路径、CRLF 保留、`--report` 位于 repo-root / 经 symlink 指向 repo-root、报告路径含 `..`、报告目标/父目录 symlink、输入路径 `sub/../...`、中间目录 symlink、8 MiB 上限、空文件列表。

## 示例

```sh
java -jar tools/spotless-cli/target/spotless-cli.jar \
  --mode=check \
  --repo-root=/path/to/business-repo \
  --formatter-xml=tools/spotless-cli/examples/eclipse-formatter.xml \
  --import-order=java,javax,org,com, \
  --remove-unused-imports \
  --files-from=/tmp/changed-java-files.txt \
  --report=/tmp/spotless-report.json
```
