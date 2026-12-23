# `windows-amd64` 跨平台适配计划（含 `linux-arm64` 矩阵补齐）

> 基线版本：`codebaorg/xiezhi` `v0.2.0`（commit `f4fac04`，`linux-arm64` 矩阵已于 `924d075` 补入）；规则包仓 `codebaorg/xzhi-rules` `v2026.12.1` 为纯静态 XML/JSON/Markdown，天然跨平台，无需拆包。  
> 独立复核状态：已由 **`gpt-6.3-astra`** 完成架构与安全复核（`scratch/astra_windows_plan_review.md`，检出 6 项 P0 设计盲区与 3 项 P1 门槛，**全部已吸收进本修订版**）。  
> 约束：**根目录 `go.mod` 保持零第三方依赖（纯 Go 1.25 标准库）**；绝不弱化 Unix 端既有 `Lstat` + `O_NOFOLLOW|O_NONBLOCK` 安全防护；业务 `pom.xml` 零治理依赖。

---

## 1. 目标与非目标

### 目标
1. 打通 **`windows-amd64`** 全量编译、原生测试（含 **NTFS 句柄/锁/Job Object/Git Hook/启动器**）、运行时安全等价与离线包发布（`xzhi-runtime-<ver>-windows-amd64.zip` + `.sha256`）。
2. **`linux-arm64`**（`ubuntu-24.04-arm`）已独立合入 `release.yml`（`924d075`），将于下次发版做原生打包与竞态实测（不与 Windows 开发互相阻塞）。
3. 保持 macOS / Linux 全部既有安全契约与 20/20 包竞态测试零退化。

### 非目标
- 不改变 `xzhi-rules` 包格式或 `rules-manifest.json` `schema_version: 1`。
- 不在本机（macOS `darwin/arm64`）伪造 Windows 运行时 `PASS`——**真实行为与端到端验收必须在 GitHub Actions `windows-latest` runner 上实测收口**。
- 不引入任何第三方 Go 模块（Windows Win32 调用统一通过 Go 标准库 `syscall` / `SyscallN` 完成）。

---

## 2. 六项核心设计修正（吸收 `gpt-6.3-astra` P0 复核）

1. **[P0-1] 区分“根内约束（`os.Root`）”与“全链无重解析点”**：
   - `os.OpenRoot` 仅限制相对路径不越出根，**自身会跟随根路径软链且可能解析根内相对软链**；Windows 不可用“先 `root.Lstat` 再 `root.OpenFile`”充当无 TOCTOU 保证。
   - 文件读取 API 必须**显式拒绝目录**（仅允许常规磁盘文件）；安装根、规则包、账本与敏感写入须持句柄验证属性（`FILE_FLAG_OPEN_REPARSE_POINT` + `GetFileInformationByHandle`），拒绝重解析点（明确首版限定本地固定 NTFS，遇 OneDrive 等云占位标签诚实报错拒开，不降级重开）及敏感写目标多硬链接。
   - `gitstate`/`gitleaks`/`orchestrator` 既有读取点逐点明确是否允许根内链接；写接口限制 flags，禁止校验前截断。
2. **[P0-2] Windows 版本切换不使用目录 Symlink**：
   - 普通 Windows 用户无 `SeCreateSymbolicLinkPrivilege`，且 `filepath.Join` 的 `\` 与现有正斜杠拒绝冲突。
   - Unix 维持原有 `current` 相对软链协议；**Windows 在受保护根下改用单一严格、有界的普通状态文件记录 `current` 与 `previous` 版本号**（锁内重读、验包、同目录排他临时写、同步、关闭、整体替换；首装无 `current` 时允许受信安装运行 `rules install`），无需改 `rules-manifest.json` 或 tar 格式。
3. **[P0-3] 账本权限（DACL）与稳定文件锁**：
   - Go Windows 对正常目录合成 `0777`/`0555`，导致 `ledger.go` 的 `Perm()&0o077` 检查在第二次启动时必报 `ledger_dir_not_private`。Windows 改用所有者/DACL/继承与父目录权限校验（非合成 POSIX 位），并确保私有临时目录不落入不可信可写父目录。
   - `LockFileEx` 使用**同步、不可继承、禁止删除共享**的专用读写句柄（固定偏移 `0` 长度 `1`，`EXCLUSIVE_LOCK|FAIL_IMMEDIATELY`），区分锁冲突重试与权限/共享/I/O 错误；账本状态写回与锁保持同一受保护根内。
   - 统一工作树 scope 身份归一化（大小写/短名/别名）。
4. **[P0-4] 子进程必须在执行目标代码前纳入 Job Object**：
   - 禁止“先 `Start()` 再 `OpenProcess` + `AssignProcessToJobObject`”且静默吞错（存在孙进程逃逸与取消竞态），**删除 `taskkill /T /F /PID` 自动兜底**（防 PID 复用）。
   - 改为挂起创建（自持进程+线程句柄，入组成功后 `ResumeThread`）或受信辅助进程握手（等待父端确认入组后再 exec 真实工具）；**入组失败即 fail-closed 报错 `ERROR` 停止启动**。
   - 首版 Windows 优先非 daemon `mvn`；未验证完整隔离前显式标记 `mvnd` 不支持（不连接/不停止用户共享 daemon）。
5. **[P0-5] 批处理（`.cmd`/`.bat`）与 Hook 解释器边界**：
   - 首选原生 EXE 或经已核验 `java.exe` 直接启动固定发行物入口；`doctor` 对未知 `.cmd`/`.bat` 只发现不执行。
   - 若确需调用固定版本/摘要的 `.cmd`，使用系统 `cmd.exe` 绝对路径 + `/d /v:off` 并严格拒绝 `%`、`!`、`"`、`(`、`)`、控制字符与换行（不信任 `COMSPEC`/`PATHEXT`/调用者 `PATH`）。
   - `initcmd` / `lefthook.yml` 明确区分 Git Bash / PowerShell / 原生 CLI 上下文，避免仅放开 `\` 造成注入或破坏二次 `init` 幂等。
6. **[P0-6] Windows 稳定启动器改用小型纯 Go 原生 EXE（不依赖 PowerShell `ConvertFrom-Json` 或客户端 `python3`）**：
   - PowerShell `ConvertFrom-Json` 会静默丢弃重复键，文本管道在 PS 5.1/7 下会破坏二进制/CRLF/空 stdin（导致 `pre-push` 收到 0 字节误放行 `PASS`！）。
   - **首选小型纯 Go 原生启动器 `xzhi-launcher.exe`**（复用 `internal/strictjson` 与 `internal/runtime`，零拷贝继承 `stdin`/`stdout`/`stderr` 与退出码，校验 `manifest.json` 重复键、全量运行包工具及 JRE 关键载荷/安装后不可写状态，失败零 stdout、`exit 2`）；`xzhi-wrapper.ps1` 仅作可选薄入口。
   - 安装器在固定受保护目录绑定绝对路径（不在构建机把构建路径写死进 ZIP），受管模式下冲突参数直接拒收。

---

## 3. 里程碑拆分（W1–W3，修订后）

### W1：跨平台安全原语层 + Windows 原生 CI 测试入口
- **已完成初版交叉编译**（`internal/safeio/`、`executil/proc_{unix,windows}.go`、`hooks/lock_{unix,windows}.go`、`gitstate/fileid_{unix,windows}.go`、17 处替换、`*_unix_test.go` 拆分，20/20 包通过 macOS `-race` 与 Windows 交叉编译）。
- **W1 收口加固（吸收 Astra P0-1/3/4 & P1-3）**：
  - `safeio_windows.go`：文件打开 API **显式拒绝目录**（另提供独立目录校验）；明确记录 `RootOpen*` 语义边界；严禁吞掉 `Lstat` 错误。
  - `gitstate/fileid_windows.go`：查询句柄信息失败时**返回 error**（严禁返回零值造成两个未知文件误判相同）。
  - `executil/proc_windows.go`：改为**执行目标前入组 Job**（失败 fail-closed 返回错误，绝不吞错，绝不走 `taskkill /T /F /PID`）。
  - `hooks/ledger.go` + `lock_{unix,windows}.go`：拆分平台权限检查，避免 Windows 合成 `0777` 导致二次启动必报 `ledger_dir_not_private`；`LockFileEx` 使用稳定不可删除共享句柄与偏移 `0` 长度 `1`。
  - 保留 Unix 端 100% 既有语义；`os.Root` 根内链接及并发切换测试补齐。
  - **前移 Windows 原生 CI 测试**：新增手动/PR 触发的 `.github/workflows/windows-ci.yml`，在真实 **`windows-latest`** 上跑 `go vet`、`go test -count=1 ./...` 及 NT 句柄/锁/Job/文件身份测试（含 `gcc --print-file-name libsynchronization.a` 探测决定是否启用 `CGO_ENABLED=1 go test -race`）。

### W2：Windows 路径/运行时行为、状态指针切换与真实调用链
- **路径分层与危险名拒绝**：先验原始相对斜杠名（拒 `C:foo`、单反斜杠根相对、UNC `\\...`、设备/扩展命名空间、ADS `:`、尾点/尾空格、`CON`/`PRN`/`AUX`/`NUL`/`COM1-9`/`LPT1-9` 含扩展变体、大小写折叠冲突、前缀冲突），再用句柄身份核验已有对象（`newcmd`/`migratecmd`/`rulespack`/`gitstate`/`synccmd`/`fixcmd`/`javacheck`/`doctor`/`runtime`）。
- **版本切换协议（P0-2）**：Windows 使用受控普通状态文件（`current` + `previous`）+ 稳定锁原子切换，覆盖无管理员权限、`A→B→B→回滚`、并发读写、占用失败与状态损坏；首装无 `current` 可正常 `rules install`。
- **可执行名、环境与 CRLF/Git**：
  - `xzhi.exe`、`java.exe`、`gitleaks.exe`、`lefthook.exe`；`mvn` 优先受控/原生入口，严格隔离 `JAVA_HOME`/`PATH`/危险变量（忽略大小写去重）；Windows `git.exe` 核验与 `GIT_CONFIG_GLOBAL` 隔离；按协议处理单次 CRLF（不改 `-z`/`cat-file --batch`/blob/二进制），核验 `core.autocrlf`、`core.symlinks`、`core.filemode` 与 `.gitattributes`。
  - `internal/synccmd/skills.go`：补全 `.vbs/.hta/.msc/.com/.scr/.lnk` 与大小写/ADS/尾点别名拒绝。
  - 原子写与清理：处理 `ERROR_SHARING_VIOLATION` 有界退避（重试前核对同一对象），先关句柄再删临时目录；核验 `spotless-cli` / `archunit-runner` 在 Windows JDK 21 下的 junction/占用/CRLF 行为。
- **真实 Git→Lefthook→启动器→`xzhi` 链路验证**：在 `windows-latest` 上向本地 bare 仓真实 push，确认 `use_stdin: true` 收到非空 refs 且故意违规被拦截；比对多行/无末换行/CRLF/非 ASCII/大输入/二进制/空输入透传。

### W3：纯 Go Windows 启动器、`package-bundle.ps1` 与 4 平台 Release 发布
- **纯 Go 原生启动器 `cmd/xzhi-launcher/`**：复用 `internal/strictjson` 与 `internal/runtime`，零拷贝继承标准流与退出码，严格验证 `manifest.json`、版本状态与运行包载荷（失败零 stdout、`exit 2`），零 Python / PowerShell JSON 依赖。
- **新增 `scripts/package-bundle.ps1`**：构建静态 `CGO_ENABLED=0` `xzhi.exe` 与 `xzhi-launcher.exe`，`jlink.exe` 裁剪 Windows JRE 21（含 `jdk.compiler`），跑两个 Java 工具单测后打包 `spotless-cli.jar`、`archunit-runner.jar`、`templates/`、`manifest.json`（绑定受控部署路径语义，不写死构建机绝对路径），输出 `xzhi-runtime-<ver>-windows-amd64.zip` + `.sha256`（UTF-8 无 BOM、LF、小写摘要 + basename）。
- **更新 `.github/workflows/release.yml`**：纳入 `windows-latest`（4 平台：`linux-amd64`、`linux-arm64`、`darwin-arm64`、`windows-amd64`），分平台步骤显式检查退出码，发布前断言 4 组精确归档与 4 份校验文件齐全。
- **发布阻断烟测（`windows-latest` 干净普通用户、离线、含空格中文路径）**：`version`、`doctor --manifest`（断言 JSON 状态而非仅 rc=0）、首次安装、切换回滚、`init`/`sync` 幂等、`new`/`migrate`/`fix`、真实 Git 钩子、CI 正负样例（含固定版本离线夹具）、篡改 EXE/JAR/JRE/清单重复键/环境覆盖拦截。
- **通过后发布 `v0.3.0`**。
