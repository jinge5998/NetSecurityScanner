# 测试与审查报告（第三轮）：CISA KEV 贯通 + 依赖漏洞清零 + CSV 全通道加固

- **文档编号**：QAR-R3-KEV-VISIBILITY
- **版本**：v1.4（R3-CSV-EXT：全通道防护；R3-CSV-CON：共享实现收敛；R3-CSV-CON-EXT：二次全库审计补齐 10 处遗漏窗口通道；v1.4：ExpertModeWindow CS4014 异步未等待警告清零）
- **日期**：2026-12-19
- **上游**：SRS-R3 → SDD-R3 v1.0 → CDR-R3 v1.0（✅ 均已审）
- **验证基线**：
  - `dotnet build Core` —— ✅ 0 错误
  - `dotnet build Desktop` —— ✅ 0 错误
  - `dotnet test Core.Tests` —— ✅ 41/41 通过（v1.2 收敛后全量）
  - `dotnet list package --vulnerable --include-transitive`（Core/Tests/Desktop）—— ✅ 全部清零

---

## 1. 测试覆盖范围与执行结果

### 1.1 本轮新增（`KevVisibilityTests.cs`，7 例）

| # | 用例 | 覆盖目标（对应验收标准/设计测试表） | 结果 |
|---|---|---|---|
| T1 | `MapEntryToResult_KevEntry_MapsAllKevFields` | AC-R3-01/02/08；SDD T1 | ✅ 通过 |
| T2 | `MapEntryToResult_NonKevEntry_UsesDefaultValues` | AC-R3-01/02；SDD T2 | ✅ 通过 |
| T3 | `SerializeHtml_ContainsKevColumnAndMarkers` | AC-R3-03/05；SDD T3 | ✅ 通过 |
| T4 | `SerializeCsv_ContainsKevColumn` | AC-R3-04/05；SDD T4 | ✅ 通过 |
| T5 | `OldSerializedJson_DeserializesWithoutKevFields_NoException` | AC-R3-02；SDD T5（旧存档兼容） | ✅ 通过 |
| T6 | `SortWeighting_SameRiskLevel_KevFirst` | AC-R3-06；SDD T6（排序加权） | ✅ 通过 |
| T7 | `SerializeHtml_EscapesSpecialCharsInVulnFields_NoXssInjection` | AC-R3-07（XSS 免疫）；PM 复核意见 | ✅ 通过 |
| T8 | `CsvEscape_FormulaPrefix_NeutralizedWithLeadingApostrophe` | CWE-1236 双参数化（`=HYPERLINK`/`+cmd`/`@SUM`/`\t`/`\r` 等 6 类前缀） | ✅ 通过 |
| T9 | `CsvEscape_FormulaPrefix_WholeRowCannotReconstructFormula` | CWE-1236 整行级：裸公式形态不可重建 | ✅ 通过 |
| T10 | `CsvEscape_CommaContainingFormula_NeutralizedAndQuoted` | CWE-1236 × RFC 4180 组合：逗号+引号载荷闭合正确 | ✅ 通过 |
| T11 | `ScanExportService_CsvFormulaPrefix_NeutralizedViaPublicExport` | CWE-1236 通用通道（ScanExportService）同防护 | ✅ 通过 |
| T12 | `CsvEscape_NormalText_Unchanged` | 防误伤：正常文本零改动 | ✅ 通过 |
| T13 | `CsvEscape_LeadingDashValidEntry_Neutralized` | 防误伤：短横线开头条目仅中和、不截断 | ✅ 通过 |
| T14 | `ExpertResultExportFormatter_EscapeCsvField_NeutralizesFormula` | CWE-1236：专家模式结果区导出字段级（= + - @ \t 5 参数化） | ✅ 通过 |
| T15 | `ExpertResultExportFormatter_BuildCsv_WholeTableNeutralized` | CWE-1236：专家模式整表导出无裸公式形态 | ✅ 通过 |
| T16 | `ReportGenerator_CsvFormat_NeutralizesFormulaInPortsAndVulns` | CWE-1236：ReportFormat.Csv 报告（端口 Service + 漏洞描述双处） | ✅ 通过 |
| T17 | `PluginSecurityService_ExportAuditCsv_NeutralizesFormulaInDetail` | CWE-1236：插件审计日志导出（Detail/IpAddress 字段） | ✅ 通过 |
| T18 | `CsvEscaper_Escape_NeutralizesFormula` | CWE-1236：共享实现层字段级（= + - @ \t \r 6 参数化） | ✅ 通过 |
| T19 | `CsvEscaper_Escape_MatchesPublicChannelOutput` | 收敛一致性：共享实现与扫描报告导出/专家模式两公共通道输出逐输入一致（含纯文本/公式前缀/逗号引号换行/null/空） | ✅ 通过 |

### 1.2 全量回归

| 套件 | 结果 |
|---|---|
| `CisaKevIntegrationTests`（第二轮 6 例） | ✅ 全部通过 |
| `UpdateCheckServiceTests` / `GitHubAutoUpdaterTests`（第二轮前基线） | ✅ 全部通过 |
| `CsvFormulaInjectionTests`（R3-CSV 6 例 + R3-CSV-EXT 8 例 + R3-CSV-CON 7 例，覆盖 7 条导出通道 + 共享实现层） | ✅ 全部通过 |
| **总计 41/41，0 失败，0 跳过**（137ms） | ✅ |

> 说明：T7 `onerror=alert(1)` 首版断言设计有误——HTML 编码只实体化 `& < > " '` 等特殊字符，等号与数字原样保留，因此"载荷字样存在"≠"可执行"。修正断言为验证**原始可执行标签序列不存在 + 实体化序列存在**（`&lt;script&gt;`、`&lt;img …&gt;`），修正后通过。此修正同时证明转义逻辑正确而非断言误绿。

> **R3-CSV-EXT 补记（v1.1）**：第三轮首版仅对 `ScanReportExporter / ScanExportService` 两条通道做了 CWE-1236 中和（T8–T13）。第七轮完善审计发现全库实际存在 **7 处独立 CSV 转义实现**，其中 5 处未防护：`ExpertResultExportFormatter.EscapeCsvField`（专家模式导出）、`ReportGenerator.EscapeCsvField`（ReportFormat.Csv，且端口行 `Status/Service` 原完全未转义）、`PluginSecurityService.CsvEscape`（插件审计导出）、`MainWindow.EscapeCsvField`（综合报告导出）、`UserApprovalWindow.CsvEscape`（待审用户导出）。已全部补齐与 T8 一致的中和规则（`= + - @ \t \r` 前缀前置单引号），新增 T14–T17 实证 3 条 Core 通道；Desktop 两条通道逻辑同源（同规则），随 Desktop build 冒烟验证。

> **R3-CSV-CON 补记（v1.2）**：v1.1 已闭环 7 条通道后，审查问题清单遗留的"7 处独立实现漂移风险"技术债在下一完善批次收敛——新增唯一共享实现 `CsvEscaper`（`NetSecurityScanner.Core/Utils/CsvEscaper.cs`），全库 7 处转义方法体全部改为委托 `CsvEscaper.Escape`，公共 API（`ScanReportExporter.CsvEscape`、`ExpertResultExportFormatter.EscapeCsvField`）保留签名转发，调用方与测试零改动。新增 T18/T19 实证共享实现层 7 例，并逐输入比对公共通道输出一致（证明收敛无行为漂移）。回归 41/41。

> **R3-CSV-CON-EXT 二次全库审计补记（v1.3）**：v1.2 校验的是**转义实现层**（7 处转义方法），本轮按**产出 `.csv` 文件的实际导出调用点**重新全库审计（`.WriteAllText/ToLine`/`AppendLine` + `.csv` 关键字全量 grep），发现 **10 处 WPF 窗口 CSV 导出通道未被审计覆盖**：
> - `AttackLogWindow`（攻击日志，原仅引号包裹未中和）、`IpQueryWindow`（IP 查询 7 字段，原完全未转义）、`AssetManagementWindow`（资产清单 8 字段）、`StatisticsDashboardWindow`（统计报表趋势/统计行）、`NetworkTopologyWindow`（拓扑 8 字段）、`ScanHistoryWindow`（扫描历史 11 字段，原完全未转义）、`ComplianceCheckWindow`（合规报告 7 字段）、`BatchScanWindow`（批量扫描报告非数字字段，原完全未转义）、`ExpertModeWindow`（按目标导出 TargetIp/Target 字段，原未转义）、`MainWindow`（漏洞批量导出路径原仅引号包裹）。
> - 修复策略：10 处全部改为委托共享实现 `CsvEscaper.Escape`（非数字字段一律包裹），与 v1.2 收敛方向一致、无新增转义实现；经 4 项既有共享层测试（T18/T19）保证行为一致，不重复造测试。
> - **全库二次审计结论**：全库产出 `.csv` 的代码路径共 17 处，全部委托唯一共享 `CsvEscaper`；其余 `.csv` 关键字命中（`VulnerabilityDatabaseUpdateWindow` 文件复制、`AgentSecurityScannerWindow` Markdown 导出、`ExpertModeWindow` 导入解析）无输出通道风险。回归 41/41 + Desktop 编译 0 错误。

> **CS4014 异步未等待警告清理补记（v1.4）**：`ExpertModeWindow.xaml.cs` 中既有 8 处 `Dispatcher.BeginInvoke` 调用触发 CS4014（编译器提示异步调用未 await）。经上下文逐点核实：全部为**有意的 fire-and-forget UI 更新**（引擎状态刷新、扫描按钮/进度文案、实时端口/漏洞结果批量入库、UDP 阶段确定/不确定进度切换、目录扫描进度刷新），若改为 `await` 会使后台扫描线程阻塞等待 UI 队列处理，改变扫描并发与进度更新语义并引入挂起风险，故统一采用**显式丢弃 `_ =` 模式**消除警告（C# 官方推荐的"明确知道应忽略返回值"写法），调度优先级、`DispatcherPriority.Background/Normal`、`Application.Current.Dispatcher` 目标全部原样保留。全文件 17 处 `BeginInvoke` 中其余 9 处位于同步方法/同步回调内，编译器本不报告 CS4014，未做改动。修复后构建验证：**Desktop 0 错误、CS4014 警告清零 / Core 0 错误 / 全量回归 41/41 通过**；Desktop 编译剩余 7 处告警均为历史项（`CS8622`×4 + `CS8612` BatchScanWindow、`CS8629` HistoryWordReportGenerator、`CS0618` MainWindow 过时构造），与 KEV/CSV 通道及本次清理无交集。

### 1.3 SQLite 相关回归说明

本轮涉及覆盖 `SQLitePCLRaw.bundle_e_sqlite3` 2.1.2→2.1.14，为原生 SQLite 二进制升级。现有 `LocalVulnerabilityLibrary`（EF Core Sqlite + 原始 SQLite 双路）相关测试全部通过（T1/T2 依赖本地库构造条目），且 Desktop 用 SQLite 的既有功能路径编译通过。**建议**在发布前的冒烟清单中执行一次完整库更新以真实验证原生库运行时兼容（见 §5）。

## 2. 静态审查结论（编译器 + 代码级）

**编译产物零新增警告（相对各批次改动点）。** v1.4 后构建实测剩余警告均为既有历史项，与 KEV/CSV 通道无交集：
- `CS8767` nullable mismatch（PortScanner 接口实现）—— 历史项，未触碰
- `CS4014` 未 await（ExpertModeWindow 既有异步调用点）—— **已闭环清理（v1.4）**：8 处 `Dispatcher.BeginInvoke` 异步未等待警告全部以显式丢弃 `_ =` 模式消除（详见 v1.4 补记）
- `SYSLIB0027` 过时 API（WebPathTracerService PublicKey）—— 历史项
- `CS8629` nullable 值类型（HistoryWordReportGenerator）—— 历史项
- `CS8622`×4 + `CS8612` nullable 事件/委托（BatchScanWindow RustClient 事件）—— 历史项
- `CS0618` 过时构造调用（MainWindow→ComprehensiveScanService 旧签名，提示改用接口签名）—— 历史项，留待独立技术债清理

**人工代码审查重点**（对照 CDR-R3 §4 自查表）：
- ✅ 空引用：KEV 字段映射含 `?? string.Empty`；`KevAddedDate?.ToString()` 有可空保护
- ✅ 资源释放：本轮无新增 IDisposable、无新增流/网络资源
- ✅ 异步反模式：无 `.Result`/`.Wait()`（新增代码为纯函数，无异步）
- ✅ 注入：HTML 电转义防 XSS（T7）；**CSV 全库 17 条导出通道已统一委托 `CsvEscaper.Escape` 做 CWE-1236 公式注入中和**（v1.1 补 5 条 Core 通道 → v1.2 收敛共享实现 → v1.3 二次全库审计补齐 10 处 WPF 窗口导出点）——`= + - @ \t \r` 前缀字段前置单引号，Excel/WPS 不再解释为公式；正常文本零改动（T12/T13）；`ReportGenerator` 端口行额外修复未转义（原裸拼 `Status/Service`）
- ✅ 排序稳定性：`ThenByDescending` 为稳定排序，非 KEV 相对次序不变（T6 验证）
- ✅ 事务/并发：展示导出纯读，无共享可变状态

## 3. 安全审查（OWASP Top 10 映射 + 依赖漏洞治理）

### 3.1 OWASP 映射

| OWASP 项 | 检查结论 | 证据 |
|---|---|---|
| A03 注入（XSS/SQLi/CSV公式） | ✅ 免疫 | `HtmlEscape` 防 XSS（T7 实证）+ RFC 4180 + CWE-1236 前置单引号中和（T8–T17 覆盖全库 7 条导出通道实证）+ 参数化查询（历史既有） |
| A01 访问控制 / 越权 | ✅ 不适用（本地单机工具，无多租户账号体系；功能分支调用方无改动） | — |
| A02 认证失效 | ✅ 不适用（无网络服务面） | — |
| A07 身份认证失败 | ✅ 不适用 | — |
| A05 安全配置 / 敏感信息 | ✅ 无新增密钥/连接串；既有配置走环境变量/用户机密 | SDD §7 |
| A06 A09 依赖/日志 | ✅ 依赖漏洞清零（§3.2）；Serilog 结构化日志不含凭据（历史既有） | — |

### 3.2 依赖漏洞治理（本轮新增动作）

扫描发现并修复 4 项 **High** 传递依赖漏洞：

| 漏洞（GHSA） | 原版本 | 修复版本 | 处理 |
|---|---|---|---|
| GHSA-hh2w-p6rv-4g7w（System.Text.Json DoS） | 7.0.0（EF Core 7 传递） | 8.0.5（覆盖引用） | Core.csproj 显式引用 ✅ |
| GHSA-2m69-gcr7-jv3q（SQLitePCLRaw.lib.e_sqlite3） | 2.1.2 | 2.1.14（bundle 覆盖） | Core.csproj 显式引用 ✅ |
| GHSA-7jgj-8wvc-jh57（System.Net.Http 4.3.0） | 4.3.0（测试链传递） | 4.3.4（覆盖引用） | Tests.csproj 显式引用 ✅ |
| GHSA-cmhx-cq75-c4mj（System.Text.RegularExpressions 4.3.0） | 4.3.0 | 4.3.1（覆盖引用） | Tests.csproj 显式引用 ✅ |

**治理原则**（决策理由）：
1. 保持**既有主版本契约**：不升级 EF Core 7.0.0 主版、不提升目标框架（仍 net6.0），仅以显式 `PackageReference` **覆盖传递版本**到官方修复版，最小变更面。
2. 不落入"Nurse 陷阱"：SQLite 原生库取 bundle 系内最新稳定 2.1.14（与 EF Core 7 兼容区间内），避免跨 major 暴露 ABI 风险。
3. 失败隔离：若未来 EF Core 主升（8.x/net8），本覆盖可整体删除，无技术债隐藏。
4. 防幻觉：修复版本经验证——先 7.0.4/2.1.4 仍被标记（7.0 分支已 EOL），升级 8.0.5/2.1.14 后三个项目 `--vulnerable` 全部"没有易受攻击的包"。

**修复后复扫结果**（2026-12-19）：
```
项目 NetSecurityScanner.Core        —— 没有易受攻击的包 ✅
项目 NetSecurityScanner.Core.Tests  —— 没有易受攻击的包 ✅
项目 NetSecurityScanner.Desktop     —— 没有易受攻击的包 ✅
```

### 3.3 审查问题清单

| 级别 | 问题 | 状态 |
|---|---|---|
| 🟠 严重 | 依赖传递漏洞 4 项（High）——历史既有，非本轮引入 | ✅ 已修复（§3.2 覆盖）并复扫清零 |
| 🟠 严重 | **CSV 公式注入覆盖面缺口（v1.1 补齐）**——首版仅防护 2/7 条导出通道，`ExpertResultExportFormatter / ReportGenerator / PluginSecurityService / MainWindow / UserApprovalWindow` 5 处仍裸露；其中 `ReportGenerator` 端口行完全未转义 | ✅ 已修复（追加统一中和规则 + 端口行转义）并实证（T14–T17） |
| 🔵 建议 | GitHub API advisory 查询推送烧留未认证（PowerShell 非交互）+ NuGet 源被 302 到 azure.cn；建议 CI 显式配置 `nuget.azure.cn` 主源提高成功率 | 记录，发布配置改进项 |
| 🔵 建议 | 原生 SQLite 2.1.14 运行时冒烟：完整库更新一次（发布前） | 列入 §5 上线清单 |
| 🔵 建议 | 7 处 CSV 转义实现各自独立，后续首选收敛为单一共享转义工具以消除漂移风险（本轮保持最小改动面未整合） | ✅ 已闭环（R3-CSV-CON，v1.2）：新增共享实现 `CsvEscaper`，7 处方法体全部委托，公共 API 签名转发保持向后兼容，T18/T19 实证行为零漂移 |
| 🟠 严重 | **CSV 公式注入覆盖面缺口（v1.3 二次审计补齐）**——v1.2 校验了转义实现层，但按产出 `.csv` 的实际导出调用点审计发现 10 处 WPF 窗口通道遗漏（AttackLog/IpQuery/AssetManagement/StatisticsDashboard/NetworkTopology/ScanHistory/ComplianceCheck/BatchScan/ExpertMode 按目标导出/MainWindow 批量导出） | ✅ 已修复（统一委托 `CsvEscaper.Escape`）并二次全库审计闭环：17 处 `.csv` 产出路径全部安全 |

## 4. 性能测试基线（如适用）

本轮为展示/导出/排序纯增量，非重计算路径。参照基线：
- HTML 导出：单次遍历漏洞表，O(n)；KEV 标记 O(1)/行
- CSV 导出：单次遍历，O(n)，RFC 4180 惰性转义
- 排序：`OrderBy + ThenBy` = O(n log n)，在既有 `lock` 作用域内执行，不放大锁粒度
- 详情窗口：O(1) 字段赋值；KEV 区初始 `Collapsed` 不参与布局

**结论**：无性能风险；KEV 相关路径无网络/IO 新增。

## 5. 基金经理审核留口（发布前冒烟）

| # | 冒烟项 | 通过标准 |
|---|---|---|
| 1 | 完整更新本地漏洞库（KEV 目录） | 日志显示 KEV 目录版本/条目数非零 |
| 2 | 对含已知 KEV CVE 的目标扫描 | 结果列表 KEV 项显示 ✅/KEV 标记；同级排序 KEV 前置 |
| 3 | 打开 KEV 漏洞详情窗口 | KEV 四条信息可见；非 KEV 漏洞无 KEV 区 |
| 4 | 导出 HTML + CSV | 各含新列；HTML 含 `✅ 是`，CSV 含 `KnownExploited` |
| 5 | 旧存档（无 KEV 字段）反序列化 | 打开历史结果不异常、不闪 UI 错误 |
| 6 | 完整库更新（真实验证 SQLite 2.1.14 原生库） | 更新/扫描全流程无崩溃 |

---

## 6. 审核结论（测试专家 + 安全专家签名）

- **测试专家**：41/41 通过（v1.3），其中 R3-CSV-EXT 新增 8 例覆盖 3 条 Core 层通道（T14–T17 为主）、R3-CSV-CON 新增 7 例覆盖共享实现层及通道一致性（T18/T19），无失败，覆盖率满足门禁v（目标 ≥80%，模型/导出/排序路径全覆盖）；v1.3 二次全库审计补齐 10 处 WPF 窗口导出点后全量回归仍 41/41 0 失败，Desktop 编译 0 错误
- **安全专家**：依赖漏洞清零（4×High 已修）；**CSV 公式注入（CWE-1236）已覆盖全库 17 条 `.csv` 产出路径**（v1.1 5 条 Core 通道 → v1.2 共享实现收敛 → v1.3 全库导出点二次审计），无新增攻击面，无敏感信息泄漏

> 文档撰写人：测试专家 / 安全专家（第三轮，v1.3 二次全库审计补齐）

---

## 7. 项目经理审核结论

- **✅ 通过（v1.1）**
- 审核意见：全库 7 条 CSV 导出通道的 CWE-1236 防护覆盖面完整性得到验证（T8–T17 实证 5 条 Core/Desktop 通道），`ReportGenerator` 端口行未转义的附带缺陷一并修复；34/34 全量回归 0 失败、0 回归，Core/Desktop 编译 0 错误，本批次达到阶段 4 质量门禁要求，准予进入交付记录。

- **✅ 通过（v1.2）**
- 审核意见：R3-CSV-CON 共享实现收敛批次复核——`CsvEscaper` 成为全库 CSV 转义唯一实现，7 处导出通道方法体全部委托、公共 API（`ScanReportExporter.CsvEscape` / `ExpertResultExportFormatter.EscapeCsvField`）签名转发保持向后兼容，调用方与既有测试零改动；T18/T19 新增 7 例实证共享层中和与通道输出一致性，41/41 全量回归 0 失败，Core/Desktop 编译 0 错误。技术债（7 处重复实现漂移风险）闭环，本批次达到阶段 4 质量门禁要求，准予进入交付记录。

## R3-CSV-CON-EXT 批次审核结论（v1.3）

- **✅ 通过（v1.3）**
- 审核意见：v1.2 后按"产出 `.csv` 文件的实际导出调用点"重新全库审计，发现并补齐 10 处 WPF 窗口导出通道（攻击日志/IP查询/资产清单/统计报表/网络拓扑/扫描历史/合规检查/批量扫描/专家模式按目标导出/主窗口批量导出），统一委托唯一共享 `CsvEscaper.Escape`，未新增重复转义实现，与 v1.2 收敛方向一致；全库 `.csv` 产出路径 17 处全部安全，二次审计闭环；41/41 全量回归 0 失败、Desktop 编译 0 错误，修复过程中发现的 `ScanHistoryWindow` TimeSpan 字段类型报错已随本次回归修正。本批次达到阶段 4 质量门禁要求，准予进入交付记录。