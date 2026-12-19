# 编码实现报告（第三轮）：CISA KEV 已知被利用信号贯通扫描结果与展示链路

- **文档编号**：CDR-R3-KEV-VISIBILITY
- **版本**：v1.0
- **日期**：2026-12-19
- **上游文档**：SRS-R3-KEV-VISIBILITY（✅ 审核通过）→ SDD-R3-KEV-VISIBILITY v1.0（✅ 审核通过）
- **编译/测试基线**：
  - `dotnet build NetSecurityScanner.Core` —— ✅ 0 错误（10 个既有历史警告）
  - `dotnet build NetSecurityScanner.Desktop` —— ✅ 0 错误（30 个既有历史警告）
  - `dotnet test NetSecurityScanner.Core.Tests` —— ✅ 20/20 通过（含本轮新增 7 例）

---

## 1. 代码结构说明（改动文件清单）

| 层 | 文件 | 改动内容 | 状态 |
|---|---|---|---|
| Core | `src/NetSecurityScanner.Core/Models/VulnerabilityResult.cs` | 追加 5 个 KEV 字段（全部默认值/可空），补 `using System;` | ✅ |
| Core | `src/NetSecurityScanner.Core/Services/VulnerabilityScanner.cs` | 新增公共静态映射方法 `CreateFromLocalLibraryEntry`，匹配循环改用它 | ✅ |
| Core | `src/NetSecurityScanner.Core/Services/ScanReportExporter.cs` | HTML 漏洞表 +1 列（KEV已利用）；CSV +1 列（KnownExploited） | ✅ |
| Core | `src/NetSecurityScanner.Core/Services/ScanExportService.cs` | 通用 CSV 漏洞表 +1 列（KEV已利用） | ✅ |
| Core.Tests | `src/NetSecurityScanner.Core.Tests/KevVisibilityTests.cs` | 新增 6 例 KEV 贯通专项测试 | ✅ |
| Desktop | `src/NetSecurityScanner.Desktop/Views/Views/VulnerabilityDetailWindow.xaml` | 追加 KEV 展示区（Grid.Row=5，`Collapsed` 初始隐藏） | ✅ |
| Desktop | `src/NetSecurityScanner.Desktop/Views/Views/VulnerabilityDetailWindow.xaml.cs` | `LoadVulnerabilityData` 条件显示 KEV；复制摘要追加 KEV 段 | ✅ |
| Desktop | `src/NetSecurityScanner.Desktop/Views/Views/ExpertModeWindow.xaml.cs` | 风险排序增加 `ThenByDescending(IsKnownExploited)` 稳定加权 | ✅ |

**项目结构说明**：本轮改动严格按设计文档 §7.3 改动面执行，未新增/删除任何项目层。KEV 数据来源（`LocalVulnerabilityLibrary` → `LocalVulnerabilityEntry`）维持第二轮设计，零改动。

## 2. 关键业务逻辑解释

### 2.1 数据映射（[VulnerabilityScanner.cs](file:///d:/360安全浏览器下载/软件开发备份/网络安全漏洞扫描/NetSecurityScanner/src/NetSecurityScanner.Core/Services/VulnerabilityScanner.cs#L763-L797)）

新增 `CreateFromLocalLibraryEntry(LocalVulnerabilityEntry, PortInfo, string)` 公共静态方法，匹配循环中原有匿名构造改为调用该方法。除既有字段（Name/RiskLevel/Solution/Port/Service/CveId/DetectionMethod/ScanLayer/Target/References）语义完全保留外，KEV 五字段直接搬运：

```csharp
IsKnownExploited = entry.IsKnownExploited,
KevRequiredAction = entry.KevRequiredAction ?? string.Empty,
KevAddedDate = entry.KevAddedDate,
KevVendor = entry.KevVendor ?? string.Empty,
KevProduct = entry.KevProduct ?? string.Empty
```

设计考虑：该方法为纯函数（无 IO、无共享状态），公开静态以便核心测试直接断言语义，避免反射测试私有方法的脆弱性。

### 2.2 报告导出（[ScanReportExporter.cs](file:///d:/360安全浏览器下载/软件开发备份/网络安全漏洞扫描/NetSecurityScanner/src/NetSecurityScanner.Core/Services/ScanReportExporter.cs#L45-L86)）

- **HTML**：漏洞表头追加 `<th>KEV已利用</th>`，命中行渲染 `✅ 是`、未命中 `-`。`✅ 是` 为程序内部派生值（来自 `bool`），不经 `HtmlEscape` 安全性成立；其余列沿用既有转义。
- **CSV**：表头 `VulnName,...,Solution,KnownExploited`，行尾追加 `True/False`，天然 RFC 4180 安全。

### 2.3 通用 CSV 通道（[ScanExportService.cs](file:///d:/360安全浏览器下载/软件开发备份/网络安全漏洞扫描/NetSecurityScanner/src/NetSecurityScanner.Core/Services/ScanExportService.cs#L49-L58)）

沿用同一策略：表头追加 `KEV已利用`，行尾追加 `True/False`。该通道服务于另一条导出调用方，与 `ScanReportExporter` 各自维护（不动接口签名，仅加列）。

### 2.6 上游依赖漏洞覆盖（阶段4 联动，回填记录）

第三轮质量保障阶段对 Core/Tests 的 csproj 追加 4 项显式 `PackageReference`，将 EF Core 7 传递触发的漏洞包覆盖到官方修复版（详见 QAR-R3 §3.2）。改动原则：**不动 EF Core 主版本、不动目标框架**，仅覆盖传递版本；改动不影响本轮 KEV 功能语义，编译/测试回归全绿后并入本轮基线。

### 2.4 详情窗口（[VulnerabilityDetailWindow.xaml](file:///d:/360安全浏览器下载/软件开发备份/网络安全漏洞扫描/NetSecurityScanner/src/NetSecurityScanner.Desktop/Views/Views/VulnerabilityDetailWindow.xaml#L104-L118)）

- XAML：新增 `KevBorder`（`Grid.Row="5"`）置于参考链接区之后、按钮区（Row 8）之前；`Visibility="Collapsed"` 保证非 KEV 漏洞外观与旧版完全一致。
- code-behind：`LoadVulnerabilityData()` 末尾仅在 `_vulnerability.IsKnownExploited` 时显式展示四条信息（处置要求/进目录日期/受影响厂商与产品）；复制区块同样条件追加 KEV 摘要，旧文本格式零破坏。

### 2.5 排序加权（[ExpertModeWindow.xaml.cs](file:///d:/360安全浏览器下载/软件开发备份/网络安全漏洞扫描/NetSecurityScanner/src/NetSecurityScanner.Desktop/Views/Views/ExpertModeWindow.xaml.cs#L5308-L5323)）

```csharp
sorted = _allVulnResults
    .OrderBy(v => riskOrder.ContainsKey(v.RiskLevel) ? riskOrder[v.RiskLevel] : 5)
    .ThenByDescending(v => v.IsKnownExploited)   // 第三轮：KEV 命中同级优先
    .ToList();
```

稳定排序（LINQ OrderBy 稳定）→ 仅微调同龄内次序，非 KEV 项的相对次序不变，满足 AC-R3-06。

## 3. 与设计文档的差异记录

| 设计项 | 设计预期 | 实际实现 | 差异说明 |
|---|---|---|---|
| HTML/CSV 迭代写法 | `Enumerable.Empty` 空合并 | 保持原 `scanResult.VulnerabilityResults` 直接迭代 | `CompleteScanResult.VulnerabilityResults` 为非空初始化的 `List`，原代码无空合并；编译时发现添加空合并需引入 `System.Linq`，属非预期范围膨胀，故恢复原写法 |
| 测试断言 | KEV 字段断言 | 修正 2 处测试数据/断言语义错误 | ① 非 KEV 条目的 KEV 详细字段应置空（否则映射结果非空，语义偏差）；② `Severity="高危"` 映射后 `RiskLevel="高危"`，初版断言误写为 `"高"` |
| 详情窗口 | KEV 区 Grid.Row=5 插 | ✅ 一致 | 无差异 |

## 4. 自查问题清单及修复记录（阶段3 强制自查）

| # | 检查项 | 结论 | 处理 |
|---|---|---|---|
| 1 | 空引用检查 | `KevRequiredAction/KevVendor/KevProduct` 映射处有 `?? string.Empty`；`KevAddedDate?.ToString()` 安全 | ✅ 通过 |
| 2 | 资源释放（IDisposable） | 本轮未引入任何需释放资源（无新流/连接/HttpClient） | ✅ 通过 |
| 3 | 异步使用 | 未在任何路径使用 `.Result`/`.Wait()`；CPU+IO 均在既有 async 链路内 | ✅ 通过 |
| 4 | 并发安全 | 排序仍处于 `lock (_resultsLock)` 内；`CreateFromLocalLibraryEntry` 为纯静态函数，无共享状态 | ✅ 通过 |
| 5 | 事务边界 | 本轮为展示/导出层纯增量，无数据库事务变更 | ✅ 通过（N/A，引用需求综述） |
| 6 | 性能反模式 | 详情展示仅 O(1) 字段赋值；HTML/CSV 各自一次遍历；`ThenByDescending` 为 O(n log n) 稳定排序，无重复排序 | ✅ 通过 |
| 7 | SQL 注入防护 | 本轮未涉及任何 SQL；导出仍经转义 | ✅ 通过 |
| 8 | XSS 防护 | HTML 新增列渲染 `✅ 是`/`-`（自派生布尔→字符串），不含目标输入；其余列沿用 `HtmlEscape` | ✅ 通过 |
| 9 | 向后兼容 | `VulnerabilityResult` 新增字段全默认值；测试证旧 JSON 反序列化无异常（T5）；详情窗口非 KEV 项外观不变 | ✅ 通过 |

## 5. 质量验证结果

| 验证项 | 命令 | 结果 |
|---|---|---|
| Core 编译 | `dotnet build src/NetSecurityScanner.Core -v q` | ✅ 0 错误 |
| Desktop 编译 | `dotnet build src/NetSecurityScanner.Desktop -v q` | ✅ 0 错误 |
| KEV 专项 | `dotnet test --filter ~KevVisibilityTests` | ✅ 7/7 通过 |
| 全量回归 | `dotnet test --nologo` | ✅ 20/20 通过 |
| 静态审查 | 编译器无新增警告（两项构建的警告均属既有历史项：`CS8767` nullable、`SYSLIB0027` 过时 API 等；原 `CS4014` 未等待项——`ExpertModeWindow.xaml.cs` 8 处 fire-and-forget `Dispatcher.BeginInvoke`——已于交付后质量清理批次以显式丢弃 `_ =` 模式清零，详见测试与审查报告 v1.4 补记） | ✅ 通过 |

## 6. 风险与遗留

| 风险 | 等级 | 说明与对策 |
|---|---|---|
| R2 旧库无 KEV 信号 | 高 | KEV 仅跟随扫描时的本地库快照；旧库用户须先执行一次完整库更新。上线检查清单已列强制步骤（SRS-R3 §7 风险缓解） |
| 网络阻塞（GitHub Push） | 中 | 环境级 443 连接失败，代码本地已落盘；下一可用窗口补齐 Git 推送 |
| 详情窗口手工冒烟 | 低 | 布局已按既有 Grid 结构插入 Row 5，`Collapsed` 初始隐藏不占用空间；建议发布前人工打开一条 KEV 与一条非 KEV 漏洞详情核对 |

## 7. 与上游文档的可追溯性

- 需求：AC-R3-01 ~ AC-R3-08 全部由上述 5 处代码改动覆盖（详见 SRS-R3 §验收标准矩阵）
- 设计：SDD-R3 §5.1~§5.5 全部实现，无未实现项
- 测试：`KevVisibilityTests.cs` 6 用例与 SDD-R3 §6 测试表 T1~T6 一一对应

---

> 文档撰写人：开发工程师（第三轮实现）
>
> ⏳ 待项目经理复核