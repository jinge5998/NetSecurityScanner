# 系统设计文档（第三轮）：CISA KEV 已知被利用信号贯通扫描结果与展示链路

- **文档编号**：SDD-R3-KEV-VISIBILITY
- **版本**：v1.0
- **日期**：2026-12-19
- **上游文档**：SRS-R3-KEV-VISIBILITY（✅ 已审核通过）
- **技术栈**：.NET 6（目标框架与既有代码一致）+ WPF + System.Text.Json，遵循微软最佳实践

---

## 1. 设计目标与约束

### 1.1 目标
将第二轮已落库的 CISA KEV 打标信号（`IsKnownExploited` 等 5 字段）贯通到三处用户触点：
1. 扫描结果模型 `VulnerabilityResult`
2. 结构化导出 HTML / CSV
3. 漏洞详情窗口

并对 KEV 命中项追加**排序加权**（US-R3-04）。

### 1.2 硬约束（来自需求 AC 矩阵）
- 公开接口签名零改动；新增字段全部默认值/可空（AC-R3-02/07）
- 不改写风险等级；不迁移历史扫描数据（AC-R3-06）
- 新增 KEV 列沿用既有 CSV/HTML 转义（安全约束）
- 改动面 ≤ 5 文件（Core 3 + Desktop 2），新增测试独立成文件

## 2. 总体架构（数据流）

```mermaid
flowchart LR
    subgraph Core "Core 层（既有链路，不改动）"
        L[LocalVulnerabilityLibrary<br/>LocalVulnerabilityEntry<br/>含 KEV 5 字段]
        VS[VulnerabilityScanner<br/>MatchVulnerabilitiesFromDatabase]
    end

    subgraph ThirdRound "第三轮新增/修改（绿色）"
        VR[VulnerabilityResult<br/>+5 KEV 字段]
        FILL[扫描填充段<br/>KEV→结果映射]
        EXP[ScanReportExporter<br/>HTML/CSV + KEV 列]
        EXP2[ScanExportService<br/>CSV + KEV 列]
        SORT[ExpertModeWindow<br/>排序加权 ThenBy]
    end

    subgraph Desktop "WPF 展示层"
        VDW[VulnerabilityDetailWindow<br/>XAML + LoadVulnerabilityData]
        RES[结果列表 DataGrid]
    end

    L --> VS
    VS -- 读取 LocalVulnerabilityEntry --> FILL
    FILL --> VR
    VR --> EXP
    VR --> EXP2
    VR --> RES
    RES --> VDW
    VR --> SORT
```

**说明**：KEV 来源（`LocalVulnerabilityLibrary` → `LocalVulnerabilityEntry`）与第二轮完全一致，第三轮仅在 **`VulnerabilityResult` 生成段**补齐字段映射，向后兼容既有 DataGrid 绑定。

## 3. 方案对比

| 方案 | 描述 | 复杂度 | 兼容性 | 决策 |
|---|---|---|---|---|
| A 最小贯通 | 仅补 `VulnerabilityResult` 字段 + 扫描填充 + HTML/CSV 加列 | 低 | 高 | ✅ **选定**（满足 US-R3-01/02/03，改动面最小） |
| B = A + 排序加权 + 详情窗口展示 | 在 A 基础上增加 ExpertMode 排序加权与详情 KEV 区 | 中 | 高 | ✅ 引入排序（US-R3-04）与详情（US-R3-02 为 P0 必需） |
| C = B + EPSS 联动 | 叠加 EPSS 评分展示、历史重算 | 高 | 低（涉及历史迁移，违背非目标） | ❌ 排除：数据源未验证 + 违背"不追溯历史" |

> 综合决策：采用 **方案 B**——A 无法满足 P0 故事 US-R3-02（详情展示），C 违背需求非目标。B 全部改动为**纯增量**，无数据迁移。

## 4. 数据模型设计

### 4.1 `VulnerabilityResult` 新增字段（Core Models，全部默认值/可空）

```csharp
// NetSecurityScanner.Models.VulnerabilityResult —— 追加于现有字段之后
/// <summary>当前结果 CVE 是否命中 CISA KEV 已知被利用目录（第三轮）</summary>
public bool IsKnownExploited { get; set; }

/// <summary>CISA 建议的处置动作（KEV required_action）</summary>
public string KevRequiredAction { get; set; } = string.Empty;

/// <summary>进入 KEV 目录的日期（CISA dateAdded）</summary>
public DateTime? KevAddedDate { get; set; }

/// <summary>KEV 命中受影响厂商（Controller-vendor）</summary>
public string KevVendor { get; set; } = string.Empty;

/// <summary>KEV 命中受影响产品（Controller-product）</summary>
public string KevProduct { get; set; } = string.Empty;
```

**兼容性**：`bool` 默认 `false`、`string` 默认 `string.Empty`、`DateTime?` 默认 `null`。旧 JSON/二进制序列化反序列化均无异常（System.Text.Json 忽略缺失属性）。

## 5. 关键模块设计

### 5.1 扫描填充段（`VulnerabilityScanner.cs`，改动 1 处）

位置：`MatchVulnerabilitiesFromDatabase` 中构造 `new VulnerabilityResult { ... }`（约 line 812-826）。在 `results.Add` 之前追加 KEV 映射：

```csharp
results.Add(new VulnerabilityResult
{
    // 既有字段保持不变（Name/Description/RiskLevel/Solution/Port/Service/CveId/DetectionMethod/ScanLayer/Target/References）
    // 第三轮新增：
    IsKnownExploited = v.IsKnownExploited,
    KevRequiredAction = v.KevRequiredAction ?? string.Empty,
    KevAddedDate = v.KevAddedDate,
    KevVendor = v.KevVendor ?? string.Empty,
    KevProduct = v.KevProduct ?? string.Empty
});
```

> **注意**：`v` 为 `Models.LocalVulnerabilityEntry`，其 KEV 字段已在第二轮定义，此处仅把两个命名空间间的数据**搬运**，不引入新模型。

### 5.2 `ScanReportExporter`（Core，纯函数，可单测）

**HTML**（`SerializeHtml`）：漏洞表头 `名称｜风险｜端口/服务｜KEV已利用｜描述｜解决方案`，KEV 命中行显示 `✅ 是`，未命中显示 `-`：

```csharp
sb.AppendLine("<h3>漏洞列表</h3><table><tr><th>名称</th><th>风险</th><th>端口/服务</th><th>CVE</th><th>KEV已利用</th><th>描述</th><th>解决方案</th></tr>");
foreach (var v in scanResult.VulnerabilityResults)
{
  var kev = v.IsKnownExploited ? "✅ 是" : "-";
  sb.AppendLine($"<tr><td>{HtmlEscape(v.Name)}</td><td>{HtmlEscape(v.RiskLevel)}</td>...<td>{HtmlEscape(v.CveId)}</td><td>{kev}</td><td>{HtmlEscape(v.Description)}</td><td>{HtmlEscape(v.Solution)}</td></tr>");
}
```

> KEV 标记为程序内部布尔派生（`"✅ 是"`），不来自目标/第三方输入，**不经过 HTML 转义**是安全的；`v.Name`/`Description` 等仍走 `HtmlEscape`。

**CSV**（`SerializeCsv`）：漏洞表在既有 7 列追加第 8 列 `KnownExploited`：

```csharp
sb.AppendLine("VulnName,RiskLevel,Port,Service,CveId,Description,Solution,KnownExploited");
sb.AppendLine($"{CsvEscape(v.Name)},...,{CsvEscape(v.Solution)},{v.IsKnownExploited}");
```

> `bool` 渲染为 `True/False`，无特殊字符，天然 RFC 4180 安全；行尾追加不影响既有解析（CSV 列数向后扩展）。

### 5.3 `ScanExportService`（Core 通用 CSV 通道）

漏洞表头追加 `KnownExploited` 列（与 5.2 同策略）：

```csharp
sb.AppendLine("类型,目标,端口,漏洞名称,CVE编号,风险等级,服务,描述,KEV已利用");
// 每行追加 {IsKnownExploited ? "是" : "否"}
```

### 5.4 详情窗口展示（Desktop，`VulnerabilityDetailWindow`）

**XAML**：在 `Grid.Row="4"`（参考链接）之后插入 `Grid.Row="5"` KEV 区，原按钮区 Row 8 不变（Row 5-8 之间仅增加一行空白 Border，底部按钮 Grid.Row 保持 8；将参考链接后各行 Number 递增，或直接追加 Border 并依赖 ScrollViewer 自动排布——采用 **追加独立 Row** 方案，改动最小）：

```xml
<!-- KEV 已知被利用区域（第三轮）-->
<Border x:Name="KevBorder" Grid.Row="5" Background="#FFF3E0" BorderBrush="#FFB74D"
        BorderThickness="1" CornerRadius="8" Padding="15" Margin="0,0,0,15"
        Visibility="Collapsed">
    <StackPanel>
        <TextBlock Text="🚨 CISA 已知被利用（KEV）" FontSize="16" FontWeight="Bold"
                   Foreground="#E65100" Margin="0,0,0,10"/>
        <TextBlock Name="KevRequiredActionText" FontSize="14" Foreground="#BF360C" TextWrapping="Wrap" LineHeight="22"/>
        <StackPanel Orientation="Horizontal" Margin="0,8,0,0">
            <TextBlock Text="进入目录：" FontSize="13" Foreground="#795548"/>
            <TextBlock Name="KevAddedDateText" FontSize="13" Foreground="#4E342E"/>
            <TextBlock Text="　受影响：" FontSize="13" Foreground="#795548" Margin="20,0,0,0"/>
            <TextBlock Name="KevAffectedText" FontSize="13" Foreground="#4E342E"/>
        </StackPanel>
    </StackPanel>
</Border>
```

> `Visibility="Collapsed"` 保证非 KEV 漏洞详情窗口外观与旧版**完全一致**——不会出现空黄色提醒框。

**code-behind**：`LoadVulnerabilityData()` 末尾追加：

```csharp
if (_vulnerability.IsKnownExploited)
{
    KevBorder.Visibility = Visibility.Visible;
    KevRequiredActionText.Text = $"CISA 处置要求：{_vulnerability.KevRequiredAction}";
    KevAddedDateText.Text = _vulnerability.KevAddedDate?.ToString("yyyy-MM-dd") ?? "未知";
    KevAffectedText.Text = string.IsNullOrEmpty(_vulnerability.KevVendor) && string.IsNullOrEmpty(_vulnerability.KevProduct)
        ? "N/A"
        : $"{_vulnerability.KevVendor} / {_vulnerability.KevProduct}";
}
```

**导出详情文本**（`ExportButton_Click`/复制区块，约 line 174-189）追加两行 KEV 摘要（仅 KEV 命中时）：

```csharp
if (_vulnerability.IsKnownExploited)
{
    sb.AppendLine($"KEV已知被利用: 是");
    sb.AppendLine($"KEV处置要求: {_vulnerability.KevRequiredAction}");
}
```

### 5.5 排序加权（Desktop，`ExpertModeWindow.SortByRiskLevel_Click`）

在既有 `OrderBy(riskOrder)` 之后追加 `ThenBy` 稳定加权（KEV 命中优先）：

```csharp
sorted = _allVulnResults
    .OrderBy(v => riskOrder.ContainsKey(v.RiskLevel) ? riskOrder[v.RiskLevel] : 5)
    .ThenByDescending(v => v.IsKnownExploited)   // 第三轮：KEV 命中在同等风险等级下优先
    .ToList();
```

> `ThenByDescending(bool)`：`true`(KEV) 在前，`false` 在后；既有排序顺序仅在同级内微调，**不改变非 KEV 项相对次序**（稳定排序），满足 AC-R3-06。

## 6. 测试设计（`KevVisibilityTests.cs`，Core 单测）

| 用例 | Given | When | Then | 对应 AC |
|---|---|---|---|---|
| T1 字段映射 | 构造含 KEV 的 `LocalVulnerabilityEntry` 列表 | 调 `MatchVulnerabilitiesFromDatabase` | 结果 `IsKnownExploited=true` 且 4 个 KEV 字段值正确 | AC-R3-01 |
| T2 非 KEV 默认值 | `IsKnownExploited=false` 条目 | 同上 | KEV 字段为默认值，无异常 | AC-R3-02 |
| T3 HTML 含 KEV 列 | `CompleteScanResult` 含 1 条 KEV + 1 条非 KEV | `SerializeHtml` | HTML 含 `KEV已利用` 列头、`✅ 是` 与 `-` 各一 | AC-R3-03 |
| T4 CSV 含 KEV 列 | 同一结果 | `SerializeCsv` | 表头含 `KnownExploited`，KEV 行 `True`、非 KEV 行 `False`，`CsvEscape` 仍转义 | AC-R3-04 |
| T5 旧序列化兼容 | 反序列化无 KEV 字段的旧 JSON | 反序列化为 `VulnerabilityResult` | 无异常，KEV 字段默认值 | AC-R3-07 |
| T6 排序加权 | 同风险级 2 项（1 KEV、1 非 KEV） | 等价 `OrderBy+ThenByDescending` | KEV 项位于前 | AC-R3-06 |

> T1/T2 无法直接调私有 `MatchVulnerabilitiesFromDatabase` 时，抽公共静态辅助方法（见 7.1 实现说明）或通过内嵌调用路径验证；最终以代码评审确认测试可执行性。

## 7. 实现说明与风险对策

### 7.1 可测试性
`MatchVulnerabilitiesFromDatabase` 为私有方法且依赖端口扫描上下文，测试可采取其一：
- **方案 a**：从中提取 `static VulnerabilityResult MapEntryToResult(LocalVulnerabilityEntry entry, PortInfo portInfo, string targetIp, ...)` 公共静态方法，单测直接调用（改动小、语义纯函数）；
- 方案 b：通过构造 `VulnerabilityScanner` 实例 + 端口信息走全链路（依赖多，慢）。
> 决策：采用方案 a，增量改动最小且单测稳定。

### 7.2 风险对策

| 风险 | 等级 | 对策 |
|---|---|---|
| 详情窗口 Row 编号错位导致布局异常 | 中 | 新增 Row 独立于既有 Row（5 插、按钮 Row 8 不变），`Collapsed` 初始隐藏；手工冒烟确认布局 |
| `ThenByDescending` 改变既有排序契约 | 低 | 稳定排序 + 单测 T6 断言同级内非 KEV 相对次序保持 |
| 序列化字段缺失 | 中 | 全默认值 + 兼容单测 T5 |
| R2 旧库无 KEV 信号 | 高 | 详情窗口加"未同步 KEV"提示（版本 5.4 增强）；运维手册上线清单强制首次完整更新（已列入需求风险缓解） |

### 7.3 改动面清单（最终）

| 层 | 文件 | 改动 |
|---|---|---|
| Core | `Models/VulnerabilityResult.cs` | +5 KEV 字段（默认值） |
| Core | `Services/VulnerabilityScanner.cs` | 抽取公共映射静态方法 + 填充 KEV 字段 |
| Core | `Services/ScanReportExporter.cs` | HTML/CSV 各加 1 列 |
| Core | `Services/ScanExportService.cs` | CSV 加 1 列 |
| Core.Tests | `KevVisibilityTests.cs` | 新增 6 用例 |
| Desktop | `Views/Views/VulnerabilityDetailWindow.xaml(+.cs)` | KEV 区 + 导出文本摘要 |
| Desktop | `Views/Views/ExpertModeWindow.xaml.cs` | 排序加权 1 行 |

## 8. 技术选型决策记录

| 决策 | 选择 | 理由 |
|---|---|---|
| KEV 展示载体 | `VulnerabilityResult` 新增字段 | 与既有 DataGrid/详情/导出通道天然打通，零新接口 |
| 报告列注入点 | `ScanReportExporter` + `ScanExportService` 双通道 | 两条 CSV 通道服务不同调用方，均需覆盖以达成 AC-R3-03/04 |
| 详情展示策略 | 独立 Border + `Collapsed` 条件可见 | 预览非 KEV 项时外观与旧版完全一致 |
| 排序 | `ThenByDescending(IsKnownExploited)` 稳定加权 | 不引入自定义比较器，复杂度最低 |
| 版本 | .NET 6（与既有项目一致），System.Text.Json | 不升级框架，避免全项目回归面 |

---

> 文档撰写人：架构师（第三轮架构设计）
>
> ⏳ 待项目经理审核