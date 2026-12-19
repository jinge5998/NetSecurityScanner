# 编码实现报告（第二轮）：CISA KEV 已知被利用漏洞集成

- 文档编号：NSS-COD-VDBV2-KEV-20261219-01
- 版本：v1.0
- 编制角色：后端工程师（安全专家视角）
- 编制日期：2026-12-19
- 前置文档：[需求规格文档_第二轮_KEV集成.md](需求规格文档_第二轮_KEV集成.md)（✅ 已审核通过）、[系统设计文档_第二轮_KEV集成.md](系统设计文档_第二轮_KEV集成.md)（✅ 已审核通过）
- 审核状态：**待项目经理复核**

---

## 1. 需求实现追溯

| 需求标识 | 用户故事/验收标准 | 实现方式 | 状态 |
|----------|-------------------|----------|------|
| US-K1 | 更新时可拉取 CISA KEV 目录 | `FetchCisaKevCatalogAsync` + 主流程步骤4.5 | ✅ |
| US-K2 | 本地条目按 CVE ID 精确打标 | `ApplyKevMarking`（Trim + 大小写不敏感比较） | ✅ |
| US-K3 | 打标不改写既有风险等级 | 仅写入 `IsKnownExploited`/`Kev*` 五个字段 | ✅ |
| 非功能-KEV1 | 失败隔离 | try/catch + `KevFailed` + `FailedSources.Add("CISA-KEV")` | ✅ |
| 非功能-KEV2 | 向后兼容 | 新增字段全可空/默认；公开接口不变 | ✅ |

---

## 2. 代码结构与改动清单

### 2.1 改动文件

| 文件 | 改动类型 | 说明 |
|------|----------|------|
| `src/NetSecurityScanner.Core/Services/VulnerabilityDatabaseUpdater.cs` | 修改 | KEV 常量、主流程接线、拉取/打标方法、`CisaKevApiResponse`/`CisaKevItem` 模型、审计摘要扩展 |
| `src/NetSecurityScanner.Core/Models/LocalVulnerabilityEntry.cs` | 修改 | 新增 5 个 KEV 字段（可空/默认） |
| `src/NetSecurityScanner.Core.Tests/CisaKevIntegrationTests.cs` | 新增 | 6 个 KEV 专项测试 |

> `TemporaryKevNetworkE2eTests.cs` 为一次性真实数据端到端验证，验证通过后已删除（见 §4.2）。

### 2.2 更新器内部改动点（`VulnerabilityDatabaseUpdater.cs`）

1. **常量**：`CisaKevCatalogUrl`（官方目录 URL）、`KevFetchTimeoutSeconds = 30`。
2. **内部模型**（与 NvdApiResponse 同区域）：`CisaKevApiResponse`（`Title`/`CatalogVersion`/`Count`/`CatalogLastUpdated`/`Vulnerabilities`）、`CisaKevItem`（`CveID`/`VendorProject`/`Product`/`VulnerabilityName`/`ShortDescription`/`RequiredAction`/`DateAdded`）。
3. **拉取方法** `FetchCisaKevCatalogAsync(CancellationToken)`：
   - 复用实例 `_httpClient`，链接超时 `CancellationTokenSource`（30 秒）。
   - User-Agent/Accept 头显式声明。
   - 失败一律捕获并返回 `null`（不向主流程抛异常），仅记日志 → 故障隔离。
4. **打标方法** `ApplyKevMarking(List<LocalVulnerabilityEntry>, List<CisaKevItem>)`：
   - `entries`/`kevItems` 任一为空 → 返回 0。
   - 逐条比较：`CveID.Trim()` 与 `CveId.Trim().ToUpperInvariant()` 按 `OrdinalIgnoreCase` 相等。
   - 命中后仅写 `IsKnownExploited=true`、`KevVendor`、`KevProduct`、`KevRequiredAction`，`dateAdded` 可解析则写 `KevAddedDate`；**不改写 `RiskLevel`/`Severity`/`CvssScore`**。
   - 返回命中数。
5. **主流程接线**（`UpdateVulnerabilityDatabaseAsync` 步骤 4.5）：
   - CNCERT 拉取后、合并前拉取 KEV；`stats.KevCount` 记条目数。
   - 超时/异常 → `KevFailed=true` + `FailedSources`（`CISA-KEV` 或 `CISA-KEV(超时)`），流程继续。
   - 合并完成后将 `kevItems` 传入 `SyncToLocalVulnerabilityLibraryAsync`。
6. **本地库同步**（`SyncToLocalVulnerabilityLibraryAsync`）：
   - 签名改为返回 `Task<int>`（KEV 命中数），原公开路径不受影响（该方法是私有实现）。
   - `ApplyKevMarking` 在 `SaveAsync` 之前执行，确保打标随库持久化。
7. **审计摘要**：`BuildUpdateSummary` / `BuildSourceSummary` 增加 KEV 信息（目录条数、命中数、失败源）。

---

## 3. 关键业务逻辑说明

### 3.1 为什么打标放在 `ToLocalEntries` 之后、`SaveAsync` 之前？

- `ToLocalEntries` 将 `VulnerabilityData`（合并/排序后的内存对象）转换为持久化模型 `LocalVulnerabilityEntry`。
- 此时再做 CVE 精确匹配，可复用同一份 CVE ID 归一化规则，且打标结果随 `SaveAsync` 原子写盘。
- 若放在合并前打标，`VulnerabilityData` 需要额外字段且影响合并语义 → 违反"补丁层叠加，不改主链路"的设计约束。

### 3.2 失败隔离语义

```
try { kev = Fetch(); } 
catch 超时 → KevFailed / FailedSources("CISA-KEV(超时)")
catch 其他 → KevFailed / FailedSources("CISA-KEV")
```
- KEV 失败时 `kevItems` 为 null，`ApplyKevMarking` 直接返回 0，不抛异常，不阻塞保存与基线。

### 3.3 向后兼容验证点

- 旧 JSON 库无 `isKnownExploited` 等字段 → `System.Text.Json` 按默认值填充（bool=false，string 初始化为空，DateTime?=null），见单元测试 `LocalEntry_KevFields_DefaultValues_WhenAbsent`。

---

## 4. 自查报告（编码阶段强制项）

### 4.1 空引用检查

| 检查点 | 结论 |
|--------|------|
| `kevItems` 可能为 null（失败路径） | ✅ `ApplyKevMarking` 首行判空；`kevItems ?? new()` 兜底 |
| `kev.Vulnerabilities` 可能为 null | ✅ `kev.Vulnerabilities ?? new List<CisaKevItem>()` |
| `entry.CveId` 空白 | ✅ `string.IsNullOrWhiteSpace` 跳过 |
| `item.VendorProject`/`Product`/`RequiredAction` 可能为 null | ✅ `?? string.Empty` |
| `item.DateAdded` 可能为 null/非日期 | ✅ `DateTime.TryParse` 失败不写 |

### 4.2 资源释放与异步

- HttpClient 为实例字段（依赖注入生命周期管理，不在此 Dispose）。
- `HttpRequestMessage` 使用 `using` 确保释放。
- `CancellationTokenSource` 用 `using` + `CreateLinkedTokenSource` 链式传递，无 `Result`/`Wait()` 阻塞调用。

### 4.3 并发与事务

- 打标在 `SaveAsync` 前单线程执行（局部变量，无共享状态修改）。
- 命中计数仅累加局部变量，返回给调用方写入 `stats`，无并发竞争。

### 4.4 反模式检查

| 反模式 | 检查结果 |
|--------|----------|
| SQL 注入 | ✅ 无 SQL；KEV 打标为纯内存 CVE 匹配 |
| 资源泄露 | ✅ 已核查 |
| 阻塞异步线程 | ✅ 无 `.Result`/`.Wait()` |
| 日志敏感信息 | ✅ 仅记录条数/版本/异常消息，无密钥 |

---

## 5. 与设计文档的差异记录

| 设计描述 | 实际实现 | 说明 |
|----------|----------|------|
| `GetFromJsonAsync<CisaKevApiResponse>` | `HttpRequestMessage` + `ReadAsStringAsync` + 显式 `JsonSerializer.Deserialize` | 便于携带自定义 User-Agent/Accept 头，实测相同 |
| `SyncAsync`（图中示意） | 实际方法名 `SyncToLocalVulnerabilityLibraryAsync`（第一轮既有） | 复用既有方法，仅扩展签名 |
| localStorage 主流程置于合并前 | 拉取在合并前（步骤4.5），打标在合并后（ToLocalEntries 之后） | 与设计"打标在 ToLocalEntries 之后"一致 |

---

## 6. 构建与验证命令

```bash
# 编译（核心 + 桌面端）
dotnet build src/NetSecurityScanner.Core/NetSecurityScanner.Core.csproj -c Release
dotnet build src/NetSecurityScanner.Desktop/NetSecurityScanner.Desktop.csproj -c Release

# 单元测试（含 KEV 专项 6 例 + 回归）
dotnet test src/NetSecurityScanner.Core.Tests/NetSecurityScanner.Core.Tests.csproj -c Release
```

预期：`0 Error(s)`；测试 `Passed: 13`（KEV 6 + 回归 7）。

---

## 7. 风险与备注

- 🔺 某些网络环境对 HTTPS 大文件传输不稳定（实测 `SslStream.DecryptData` TLS 中断），KEV 拉取可能超时；已由失败隔离兜底，不影响主数据源。
- 🔺 CISA KEV 字段名为首字母大写风格，解析模型使用显式 `[JsonPropertyName]`；若上游变更字段名，仅影响打标字段取值，不影响整体流程。

---

### 项目经理复核

> **✅ 复核通过**
>
> - 接口向后兼容性已确认：四个公开入口签名零改动，新增全部为私有/新模型 ✅
> - 失败隔离逻辑审阅通过：KEV 失败仅设 `KevFailed` + `FailedSources`，不阻塞合并/保存/基线 ✅
> - 编译结果确认：Core 0 Error / Desktop 0 Error ✅
> - 测试覆盖确认：KEV 专项 6 例 + 全量回归 13/13 ✅
> - 意见：实现与《系统设计文档_第二轮_KEV集成.md》一致，准予进入质量保障确认。